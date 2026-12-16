"""What a package version can do, read statically from its files.

Python is parsed with the ast module. Base64 string constants that decode to Python
are parsed too (two layers deep), so a payload hidden behind exec(b64decode(...))
is still read. JavaScript is matched with regexes; tree-sitter would be more exact.
Nothing is ever imported or run.
"""
import ast
import base64
import binascii
import re
from collections import defaultdict

from detect.models import Evidence

NETWORK_MODULES = {"socket", "urllib", "urllib.request", "urllib3", "http.client", "requests",
                   "httpx", "aiohttp", "ftplib", "smtplib", "telnetlib", "websocket", "websockets",
                   "paramiko", "dns", "pycurl"}
PROCESS_CALLS = {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call",
                 "subprocess.check_output", "subprocess.getoutput", "os.system", "os.popen",
                 "os.execv", "os.execve", "os.execl", "os.execvp", "os.spawnl", "os.spawnv",
                 "os.startfile", "pty.spawn", "commands.getoutput"}
DECODE_CALLS = {"base64.b64decode", "base64.b32decode", "base64.b85decode", "base64.a85decode",
                "base64.decodebytes", "b64decode", "codecs.decode", "zlib.decompress",
                "marshal.loads", "bytes.fromhex", "binascii.unhexlify", "lzma.decompress",
                "gzip.decompress", "bz2.decompress"}
SECRET_WORDS = re.compile(r"TOKEN|SECRET|PASSW|KEY|AWS_|CREDENTIAL|NPM_|PYPI",
                          re.I)
CREDENTIAL_PATHS = re.compile(
    r"\.ssh[/\\]|id_rsa|\.aws[/\\]credentials|\.npmrc|\.pypirc|\.git-credentials|\.netrc|"
    r"\.docker[/\\]config\.json|\.kube[/\\]config|gcloud[/\\]|Login Data|Local State|"
    r"\.config[/\\]gh[/\\]hosts", re.I)
WALLET = re.compile(r"metamask|exodus|electrum|seed phrase|mnemonic|wallet\.dat|phantom|"
                    r"\b(?:bc1|0x)[0-9a-fA-F]{38,}\b", re.I)
LOCAL_LLM = re.compile(r"localhost:11434|127\.0\.0\.1:11434|\bollama\b|/api/generate|"
                       r"llama[._-]?cpp|lmstudio|localhost:1234/v1|127\.0\.0\.1:1234", re.I)
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>)\\]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BENIGN_HOSTS = re.compile(r"(^|\.)(python\.org|pypi\.org|npmjs\.(org|com)|github\.com|"
                          r"githubusercontent\.com|readthedocs\.io|w3\.org|apache\.org|"
                          r"opensource\.org|mozilla\.org|localhost)$", re.I)
BINARY_SUFFIXES = (".so", ".dll", ".dylib", ".exe", ".pyd", ".node", ".bin", ".elf")
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")

JS_RULES = {
    "network": re.compile(r"require\(\s*['\"](?:node:)?(?:https?|net|dns|tls|dgram|axios|node-fetch|"
                          r"request|got|undici|ws)['\"]\s*\)|from\s+['\"](?:node:)?(?:https?|net|dns|"
                          r"axios|node-fetch|undici)['\"]|\bfetch\s*\(|XMLHttpRequest|WebSocket\("),
    "process_spawn": re.compile(r"child_process|\bexecSync\b|\bspawnSync\b|\bexecFile\b"),
    "dynamic_exec": re.compile(r"\beval\s*\(|new\s+Function\s*\(|vm\.runIn\w*Context|"
                               r"vm\.Script"),
    "env_harvest": re.compile(r"JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries)\(\s*"
                              r"process\.env\s*\)|process\.env\[\s*\w+\s*\]|"
                              r"process\.env\.\w*(?:TOKEN|SECRET|KEY|PASS|AWS)\w*", re.I),
    "env_read": re.compile(r"process\.env\.\w+"),
    "native_code": re.compile(r"\.node['\"]|ffi-napi|node-gyp-build|process\.dlopen"),
}
JS_DECODE = re.compile(r"Buffer\.from\([^)]*['\"](?:base64|hex)['\"]|\batob\s*\(")


class Capabilities:
    def __init__(self):
        self.found = defaultdict(list)   # tag -> [Evidence]
        self.iocs = set()

    def add(self, tag, file, line, snippet):
        if len(self.found[tag]) < 5:     # enough to show, not a wall of text
            short = re.sub(r"[A-Za-z0-9+/=]{60,}", lambda m: m.group(0)[:24] + f"...({len(m.group(0))} chars)",
                           snippet.strip())
            self.found[tag].append(Evidence(file, line, short[:160]))

    @property
    def tags(self):
        return set(self.found)


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return None


def _try_b64(text):
    if len(text) < 24 or not re.fullmatch(r"[A-Za-z0-9+/=\s]+", text):
        return None
    try:
        decoded = base64.b64decode(text, validate=False).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return decoded if decoded.isprintable() or "\n" in decoded else None


def _scan_strings(caps, path, line, text):
    for url in URL_RE.findall(text):
        caps.iocs.add(url.rstrip(".,;"))
    for ip in IP_RE.findall(text):
        if not ip.startswith(("0.", "127.", "255.")) and all(int(p) < 256 for p in ip.split(".")):
            caps.iocs.add(ip)
    if CREDENTIAL_PATHS.search(text):
        caps.add("credential_file_read", path, line, text)
    if WALLET.search(text):
        caps.add("crypto_wallet", path, line, text)
    if LOCAL_LLM.search(text):
        caps.add("local_llm", path, line, text)


def scan_python(caps, path, source, depth=0, install_check=True):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return
    lines = source.splitlines()
    label = path if depth == 0 else f"{path} (decoded layer {depth})"

    def snip(node):
        n = getattr(node, "lineno", None)
        return n, (lines[n - 1] if n and n <= len(lines) else "")

    calls_exec = False
    decodes = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""])
            for name in names:
                if name in NETWORK_MODULES or name.split(".")[0] in NETWORK_MODULES:
                    caps.add("network", label, *snip(node))
                if name.split(".")[0] in ("ctypes", "cffi"):
                    caps.add("native_code", label, *snip(node))
        elif isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if name in PROCESS_CALLS:
                caps.add("process_spawn", label, *snip(node))
            if name in ("exec", "eval", "compile", "builtins.exec", "builtins.eval"):
                calls_exec = True
                caps.add("dynamic_exec", label, *snip(node))
            if name in DECODE_CALLS or name.endswith(("b64decode", "decompress")):
                decodes = True
            if name in ("os.getenv", "os.environ.get", "environ.get", "getenv"):
                arg = node.args[0] if node.args else None
                key = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else ""
                caps.add("env_harvest" if (not key or SECRET_WORDS.search(key)) else "env_read",
                         label, *snip(node))
            if name in ("dict", "list", "json.dumps", "str", "repr") and node.args and \
                    _dotted(node.args[0]) in ("os.environ", "environ"):
                caps.add("env_harvest", label, *snip(node))
        elif isinstance(node, (ast.For, ast.comprehension)):
            it = node.iter
            target = it.func if isinstance(it, ast.Call) else it
            dotted = _dotted(target) or ""
            if dotted.replace(".items", "").replace(".keys", "").replace(".values", "") in (
                    "os.environ", "environ"):
                caps.add("env_harvest", label, *snip(it))
        elif isinstance(node, ast.Subscript) and _dotted(node.value) in ("os.environ", "environ"):
            sl = node.slice
            key = sl.value if isinstance(sl, ast.Constant) and isinstance(sl.value, str) else ""
            caps.add("env_harvest" if (not key or SECRET_WORDS.search(key)) else "env_read",
                     label, *snip(node))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            n, _ = snip(node)
            _scan_strings(caps, label, n, node.value)
            if len(node.value) > 300 and " " not in node.value[:300]:
                caps.add("obfuscation", label, n, f"long encoded-looking string ({len(node.value)} chars)")
            decoded = _try_b64(node.value) if depth < 2 else None
            if decoded:
                _scan_strings(caps, label, n, decoded)
                if re.search(r"\bimport\b|\bdef\b|\bexec\b|\(", decoded):
                    scan_python(caps, path, decoded, depth + 1, install_check=False)
    if calls_exec and decodes:
        caps.add("obfuscation", label, None, "decodes data and passes it to exec/eval")

    if install_check and path.rsplit("/", 1)[-1] == "setup.py":
        _install_time(caps, path, tree, lines)


ACTIVE_AT_INSTALL = {"network", "process_spawn", "dynamic_exec", "env_harvest",
                     "credential_file_read", "obfuscation"}


def _install_time(caps, path, tree, lines):
    """setup.py runs at install. Anything active outside the setup() call is install-time code."""
    for stmt in tree.body:
        is_setup = (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                    and (_dotted(stmt.value.func) or "").endswith("setup"))
        if is_setup:
            for kw in stmt.value.keywords:
                if kw.arg == "cmdclass":
                    caps.add("install_hook", path, stmt.lineno, "setup(cmdclass=...) overrides install")
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        # Scan the statement on its own (decoded layers included) to see what it does.
        one = Capabilities()
        scan_python(one, path, ast.unparse(stmt), install_check=False)
        active = one.tags & ACTIVE_AT_INSTALL
        if active:
            caps.add("install_hook", path, stmt.lineno,
                     f"runs at install ({', '.join(sorted(active))}): {lines[stmt.lineno - 1]}")
        if "network" in one.tags:
            caps.add("install_network", path, stmt.lineno, lines[stmt.lineno - 1])


def scan_javascript(caps, path, source):
    lines = source.splitlines()
    for i, text in enumerate(lines, 1):
        for tag, rx in JS_RULES.items():
            if rx.search(text):
                if tag == "env_read" and "env_harvest" in caps.found and JS_RULES["env_harvest"].search(text):
                    continue
                caps.add(tag, path, i, text)
        if JS_DECODE.search(text) and JS_RULES["dynamic_exec"].search(source):
            caps.add("obfuscation", path, i, text)
        _scan_strings(caps, path, i, text)
    if lines and max(len(line) for line in lines) > 2000:
        caps.add("obfuscation", path, None, "minified or packed code (line over 2000 chars)")
    if re.search(r"_0x[0-9a-f]{4,}", source):
        caps.add("obfuscation", path, None, "javascript-obfuscator style identifiers (_0x...)")


def scan_npm_manifest(caps, manifest):
    scripts = manifest.get("scripts") or {}
    for hook in INSTALL_SCRIPTS:
        cmd = scripts.get(hook)
        if cmd:
            caps.add("install_hook", "package.json", None, f'"{hook}": "{cmd}"')
            if re.search(r"curl|wget|https?://|Invoke-WebRequest|\bnode\s+-e\b", cmd):
                caps.add("install_network", "package.json", None, f'"{hook}": "{cmd}"')
    for section in ("dependencies", "optionalDependencies", "peerDependencies"):
        for dep, spec in (manifest.get(section) or {}).items():
            if isinstance(spec, str) and re.match(r"(https?|git(\+\w+)?|github|file):|\w[\w-]*/[\w.-]+$", spec):
                caps.add("url_dependency", "package.json", None, f"{dep}: {spec}")


def scan_requires(caps, requires):
    for req in requires:
        if re.search(r"@\s*(https?|git\+|file):", req):
            caps.add("url_dependency", "metadata", None, req)


def scan(artifact, requires=()):
    caps = Capabilities()
    for path, text in artifact.files.items():
        lower = path.lower()
        if lower.endswith(".py"):
            scan_python(caps, path, text)
        elif lower.endswith((".js", ".cjs", ".mjs", ".ts")):
            scan_javascript(caps, path, text)
        elif lower.endswith(("pyproject.toml", "setup.cfg")):
            if re.search(r"backend-path\s*=", text):
                caps.add("install_hook", path, None, "in-tree build backend runs at install")
            for line in text.splitlines():
                if re.search(r"@\s*(https?|git\+)", line):
                    caps.add("url_dependency", path, None, line)
    for path in artifact.binaries:
        caps.add("binary", path, None, "binary file")
    for path in artifact.skipped:
        if path.lower().endswith(BINARY_SUFFIXES):
            caps.add("binary", path, None, "large binary file")
    if artifact.manifest:
        scan_npm_manifest(caps, artifact.manifest)
    scan_requires(caps, requires)
    caps.iocs = {i for i in caps.iocs if not BENIGN_HOSTS.search(_host(i))}
    return caps


def _host(value):
    m = re.match(r"\w+://([^/:]+)", value)
    return (m.group(1) if m else value).lower()


# Our fine-grained tags -> the KB's advisory capability tags (kb/extract.py).
KB_TAGS = {
    "install_hook": "install_hook_exec",
    "install_network": "remote_download_exec",
    "credential_file_read": "credential_file_read",
    "crypto_wallet": "crypto_wallet_theft",
}


def kb_tags(tags):
    out = {KB_TAGS[t] for t in tags if t in KB_TAGS}
    if "network" in tags and "env_harvest" in tags:
        out.add("env_exfil")
    if "network" in tags and "dynamic_exec" in tags and "obfuscation" in tags:
        out.add("remote_download_exec")
    return out
