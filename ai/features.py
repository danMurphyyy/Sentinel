"""Step 2: what an update adds, read from the diff of two versions. No LLM, nothing is run.
Stage 4's scanner gives tags per version; this adds per-line evidence, conditions and hunks."""
import ast
import difflib
import re
from collections import defaultdict

from ai.adapters import stage4_caps, version_files
from detect.capabilities import (BENIGN_HOSTS, CREDENTIAL_PATHS, DECODE_CALLS, LOCAL_LLM,
                                 NETWORK_MODULES, PROCESS_CALLS, URL_RE, _dotted, _host, _try_b64,
                                 scan)
from kb.normalise import defang

CRED_WORDS = re.compile(r"AWS_|TOKEN|SECRET|KEY|NPM_|GITHUB_")
CI_NAMES = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE")
CONDITIONS = [("host", "HOSTNAME", re.compile(r"HOSTNAME|platform\.node|gethostname")),
              ("os", "platform", re.compile(r"platform\.system|sys\.platform|os\.name")),
              ("time", "date", re.compile(r"datetime|date\.today|time\.time"))]
SETUP_OK = ("setuptools", "distutils")
CONTEXT = 3
MAX_HUNK_LINES = 40


def _text(node):
    """A string constant, or string constants joined with +, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left), _text(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _network(name):
    return any(name == m or name.startswith(m + ".") for m in NETWORK_MODULES) or \
        name.rsplit(".", 1)[-1] in ("urlopen", "urlretrieve")


def _added_lines(before, after):
    if len(before) + len(after) > 4000:   # difflib is quadratic; big files use a set difference
        old = set(before)
        return {i + 1 for i, line in enumerate(after) if line not in old}
    added = set()
    for op, _, _, j1, j2 in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if op in ("insert", "replace"):
            added.update(range(j1 + 1, j2 + 1))
    return added


def _scan(source, wanted, at=None, depth=0):
    """Capabilities on the wanted lines, with their strings and decoded base64 payloads.
    Code inside a payload is charged to the line that holds it (at)."""
    out = {"caps": defaultdict(set), "strings": [], "decoded": {}, "split": 0, "dead": 0}
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return out
    inner = set()  # parts of "a" + "b": only the joined string counts
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and _text(node) is not None:
            inner.update((id(node.left), id(node.right)))

    caps = out["caps"]
    for node in ast.walk(tree):
        n = getattr(node, "lineno", None)
        if n is None or id(node) in inner or (at is None and n not in wanted):
            continue
        line = at or n
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(_network(name) for name in names):
                caps["network_call"].add(line)
        elif isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if name in PROCESS_CALLS:
                caps["subprocess_exec"].add(line)
            if name in ("exec", "eval", "compile", "builtins.exec", "builtins.eval"):
                caps["eval_exec"].add(line)
            if name in DECODE_CALLS or name.endswith("b64decode"):
                caps["base64_decode"].add(line)
            if _network(name):
                caps["network_call"].add(line)
            if name in ("os.getenv", "getenv"):
                caps["env_read"].add(line)
        elif (isinstance(node, ast.Attribute) and _dotted(node) == "os.environ") or \
                (isinstance(node, ast.Name) and node.id == "environ"):
            caps["env_read"].add(line)
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Constant) and not node.test.value:
            out["dead"] += 1

        text = _text(node)
        if text is None:
            continue
        out["strings"].append((line, text))
        if isinstance(node, ast.BinOp):
            out["split"] += 1
        if CREDENTIAL_PATHS.search(text):
            caps["credential_file_read"].add(line)
        if LOCAL_LLM.search(text):
            caps["local_llm_call"].add(line)
        decoded = _try_b64(text) if depth < 2 else None
        if decoded:
            out["decoded"][line] = out["decoded"].get(line, "") + decoded
            sub = _scan(decoded, None, at=line, depth=depth + 1)
            for cap, lines in sub["caps"].items():
                caps[cap] |= lines
            out["strings"] += sub["strings"]
            out["split"] += sub["split"]
            out["dead"] += sub["dead"]
    return out


def _install_lines(source, wanted):
    """Lines of setup.py code that runs at install, other than setuptools imports and setup()."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()
    lines = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if all(name.split(".")[0] in SETUP_OK for name in names):
                continue
        if isinstance(node, ast.Expr) and (isinstance(node.value, ast.Constant) or (
                isinstance(node.value, ast.Call) and _dotted(node.value.func) in ("setup", "setuptools.setup"))):
            continue
        span = set(range(node.lineno, node.end_lineno + 1))
        if span & wanted:
            lines.add(min(span & wanted))
    return lines


def _conditions(lines):
    """Checks an attacker can gate on, from if/elif/while lines: the sandbox replays them."""
    found = []
    for where, text in lines:
        if not re.match(r"\s*(if|elif|while)\b", text) and " if " not in text:
            continue
        for name in CI_NAMES:
            if re.search(rf"['\"]{name}['\"]", text):
                found.append({"k": "env", "n": name, "v": "true", "line": where})
        for kind, name, rule in CONDITIONS:
            if rule.search(text):
                found.append({"k": kind, "n": name, "v": None, "line": where})
    return found


def _where(cite):
    path, line = cite.rsplit(":", 1)
    return path, int(line)


def _short(text):
    text = re.sub(r"[A-Za-z0-9+/=]{60,}", lambda m: m.group(0)[:24] + f"...({len(m.group(0))} chars)",
                  text.rstrip())
    return text[:160]


def _hunks(files, marks, added, decoded):
    """Numbered lines around each capability line, so the reviewer can cite file:line."""
    out, shown = [], []
    for path in sorted(marks):
        lines = files[path]
        keep = sorted({i for n in marks[path] for i in range(n - CONTEXT, n + CONTEXT + 1)
                       if 1 <= i <= len(lines)})
        out.append(f"--- {path}")
        prev = None
        for n in keep:
            if prev and n != prev + 1:
                out.append("...")
            prev = n
            shown.append(f"{path}:{n}")
            out.append(f"{path}:{n} {'+' if n in added[path] else ' '} {_short(lines[n - 1])}")
            out += [f"{path}:{n}   decoded| {_short(d)}" for d in decoded.get((path, n), "").splitlines()]
            if len(out) >= MAX_HUNK_LINES:
                return "\n".join(out[:MAX_HUNK_LINES]), shown
    return "\n".join(out), shown


def compare(old, new):
    """Features of an old -> new update, from two detect.models.Artifact."""
    added = defaultdict(set)      # capability -> {"file:line"}
    marks = defaultdict(set)      # file -> capability lines, for the hunks
    new_added, decoded, files = {}, {}, {}
    strings, cond_lines = [], []
    split = dead = lines_added = 0
    for path, text in sorted(new.files.items()):
        after = text.splitlines()
        wanted = _added_lines(old.files.get(path, "").splitlines(), after)
        if not wanted:
            continue
        files[path], new_added[path] = after, wanted
        lines_added += len(wanted)
        if not path.endswith(".py"):
            continue
        found = _scan(text, wanted)
        caps = found["caps"]
        if path.rsplit("/", 1)[-1] == "setup.py":
            caps["install_hook_code"] |= _install_lines(text, wanted)
        if caps.get("env_read") and any(CRED_WORDS.search(s) for _, s in found["strings"]):
            caps["credential_env_read"] |= caps["env_read"]
        for cap, lines in caps.items():
            if lines:
                added[cap] |= {f"{path}:{n}" for n in lines}
                marks[path] |= lines
        strings += found["strings"]
        split, dead = split + found["split"], dead + found["dead"]
        cond_lines += [(f"{path}:{n}", after[n - 1]) for n in sorted(wanted)]
        for n, payload in found["decoded"].items():
            decoded[(path, n)] = payload
            cond_lines += [(f"{path}:{n}", line) for line in payload.splitlines()]

    old_tags, new_tags = stage4_caps(scan(old).tags), stage4_caps(scan(new).tags)
    for cap in new_tags - old_tags:
        added.setdefault(cap, set())

    old_text = "\n".join(old.files.values())
    old_hosts = {_host(u) for u in URL_RE.findall(old_text)}
    hosts = sorted(h for h in {_host(u) for _, s in strings for u in URL_RE.findall(s)} - old_hosts
                   if not BENIGN_HOSTS.search(h))
    hunks, shown = _hunks(files, marks, new_added, decoded)
    obfuscation = (bool(decoded) + bool(added.get("eval_exec") and added.get("base64_decode"))
                   + (split >= 2) + (dead > 0)) / 4
    return {"caps": sorted(added), "evidence": {cap: sorted(v, key=_where) for cap, v in sorted(added.items())},
            "stage4_added": sorted(new_tags - old_tags), "new_hosts": len(hosts),
            "new_hosts_defanged": [defang(h) for h in hosts], "obfuscation": obfuscation,
            "lines_added": lines_added, "files_touched": len(files),
            "conditions": list({(c["k"], c["n"]): c for c in reversed(_conditions(cond_lines))}.values())[::-1],
            "hunks": hunks, "shown": shown}


def extract(name, old_version, new_version, ecosystem="PyPI", registries=None):
    old = version_files(name, old_version, ecosystem, registries)
    new = version_files(name, new_version, ecosystem, registries)
    return {"package": name, "old": old_version, "new": new_version, **compare(old, new)}
