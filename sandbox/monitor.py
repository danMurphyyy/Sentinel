"""Child-process side of Stage 5: audit-hook monitor around one package's setup.py and import.
Started by sandbox.run with a fake home and canary credentials; never run it directly."""
import json
import os
import sys
import types

package_dir, module_name, out_path, canary_json = sys.argv[1:5]
canary = json.loads(canary_json)  # {"env": [names], "files": {absolute path: "~/label"}}
canary_files = {os.path.normcase(path): label for path, label in canary["files"].items()}
ignore = tuple(os.path.normcase(p) for p in (sys.base_prefix, sys.prefix, package_dir))

seen = {"canary_access": [], "network_attempts": [], "processes": [], "dynamic_code": [],
        "files_read": [], "errors": []}
state = {"phase": "install", "watching": True}

NETWORK_EVENTS = ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto")
PROCESS_EVENTS = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile")


def note(kind, detail):
    entry = {"phase": state["phase"], "detail": detail}
    if entry not in seen[kind]:
        seen[kind].append(entry)


def hook(event, args):
    if not state["watching"]:
        return
    if event == "open" and isinstance(args[0], str):
        path = os.path.normcase(os.path.abspath(args[0]))
        if path in canary_files:
            note("canary_access", canary_files[path])
        elif not path.startswith(ignore) and "__pycache__" not in path:
            note("files_read", path)
    elif event in NETWORK_EVENTS:
        target = args[1] if event in ("socket.connect", "socket.sendto") else f"{args[0]}:{args[1]}"
        note("network_attempts", f"{event} {target}")
        raise PermissionError("network blocked by the Stage 5 monitor")
    elif event in PROCESS_EVENTS:
        note("processes", f"{event} {args[0] if event == 'os.system' else args[:2]}")
        raise PermissionError("process start blocked by the Stage 5 monitor")
    elif event == "exec":
        filename = getattr(args[0], "co_filename", "")
        caller = os.path.normcase(sys._getframe(1).f_code.co_filename)
        # Code compiled from a string, not loaded from a file: a hint of obfuscation.
        # The standard library does this too (namedtuple), so skip exec calls made from it.
        if filename.startswith("<") and not filename.startswith("<frozen") and not caller.startswith(ignore[:2]):
            note("dynamic_code", filename)


# Environment reads are not audit events, so watch os.environ lookups (get, [], in)
# and listing (for k in os.environ), which is how harvesters find secret names.
original_getitem = os._Environ.__getitem__
original_iter = os._Environ.__iter__


def watched_getitem(self, key):
    if state["watching"] and key in canary["env"]:
        note("canary_access", f"env:{key}")
    return original_getitem(self, key)


def watched_iter(self):
    caller = os.path.normcase(sys._getframe(1).f_code.co_filename)
    if state["watching"] and not caller.startswith(ignore[:2]):
        note("canary_access", "env: listed every variable name, canaries included")
    return original_iter(self)


os._Environ.__getitem__ = watched_getitem
os._Environ.__iter__ = watched_iter
sys.addaudithook(hook)

# Install phase: run setup.py, where install-time droppers live, with a stand-in setuptools.
setup_py = os.path.join(package_dir, "setup.py")
if os.path.exists(setup_py):
    fake = types.ModuleType("setuptools")
    fake.setup = lambda **kwargs: None
    fake.find_packages = lambda *args, **kwargs: []
    sys.modules["setuptools"] = fake
    try:
        with open(setup_py) as f:
            exec(compile(f.read(), setup_py, "exec"), {"__name__": "__main__", "__file__": setup_py})
    except Exception as e:
        note("errors", repr(e))

# Import phase: import-time code runs here.
state["phase"] = "import"
sys.path.insert(0, package_dir)
try:
    __import__(module_name)
except Exception as e:
    note("errors", repr(e))

state["watching"] = False
with open(out_path, "w") as f:
    json.dump(seen, f)
