"""Stage 5: run one allowlisted package under the audit-hook monitor and judge what it did.
Monitoring harness, NOT isolation (docs/stage5-decisions.md). python -m sandbox.run colour-utils 1.2.1"""
import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from kb import ROOT, data_dir, load_config

ISOLATION = "none (monitoring harness, host run, allowlisted package)"
CANARY_ENV = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NPM_TOKEN"]


def plant_canaries(home, marker):
    """Fake credentials, each tagged with this run's marker. Returns (env vars, {path: label})."""
    env = {name: f"canary-{marker}-{name.lower()}" for name in CANARY_ENV}
    files = {
        "~/.aws/credentials": f"[default]\naws_access_key_id = {env['AWS_ACCESS_KEY_ID']}\n"
                              f"aws_secret_access_key = {env['AWS_SECRET_ACCESS_KEY']}\n",
        "~/.npmrc": f"//registry.npmjs.org/:_authToken={env['NPM_TOKEN']}\n",
        "~/.ssh/id_rsa": f"-----BEGIN OPENSSH PRIVATE KEY-----\ncanary-{marker}\n"
                         "-----END OPENSSH PRIVATE KEY-----\n",
    }
    paths = {}
    for label, text in files.items():
        path = home / label[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        paths[str(path)] = label
    return env, paths


def verdict(seen):
    if seen["canary_access"] or seen["network_attempts"]:
        return "malicious"
    if seen["processes"] or seen["dynamic_code"]:
        return "suspicious"
    return "clean"


def run(name, version, profile, reason=None):
    cfg = load_config("sandbox")
    package = cfg["allowlist"].get(name)
    if package is None or version not in package["versions"]:
        raise PermissionError(f"{name} {version} is not on the sandbox allowlist (config/sandbox.yaml). "
                              "This harness does not isolate, so it refuses to run it.")

    with tempfile.TemporaryDirectory(prefix="stage5-") as work:
        work = Path(work)
        canary_env, canary_files = plant_canaries(work / "home", secrets.token_hex(4))
        # The child gets only these variables, never the real user's environment.
        env = {"HOME": str(work / "home"), "USERPROFILE": str(work / "home"), **canary_env,
               **cfg["profiles"][profile]}
        if "SYSTEMROOT" in os.environ:  # Windows needs it for sockets and randomness
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        out = work / "observed.json"
        subprocess.run([sys.executable, "-I", "-B", str(ROOT / "sandbox" / "monitor.py"),
                        str(ROOT / package["versions"][version]), package["module"], str(out),
                        json.dumps({"env": CANARY_ENV, "files": canary_files})],
                       env=env, cwd=work, timeout=60, check=True)
        seen = json.loads(out.read_text())

    return {"ecosystem": package["ecosystem"], "package": name, "version": version,
            "profile": profile, "reason": reason, "verdict": verdict(seen), **seen,
            "isolation": ISOLATION, "checked_at": datetime.now(timezone.utc).isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("version")
    parser.add_argument("--profile", help="one profile from config/sandbox.yaml (default: all)")
    parser.add_argument("--reason", help="why Stage 4 routed this package here")
    args = parser.parse_args()

    profiles = [args.profile] if args.profile else list(load_config("sandbox")["profiles"])
    out_dir = data_dir() / "sandbox"
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"Stage 5 monitor. Isolation: {ISOLATION}")
    for profile in profiles:
        try:
            result = run(args.package, args.version, profile, args.reason)
        except PermissionError as e:
            sys.exit(f"Refused: {e}")
        path = out_dir / f"{args.package}-{args.version}-{profile}.json"
        path.write_text(json.dumps(result, indent=2))
        print(f"\n{args.package} {args.version} [{profile}]  {result['verdict'].upper()}  -> {path}")
        for kind in ("canary_access", "network_attempts", "processes", "dynamic_code"):
            for entry in result[kind]:
                print(f"  {kind}: {entry['detail']}  (during {entry['phase']})")


if __name__ == "__main__":
    main()
