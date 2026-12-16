# Stage 5 design decisions: dynamic verification

Stage 5 runs a package that Stage 4 has flagged and records what it actually does:
files it opens, programs it starts, network connections it attempts, and whether it
touches planted fake credentials. The result goes back to Stage 4 as JSON.

## How to run it

```
python -m detect company/customer-dashboard company/internal-analytics company/payment-api \
    --offline --json data/stage4_findings.json      # Stage 4
python -m sandbox.from_stage4                       # Stage 5 on every routed finding
python -m risk --offline --sandbox data/stage5_verdicts.json   # Stage 6 risk scoring
python -m analyst.summary                           # Stage 7, also data/stage7_summary.md
python -m sandbox.run colour-utils 1.2.1            # or one package by hand
```

`sandbox.from_stage4` reads Stage 4's findings, runs every finding with
`route_to_sandbox` (if allowlisted), and writes them back with a `sandbox` entry to
`data/stage5_findings.json`. It also writes `data/stage5_verdicts.json` in Stage 6's
format: `malicious` becomes `confirmed`, `clean` becomes `not_confirmed`, and a
`suspicious` run is left out so Stage 6 keeps its static estimate. Stage 7 takes risk
levels from Stage 6's report and adds Stage 4's evidence and Stage 5's runs. Single runs go to `data/sandbox/`. Code: `sandbox/run.py`
(host side), `sandbox/monitor.py` (child process), `sandbox/from_stage4.py`.
Config: `config/sandbox.yaml`.

The sandbox runs **the same files Stage 4 analyses** (`testpkgs/pypi/colour-utils/`),
so both stages judge one package. Result: 1.0.0 and 1.2.0 are `clean` everywhere.
1.2.1 is `suspicious` on the laptop profile (it runs base64-hidden code at install) and
`malicious` on the CI profile, where that code lists every environment variable name,
canaries included, and tries to reach `cdn.colour-utils.invalid`. This confirms Stage
4's static finding (`install_network`, `env_harvest`, `obfuscation`).

## What we chose: a monitored test run on the host

Stage 5 is a **monitoring harness, not a sandbox**. It installs and imports one
package in a separate Python process on the developer's machine, watches it with
Python's built-in audit hooks, and refuses to run anything that is not on a short
allowlist. The allowlist holds only our own harmless test package, `colour-utils`.

Every result it writes says `"isolation": "none (monitoring harness, host run,
allowlisted package)"`, and the demo says the same out loud.

## Why

The plan was Windows Sandbox: a disposable Windows environment with networking turned
off. It was checked on 2026-12-12 and is not available:

| Checked | Result |
|---|---|
| Windows edition | Windows 11 **Home**. Windows Sandbox needs Pro, Enterprise or Education |
| `WindowsSandbox.exe` | Not present |
| Virtualisation | On (a hypervisor is running), so hardware is not the blocker |
| WSL, Docker, VirtualBox | None installed |

The alternatives we considered:

| Option | Isolation | Why not now |
|---|---|---|
| Upgrade to Windows 11 Pro, use Windows Sandbox | Good | Paid upgrade and restart; outside the hackathon budget |
| VirtualBox VM with snapshots | Strong | 2+ hours, and a multi-GB image (over the ~200 MB "ask first" rule) |
| WSL2 / Docker on Linux | Good, with extra setup | The Stage 5 brief ruled out Linux, WSL2 and Docker on this machine |
| Throwaway Linux runner in GitHub Actions | Strong (fresh VM per job) | Best long-term home (see Roadmap), but more moving parts than a demo needs today |
| **Monitored host run, allowlist only** | **None** | **Chosen**: about an hour, no new dependencies, offline, and honest about what it is |

What decided it: the hard part of Stage 5 is the **monitor** (what to watch, the
canary credentials, the verdict, the JSON for Stage 4). The isolation is a wrapper
around it. Building the monitor now means it can later run, unchanged, inside a real
sandbox. Running only a package we wrote ourselves keeps the host run safe.

## Design decisions

- **Allowlist is the safety rule.** `config/sandbox.yaml` names the exact
  packages and versions that may run. Anything else is refused before any install
  starts. Real suspicious packages must never be added to it.
- **Audit hooks for monitoring** (`sys.addaudithook`, standard library). They report
  file opens, process starts (`subprocess.Popen`, `os.system`), socket connections, DNS
  lookups, and `exec`/`compile` of code (a hint of obfuscation). No new dependency.
- **Network is blocked inside the process.** Connection attempts are recorded with
  their destination, then refused, so nothing leaves the machine. The test package
  only ever targets `.invalid` addresses, which can never resolve.
- **Canary credentials.** Fake secrets with a unique marker are planted as environment
  variables (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`) and as files in a fake home
  folder (`~/.aws/credentials`, `~/.npmrc`, `~/.ssh/id_rsa`). Any read of them is
  strong evidence: a colour library has no reason to touch them.
- **Run where malware acts.** The "install" phase runs the package's `setup.py`, where
  install-time droppers live, with a stand-in `setuptools`. A real `pip install` would
  fetch build tools from PyPI, which needs the network. The "import" phase then imports
  the package, which runs import-time code. Both phases are monitored.
- **Throwaway workspace.** Each run gets a new temporary folder with a fake home, deleted
  afterwards. The child process gets only the fake home, the canaries and the profile's
  variables, never the real user's environment.
- **Process starts are blocked as well as recorded.** The monitor refuses them, so the
  test package's `curl` line never runs.
- **No files left behind.** The child runs with `python -B`, so importing a package
  never writes `.pyc` files into its folder (that once made Stage 4 see a "new binary").
- **Environment listing counts as canary access.** `for k in os.environ` is how
  harvesters find secret names; the canary names are among them.
- **Standard-library noise is filtered.** `namedtuple` compiles code from a string, so
  dynamic code only counts when the caller is outside Python's own install.
- **Environment variation.** The same package is run under configurable profiles, such
  as a CI server (`CI=true`, `GITHUB_ACTIONS=true`) and a developer laptop. Some
  malware only activates in CI.
- **Verdict rules are deterministic.** Canary access or an outbound connection gives
  `malicious`. Process starts or dynamic code alone give `suspicious`. Nothing
  observed gives `clean`. The LLM explains the result in Stage 4; it doesn't decide it
  (same rule as Stage 4).
- **Structured JSON for Stage 4.** One result per package, version and profile:
  verdict, canary hits, network attempts, processes, files read, profile and
  isolation level.
- **New files only** (`sandbox/`, its tests, this document), so merging the Stage 4
  branch later cannot conflict.

## Limitations

- **No isolation.** The package runs with the developer's own permissions. This is
  safe only because we wrote the package to be harmless. It is not a defence against
  real malware.
- **Python-level only.** Audit hooks see what goes through the Python interpreter.
  Native extensions, binaries the package starts, or code that tampers with the
  interpreter can act unseen. A real sandbox watches at the operating-system level
  instead.
- **The network block is in-process.** It catches Python socket calls, not traffic from
  a separate program the package might start (that start itself is recorded and
  flagged).
- **Evasion.** Malware can detect monitoring, wait (time bombs), or check for a
  specific target before acting. Profiles cover some of this, not all.
- **Install is simulated.** Only `setup.py` is run, with a stand-in `setuptools`;
  `pyproject.toml` build backends and wheels with compiled code are not covered.
- **Environment reads are partly visible.** `os.environ[...]`, `.get()` and `in` are
  watched; copying the whole environment (`dict(os.environ)`) is not.
- **Windows only, so far.** Most real supply-chain malware targets Linux CI runners
  and developer machines, and some stays dormant on Windows.

## Roadmap

1. Run the same monitor inside real isolation: a throwaway Linux runner in GitHub
   Actions for our own test packages, and a self-hosted disposable VM for real
   suspicious packages (GitHub's rules forbid running real malware on its hosted
   runners).
2. Add operating-system-level monitoring there (`strace` on Linux) and cut the network
   at the VM level, not in the process.
3. Windows Sandbox (`.wsb` config with networking disabled) as the Windows-native
   option, on machines with Windows Pro or above.
4. A Linux profile, plus a time-shift profile for time-bomb malware.
