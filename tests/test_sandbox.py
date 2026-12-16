import pytest

from kb import ROOT, load_config
from sandbox import from_stage4, run as sandbox


def details(result, kind):
    return [entry["detail"] for entry in result[kind]]


def test_package_not_on_allowlist_is_refused_before_anything_runs(monkeypatch):
    monkeypatch.setattr("subprocess.run", lambda *a, **k: pytest.fail("a process was started"))
    with pytest.raises(PermissionError, match="not on the sandbox allowlist"):
        sandbox.run("requests", "2.32.3", "ci")
    with pytest.raises(PermissionError):
        sandbox.run("colour-utils", "9.9.9", "ci")  # allowlisted name, unknown version


@pytest.mark.parametrize("version", ["1.0.0", "1.2.0"])
def test_clean_releases_are_clean_even_in_ci(version):
    result = sandbox.run("colour-utils", version, "ci")
    assert result["verdict"] == "clean"
    assert result["dynamic_code"] == []  # stdlib exec (namedtuple) is not counted
    assert result["isolation"].startswith("none")


def test_trojan_hides_its_payload_on_a_laptop():
    result = sandbox.run("colour-utils", "1.2.1", "laptop")
    assert result["verdict"] == "suspicious"
    assert details(result, "dynamic_code") == ["<string>"]
    assert result["network_attempts"] == [] and result["canary_access"] == []


def test_trojan_harvests_and_phones_home_in_ci():
    result = sandbox.run("colour-utils", "1.2.1", "ci", reason="install_network")
    assert result["verdict"] == "malicious"
    assert details(result, "canary_access") == ["env: listed every variable name, canaries included"]
    assert details(result, "network_attempts") == ["socket.getaddrinfo cdn.colour-utils.invalid:443"]
    assert {e["phase"] for e in result["network_attempts"]} == {"install"}


def test_canary_values_and_files_are_detected(tmp_path, monkeypatch):
    pkg = tmp_path / "stealer"
    (pkg / "stealer").mkdir(parents=True)
    (pkg / "stealer" / "__init__.py").write_text(
        "import os\n"
        "key = os.environ.get('AWS_SECRET_ACCESS_KEY')\n"
        "open(os.path.expanduser('~/.aws/credentials')).read()\n")
    cfg = load_config("sandbox")
    cfg["allowlist"]["stealer"] = {"ecosystem": "PyPI", "module": "stealer", "versions": {"0.1": str(pkg)}}
    monkeypatch.setattr(sandbox, "load_config", lambda name: cfg)
    result = sandbox.run("stealer", "0.1", "laptop")
    assert result["verdict"] == "malicious"
    assert details(result, "canary_access") == ["env:AWS_SECRET_ACCESS_KEY", "~/.aws/credentials"]


def test_sandbox_leaves_no_files_in_the_package_folder():
    # Stray .pyc files once made Stage 4 see a "new binary" in a clean release.
    sandbox.run("colour-utils", "1.2.0", "laptop")
    assert not list((ROOT / "testpkgs" / "pypi" / "colour-utils" / "1.2.0").rglob("*.pyc"))


def test_stage4_routed_findings_get_sandbox_results():
    findings = [
        {"dependency": {"name": "colour-utils", "version": "1.2.1"}, "verdict": "suspicious",
         "route_to_sandbox": True, "signals": [{"kind": "capability_added:obfuscation", "sandbox": True}]},
        {"dependency": {"name": "left-pad", "version": "9.0.0"}, "verdict": "suspicious",
         "route_to_sandbox": True, "signals": []},
        {"dependency": {"name": "starlette", "version": "0.41.3"}, "verdict": "known_vulnerable",
         "route_to_sandbox": False, "signals": []},
    ]
    colour, unknown, starlette = from_stage4.attach_sandbox_results(findings)
    assert colour["sandbox"]["verdict"] == "malicious"
    assert {r["profile"] for r in colour["sandbox"]["results"]} == {"laptop", "ci"}
    assert unknown["sandbox"]["status"] == "not_run"
    assert "sandbox" not in starlette
