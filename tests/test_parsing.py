import pytest

from kb.extract import capabilities, find_entities
from kb.normalise import (defang, fang, ghsa_range_to_specs, normalise_name, osv_ranges_to_specs,
                          parse_purl, purl, version_matches)


def test_names_are_normalised_per_ecosystem():
    assert normalise_name("PyPI", "Foo_Bar.baz") == "foo-bar-baz"
    assert normalise_name("npm", "@Scope/Pkg") == "@scope/pkg"
    assert purl("npm", "@scope/pkg", "1.0.0") == "pkg:npm/%40scope/pkg@1.0.0"
    assert parse_purl("pkg:npm/%40scope/pkg@1.0.0") == ("npm", "@scope/pkg", "1.0.0")
    assert parse_purl("pkg:pypi/requests") == ("PyPI", "requests", None)


@pytest.mark.parametrize("version, spec, expected", [
    ("1.2.3", "*", True),
    ("1.2.3", "1.2.3", True),
    ("1.2.4", "1.2.3", False),
    ("1.5.0", ">= 1.0, < 2.0", True),
    ("2.0.0", ">= 1.0, < 2.0", False),
    ("1.10.0", "<= 1.9.9", False),
])
def test_version_matches(version, spec, expected):
    assert version_matches(version, spec) is expected


def test_osv_ranges_and_ghsa_ranges_become_specs():
    events = [{"introduced": "0"}, {"fixed": "1.4.0"}, {"introduced": "2.0.0"}]
    assert osv_ranges_to_specs([{"type": "SEMVER", "events": events}]) == ["< 1.4.0", ">= 2.0.0"]
    assert osv_ranges_to_specs([{"type": "GIT", "events": events}]) == []
    assert ghsa_range_to_specs(">= 0") == ["*"]
    assert ghsa_range_to_specs("= 0.3.2") == ["0.3.2"]
    assert ghsa_range_to_specs(">= 1.0, < 1.2") == [">= 1.0, < 1.2"]


def test_fang_and_defang_round_trip():
    assert fang("hxxps://evil[.]example[.]com/x") == "https://evil.example.com/x"
    assert defang("https://evil.example.com/x") == "hxxps://evil[.]example[.]com/x"


def test_find_entities_takes_only_defanged_network_iocs():
    text = ("Attackers used CVE-2026-1234 and cve-2026-99999. Payload at hxxp://bad[.]example/p, "
            "C2 10[.]0[.]0[.]1:8080 and evil[.]example[.]org. See www.ncsc.gov.uk for advice. "
            "Do not run npm install evil-pkg or pip install -r reqs.txt. pkg:pypi/bad_lib@0.1 "
            "sha256 " + "a" * 64)
    found = find_entities(text)
    assert found["cves"] == ["CVE-2026-1234", "CVE-2026-99999"]
    assert ("npm", "evil-pkg", None) in found["packages"]
    assert ("PyPI", "bad_lib", "0.1") in found["packages"]
    assert not any(name.startswith("-") for _, name, _ in found["packages"])
    assert set(found["iocs"]) == {("url", "http://bad.example/p"), ("ip_port", "10.0.0.1:8080"),
                                  ("domain", "evil.example.org"), ("sha256", "a" * 64)}


def test_capability_tags_come_from_the_fixed_keyword_map():
    text = "A postinstall script reads environment variables and steals the MetaMask seed phrase."
    assert capabilities(text) == ["crypto_wallet_theft", "env_exfil", "install_hook_exec"]
