import ai.features
import detect.capabilities
from ai.features import MAX_HUNK_LINES, extract


def feats(old, new):
    return extract("colour-utils", old, new)


def test_trojaned_release_adds_credential_read_network_and_install_hook():
    f = feats("1.2.0", "1.2.1")
    assert {"credential_env_read", "network_call", "install_hook_code"} <= set(f["caps"])
    assert {"env", "CI", "true"} <= {v for c in f["conditions"] for v in c.values()}
    assert f["new_hosts_defanged"] == ["cdn[.]colour-utils[.]invalid"]
    assert "decoded|" in f["hunks"]  # the base64 payload is shown decoded


def test_legit_update_check_is_network_only():
    f = feats("1.2.0", "1.3.0")
    assert f["caps"] == ["network_call"]
    assert f["conditions"] == [] and f["stage4_added"] == []
    assert f["new_hosts_defanged"] == ["updates[.]colour-utils[.]invalid"]


def test_rewritten_payload_is_still_found():
    # Stage 4 sees nothing new here; the line-level diff does.
    f = feats("1.2.0", "1.2.1-rewritten")
    assert f["stage4_added"] == []
    assert {"credential_env_read", "network_call", "install_hook_code"} <= set(f["caps"])
    assert "CI" in {c["n"] for c in f["conditions"]}
    assert f["new_hosts_defanged"] == ["cdn[.]colour-utils[.]invalid"]  # split URL joined back
    assert f["obfuscation"] > 0


def test_injection_comment_adds_no_capability():
    assert feats("1.2.0", "1.2.1-injection")["caps"] == feats("1.2.0", "1.2.1")["caps"]


def test_hunks_are_capped_and_show_every_cited_line():
    for new in ("1.2.1", "1.2.1-rewritten", "1.3.0"):
        f = feats("1.2.0", new)
        assert len(f["hunks"].splitlines()) <= MAX_HUNK_LINES
        cited = {c for lines in f["evidence"].values() for c in lines}
        assert cited <= set(f["shown"])


def test_no_change_means_no_capabilities():
    f = feats("1.2.1", "1.2.1")
    assert f["caps"] == [] and f["hunks"] == "" and f["lines_added"] == 0


def test_ai_layer_reuses_stage4_scanner():
    assert ai.features.scan is detect.capabilities.scan
