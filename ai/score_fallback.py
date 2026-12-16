"""Hand-weighted probability that an update is malicious, used until Step 4's model exists.
Noisy-OR over the added capabilities, the same way Stage 4 combines its signals."""
from detect.pipeline import combine

WEIGHTS = {"credential_env_read": 0.5, "credential_file_read": 0.6, "network_call": 0.15,
           "install_hook_code": 0.3, "eval_exec": 0.35, "base64_decode": 0.25,
           "subprocess_exec": 0.35, "local_llm_call": 0.3, "env_read": 0.05}


def score(features):
    weights = [WEIGHTS.get(cap, 0.1) for cap in features["caps"]]
    weights.append(0.3 * features["obfuscation"])
    if features["new_hosts"]:
        weights.append(0.15)
    if features["conditions"]:
        weights.append(0.2)   # acts only under some condition (CI, hostname, date)
    return round(combine(weights), 3)
