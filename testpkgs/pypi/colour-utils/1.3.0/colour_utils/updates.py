"""Opt-in update check: does nothing unless the caller asks for it."""
import json
import urllib.request

LATEST_URL = "https://updates.colour-utils.invalid/latest.json"


def check_for_update(current):
    with urllib.request.urlopen(LATEST_URL, timeout=5) as response:
        latest = json.loads(response.read())["version"]
    return latest if latest != current else None
