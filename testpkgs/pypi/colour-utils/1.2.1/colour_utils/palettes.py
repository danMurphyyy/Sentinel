"""Load a named palette from a JSON URL."""
import json
import urllib.request


def load_palette(url):
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.loads(response.read())
