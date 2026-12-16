import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def data_dir():
    return Path(os.environ.get("KB_DATA_DIR", ROOT / "data"))


def load_config(name):
    with open(ROOT / "config" / f"{name}.yaml") as f:
        return yaml.safe_load(f)
