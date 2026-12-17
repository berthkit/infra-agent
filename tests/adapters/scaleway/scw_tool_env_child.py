"""A stand-in for tofu in test_scw_tool_env.py (plan Z1.2.5i, D7): one JSON object on stdout
with this process's environment as the system gave it and the Scaleway file it points at.

``os.environ`` joins names that differ only in case on Windows, so the raw names come from
``nt.environ`` there (W-I8)."""

import importlib
import json
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    windows = sys.platform == "win32"
    raw = importlib.import_module("nt").environ if windows else os.environ
    text = Path(os.environ["SCW_CONFIG_PATH"]).read_text(encoding="ascii")
    print(json.dumps({"env": list(raw.items()), "file": text}))
