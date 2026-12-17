"""The gitleaks configuration adds the Scaleway rule of the product (plan Z1.2.8d, D9, W2).

The file sits in the repository root, which the container image leaves out, so this test
lives in tests/ci, which the image's test stage skips (plan Z1.2.8d, N1).
Samples are built at run time and compared, never printed (research F32).
"""

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

from infra.domain.tenancy.secrets import SCALEWAY_ACCESS_KEY, looks_secret, scan_text

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".gitleaks.toml"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
# The workflow test holds the probe's script word for word (impl-rv r1, note 1).
WORKFLOW_TEST = Path(__file__).with_name("test_workflow.py")

EXPECTED: dict[str, Any] = {
    "extend": {"useDefault": True},
    "rules": [
        {
            "id": "scaleway-access-key",
            "description": "Scaleway access key (SCW and 17 characters)",
            "regex": "\\b(" + SCALEWAY_ACCESS_KEY + ")\\b",
            "keywords": ["scw"],
        }
    ],
}

KEY = "SC" + "W" + "R4T6Y8U2" + "I9O3P5A7" + "K"
UUID = "0f8e" * 2 + "-1a2b-4c3d-8e9f-" + "0a1b2c3d4e5f"
# name: (sample, whether the product pattern finds a key in it)
SAMPLES = {
    "key": (KEY, True),
    "key@uuid": (f"{KEY}@{UUID}", True),
    "dash-before-and-after": (f"-{KEY}-", True),
    "in-a-sentence": (f"old key {KEY}, rotated", True),
    "non-ascii-before": ("ą" + KEY, True),
    "non-ascii-after": (KEY + "é", True),
    "letter-before": ("x" + KEY, False),
    "underscore-before": ("_" + KEY, False),
    "underscore-after": (KEY + "_", False),
    "16-characters": (KEY[:-1], False),
    "18-characters": (KEY + "A", False),
    "lowercase": (KEY.lower(), False),
}


def _config() -> dict[str, Any]:
    with CONFIG.open("rb") as file:
        return tomllib.load(file)


def test_the_file_is_exactly_the_default_rules_and_the_scaleway_rule() -> None:
    # W2: no disabledRules, path, allowlist, entropy or other key may weaken the scan.
    assert _config() == EXPECTED


def test_the_rule_is_the_product_pattern_between_word_boundaries() -> None:
    # ADR-029 A5: one pattern in secrets.py and in the gitleaks configuration.
    [rule] = _config()["rules"]
    assert rule["regex"] == "\\b(" + SCALEWAY_ACCESS_KEY + ")\\b"


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_the_rule_finds_what_the_product_finds(name: str) -> None:
    # Go's \b is ASCII only, as re.ASCII is here (research F10, F11).
    [rule] = _config()["rules"]
    rule_pattern = re.compile(rule["regex"], re.ASCII)
    sample, expected = SAMPLES[name]
    assert looks_secret(sample) is expected
    assert (rule_pattern.search(sample) is not None) is expected


@pytest.mark.parametrize("path", [CONFIG, WORKFLOW, WORKFLOW_TEST], ids=lambda path: path.name)
def test_no_key_shaped_string_in_the_scan_files(path: Path) -> None:
    # N9: the probe builds its keys at run time; the product patterns check the files.
    assert scan_text(path.read_text(encoding="utf-8")) == []
