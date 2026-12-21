"""uv's archive sums in the workflows and in README.md (plan Z1.1.13, P8).

Every setup-uv step checks the archive it downloads against INFRA_UV_SHA256, and README
gives the same sums to people who install uv by hand. tests/ci/test_workflow.py checks
them against each other offline; tests/tools/lockgen/test_network.py against the
release's sha256.sum.
"""

import itertools
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from infra.adapters.tools.install import UV_REQUIRED_VERSION

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
README = ROOT / "README.md"

match = re.fullmatch(r">=(\d+\.\d+\.\d+),<.*", UV_REQUIRED_VERSION)
assert match is not None, UV_REQUIRED_VERSION
UV_VERSION = match.group(1)

SETUP_UV = "astral-sh/setup-uv@"
CHECKSUM = "${{ env.INFRA_UV_SHA256 }}"
SHA256 = re.compile(r"[0-9a-f]{64}")
RUNNER_ARCHIVES = {
    "ubuntu-24.04": "uv-x86_64-unknown-linux-gnu.tar.gz",
    "windows-2025": "uv-x86_64-pc-windows-msvc.zip",
    "macos-26": "uv-aarch64-apple-darwin.tar.gz",
    "ubuntu-24.04-arm": "uv-aarch64-unknown-linux-gnu.tar.gz",  # weekly only (plan Z1.5.0)
}
README_ARCHIVES = {
    "uv-x86_64-pc-windows-msvc.zip",
    "uv-x86_64-unknown-linux-gnu.tar.gz",
    "uv-aarch64-apple-darwin.tar.gz",
    "uv-aarch64-unknown-linux-gnu.tar.gz",
}
README_ROW = re.compile(r"^\| [^|]+ \| `(uv-[^`]+)` \| `([0-9a-f]{64})` \|$", re.MULTILINE)
SIGNER = "--signer-workflow astral-sh/uv/.github/workflows/release.yml"
SOURCE_REF = "--source-ref refs/heads/main"
_MATRIX_VALUE = re.compile(r"\$\{\{ matrix\.(\w+) \}\}")


def _combinations(job: dict[str, Any]) -> list[dict[str, Any]]:
    """The matrix combinations of a job, with exclude and then include applied as GitHub does.

    An exclude entry drops every combination that matches all of its keys. GitHub applies
    include after exclude, so an include entry that matches no remaining combination adds
    a new one (plan Z1.1.15, review r1 of the plan, U9).
    """
    matrix = dict(job.get("strategy", {}).get("matrix", {}))
    include = matrix.pop("include", [])
    exclude = matrix.pop("exclude", [])
    keys = sorted(matrix)
    combos: list[dict[str, Any]] = [
        dict(zip(keys, values, strict=True))
        for values in itertools.product(*(matrix[k] for k in keys))
    ]
    combos = [
        combo
        for combo in combos
        if not any(all(combo.get(k) == v for k, v in entry.items()) for entry in exclude)
    ]
    for entry in include:
        matched = [c for c in combos if all(c[k] == v for k, v in entry.items() if k in keys)]
        if not matched:
            combos.append(dict(entry))
        for combo in matched:
            for key, value in entry.items():
                combo.setdefault(key, value)
    return combos if combos else [{}]


def _resolve(value: Any, combo: dict[str, Any]) -> Any:
    found = _MATRIX_VALUE.fullmatch(value) if isinstance(value, str) else None
    return combo.get(found.group(1)) if found else value


def workflow_pins(texts: dict[str, str]) -> tuple[list[tuple[str, str, str, str]], list[str]]:
    """((place, runner, archive, sha256) per setup-uv step and combination, problems)."""
    pins: list[tuple[str, str, str, str]] = []
    problems: list[str] = []
    for file, text in sorted(texts.items()):
        data = YAML(typ="safe").load(text)
        for name, job in data["jobs"].items():
            for step in job.get("steps", []):
                if not str(step.get("uses", "")).startswith(SETUP_UV):
                    continue
                place = f"{file}:{name}"
                given = step.get("with", {})
                if given.get("version") != UV_VERSION:
                    problems.append(f"{place}: version {given.get('version')!r} != {UV_VERSION}")
                if given.get("checksum") != CHECKSUM:
                    problems.append(f"{place}: checksum must be {CHECKSUM}")
                for combo in _combinations(job):
                    env = {k: _resolve(v, combo) for k, v in job.get("env", {}).items()}
                    runner = _resolve(job.get("runs-on"), combo)
                    archive, digest = env.get("INFRA_UV_ARCHIVE"), env.get("INFRA_UV_SHA256")
                    expected = RUNNER_ARCHIVES.get(runner)
                    if expected != archive:
                        problems.append(f"{place}: {runner} downloads {expected}, not {archive}")
                    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
                        problems.append(f"{place}: INFRA_UV_SHA256 {digest!r} is not a sha256")
                    pins.append((place, str(runner), str(archive), str(digest)))
    return pins, problems


def readme_sums(text: str) -> dict[str, str]:
    return dict(README_ROW.findall(text))


def uv_problems(texts: dict[str, str], readme: str) -> list[str]:
    """Everything that keeps the workflows and README from agreeing on uv."""
    pins, problems = workflow_pins(texts)
    if not pins:
        problems.append("no setup-uv step found")
    by_archive: dict[str, set[str]] = {}
    for _place, _runner, archive, digest in pins:
        by_archive.setdefault(archive, set()).add(digest)
    problems.extend(f"{a}: different sums {sorted(d)}" for a, d in by_archive.items() if len(d) > 1)
    documented = readme_sums(readme)
    if set(documented) != README_ARCHIVES:
        problems.append(f"README lists {sorted(documented)}, not {sorted(README_ARCHIVES)}")
    for archive, digest in documented.items():
        if by_archive.get(archive, {digest}) != {digest}:
            problems.append(f"README: {archive} {digest} differs from the workflows")
    stray = set(SHA256.findall(readme)) - set(documented.values())
    if stray:
        problems.append(f"README has sums outside its table: {sorted(stray)}")
    if f"releases/download/{UV_VERSION}/" not in readme:
        problems.append(f"README does not download uv {UV_VERSION}")
    for flag in (SIGNER, SOURCE_REF):
        if flag not in readme:
            problems.append(f"README: gh attestation verify without {flag}")
    problems.extend(_install_problems(readme, documented))
    return problems


def _install_problems(readme: str, documented: dict[str, str]) -> list[str]:
    """The README commands check the table's sum and install only when it matches.

    Check and install share one line (``if … -eq $sum`` in PowerShell, ``&&`` in bash):
    pasted lines run one by one, so a check on its own line stops nothing (review r1 of
    the code, W2).
    """
    problems: list[str] = []
    lines = readme.splitlines()
    windows = documented.get("uv-x86_64-pc-windows-msvc.zip")
    if not any(line.startswith(f'$sum = "{windows}"') for line in lines):
        problems.append("README: the Windows command does not take the table's sum")
    guard = "if ((Get-FileHash $a -Algorithm SHA256).Hash -eq $sum) {"
    expand = [line for line in lines if "Expand-Archive $a" in line]
    if not expand or any(guard not in line.split("Expand-Archive")[0] for line in expand):
        problems.append("README: Expand-Archive runs without the sum check in the same statement")
    linux = documented.get("uv-x86_64-unknown-linux-gnu.tar.gz")
    install = [line for line in lines if "install -m 0755" in line and "/uv" in line]
    check = (
        f'echo "{linux}  $a" | sha256sum -c && mkdir -p ~/.local/bin && tar -xzf "$a" && install '
    )
    if not install or any(not line.startswith(check) for line in install):
        problems.append("README: the Linux install does not follow the table's sum with &&")
    return problems


def current_texts() -> tuple[dict[str, str], str]:
    texts = {p.name: p.read_text(encoding="utf-8") for p in sorted(WORKFLOWS.glob("*.yml"))}
    return texts, README.read_text(encoding="utf-8")
