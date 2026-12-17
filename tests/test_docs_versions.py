"""No current tool version in the user docs (ADR-024; plan Z1.1.13, P6).

The versions live in tools.lock.yaml and docs/tools-lock.md; a number copied anywhere
else drifts at the next bump (ADR-024, "failure signals"). README.md and CONTRIBUTING.md
are not in the test image (research Z1.1.13, F9), so they count only where they exist.
"""

import re
from pathlib import Path

from infra.adapters.tools.lock import load_lock

ROOT = Path(__file__).resolve().parents[1]
DOC_GLOBS = ("docs/codes.md", "docs/commands/*.md", "docker/*.md", "README.md", "CONTRIBUTING.md")


def doc_files(root: Path) -> list[Path]:
    return sorted(path for pattern in DOC_GLOBS for path in root.glob(pattern))


def locked_versions() -> dict[str, str]:
    return {name: tool.version for name, tool in load_lock().tools.items()}


def stale_versions(root: Path, versions: dict[str, str]) -> list[str]:
    # Bounded by digits only, so v1.13.9 and tofu_1.13.9_ count (review r1 of the code, W1).
    patterns = {
        tool: re.compile(rf"(?<![\d.]){re.escape(version)}(?!\.?\d)")
        for tool, version in versions.items()
    }
    found: list[str] = []
    for path in doc_files(root):
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            found.extend(
                f"{path.relative_to(root).as_posix()}:{number}: {tool} {versions[tool]}"
                for tool, pattern in patterns.items()
                if pattern.search(line)
            )
    return found


def test_the_docs_name_no_locked_version() -> None:
    assert any(path.parent.name == "commands" for path in doc_files(ROOT))
    assert stale_versions(ROOT, locked_versions()) == []


def test_a_locked_version_in_the_docs_is_found(tmp_path: Path) -> None:
    commands = tmp_path / "docs" / "commands"
    commands.mkdir(parents=True)
    (commands / "doctor.md").write_text(
        "OpenTofu 1.13.9 is pinned.\n"
        "Not a version: 11.13.9, 1.13.90, 1.13.9.1\n"
        # The forms the audit found in doctor.md before Z1.1.13 (lines 59 and 72-74).
        "curl -LO https://github.com/opentofu/opentofu/releases/download/v1.13.9/x.zip\n"
        'echo "<archive.sha256>  tofu_1.13.9_linux_amd64.tar.gz" | sha256sum -c\n',
        encoding="utf-8",
        newline="\n",
    )
    (tmp_path / "README.md").write_text("ruleset 0.50.0\n", encoding="utf-8", newline="\n")
    found = stale_versions(tmp_path, {"tofu": "1.13.9", "tflint-ruleset-aws": "0.50.0"})
    # Path order differs between Windows (case-insensitive) and POSIX.
    assert sorted(found) == [
        "README.md:1: tflint-ruleset-aws 0.50.0",
        "docs/commands/doctor.md:1: tofu 1.13.9",
        "docs/commands/doctor.md:3: tofu 1.13.9",
        "docs/commands/doctor.md:4: tofu 1.13.9",
    ]


def test_the_doctor_page_before_the_task_is_caught(tmp_path: Path) -> None:
    # A copy of the drift the audit named (doctor.md before Z1.1.13); every line counts.
    old = "\n".join(
        [
            "`doctor` wymaga dokładnie wersji z lockfile'a (OpenTofu 1.13.9).",
            '$url = "https://github.com/opentofu/opentofu/releases/download/v1.13.9/'
            'tofu_1.13.9_windows_amd64.zip"',
            "curl -LO https://github.com/opentofu/opentofu/releases/download/v1.13.9/"
            "tofu_1.13.9_linux_amd64.tar.gz",
            'echo "<archive.sha256>  tofu_1.13.9_linux_amd64.tar.gz" | sha256sum -c',
            'tar -xzf tofu_1.13.9_linux_amd64.tar.gz tofu && install -m 0755 tofu "$bin/"',
            "<katalog>/github.com/terraform-linters/tflint-ruleset-aws/0.50.0/tflint-ruleset-aws",
        ]
    )
    commands = tmp_path / "docs" / "commands"
    commands.mkdir(parents=True)
    (commands / "doctor.md").write_text(old + "\n", encoding="utf-8", newline="\n")
    found = stale_versions(tmp_path, {"tofu": "1.13.9", "tflint-ruleset-aws": "0.50.0"})
    assert [entry.split(": ")[0] for entry in found] == [
        f"docs/commands/doctor.md:{line}" for line in range(1, 7)
    ]
