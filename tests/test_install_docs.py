"""Install commands in the docs check the sum first and create the target directory
(plan Z1.1.14, P7; D3 of review r2 of Z1.1.13).

Pasted lines run one by one, so the check, the directory and the install share one line:
in bash joined by &&, in PowerShell inside one `if (… -eq $sum) { … }`. GNU install fails
on a missing directory, and PowerShell's Copy-Item writes a *file* named like it (research
Z1.1.14, F26). README.md is not in the test image (research Z1.1.13, F9); doctor.md is.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "docs" / "commands" / "doctor.md"]
PS_CHECK = re.compile(r"if \(\(Get-FileHash \S+ -Algorithm SHA256\)\.Hash -eq \$sum\) \{")
PS_MKDIR = "New-Item -ItemType Directory -Force $bin"


def install_problems(text: str) -> list[str]:
    problems = []
    for number, line in enumerate(text.splitlines(), start=1):
        if "install -m" in line:
            parts = [
                line.find(p) for p in ("sha256sum -c && ", "mkdir -p ", "tar -x", "install -m")
            ]
            if -1 in parts or parts != sorted(parts) or " && mkdir -p " not in line:
                problems.append(f"{number}: bash install without check && mkdir -p && tar first")
        if "Expand-Archive" in line or "Copy-Item" in line:
            check = PS_CHECK.search(line)
            if check is None:
                problems.append(f"{number}: PowerShell install outside the sum check")
                continue
            block = line[check.end() :]
            if "$bin" in block and block.find("$bin") != block.find(PS_MKDIR) + len(PS_MKDIR) - 4:
                problems.append(f"{number}: $bin used before New-Item creates it")
    return problems


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.name)
def test_every_install_command_checks_then_creates_its_directory(path: Path) -> None:
    if path.name == "README.md" and not path.exists():
        pytest.skip("README.md is not in the test image")
    text = path.read_text(encoding="utf-8")
    assert "install -m" in text or "Expand-Archive" in text  # the check saw commands
    assert install_problems(text) == []


CHECK = 'echo "<sum>  $a" | sha256sum -c'
INSTALL = 'tar -xzf "$a" && install -m 0755 x "$bin/"'
BASH = f'{CHECK} && mkdir -p "$bin" && {INSTALL}'
MKDIR = "New-Item -ItemType Directory -Force $bin | Out-Null; "
EXPAND = "Expand-Archive $a -DestinationPath $bin -Force"
PS = (
    "if ((Get-FileHash $a -Algorithm SHA256).Hash -eq $sum) { "
    f"{MKDIR}{EXPAND} }} else {{ Write-Error x }}"
)


def test_the_good_forms_pass() -> None:
    assert install_problems(BASH + "\n" + PS) == []


@pytest.mark.parametrize(
    "line",
    [
        BASH.replace(' && mkdir -p "$bin"', ""),
        f'mkdir -p "$bin" && {CHECK} && {INSTALL}',
        f"{CHECK}\n{INSTALL}",
        PS.replace(MKDIR, ""),
        "Copy-Item tofu-unpacked\\tofu.exe $bin",
        PS.replace(f"{MKDIR}{EXPAND}", f"{EXPAND}; {MKDIR}"),
    ],
    ids=["no-mkdir", "mkdir-first", "split-line", "ps-no-new-item", "ps-outside-if", "ps-late"],
)
def test_a_bad_install_command_is_found(line: str) -> None:
    assert install_problems(line) != []
