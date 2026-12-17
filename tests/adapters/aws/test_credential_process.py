"""The credential_process grammar against both ways of running it (plan Z1.2.4, S2, B34, D-F8).

The Go SDK in tofu runs the string through ``cmd.exe /C`` on Windows and ``sh -c`` on POSIX
(F72); botocore splits it (``compat_shell_split``) and starts the parts without a shell. A
string inside the grammar must start the same program with the same arguments both ways.

The program is the test's interpreter and the script lies in ``tmp_path``, both after
``Path.resolve()`` (8.3 names on Windows, D-F8). When one of them falls outside the grammar
the test is skipped on a station and fails in CI (``CI`` set), so the runners' paths are a
recorded fact (D30).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from botocore.compat import compat_shell_split

from infra.domain.guard.aws_isolation import credential_process_findings

WINDOWS = sys.platform == "win32"
SCRIPT = """\
import json, sys
print(json.dumps({"argv": sys.argv[1:], "script": sys.argv[0], "python": sys.executable}))
"""


def _program() -> Path:
    """The interpreter as a grammar-friendly path: the venv's, resolved if need be."""
    first = Path(sys.executable).absolute()
    if not credential_process_findings(str(first), WINDOWS):
        return first
    return first.resolve()


def _inside_or_skip(value: str) -> None:
    problems = credential_process_findings(value, WINDOWS)
    if not problems:
        return
    reason = f"the station's paths fall outside the credential_process grammar: {problems}"
    if os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


def _arguments(directory: Path) -> list[str]:
    inside = str(directory / "data" / "file.json")
    return ["--account=111122223333", "a:b", "x+y", "-v", "1.2", inside]


def _shell(value: str) -> list[str]:
    if WINDOWS:
        # os/exec builds "cmd.exe /C <value>" with syscall.EscapeArg; for a value without
        # quotes subprocess.list2cmdline gives the same command line (plan, B34).
        return ["cmd.exe", "/C", value]
    return ["/bin/sh", "-c", value]


def _run(argv: list[str]) -> dict[str, object]:
    done = subprocess.run(argv, capture_output=True, check=True, timeout=60)
    result: dict[str, object] = json.loads(done.stdout.decode("utf-8"))
    return result


def test_the_shell_and_botocore_start_the_same_program(tmp_path: Path) -> None:
    directory = tmp_path.resolve()
    script = directory / "show_args.py"
    script.write_text(SCRIPT, encoding="utf-8")
    value = " ".join([str(_program()), "-I", str(script), *_arguments(directory)])
    _inside_or_skip(value)
    by_shell = _run(_shell(value))
    by_botocore = _run(compat_shell_split(value))
    assert by_shell == by_botocore
    assert by_botocore["argv"] == _arguments(directory)
    assert Path(str(by_botocore["script"])).resolve() == script


def test_botocore_splits_a_grammar_string_on_single_spaces() -> None:
    program = "C:\\tools\\helper.exe" if WINDOWS else "/opt/tools/helper"
    value = f"{program} --profile=a:b x+y"
    assert credential_process_findings(value, WINDOWS) == []
    assert compat_shell_split(value) == value.split(" ")
