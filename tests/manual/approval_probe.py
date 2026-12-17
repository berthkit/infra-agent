"""A manual probe of the approval terminal (plan Z1.8.3a, D11; step for the human 2).

Runs the test command of ``approval_fakes`` through ``main()`` with the real console adapter
and the in-memory fake of the decision log: no cloud, no file. pytest does not collect it;
``tests/adapters/test_terminal.py`` starts it as a subprocess.

    uv run python tests/manual/approval_probe.py [--json]

It prints the CLI's own output, then one line on stderr for the record of the result:
``probe: exit <code>, entries <n>, python <version>, <system>``.
"""

import platform
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from approval_fakes import probe_app
from infra.app.approval import Granted
from infra.cli.main import main
from log_fakes import BOOT, MemoryDecisionLog


def system() -> str:
    """The system of the record: the Windows version and build, or the platform elsewhere."""
    if sys.platform == "win32":
        version = sys.getwindowsversion()
        return f"windows {version.major}.{version.minor}.{version.build} ({platform.release()})"
    else:
        return platform.platform()


def run(argv: list[str]) -> int:
    log, ran = MemoryDecisionLog(), list[Granted]()
    code = main(argv, app=probe_app(log, ran))
    entries = len(log.list_chain(BOOT).entries)
    sys.stderr.write(
        f"probe: exit {code}, entries {entries}, python {platform.python_version()}, {system()}\n"
    )
    return code


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
