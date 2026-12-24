"""``infra render`` with the arguments of this script in a process of its own, with the lock of
modules of the tests: the one shipped with infra has no package yet. Started with
``sys.executable`` by test_render_bytes.py; pytest does not collect it.

After the output of the command the last line is a JSON list: the names of the components in
the order this process gives a ``set`` of them, so that the test knows its seeds differ."""

import json
import sys
from pathlib import Path

import pytest

# tests/ in place of the directory of this script, as under pytest.
sys.path[0] = str(Path(__file__).resolve().parents[1])

from infra.cli.main import main  # noqa: E402
from render.render_data import stage  # noqa: E402
from render.render_repo import with_test_modules  # noqa: E402
from render.stack_data import TWO  # noqa: E402

if __name__ == "__main__":
    with pytest.MonkeyPatch.context() as patch:
        with_test_modules(patch)
        code = main(["render", *sys.argv[1:]])
    print(json.dumps(list({component.name for component in stage(*TWO).stack.spec.components})))
    sys.exit(code)
