"""The domain reads no clock (plan Z1.3.5, D1; review r1, condition 4).

The day of a check comes in as ``today``; the CLI gives it (Z1.3.9). A call of the clock in
``src/infra/domain`` would make the result of a validation depend on the day and the time
zone of the host, and ``pytest`` on the day it runs. The detector walks the syntax tree, so
a name in a comment or a text does not count, and it has its own hits below.
"""

import ast
from pathlib import Path

import pytest

import infra.domain

# The package, not src/: the image's test stage has the installed wheel and no source tree.
DOMAIN = Path(infra.domain.__file__).resolve().parent
# Methods of datetime.date and datetime.datetime that read the clock.
CLOCK_METHODS = frozenset({"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp"})
CLOCK_MODULES = frozenset({"time"})


def clock_uses(source: str) -> list[str]:
    """Every use of the clock in ``source``: a clock method of any object, and any import of
    the module ``time``, as ``<line>: <what>``."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in CLOCK_METHODS:
            found.append(f"{node.lineno}: .{node.attr}")
        elif isinstance(node, ast.Import):
            found += [
                f"{node.lineno}: import {alias.name}"
                for alias in node.names
                if alias.name.split(".")[0] in CLOCK_MODULES
            ]
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            if node.module.split(".")[0] in CLOCK_MODULES:
                found.append(f"{node.lineno}: from {node.module} import")
            elif node.module == "datetime":
                found += [
                    f"{node.lineno}: from datetime import {alias.name}"
                    for alias in node.names
                    if alias.name in CLOCK_METHODS
                ]
    return found


def test_the_domain_reads_no_clock() -> None:
    files = sorted(DOMAIN.rglob("*.py"))
    assert files
    found = {
        file.relative_to(DOMAIN).as_posix(): uses
        for file in files
        if (uses := clock_uses(file.read_text(encoding="utf-8")))
    }
    assert found == {}, "the domain takes the day as a parameter (today), never from a clock"


@pytest.mark.parametrize(
    ("source", "hit"),
    [
        ("import datetime\nx = datetime.datetime.now()\n", ".now"),
        ("import datetime as dt\nx = dt.datetime.now(dt.UTC)\n", ".now"),
        ("from datetime import datetime\nx = datetime.utcnow()\n", ".utcnow"),
        ("from datetime import datetime\nx = datetime.today()\n", ".today"),
        ("from datetime import date\nx = date.today()\n", ".today"),
        ("import datetime\nx = datetime.date.fromtimestamp(0)\n", ".fromtimestamp"),
        ("import time\n", "import time"),
        ("from time import time\n", "from time import"),
        ("from time import monotonic as m\n", "from time import"),
        ("import time as t\n", "import time"),
        ("f = date.today\n", ".today"),
    ],
)
def test_the_detector_finds_the_clock(source: str, hit: str) -> None:
    """The negative trial of condition 4: the same detector finds each use of the clock."""
    assert any(hit in use for use in clock_uses(source)), clock_uses(source)


def test_the_detector_passes_dates_without_a_clock() -> None:
    source = (
        "import datetime as dt\n"
        "# date.today() in a comment\n"
        'x = "now"\n'
        "y = dt.date(2026, 11, 25) + dt.timedelta(days=180)\n"
    )
    assert clock_uses(source) == []
