"""docs/formats/stage-transitions.md against the data of the table (plan Z1.11.1a, D11,
I-15)."""

import re
from pathlib import Path
from typing import get_args

from infra.domain.stage import COMMANDS, HISTORY_RULES, TRANSITIONS
from infra.domain.stage.transitions import Condition, RefusalKind, StayReason

PAGE = Path(__file__).resolve().parents[1] / "docs" / "formats" / "stage-transitions.md"
NAME = re.compile(r"`([a-z-]+)`")
ROW = re.compile(r"^\| ([0-9]+) \| `([a-z-]+)` \| `([a-z-]+)` \| `([a-z-]+)` \| `([a-z-]+)` \|$")
CONDITION = re.compile(r"^\| `([a-z-]+)` \| [^|]+ \|$")


def _lines() -> list[str]:
    return PAGE.read_text(encoding="utf-8").splitlines()


def _names_after(marker: str) -> tuple[str, ...]:
    found = [line for line in _lines() if marker in line]
    assert len(found) == 1, marker
    return tuple(NAME.findall(found[0].split(marker, 1)[1].split(".")[0]))


def test_the_table_is_the_data() -> None:
    rows = [match.groups() for line in _lines() if (match := ROW.match(line))]
    assert [int(number) for number, *_ in rows] == list(range(1, len(rows) + 1))
    assert [tuple(row[1:]) for row in rows] == [tuple(edge) for edge in TRANSITIONS]


def test_the_conditions_are_those_of_the_code() -> None:
    names = [match.group(1) for line in _lines() if (match := CONDITION.match(line))]
    assert names == list(get_args(Condition))


def test_the_closed_lists_are_those_of_the_code() -> None:
    assert _names_after("Commands with rows:") == COMMANDS
    assert _names_after("Reasons:") == get_args(StayReason)
    assert _names_after("Kinds:") == get_args(RefusalKind)
    assert _names_after("Rules of a history:") == HISTORY_RULES


def test_the_page_states_the_limits_for_the_callers() -> None:
    text = PAGE.read_text(encoding="utf-8")
    for sentence in (
        "agrees with the table, not where it came from",  # S3
        "An entry of the queue `.infra/pending-log/`",  # S4
        "A higher `serial` proves a change of the state, not that this package made it",  # S5
        "never only from the manifest file",  # review R2-W1
        "accepted in a history, but `infra` does not write it",  # review R2-D2
        "a stage with drift stays `applied` until a `verify` shows no difference",  # review S1
    ):
        assert sentence in text
