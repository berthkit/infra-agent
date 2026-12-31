"""The data of the tests of ``stage.yaml``: made-up hashes, roles and addresses only."""

from pathlib import Path
from typing import Any

from infra.domain.log.entry import AwsRoleActor, TransitionEntry, complete
from infra.domain.log.keys import SEQ_MAX, ChainRef
from infra.domain.stage import Status
from infra.domain.stage_file import (
    DEPENDS_MAX,
    HISTORY_MAX,
    HistoryItem,
    StageFile,
    history_item,
    stage_file,
)
from infra.domain.tenancy.ids import EMAIL_ADDRESS_MAX, ID_MAX, STAGE_MAX
from log_fakes import transition

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "stage_file"
DATA = ChainRef("acme", "shop", "dev", "data")
BOOT = ChainRef("acme", "shop", None, "bootstrap")
SHOWN = "projects/shop/envs/dev/stages/data/stage.yaml"
ROLE = "arn:aws:iam::123456789012:role/infra/infra-log-writer"
AUTHOR = "anna@example.com"


def entry(
    seq: int, to: Status = "verified", chain: ChainRef = DATA, **changes: Any
) -> TransitionEntry:
    actor = AwsRoleActor(kind="aws-role", account="123456789012", role_arn=ROLE)
    draft = transition(chain, from_="planned", to=to, op=seq, **({"actor": actor} | changes))
    found = complete(draft, seq, None if seq == 1 else "0" * 64, queued=False)
    assert isinstance(found, TransitionEntry)
    return found


def item(seq: int, to: Status = "verified", author: str | None = None) -> HistoryItem:
    return history_item(entry(seq, to), f"{seq:064x}", author)


def data_stage() -> StageFile:
    """Three changes of a stage; an approval took the number 2 in the log."""
    first = entry(1, "expanded", render_hash=None)
    third = entry(3, "spec-approved", render_hash=None)
    fourth = entry(4, "package-ready", run_id="00000000000000aa", plan_hash="3" * 64)
    items = (
        history_item(first, "a" * 64, None),
        history_item(third, "b" * 64, AUTHOR),
        history_item(fourth, "c" * 64, None),
    )
    return stage_file(DATA, ("net", "dns"), items)


def bootstrap_stage() -> StageFile:
    only = entry(1, "expanded", BOOT, render_hash=None)
    return stage_file(BOOT, (), [history_item(only, "d" * 64, None)])


def largest_stage() -> StageFile:
    """The longest value of every field, the longest history and the most ``dependsOn``."""
    longest = "a" * ID_MAX
    chain = ChainRef(longest, longest, longest, "b" * STAGE_MAX)
    actor = AwsRoleActor(
        kind="aws-role",
        account="123456789012",
        role_arn=f"arn:aws:iam::123456789012:role/{'p' * 400}/{'+' * 64}",
    )
    author = f"{'a' * 64}@{'b' * 62}.{'b' * 62}.{'c' * 63}"
    assert len(author) == EMAIL_ADDRESS_MAX
    items = [
        history_item(
            entry(
                seq,
                "package-ready",
                actor=actor,
                tool_version="1" * 32,
                run_id="f" * 16,
                plan_hash="f" * 64,
            ),
            "f" * 64,
            author,
        )
        for seq in range(SEQ_MAX - HISTORY_MAX + 1, SEQ_MAX + 1)
    ]
    return stage_file(chain, [f"s{n:0{STAGE_MAX - 1}d}" for n in range(DEPENDS_MAX)], items)
