"""The contract of the decision log port on the in-memory fake (plan Z1.11.7d, D14)."""

from collections.abc import Callable

import pytest

from log_fakes import BOOT, CLIENT, PROD, PROJECT, MemoryDecisionLog
from log_port_contract import CONTRACT, CONTRACT_IDS, Harness


def harness() -> Harness:
    log = MemoryDecisionLog()
    prefix = f"{CLIENT}/{PROJECT}/"
    return Harness(
        log=log,
        plant=lambda rel, data: log.put_raw(prefix + rel, data),
        shown=lambda rel: prefix + rel,
        chains=(BOOT, PROD),
        unsupported=(),
        local_queue=False,
    )


@pytest.mark.parametrize("check", CONTRACT, ids=CONTRACT_IDS)
def test_the_fake_keeps_the_contract(check: Callable[[Harness], None]) -> None:
    check(harness())
