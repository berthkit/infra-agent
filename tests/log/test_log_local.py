"""Paths of the decision log queue in the client repository (plan Z1.11.7d, D1, D4)."""

from pathlib import PurePosixPath

import pytest

from infra.adapters.fs import repo_files
from infra.domain.log import local
from infra.domain.log.keys import SEQ_MAX, ChainRef, object_key
from infra.domain.log.local import (
    is_queue_temp_name,
    queue_chain_dir,
    queue_entry_seq,
    queue_path,
    queue_project_dir,
    queue_temp_seq,
)
from log_fakes import BOOT, PROD

TEMP = ".00000001.json.infra-tmp-0123456789abcdef"


def test_the_queue_of_bootstrap() -> None:
    assert queue_project_dir("shop") == PurePosixPath(".infra/pending-log/shop")
    assert queue_chain_dir(BOOT) == PurePosixPath(".infra/pending-log/shop/_bootstrap")
    assert queue_path(BOOT, 7) == PurePosixPath(".infra/pending-log/shop/_bootstrap/00000007.json")


def test_the_path_below_the_queue_is_the_key_without_the_client() -> None:
    rel = queue_path(BOOT, SEQ_MAX).relative_to(local.QUEUE_DIR).as_posix()
    assert f"{BOOT.client}/{rel}" == object_key(BOOT, SEQ_MAX)


@pytest.mark.parametrize(
    "chain", [PROD, ChainRef("acme", "shop", "dev", "bootstrap-dev")], ids=["data", "env-boot"]
)
def test_only_the_chain_of_bootstrap_has_a_queue(chain: ChainRef) -> None:
    with pytest.raises(ValueError, match="only the chain of the stage bootstrap"):
        queue_chain_dir(chain)
    with pytest.raises(ValueError, match="only the chain of the stage bootstrap"):
        queue_path(chain, 1)


def test_bad_numbers_and_projects() -> None:
    for seq in (0, SEQ_MAX + 1):
        with pytest.raises(ValueError, match="seq"):
            queue_path(BOOT, seq)
    with pytest.raises(ValueError, match="project"):
        queue_project_dir("../x")


@pytest.mark.parametrize(
    ("name", "seq"),
    [
        ("00000001.json", 1),
        ("99999999.json", SEQ_MAX),
        ("00000000.json", None),
        ("0000001.json", None),
        ("000000001.json", None),
        ("00000001.JSON", None),
        ("1.json", None),
        ("+0000001.json", None),
        ("00000001.json ", None),
        (TEMP, None),
    ],
)
def test_entry_names(name: str, seq: int | None) -> None:
    assert queue_entry_seq(name) == seq


@pytest.mark.parametrize(
    ("name", "seq"),
    [
        (TEMP, 1),
        (".00000000.json.infra-tmp-0123456789abcdef", None),
        (".00000001.json.infra-tmp-0123456789ABCDEF", None),
        (".00000001.json.infra-tmp-0123456789abcde", None),
        (".00000001.json.infra-tmp-0123456789abcdef0", None),
        ("00000001.json.infra-tmp-0123456789abcdef", None),
        (".0000001.json.infra-tmp-0123456789abcdef", None),
        ("..gitignore.infra-tmp-0123456789abcdef", None),
        ("00000001.json", None),
    ],
)
def test_temporary_file_names(name: str, seq: int | None) -> None:
    assert queue_temp_seq(name) == seq
    assert is_queue_temp_name(name) is (seq is not None)


def test_the_temporary_suffix_is_the_writers() -> None:
    assert local.TEMP_SUFFIX == repo_files.TEMP_SUFFIX
