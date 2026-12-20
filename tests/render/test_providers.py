"""The lock of the providers of a stage (plan Z1.5.7, T1-T3; ADR-044).

The golden file is the output of ``tofu providers lock`` (docs/tools-lock.md), not of the
render: so T1 compares the code of infra with the tool, and the constant with the release."""

import dataclasses
from pathlib import Path

import pytest

from infra.domain.render import providers
from infra.domain.render.providers import (
    AWS_PROVIDER,
    AWS_PROVIDER_VERSION,
    PROVIDER_LOCK_FILE,
    PROVIDER_LOCKS,
    ProviderLock,
    lock_file,
)
from render.hcl_shape import shape_problems
from render.stack_data import files

GOLDEN = Path(__file__).parents[1] / "golden" / "render" / "stack" / PROVIDER_LOCK_FILE


def test_the_lock_is_the_output_of_tofu_byte_for_byte() -> None:
    # T1 (C7): bytes, not text, so a CR of a checkout or a lost last line end fails here.
    assert lock_file(AWS_PROVIDER).encode("utf-8") == GOLDEN.read_bytes()
    assert files()[PROVIDER_LOCK_FILE] == lock_file(AWS_PROVIDER)


@pytest.mark.parametrize(
    "hashes",
    [("zh:" + "b" * 64, "zh:" + "a" * 64), ("zh:" + "a" * 64, "zh:" + "a" * 64)],
    ids=["unsorted", "twice"],
)
def test_a_lock_takes_its_sums_sorted_and_each_once(hashes: tuple[str, ...]) -> None:
    # T2 (C4): unsorted sums give "Provider lock file not updated" (research F26).
    with pytest.raises(ValueError, match="sorted"):
        ProviderLock(AWS_PROVIDER_VERSION, hashes)


def test_a_provider_without_a_lock_is_refused() -> None:
    with pytest.raises(ValueError, match="no lock"):
        lock_file("registry.opentofu.org/scaleway/scaleway")


def test_a_swapped_sum_passes_every_check_without_the_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # T2 (C4): what no test without the network catches. The sums of a lock belong to no
    # platform, so one h1: of another archive admits it on every platform (research F25).
    # The guard is the review of a human with the lock made again (CONTRIBUTING.md,
    # docs/tools-lock.md; plan-rv-security W1, plan D9) and, later, the job of Z1.5.0.
    lock = PROVIDER_LOCKS[AWS_PROVIDER]
    other = "h1:" + "A" * 43 + "="
    swapped = ProviderLock(lock.version, tuple(sorted((other, *lock.hashes[1:]))))
    monkeypatch.setattr(providers, "PROVIDER_LOCKS", {AWS_PROVIDER: swapped})
    text = lock_file(AWS_PROVIDER)
    assert text != GOLDEN.read_text(encoding="utf-8")
    assert (text.count('"h1:'), text.count('"zh:')) == (4, 15)
    assert shape_problems(PROVIDER_LOCK_FILE, text) == []


def test_the_lock_of_aws_has_the_sums_of_its_four_platforms_and_of_every_archive() -> None:
    # T3 (W2): more than four h1: means the lock was made without
    # OPENTOFU_ENFORCE_GPG_VALIDATION=true (research F9, F10).
    lock = PROVIDER_LOCKS[AWS_PROVIDER]
    kinds = [found[:3] for found in lock.hashes]
    assert (kinds.count("h1:"), kinds.count("zh:")) == (4, 15) and len(kinds) == 19
    assert lock.version == AWS_PROVIDER_VERSION == "6.74.0"
    assert f'      version = "{lock.version}"\n' in files()["versions.tf"]
    assert list(PROVIDER_LOCKS) == [AWS_PROVIDER]
    with pytest.raises(TypeError):
        PROVIDER_LOCKS[AWS_PROVIDER] = lock  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        lock.hashes = ()  # type: ignore[misc]
