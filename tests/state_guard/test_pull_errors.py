"""The hint for a failed ``tofu state pull`` (plan Z1.7.2a, D6, condition W7).

The texts in ``fixtures/state/stderr/synthetic-*.txt`` are made up; Z1.7.2b replaces them with
the stderr of the sandbox steps 4-5.
"""

import pytest

from infra.domain.state_guard import PullFailed, classify_pull_failure
from state_guard.guard_data import FIXTURES, SENTINEL


@pytest.mark.parametrize(
    ("name", "hint"),
    [
        ("synthetic-incorrect-key.txt", "wrong-key"),
        ("synthetic-key-missing.txt", "key-missing"),
        ("synthetic-key-denied.txt", "key-denied"),
        ("synthetic-other.txt", "other"),
    ],
)
def test_the_name_of_the_kms_error_picks_the_hint(name: str, hint: str) -> None:
    stderr = (FIXTURES / "stderr" / name).read_text(encoding="utf-8")
    assert classify_pull_failure(stderr) == PullFailed(hint=hint)


@pytest.mark.parametrize(
    ("stderr", "hint"),
    [
        ("api error AccessDenied: Access Denied", "other"),
        ("KMSNotFoundException: no", "other"),
        ("NotFoundExceptions", "other"),
        ("x_IncorrectKeyException", "other"),
        ("IncorrectKeyException2", "other"),
        ("NotFoundException: a\nNotFoundException: b", "key-missing"),
        ("(AccessDeniedException)", "key-denied"),
        ("NotFoundException echoed next to AccessDeniedException", "other"),
        ("IncorrectKeyException NotFoundException AccessDeniedException", "other"),
        ("", "other"),
    ],
)
def test_a_token_counts_only_whole_and_alone(stderr: str, hint: str) -> None:
    assert classify_pull_failure(stderr).hint == hint


def test_the_result_holds_nothing_of_stderr() -> None:
    result = classify_pull_failure(f"{SENTINEL} IncorrectKeyException {SENTINEL}")
    assert result == PullFailed(hint="wrong-key")
    assert SENTINEL not in repr(result) + result.model_dump_json()
