"""The confirmation of a hash without IO (plan Z1.8.3a, D9, D10; conditions 6 and 10)."""

import pytest

from infra.domain.approval.confirm import matches, proof_hash, shown_text
from infra.domain.approval.document import MfaSetting, document_hash
from log_fakes import mfa_document

DIGEST = "0123abcd" + "e" * 56


@pytest.mark.parametrize(
    "answer", ["0123abcd", "0123ABCD", "  0123abcd\n", "\t0123AbCd \r\n", "0123abcd\u3000"]
)
def test_the_prefix_confirms(answer: str) -> None:
    assert matches(answer, DIGEST)


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "0123abc",  # shorter
        "0123abcde",  # longer
        DIGEST,  # the whole hash (condition 6)
        "0123 abcd",
        "\uff10\uff11\uff12\uff13abcd",  # fullwidth digits
        "0123abcK",
        "0123abc\u212a",  # KELVIN SIGN lowers to "k"
    ],
)
def test_anything_else_is_a_wrong_answer(answer: str) -> None:
    assert not matches(answer, DIGEST)


def test_the_shown_text_has_every_field_and_the_hash() -> None:
    document = mfa_document()
    digest = document_hash(document)
    text = shown_text(document, digest)
    assert text.startswith("Approval required: mfa-setting\n")
    assert text.endswith(f"Document hash: {digest}\n")
    for name in ("client: acme", "environment: null", "identity_source: identity-center"):
        assert f"  {name}\n" in text


def test_the_shown_text_is_sanitized() -> None:
    fields = mfa_document().model_dump() | {"client": "acme\x1b[2J\u202e"}
    forged = MfaSetting.model_construct(**fields)
    text = shown_text(forged, DIGEST)
    assert "\x1b" not in text and "\u202e" not in text
    assert "  client: acme\\u001b[2J\\u202e\n" in text


def test_the_proof_is_the_same_on_every_system() -> None:
    """Condition 10: SHA-256 of the UTF-8 text before any stream, so no CRLF on Windows."""
    # printf '{"confirmed":"<DIGEST>","method":"tty","shown":"<sha256 of shown\n>"}\n' | sha256sum
    expected = "db20b519332e153be329ebfe0c950dd761774e5f2df4a6a6761d5ca3f0d513e3"
    assert proof_hash("shown\n", DIGEST) == expected
    assert proof_hash("shown\r\n", DIGEST) != proof_hash("shown\n", DIGEST)
    assert proof_hash("shown\n", "f" * 64) != proof_hash("shown\n", DIGEST)
