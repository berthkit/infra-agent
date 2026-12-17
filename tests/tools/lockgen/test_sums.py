"""Publisher checksum files and the three-source check (plan Z1.1.6b, P4, R2, R12)."""

import pytest

from infra.adapters.tools._lockgen.errors import VerificationError
from infra.adapters.tools._lockgen.sums import agree, check_versioned_names, parse_sums

A = "a" * 64
B = "b" * 64


def test_parse_sums_reads_publisher_lines() -> None:
    text = f"{A}  tofu_1.13.8_linux_amd64.tar.gz\n{B}  tofu_1.13.8_windows_amd64.zip\n"
    assert parse_sums(text, "SUMS") == {
        "tofu_1.13.8_linux_amd64.tar.gz": A,
        "tofu_1.13.8_windows_amd64.zip": B,
    }


@pytest.mark.parametrize(
    "text",
    [
        f"{A} one-space.zip\n",
        f"{A.upper()}  upper.zip\n",
        f"{A}  ../escape.zip\n",
        f"{A}  *binary-marker.zip\n",
        f"{A}  a.zip\r\n",
        f"{A}  a.zip\n{B}  a.zip\n",
        "\n",
    ],
)
def test_parse_sums_rejects_anything_else(text: str) -> None:
    with pytest.raises(VerificationError):
        parse_sums(text, "SUMS")


def test_three_sources_must_agree() -> None:
    assert agree("x.zip", downloaded=A, api=A, publisher=A) == A
    for downloaded, api, publisher in [(B, A, A), (A, B, A), (A, A, B)]:
        with pytest.raises(VerificationError, match="differs"):
            agree("x.zip", downloaded=downloaded, api=api, publisher=publisher)


def test_versioned_names_bind_the_checksum_file_to_the_version() -> None:
    sums = {"tofu_1.13.8_linux_amd64.tar.gz": A, "tofu_1.13.8_amd64.deb": B}
    check_versioned_names(sums, "1.13.8", {"tofu_1.13.8_linux_amd64.tar.gz"}, "SUMS")
    with pytest.raises(VerificationError, match="does not carry version"):
        check_versioned_names(sums, "1.13.9", set(), "SUMS")
    with pytest.raises(VerificationError, match="does not carry version"):
        check_versioned_names({**sums, "tofu_linux_amd64.zip": A}, "1.13.8", set(), "SUMS")
    with pytest.raises(VerificationError, match="is not listed"):
        check_versioned_names(sums, "1.13.8", {"tofu_1.13.8_windows_amd64.zip"}, "SUMS")
