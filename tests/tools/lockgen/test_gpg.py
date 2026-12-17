"""GPG: pinned keys, the gpgv status parser and real gpgv on recorded files (plan Z1.1.6b, proof 3).

The real-gpgv tests skip without gpgv, except where CI sets INFRA_REQUIRE_GPGV=1:
there a missing gpgv fails, so proof 3 cannot pass by being skipped.
"""

import os
import shutil
from importlib import resources
from pathlib import Path

import pytest

from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.keys import crc24, dearmor, load_key, primary_fingerprint
from infra.adapters.tools._lockgen.sources import RULESET_KEY, TOFU_KEY
from infra.adapters.tools._lockgen.verify import GpgPin, Tools, parse_gpg_status
from infra.adapters.tools.runner import resolve_executable

FIXTURES = Path(__file__).with_name("fixtures")
TOFU_SUMS = FIXTURES / "tofu" / "tofu_1.13.8_SHA256SUMS"
RULESET_SUMS = FIXTURES / "ruleset" / "checksums.txt"
TOFU = "E3E6E43D84CB852EADB0051D0C0AF313E5FD9F80"
RULESET_SUB = "1780244FBAEB62C74476BE498CE69160EB3F2FE9"
RULESET_MAIN = "2DA7A4B11347B217385231D1131A2054C7B3FB65"


# --- keys --------------------------------------------------------------------


def test_crc24_of_nothing_is_the_initial_value() -> None:
    assert crc24(b"") == 0xB704CE


def test_shipped_keys_are_the_pinned_keys() -> None:
    assert primary_fingerprint(load_key(TOFU_KEY.file)) == TOFU == TOFU_KEY.pin.primary
    assert primary_fingerprint(load_key(RULESET_KEY.file)) == RULESET_MAIN
    assert RULESET_KEY.pin == GpgPin(RULESET_SUB, RULESET_MAIN, allow_expired=True)
    assert not TOFU_KEY.pin.allow_expired


def _armored() -> str:
    # From the installed package: the image runs the tests without src/.
    keys = resources.files("infra.adapters.tools._lockgen").joinpath("keys")
    return keys.joinpath("opentofu.asc").read_text(encoding="utf-8")


def test_a_changed_armor_character_fails_the_checksum() -> None:
    lines = _armored().split("\n")
    line = 3  # inside the base64 body
    lines[line] = ("B" if lines[line][0] != "B" else "C") + lines[line][1:]
    with pytest.raises(LockgenError, match="checksum does not match"):
        dearmor("\n".join(lines), "opentofu.asc")


def test_armor_without_checksum_line_is_rejected() -> None:
    lines = [line for line in _armored().split("\n") if not line.startswith("=")]
    with pytest.raises(LockgenError, match="checksum line is missing"):
        dearmor("\n".join(lines), "opentofu.asc")


def test_text_without_a_key_block_is_rejected() -> None:
    with pytest.raises(LockgenError, match="not an armored public key block"):
        dearmor("hello\n", "x.asc")


# --- gpgv status (P12) -------------------------------------------------------

S = "[GNUPG:] "
GOOD_TOFU = (
    f"{S}NEWSIG\n{S}KEY_CONSIDERED {TOFU} 0\n{S}GOODSIG 0C0AF313E5FD9F80 OpenTofu\n"
    f"{S}VALIDSIG {TOFU} 2026-11-04 1793828390 0 4 0 1 10 00 {TOFU}\n"
)
EXPIRED_RULESET = (
    f"{S}NEWSIG\n{S}KEYEXPIRED 1682926269\n{S}EXPKEYSIG 8CE69160EB3F2FE9 Kazuma Watanabe\n"
    f"{S}VALIDSIG {RULESET_SUB} 2026-10-23 1792770194 0 4 0 1 8 00 {RULESET_MAIN}\n"
)
TOFU_PIN = GpgPin(TOFU, TOFU)
RULESET_PIN = GpgPin(RULESET_SUB, RULESET_MAIN, allow_expired=True)


def test_status_accepts_a_good_signature_from_the_pinned_key() -> None:
    parse_gpg_status(GOOD_TOFU, TOFU_PIN, "SUMS")


def test_status_accepts_an_expired_key_only_when_allowed() -> None:
    parse_gpg_status(EXPIRED_RULESET, RULESET_PIN, "checksums.txt")
    with pytest.raises(VerificationError, match=r"not accepted \(EXPKEYSIG\)"):
        parse_gpg_status(EXPIRED_RULESET, GpgPin(RULESET_SUB, RULESET_MAIN), "checksums.txt")


@pytest.mark.parametrize(
    ("status", "match"),
    [
        (GOOD_TOFU.replace(f"00 {TOFU}", f"00 {RULESET_MAIN}"), "pinned key"),
        (GOOD_TOFU.replace(f"VALIDSIG {TOFU}", f"VALIDSIG {RULESET_SUB}"), "pinned key"),
        (GOOD_TOFU.replace("GOODSIG", "BADSIG"), "BADSIG"),
        (GOOD_TOFU.replace("GOODSIG", "EXPSIG"), "EXPSIG"),
        (GOOD_TOFU.replace("GOODSIG", "REVKEYSIG"), "REVKEYSIG"),
        (GOOD_TOFU + f"{S}ERRSIG 0C0AF313E5FD9F80 1 10 00 0 9\n", "GOODSIG, ERRSIG"),
        (GOOD_TOFU + f"{S}NEWSIG\n", "exactly one signature"),
        (GOOD_TOFU + GOOD_TOFU.split("\n")[3] + "\n", "exactly one signature"),
        (GOOD_TOFU.replace(f"{S}VALIDSIG", "VALIDSIG"), "exactly one signature"),
        (GOOD_TOFU.replace("GOODSIG 0C0AF313E5FD9F80", "GOODSIG 0000000000000000"), "another key"),
        ("", "exactly one signature"),
    ],
)
def test_status_rejects_everything_else(status: str, match: str) -> None:
    with pytest.raises(VerificationError, match=match):
        parse_gpg_status(status, TOFU_PIN, "SUMS")


def test_revoked_key_is_rejected_even_when_expired_keys_are_allowed() -> None:
    revoked = EXPIRED_RULESET.replace("EXPKEYSIG", "REVKEYSIG")
    with pytest.raises(VerificationError, match="REVKEYSIG"):
        parse_gpg_status(revoked, RULESET_PIN, "checksums.txt")


def test_pin_needs_full_fingerprints() -> None:
    with pytest.raises(ValueError, match="40-digit"):
        GpgPin("0C0AF313E5FD9F80", TOFU)


# --- real gpgv on recorded files (proof 3) ----------------------------------


@pytest.fixture
def tools(tmp_path: Path) -> Tools:
    gpgv = resolve_executable("gpgv")
    if gpgv is None:
        if os.environ.get("INFRA_REQUIRE_GPGV") == "1":
            pytest.fail("INFRA_REQUIRE_GPGV=1 but gpgv is not on PATH")
        pytest.skip("gpgv is not on PATH")
    return Tools(gh=gpgv, gpgv=gpgv, work=tmp_path)  # gh is not used by gpgv()


def _copy(tmp_path: Path, source: Path, change: bool = False) -> Path:
    target = tmp_path / source.name
    shutil.copyfile(source, target)
    if change:
        data = bytearray(target.read_bytes())
        data[100] ^= 0x01
        target.write_bytes(bytes(data))
    return target


def _sig(path: Path) -> Path:
    return path.with_name(path.name + (".gpgsig" if path.name.startswith("tofu") else ".sig"))


def test_real_gpgv_accepts_the_tofu_checksums(tools: Tools, tmp_path: Path) -> None:
    data = _copy(tmp_path, TOFU_SUMS)
    tools.gpgv(load_key(TOFU_KEY.file), _sig(TOFU_SUMS), data, pin=TOFU_KEY.pin)


def test_real_gpgv_accepts_the_ruleset_with_its_expired_key(tools: Tools, tmp_path: Path) -> None:
    data = _copy(tmp_path, RULESET_SUMS)
    tools.gpgv(load_key(RULESET_KEY.file), _sig(RULESET_SUMS), data, pin=RULESET_KEY.pin)


def test_real_gpgv_rejects_a_changed_byte(tools: Tools, tmp_path: Path) -> None:
    data = _copy(tmp_path, TOFU_SUMS, change=True)
    with pytest.raises(VerificationError, match="rejected"):
        tools.gpgv(load_key(TOFU_KEY.file), _sig(TOFU_SUMS), data, pin=TOFU_KEY.pin)


def test_real_gpgv_rejects_another_key(tools: Tools, tmp_path: Path) -> None:
    data = _copy(tmp_path, TOFU_SUMS)
    with pytest.raises(VerificationError):
        tools.gpgv(load_key(RULESET_KEY.file), _sig(TOFU_SUMS), data, pin=TOFU_KEY.pin)


def test_real_gpgv_rejects_the_expired_ruleset_key_without_the_exception(
    tools: Tools, tmp_path: Path
) -> None:
    data = _copy(tmp_path, RULESET_SUMS)
    strict = GpgPin(RULESET_SUB, RULESET_MAIN)
    with pytest.raises(VerificationError, match="EXPKEYSIG"):
        tools.gpgv(load_key(RULESET_KEY.file), _sig(RULESET_SUMS), data, pin=strict)
