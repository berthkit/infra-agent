"""Pinned OpenPGP keys: ASCII armor in the repository, binary for gpgv (plan Z1.1.6b, P13).

gpgv 2.4 reads only binary keyrings, and gpg --dearmor would bring gpg and its agent
in (R4). Removing the armor is base64 plus a CRC24 check, so it is done here.
"""

import base64
import binascii
import hashlib
from importlib import resources

from infra.adapters.tools._lockgen.errors import LockgenError

_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
_END = "-----END PGP PUBLIC KEY BLOCK-----"
_CRC24_INIT = 0xB704CE
_CRC24_POLY = 0x1864CFB


def crc24(data: bytes) -> int:
    """The OpenPGP armor checksum (RFC 4880, 6.1)."""
    crc = _CRC24_INIT
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= _CRC24_POLY
    return crc & 0xFFFFFF


def dearmor(text: str, source: str) -> bytes:
    """The binary packets of one armored public key block; LockgenError if malformed."""
    lines = text.replace("\r\n", "\n").split("\n")
    try:
        begin = lines.index(_BEGIN)
        end = lines.index(_END, begin)
        blank = lines.index("", begin, end)  # armor headers end at the first empty line
    except ValueError:
        msg = f"{source}: not an armored public key block"
        raise LockgenError(msg) from None
    body = [line for line in lines[blank + 1 : end] if line]
    if not body or not body[-1].startswith("=") or len(body[-1]) != 5:
        msg = f"{source}: the armor checksum line is missing"
        raise LockgenError(msg)
    try:
        packets = base64.b64decode("".join(body[:-1]), validate=True)
        checksum = int.from_bytes(base64.b64decode(body[-1][1:], validate=True))
    except binascii.Error:
        msg = f"{source}: invalid base64 in the armor"
        raise LockgenError(msg) from None
    if crc24(packets) != checksum:
        msg = f"{source}: the armor checksum does not match"
        raise LockgenError(msg)
    return packets


def primary_fingerprint(packets: bytes) -> str:
    """The v4 fingerprint of the first packet, which must be a public key (RFC 4880, 12.2)."""
    if not packets or not packets[0] & 0x80:
        msg = "not an OpenPGP packet"
        raise LockgenError(msg)
    header = packets[0]
    if header & 0x40:  # new format
        tag = header & 0x3F
        first = packets[1]
        if first < 192:
            length, start = first, 2
        elif first < 224:
            length, start = ((first - 192) << 8) + packets[2] + 192, 3
        else:
            length, start = int.from_bytes(packets[2:6]), 6
    else:  # old format
        tag = (header >> 2) & 0x0F
        size = {0: 1, 1: 2, 2: 4}.get(header & 0x03)
        if size is None:
            msg = "indeterminate packet length"
            raise LockgenError(msg)
        length, start = int.from_bytes(packets[1 : 1 + size]), 1 + size
    body = packets[start : start + length]
    if tag != 6 or len(body) != length or body[:1] != b"\x04":
        msg = "the first packet is not a v4 public key"
        raise LockgenError(msg)
    digest = hashlib.sha1(b"\x99" + length.to_bytes(2) + body, usedforsecurity=False)
    return digest.hexdigest().upper()


def load_key(name: str) -> bytes:
    """A key file shipped in infra/adapters/tools/_lockgen/keys, without its armor."""
    text = (
        resources.files("infra.adapters.tools._lockgen").joinpath("keys", name).read_text("utf-8")
    )
    return dearmor(text, name)
