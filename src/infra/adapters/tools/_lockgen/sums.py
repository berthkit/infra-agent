"""Publisher checksum files and the three-source check (plan Z1.1.6b, P4, R2, R12)."""

import re

from infra.adapters.tools._lockgen.errors import VerificationError

_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)")


def parse_sums(text: str, source: str) -> dict[str, str]:
    """``<sha256>  <name>`` lines to name -> sha256; anything else is rejected."""
    sums: dict[str, str] = {}
    for number, line in enumerate(text.split("\n"), start=1):
        if not line:
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            msg = f"{source}: line {number} is not '<sha256>  <name>'"
            raise VerificationError(msg)
        sha, name = match.groups()
        if name in sums:
            msg = f"{source}: {name} is listed twice"
            raise VerificationError(msg)
        sums[name] = sha
    if not sums:
        msg = f"{source}: no checksums"
        raise VerificationError(msg)
    return sums


def agree(name: str, *, downloaded: str, api: str, publisher: str) -> str:
    """The sha256 when all three sources agree; otherwise VerificationError."""
    if downloaded == api == publisher:
        return downloaded
    msg = (
        f"{name}: sha256 differs between the download ({downloaded}), "
        f"the GitHub API ({api}) and the publisher's checksum file ({publisher})"
    )
    raise VerificationError(msg)


def check_versioned_names(
    sums: dict[str, str], version: str, expected: set[str], source: str
) -> None:
    """Every name carries ``version`` and every expected archive is listed (tofu, R2).

    tofu's cosign identity names a branch, not a tag, so a signed checksum file of
    another 1.13.x release would verify too; the names bind it to the version.
    """
    stray = sorted(n for n in sums if f"_{version}_" not in n and f"_{version}." not in n)
    if stray:
        msg = f"{source}: {stray[0]} does not carry version {version}"
        raise VerificationError(msg)
    missing = sorted(expected - set(sums))
    if missing:
        msg = f"{source}: {missing[0]} is not listed"
        raise VerificationError(msg)
