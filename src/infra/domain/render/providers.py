"""The lock of the providers of a stage, ``.terraform.lock.hcl`` (plan Z1.5.7, D1-D3, D6;
ADR-044, ADR-025).

The file pins the package of each provider of the stage to sums its publisher signed, so
``tofu init -lockfile=readonly`` of the package refuses any other package before it runs.
Its text is the one ``tofu providers lock`` writes, byte for byte, so ``tofu init`` changes
nothing in it on the four platforms of ``tools.lock.yaml``.

The sums are constants of infra, made by ``tofu providers lock`` and never by hand, by the
procedure of docs/tools-lock.md. A stage locks only its own providers: one more block stops
``readonly`` (research Z1.5.7, F15). A change of this file needs the review of a human who
makes the lock again (CONTRIBUTING.md): the sums belong to no platform, so a swapped sum
admits another archive on every platform and passes every test of a pull request (F25).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

__all__ = [
    "AWS_PROVIDER",
    "AWS_PROVIDER_VERSION",
    "PROVIDER_LOCKS",
    "PROVIDER_LOCK_FILE",
    "ProviderLock",
    "lock_file",
]

AWS_PROVIDER: Final = "registry.opentofu.org/hashicorp/aws"
# The provider of the lists of types of the catalogue (catalog/aws.yaml, sources); a bump is
# a change of its own, with the golden files and a new lock, like one of tofu (ADR-019).
AWS_PROVIDER_VERSION: Final = "6.74.0"
PROVIDER_LOCK_FILE: Final = ".terraform.lock.hcl"
# The header OpenTofu 1.13.12 writes (internal/depsfile/locks_file.go, research F20).
_HEADER: Final = (
    '# This file is maintained automatically by "tofu init".\n'
    "# Manual edits may be lost in future updates.\n"
)


@dataclass(frozen=True)
class ProviderLock:
    """One provider of a lock: its exact version, also its constraint, and its sums."""

    version: str
    hashes: tuple[str, ...]  # "h1:…=" and "zh:<64 hex>"

    def __post_init__(self) -> None:
        # Unsorted sums give the warning "Provider lock file not updated" (research F26).
        if list(self.hashes) != sorted(set(self.hashes)):
            msg = "the sums of a provider lock must be sorted, each once"
            raise ValueError(msg)


# tofu providers lock -platform=linux_amd64 -platform=linux_arm64 -platform=windows_amd64
# -platform=darwin_arm64, OpenTofu 1.13.12, OPENTOFU_ENFORCE_GPG_VALIDATION=true, a
# versions.tf with hashicorp/aws 6.74.0 alone, run 2026-12-20: each platform "signed, key ID
# 0C0AF313E5FD9F80"; gpgv of terraform-provider-aws_6.74.0_SHA256SUMS of the release
# opentofu/terraform-provider-aws v6.74.0, sha256 of that file:
# 435bf883cc222d0cfb7dd0eb9b23abccb672a4f4eb27314fc492ee22f9b57cf3
# good signature by the key E3E6E43D84CB852EADB0051D0C0AF313E5FD9F80 (TOFU_KEY of
# _lockgen/sources.py), its 15 sums equal to the zh: here. The sha256 of the result,
# tests/golden/render/stack/.terraform.lock.hcl:
# 096a0f8579a55a75b11b36accd1fa6ccba4efde0551f52e856a8e03d94b06d85
# The h1: are those of the four archives; the zh: those of every archive of the release.
PROVIDER_LOCKS: Final[Mapping[str, ProviderLock]] = MappingProxyType(
    {
        AWS_PROVIDER: ProviderLock(
            AWS_PROVIDER_VERSION,
            (
                "h1:1HuvC1vjUgpx9ofCPtFnlXeYnFbcG0YZyQUEI+0QOgI=",
                "h1:Dc3OQFZDRQJ1e8Xdd8NgOi7leMJgoehSAFBsy18JiFo=",
                "h1:R618FDkHhlq1dcEPeK125ziVjpmsI3TzGe2+ZYIVtGI=",
                "h1:yzpxfnz1KHGULR9TIMrt5//5NkylDEfYGlV1jh/9hTg=",
                "zh:089b0230f9135f9156a66b9019e9ed8395091bb9bc7526b867ad71ac3ccb00f7",
                "zh:2193260fb7c15d3cd9d32c81764d0afd451d3fba14de19bf8d9e5602db1614c3",
                "zh:3a560e73cd0edccaa683bdefef09a91e57e7bd8f2586781f3dceeac54690f817",
                "zh:43c10aa629c995b7e73d076ebaa731d569a19bc710fd1d9a7e69a83e59cf24cb",
                "zh:52526cb83ef1d88628dcd9c34c2885c23f6d1b42d9d36cc083ef1be3e2e5e251",
                "zh:61f901fea0812ae0049210ec0e0d556762c654cda01229d7b8211ba9e8230eb2",
                "zh:6f760cf8b70825911733a3c1b1a5c2ddcaa25d8c2408af1c679bc973ecc703bd",
                "zh:81001ad029a2f887b742eb66f26d20cc35b7d1a61e9a9b645935adaaca7f5670",
                "zh:846e8926e7f6ccaaa6ef24066e2848b810f484e3ddff8099706d6dcffdbfed6a",
                "zh:979d96500604bbc348902b45c62cb899a517d0fbbacb5e623edfe806f27d1e37",
                "zh:cb66ab18717f80dda3b1fb513747b6d5dd11a11a782f9a827b7fd94af76042b5",
                "zh:cfb6d9a65d2063195b42164e95017bfc84b018b4147253786c7f6ff7677fc487",
                "zh:cfedd1a81105a05ec3489eff624aaf99c2474bf9605bf1ed2cf3f6cda223cdff",
                "zh:e2b7a7dba73ac562a3dc5bf859085326bf3454b509babe0ae4b2dedf8d1c6322",
                "zh:f57d083ad3499cc2560fccfc13d1f223326ce31a8675a48bba9f94f0102888b1",
            ),
        ),
    }
)


def lock_file(address: str) -> str:
    """Text of ``.terraform.lock.hcl`` with the single block of ``address``; ``ValueError``
    for an address without an entry."""
    lock = PROVIDER_LOCKS.get(address)
    if lock is None:
        msg = "no lock of the provider in this release of infra"
        raise ValueError(msg)
    sums = "".join(f'    "{found}",\n' for found in lock.hashes)
    return (
        f'{_HEADER}\nprovider "{address}" {{\n'
        f'  version     = "{lock.version}"\n'
        f'  constraints = "{lock.version}"\n'
        f"  hashes = [\n{sums}  ]\n}}\n"
    )
