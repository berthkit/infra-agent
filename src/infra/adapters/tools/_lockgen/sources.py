"""Where each tool comes from and what must verify before it is trusted (plan Z1.1.6b, P4).

These values are the trust anchors of tools.lock.yaml: a change here changes what
the generator accepts, so it goes through review like code.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from infra.adapters.tools._lockgen.verify import GpgPin
from infra.adapters.tools.lock import Install, Platform, ToolName

COSIGN_VERSION = "3.1.4"
COSIGN_REPO = "sigstore/cosign"
# sha256 from the `digest` field of the GitHub API for release v3.1.4 (immutable=true),
# read 2026-11-10 and confirmed by the plan review; the release attestation is checked
# as well before cosign runs (P6).
COSIGN: Mapping[Platform, tuple[str, str]] = {
    # darwin-arm64: the same release's `digest`, read 2026-11-11 (plan Z1.1.10a, F18).
    "darwin_arm64": (
        "cosign-darwin-arm64",
        "9f9b8cd557cf2e5b3df3373a00baa005a86b02391e3e06dd0ce37b3a1533d3a4",
    ),
    "linux_amd64": (
        "cosign-linux-amd64",
        "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa",
    ),
    "linux_arm64": (
        "cosign-linux-arm64",
        "ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2",
    ),
    "windows_amd64": (
        "cosign-windows-amd64.exe",
        "cbe953787074611f1334cbf37dc1cf953995bb8c45398eb4fc7bb781d29c1f2a",
    ),
}


@dataclass(frozen=True)
class KeyRef:
    file: str  # in infra/adapters/tools/_lockgen/keys
    pin: GpgPin


# https://get.opentofu.org/opentofu.asc, read 2026-11-10 (research F8); no expiry.
TOFU_KEY = KeyRef(
    "opentofu.asc",
    GpgPin("E3E6E43D84CB852EADB0051D0C0AF313E5FD9F80", "E3E6E43D84CB852EADB0051D0C0AF313E5FD9F80"),
)
# builtinSigningKey of tflint plugin/signature.go@v0.65.0 (research F10), unchanged in
# v0.66.0 (Z1.1.6c research F12). The key expired on 2023-05-01, yet tflint still verifies
# rulesets with it and the publisher still signs with it (F11, F12); EXPKEYSIG is accepted
# for exactly this pair, and the release attestation is required on top (R3).
RULESET_KEY = KeyRef(
    "tflint-ruleset-aws.asc",
    GpgPin(
        "1780244FBAEB62C74476BE498CE69160EB3F2FE9",
        "2DA7A4B11347B217385231D1131A2054C7B3FB65",
        allow_expired=True,
    ),
)


@dataclass(frozen=True)
class GpgCheck:
    """gpgv over the checksum file."""

    key: KeyRef
    signature: str  # asset name; {sums} is the checksum file name


@dataclass(frozen=True)
class CosignCheck:
    """cosign verify-blob over the checksum file, keyless with an exact identity."""

    signature: str
    certificate: str
    identity: str  # {version}, {major_minor}


@dataclass(frozen=True)
class VersionedNamesCheck:
    """Every name in the checksum file carries the version (tofu signs from a branch, R2)."""


@dataclass(frozen=True)
class SlsaCheck:
    """gh attestation verify on every archive: SLSA provenance from one workflow and tag."""

    workflow: str
    ref: str  # {version}


@dataclass(frozen=True)
class ReleaseAttestationCheck:
    """gh release verify-asset on every archive."""


Check = GpgCheck | CosignCheck | VersionedNamesCheck | SlsaCheck | ReleaseAttestationCheck


@dataclass(frozen=True)
class ToolSource:
    """A GitHub release tool: asset names per platform and the checks that must pass."""

    install: Install
    repo: str
    archives: Mapping[Platform, str]  # {version}
    members: Mapping[Platform, str]  # {version}
    sums: str  # {version}; {archive} for a checksum file per archive
    checks: tuple[Check, ...]
    tag: str = "v{version}"


@dataclass(frozen=True)
class WheelSource:
    """A PyPI wheel with PEP 740 provenance from one workflow and environment."""

    project: str
    wheel: str  # {version}
    repository: str
    workflow: str
    environment: str


def _per_platform(
    darwin_arm64: str, linux_amd64: str, linux_arm64: str, windows_amd64: str
) -> dict[Platform, str]:
    return {
        "darwin_arm64": darwin_arm64,
        "linux_amd64": linux_amd64,
        "linux_arm64": linux_arm64,
        "windows_amd64": windows_amd64,
    }


SOURCES: Mapping[ToolName, ToolSource] = {
    "conftest": ToolSource(
        install="archive",
        repo="open-policy-agent/conftest",
        archives=_per_platform(
            "conftest_{version}_Darwin_arm64.tar.gz",
            "conftest_{version}_Linux_x86_64.tar.gz",
            "conftest_{version}_Linux_arm64.tar.gz",
            "conftest_{version}_Windows_x86_64.zip",
        ),
        members=_per_platform("conftest", "conftest", "conftest", "conftest.exe"),
        sums="checksums.txt",
        checks=(
            SlsaCheck(
                workflow="open-policy-agent/conftest/.github/workflows/release.yaml",
                ref="refs/tags/v{version}",
            ),
        ),
    ),
    "infracost": ToolSource(
        install="archive",
        repo="infracost/infracost",
        archives=_per_platform(
            "infracost-darwin-arm64.tar.gz",
            "infracost-linux-amd64.tar.gz",
            "infracost-linux-arm64.tar.gz",
            "infracost-windows-amd64.zip",
        ),
        members=_per_platform(
            "infracost-darwin-arm64",
            "infracost-linux-amd64",
            "infracost-linux-arm64",
            "infracost.exe",
        ),
        sums="{archive}.sha256",
        checks=(ReleaseAttestationCheck(),),
    ),
    "tflint": ToolSource(
        install="archive",
        repo="terraform-linters/tflint",
        archives=_per_platform(
            "tflint_darwin_arm64.zip",
            "tflint_linux_amd64.zip",
            "tflint_linux_arm64.zip",
            "tflint_windows_amd64.zip",
        ),
        members=_per_platform("tflint", "tflint", "tflint", "tflint.exe"),
        sums="checksums.txt",
        checks=(
            CosignCheck(
                signature="checksums.txt.keyless.sig",
                certificate="checksums.txt.pem",
                identity=(
                    "https://github.com/terraform-linters/tflint/.github/workflows/release.yml"
                    "@refs/tags/v{version}"
                ),
            ),
            ReleaseAttestationCheck(),
        ),
    ),
    "tflint-ruleset-aws": ToolSource(
        install="tflint-plugin",
        repo="terraform-linters/tflint-ruleset-aws",
        archives=_per_platform(
            "tflint-ruleset-aws_darwin_arm64.zip",
            "tflint-ruleset-aws_linux_amd64.zip",
            "tflint-ruleset-aws_linux_arm64.zip",
            "tflint-ruleset-aws_windows_amd64.zip",
        ),
        members=_per_platform(
            "tflint-ruleset-aws",
            "tflint-ruleset-aws",
            "tflint-ruleset-aws",
            "tflint-ruleset-aws.exe",
        ),
        sums="checksums.txt",
        checks=(GpgCheck(RULESET_KEY, "checksums.txt.sig"), ReleaseAttestationCheck()),
    ),
    "tofu": ToolSource(
        install="archive",
        repo="opentofu/opentofu",
        archives=_per_platform(
            "tofu_{version}_darwin_arm64.tar.gz",
            "tofu_{version}_linux_amd64.tar.gz",
            "tofu_{version}_linux_arm64.tar.gz",
            "tofu_{version}_windows_amd64.zip",
        ),
        members=_per_platform("tofu", "tofu", "tofu", "tofu.exe"),
        sums="tofu_{version}_SHA256SUMS",
        checks=(
            GpgCheck(TOFU_KEY, "{sums}.gpgsig"),
            CosignCheck(
                signature="{sums}.sig",
                certificate="{sums}.pem",
                identity=(
                    "https://github.com/opentofu/opentofu/.github/workflows/release.yml"
                    "@refs/heads/v{major_minor}"
                ),
            ),
            VersionedNamesCheck(),
        ),
    ),
}

CHECKOV = WheelSource(
    project="checkov",
    wheel="checkov-{version}-py3-none-any.whl",
    repository="bridgecrewio/checkov",
    workflow="build.yml",
    environment="release",
)


# --- pins of docker/Dockerfile (plan Z1.1.6c, P3, P4) ---------------------------


@dataclass(frozen=True)
class TiniSource:
    """tini static binaries: GPG over the binary and the publisher's .sha256sum files.

    The release assets have no sha256 digest in the GitHub API, so the Dockerfile's
    ADD --checksum is the third value and is never overwritten for the same version.
    A new version is a reviewed edit of ``version`` here; --write then rewrites the
    URLs and checksums after verifying them.
    """

    version: str
    repo: str
    assets: Mapping[str, str]  # Docker TARGETARCH -> release asset
    key: KeyRef

    def url(self, arch: str) -> str:
        return (
            f"https://github.com/{self.repo}/releases/download/v{self.version}/{self.assets[arch]}"
        )


# Key from keys.openpgp.org; the signing subkey is named in tini's README and the same key
# is on keyserver.ubuntu.com (Z1.1.6c research F16, F17). No expiry on the signing subkey.
TINI = TiniSource(
    version="0.19.0",
    repo="krallin/tini",
    assets={"amd64": "tini-static-amd64", "arm64": "tini-static-arm64"},
    key=KeyRef(
        "tini.asc",
        GpgPin(
            "595E85A6B1B4779EA4DAAEC70B588DFF0527A9B7", "6380DC428747F6C393FEACA59A84159D7001A4E5"
        ),
    ),
)


@dataclass(frozen=True)
class OciAttestation:
    """SLSA provenance an image digest must carry (gh attestation verify oci://)."""

    repo: str
    workflow: str
    ref: str


# The uv image is attested by its publish workflow on main; the attestation proves where
# the image was built, not which uv version it holds: the tag binds that (plan P4, R7).
UV_IMAGE_ATTESTATION = OciAttestation(
    repo="astral-sh/uv",
    workflow="astral-sh/uv/.github/workflows/publish-docker-image.yml",
    ref="refs/heads/main",
)
# Images whose pinned index must carry org.opencontainers.image.version equal to the tag;
# the uv index has no such annotation (plan review r2).
VERSION_ANNOTATED = frozenset({"frontend", "python"})
