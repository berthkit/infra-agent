"""Pins of the container image: tini and the base, uv and frontend digests (plan Z1.1.6c).

Repeatable checks decide the exit code: the tini signature and checksums, the uv
image attestation, and that each pinned index is what its tag says. A newer digest
behind a tag is only reported ("stale"); --refresh-images takes it.
"""

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from infra.adapters.tools._lockgen.dockerfile import (
    ARCHES,
    Arch,
    DockerPins,
    ImagePin,
    TiniPin,
    with_digest,
)
from infra.adapters.tools._lockgen.errors import VerificationError
from infra.adapters.tools._lockgen.keys import load_key
from infra.adapters.tools._lockgen.net import INDEX_TYPES, Net, checked_url
from infra.adapters.tools._lockgen.sources import TINI, UV_IMAGE_ATTESTATION, VERSION_ANNOTATED
from infra.adapters.tools._lockgen.sums import parse_sums
from infra.adapters.tools._lockgen.verify import Verifiers

_VERSION_ANNOTATION = "org.opencontainers.image.version"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tini_version(url: str, arch: Arch) -> str:
    """The version in a tini download URL; any other repository or asset is rejected."""
    prefix = f"https://github.com/{TINI.repo}/releases/download/v"
    version, _, asset = url.removeprefix(prefix).partition("/")
    if not url.startswith(prefix) or asset != TINI.assets[arch] or "/" in version:
        msg = f"docker/Dockerfile: tini {arch} comes from {url}, expected {TINI.url(arch)}"
        raise VerificationError(msg)
    return version


def verify_tini(
    pins: DockerPins, *, net: Net, verifiers: Verifiers, work: Path
) -> tuple[dict[Arch, TiniPin], list[str]]:
    """The verified tini pins for TINI.version and the report lines (P3)."""
    verified: dict[Arch, TiniPin] = {}
    for arch in ARCHES:
        pinned = pins.tini[arch]
        url = TINI.url(arch)
        same_version = _tini_version(pinned.url, arch) == TINI.version
        asset = TINI.assets[arch]
        data = net.get(checked_url(url))
        binary = work / asset
        binary.write_bytes(data)
        signature = work / f"{asset}.asc"
        signature.write_bytes(net.get(checked_url(f"{url}.asc")))
        verifiers.gpgv(load_key(TINI.key.file), signature, binary, pin=TINI.key.pin)
        sums_name = f"{asset}.sha256sum"
        sums = parse_sums(net.get(checked_url(f"{url}.sha256sum")).decode("utf-8"), sums_name)
        published = sums.get(asset)
        downloaded = _sha256(data)
        if published != downloaded:
            msg = f"{asset}: sha256 {downloaded} differs from the publisher's {sums_name}"
            raise VerificationError(msg)
        if same_version and pinned.sha256 != downloaded:
            # The Dockerfile is the independent third value: never overwritten for a version.
            msg = (
                f"{asset}: docker/Dockerfile pins sha256 {pinned.sha256}, the verified "
                f"v{TINI.version} release has {downloaded}"
            )
            raise VerificationError(msg)
        binary.unlink()
        verified[arch] = TiniPin(url, downloaded)
    return verified, [f"tini {TINI.version} verified: gpg, sha256 x3"]


def _index(net: Net, pin: ImagePin, reference: str) -> tuple[str, Any]:
    """The digest and parsed body of an image index; anything else is rejected (P4)."""
    manifest = net.manifest(pin.registry, pin.repository, reference)
    if manifest.content_type.split(";")[0].strip() not in INDEX_TYPES:
        msg = f"{pin.name}: {reference} is not an image index ({manifest.content_type!r})"
        raise VerificationError(msg)
    digest = _sha256(manifest.body)
    if manifest.digest != digest:
        msg = f"{pin.name}: {reference} has sha256 {digest}, the registry says {manifest.digest!r}"
        raise VerificationError(msg)
    try:
        return digest, json.loads(manifest.body)
    except ValueError:
        msg = f"{pin.name}: {reference} is not JSON"
        raise VerificationError(msg) from None


def _versions(body: Any) -> set[object]:
    """org.opencontainers.image.version on the index and on each platform's descriptor.

    The frontend's index carries it at the top, Python's on every platform entry; both
    are inside the body the pinned digest covers. Attestation entries (os "unknown")
    carry none and are skipped.
    """
    if not isinstance(body, dict):
        return set()
    found: set[object] = set()
    annotations = body.get("annotations")
    at_top = False
    if isinstance(annotations, dict) and _VERSION_ANNOTATION in annotations:
        found.add(annotations[_VERSION_ANNOTATION])
        at_top = True
    manifests = body.get("manifests")
    for entry in manifests if isinstance(manifests, list) else []:
        platform = entry.get("platform") if isinstance(entry, dict) else None
        if not isinstance(platform, dict) or platform.get("os") == "unknown":
            continue
        entry_annotations = entry.get("annotations")
        if isinstance(entry_annotations, dict) and _VERSION_ANNOTATION in entry_annotations:
            found.add(entry_annotations[_VERSION_ANNOTATION])
        elif not at_top:
            found.add(None)  # a platform without the annotation, and none at the top
    return found


def _check_tag(key: str, pin: ImagePin, body: Any) -> None:
    if key not in VERSION_ANNOTATED:
        return
    versions = _versions(body)
    if versions != {pin.tag}:
        found = ", ".join(sorted(map(repr, versions))) or "none"
        msg = (
            f"{pin.name}: the pinned digest is version {found}; change the tag and the "
            "digest together (--write --refresh-images)"
        )
        raise VerificationError(msg)


def _attest_uv(pin: ImagePin, digest: str, verifiers: Verifiers) -> None:
    verifiers.oci_attestation(
        f"{pin.registry}/{pin.repository}@sha256:{digest}",
        repo=UV_IMAGE_ATTESTATION.repo,
        workflow=UV_IMAGE_ATTESTATION.workflow,
        ref=UV_IMAGE_ATTESTATION.ref,
    )


def check_images(
    pins: DockerPins, *, net: Net, verifiers: Verifiers, refresh: bool
) -> tuple[DockerPins, list[str], list[str]]:
    """Verify the pinned digests; with ``refresh``, take the tags' current digests.

    Returns the new pins, the report lines and the names of the images whose tag now
    points to another digest (``--fail-on-stale`` fails on them, plan Z1.1.9, P11).
    """
    report: list[str] = []
    stale: list[str] = []
    new: dict[str, ImagePin] = {}
    for key, pin in pins.images().items():
        digest, body = _index(net, pin, f"sha256:{pin.digest}")
        if digest != pin.digest:  # a body with its own consistent header, but another index
            msg = f"{pin.name}: the registry served sha256:{digest} for sha256:{pin.digest}"
            raise VerificationError(msg)
        if not refresh:
            # A changed tag with the old digest fails here; --refresh-images replaces the
            # digest, so there the new index is the one that must name the tag (below).
            _check_tag(key, pin, body)
        if key == "uv":
            _attest_uv(pin, pin.digest, verifiers)
            report.append(f"image {pin.name} verified: SLSA attestation")
        current, current_body = _index(net, pin, pin.tag)
        if refresh:
            _check_tag(key, pin, current_body)
            if key == "uv" and current != pin.digest:
                _attest_uv(pin, current, verifiers)
        if current == pin.digest:
            report.append(f"image {pin.name} current")
            new[key] = pin
            continue
        report.append(
            f"image {pin.name} stale: registry has sha256:{current} (run --write --refresh-images)"
        )
        stale.append(pin.name)
        new[key] = with_digest(pin, current) if refresh else pin
    new_pins = replace(pins, frontend=new["frontend"], python=new["python"], uv=new["uv"])
    return new_pins, report, stale
