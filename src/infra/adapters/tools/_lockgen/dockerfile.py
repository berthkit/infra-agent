"""Pins of docker/Dockerfile: image digests and the tini downloads (plan Z1.1.6c, P5).

Only the matched pin lines change; every other byte, line endings included, stays.
Each pin must appear exactly once: a missing or repeated pin is an error, never a
guess.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Literal

from infra.adapters.tools._lockgen.errors import LockgenError

Arch = Literal["amd64", "arm64"]
ARCHES: tuple[Arch, ...] = ("amd64", "arm64")
_HEX = r"[0-9a-f]{64}"
_REF = r"[a-z0-9][a-z0-9._/-]*"
_TAG = r"[A-Za-z0-9_][A-Za-z0-9._-]*"
_EOL = r"\r?$"  # $ with re.M stops before \n only; a CRLF file keeps its \r
_SYNTAX = re.compile(
    rf"^# syntax=(?P<ref>{_REF}):(?P<tag>{_TAG})@sha256:(?P<digest>{_HEX}){_EOL}", re.M
)
_ARGS = {
    "python": re.compile(
        rf"^ARG PYTHON_IMAGE=(?P<ref>{_REF}):(?P<tag>{_TAG})@sha256:(?P<digest>{_HEX}){_EOL}",
        re.M,
    ),
    "uv": re.compile(
        rf"^ARG UV_IMAGE=(?P<ref>{_REF}):(?P<tag>{_TAG})@sha256:(?P<digest>{_HEX}){_EOL}", re.M
    ),
}
# One ADD instruction over two lines: checksum and flags, then the URL (plan review, 3a).
_TINI = re.compile(
    rf"^ADD --checksum=sha256:(?P<sha>{_HEX}) --chmod=0755 \\\r?\n"
    rf"    (?P<url>https://\S+/tini-static-(?P<arch>amd64|arm64)) /tini{_EOL}",
    re.M,
)


@dataclass(frozen=True)
class ImagePin:
    registry: Literal["docker.io", "ghcr.io"]
    repository: str  # "library/python", "docker/dockerfile", "astral-sh/uv"
    tag: str
    digest: str  # 64 hex
    ref: str  # as written in the Dockerfile, e.g. "python"

    @property
    def name(self) -> str:
        return f"{self.ref}:{self.tag}"


@dataclass(frozen=True)
class TiniPin:
    url: str
    sha256: str


@dataclass(frozen=True)
class DockerPins:
    frontend: ImagePin
    python: ImagePin
    uv: ImagePin
    tini: Mapping[Arch, TiniPin]

    def images(self) -> dict[str, ImagePin]:
        return {"frontend": self.frontend, "python": self.python, "uv": self.uv}


def normalize(ref: str) -> tuple[Literal["docker.io", "ghcr.io"], str]:
    """Registry and repository of an image name as Docker reads it (plan review r2)."""
    first, _, rest = ref.partition("/")
    if not rest:
        return "docker.io", f"library/{ref}"
    if "." in first or ":" in first:
        if first == "ghcr.io":
            return "ghcr.io", rest
        msg = f"{ref}: only Docker Hub and ghcr.io images are supported"
        raise LockgenError(msg)
    return "docker.io", ref


def _one(pattern: re.Pattern[str], text: str, what: str) -> re.Match[str]:
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        msg = f"docker/Dockerfile: expected exactly one {what} pin, found {len(matches)}"
        raise LockgenError(msg)
    return matches[0]


def _image(match: re.Match[str]) -> ImagePin:
    registry, repository = normalize(match["ref"])
    return ImagePin(registry, repository, match["tag"], match["digest"], match["ref"])


def read_pins(text: str) -> DockerPins:
    """The pins of a Dockerfile read with newline="" (line endings kept)."""
    frontend = _image(_one(_SYNTAX, text, "# syntax"))
    python = _image(_one(_ARGS["python"], text, "PYTHON_IMAGE"))
    uv = _image(_one(_ARGS["uv"], text, "UV_IMAGE"))
    tini: dict[Arch, TiniPin] = {}
    for match in _TINI.finditer(text):
        arch: Arch = "amd64" if match["arch"] == "amd64" else "arm64"
        if arch in tini:
            msg = f"docker/Dockerfile: tini-static-{arch} is downloaded twice"
            raise LockgenError(msg)
        tini[arch] = TiniPin(match["url"], match["sha"])
    missing = [arch for arch in ARCHES if arch not in tini]
    if missing:
        msg = f"docker/Dockerfile: no ADD --checksum pin for tini-static-{missing[0]}"
        raise LockgenError(msg)
    return DockerPins(frontend, python, uv, tini)


def _swap(text: str, match: re.Match[str], group: str, value: str) -> str:
    start, end = match.span(group)
    return text[:start] + value + text[end:]


def replace_pins(text: str, pins: DockerPins) -> str:
    """``text`` with the digests and tini downloads of ``pins``; nothing else changes."""
    current = read_pins(text)
    # Right to left, so earlier spans stay valid while later ones change.
    edits: list[tuple[re.Match[str], str, str]] = []
    for pattern, old, new in (
        (_SYNTAX, current.frontend, pins.frontend),
        (_ARGS["python"], current.python, pins.python),
        (_ARGS["uv"], current.uv, pins.uv),
    ):
        if (old.ref, old.tag) != (new.ref, new.tag):
            msg = f"{old.name}: the generator changes digests, not image names or tags"
            raise LockgenError(msg)
        edits.append((_one(pattern, text, old.ref), "digest", new.digest))
    for match in _TINI.finditer(text):
        arch: Arch = "amd64" if match["arch"] == "amd64" else "arm64"
        edits.append((match, "sha", pins.tini[arch].sha256))
        edits.append((match, "url", pins.tini[arch].url))
    for match, group, value in sorted(edits, key=lambda e: e[0].start(e[1]), reverse=True):
        text = _swap(text, match, group, value)
    return text


def with_digest(pin: ImagePin, digest: str) -> ImagePin:
    return replace(pin, digest=digest)
