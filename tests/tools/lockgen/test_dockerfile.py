"""Reading and rewriting the pins of docker/Dockerfile (plan Z1.1.6c, P5)."""

import dataclasses
from pathlib import Path

import pytest

from infra.adapters.tools._lockgen.dockerfile import (
    DockerPins,
    TiniPin,
    normalize,
    read_pins,
    replace_pins,
    with_digest,
)
from infra.adapters.tools._lockgen.errors import LockgenError

DOCKERFILE = Path(__file__).resolve().parents[3] / "docker" / "Dockerfile"


def _text() -> str:
    with DOCKERFILE.open(encoding="utf-8", newline="") as handle:
        return handle.read()


def test_read_pins_of_the_shipped_dockerfile() -> None:
    pins = read_pins(_text())
    assert (pins.frontend.registry, pins.frontend.repository) == ("docker.io", "docker/dockerfile")
    assert (pins.python.registry, pins.python.repository) == ("docker.io", "library/python")
    assert (pins.uv.registry, pins.uv.repository) == ("ghcr.io", "astral-sh/uv")
    assert pins.python.tag.startswith("3.14.")
    for arch in ("amd64", "arm64"):
        assert pins.tini[arch].url.endswith(f"/tini-static-{arch}")
        assert len(pins.tini[arch].sha256) == 64


def test_replace_with_the_same_pins_keeps_every_byte() -> None:
    text = _text()
    assert replace_pins(text, read_pins(text)) == text
    crlf = text.replace("\n", "\r\n")
    assert replace_pins(crlf, read_pins(crlf)) == crlf  # line endings are never rewritten


def _changed(pins: DockerPins) -> DockerPins:
    tini = {
        arch: TiniPin(pin.url.replace("v0.19.0", "v0.19.1"), "f" * 64)
        for arch, pin in pins.tini.items()
    }
    return dataclasses.replace(
        pins,
        python=with_digest(pins.python, "a" * 64),
        uv=with_digest(pins.uv, "b" * 64),
        tini=tini,
    )


def test_replace_changes_only_digests_and_tini() -> None:
    text = _text()
    new = replace_pins(text, _changed(read_pins(text)))
    changed = [(a, b) for a, b in zip(text.split("\n"), new.split("\n"), strict=True) if a != b]
    assert len(changed) == 2 + 2 * 2  # two ARG lines, two lines per tini ADD
    assert "\r" not in new
    again = read_pins(new)
    assert again.python.digest == "a" * 64
    assert again.uv.digest == "b" * 64
    assert again.frontend == read_pins(text).frontend
    assert again.tini["arm64"] == TiniPin(
        "https://github.com/krallin/tini/releases/download/v0.19.1/tini-static-arm64", "f" * 64
    )


def test_replace_never_changes_an_image_name_or_tag() -> None:
    pins = read_pins(_text())
    other = dataclasses.replace(pins, python=dataclasses.replace(pins.python, tag="3.15.0-slim"))
    with pytest.raises(LockgenError, match="not image names or tags"):
        replace_pins(_text(), other)


@pytest.mark.parametrize(
    ("edit", "match"),
    [
        (lambda t: t.replace("ARG UV_IMAGE=", "ARG UVX_IMAGE="), "one UV_IMAGE pin, found 0"),
        (
            lambda t: (
                t + "\nARG PYTHON_IMAGE=" + t.split("ARG PYTHON_IMAGE=")[1].split("\n")[0] + "\n"
            ),
            "one PYTHON_IMAGE pin, found 2",
        ),
        (
            lambda t: t.replace("tini-static-arm64 /tini", "tini-static-amd64 /tini"),
            "downloaded twice",
        ),
        (
            lambda t: t.replace(
                "--chmod=0755 \\\n    https://github.com/krallin/tini/releases/download/v0.19.0/tini-static-arm64",
                "--chmod=0755 https://github.com/krallin/tini/releases/download/v0.19.0/tini-static-arm64",
            ),
            "no ADD --checksum pin for tini-static-arm64",
        ),
    ],
    ids=["missing", "repeated", "arch-twice", "one-line-add"],
)
def test_pins_must_appear_exactly_once(edit: object, match: str) -> None:
    with pytest.raises(LockgenError, match=match):
        read_pins(edit(_text()))  # type: ignore[operator]


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("python", ("docker.io", "library/python")),
        ("docker/dockerfile", ("docker.io", "docker/dockerfile")),
        ("ghcr.io/astral-sh/uv", ("ghcr.io", "astral-sh/uv")),
    ],
)
def test_normalize_short_names(ref: str, expected: tuple[str, str]) -> None:
    assert normalize(ref) == expected


@pytest.mark.parametrize("ref", ["quay.io/x/y", "localhost:5000/x", "registry.example.com/x"])
def test_other_registries_are_refused(ref: str) -> None:
    with pytest.raises(LockgenError, match=r"only Docker Hub and ghcr\.io"):
        normalize(ref)
