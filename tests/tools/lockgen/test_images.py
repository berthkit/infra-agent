"""Image pins: tini signature and checksums, registry indexes, the uv attestation (Z1.1.6c).

The tini signature is checked with real gpgv on a recorded release binary (gzipped to
stay under the large-file hook); the registry is a fake that serves index bodies.
"""

import dataclasses
import gzip
import hashlib
import io
import json
import os
import shutil
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.tools._lockgen import images
from infra.adapters.tools._lockgen.dockerfile import DockerPins, ImagePin, TiniPin
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.images import check_images, verify_tini
from infra.adapters.tools._lockgen.keys import load_key, primary_fingerprint
from infra.adapters.tools._lockgen.net import Manifest, checked_registry_url
from infra.adapters.tools._lockgen.sources import RULESET_KEY, TINI, TiniSource
from infra.adapters.tools._lockgen.verify import GpgPin, Tools
from infra.adapters.tools.runner import resolve_executable

FIXTURES = Path(__file__).with_name("fixtures") / "tini"
ARM64_SHA = "eae1d3aa50c48fb23b8cbdf4e369d0910dfc538566bfd09df89a774aa84a48b9"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- tini with real gpgv (proof 3) -------------------------------------------


@pytest.fixture
def gpgv_tools(tmp_path: Path) -> Tools:
    gpgv = resolve_executable("gpgv")
    if gpgv is None:
        if os.environ.get("INFRA_REQUIRE_GPGV") == "1":
            pytest.fail("INFRA_REQUIRE_GPGV=1 but gpgv is not on PATH")
        pytest.skip("gpgv is not on PATH")
    return Tools(gh=gpgv, gpgv=gpgv, work=tmp_path)


def _binary(tmp_path: Path, change: bool = False) -> Path:
    data = bytearray(gzip.decompress((FIXTURES / "tini-static-arm64.gz").read_bytes()))
    if change:
        data[1000] ^= 0x01
    path = tmp_path / "tini-static-arm64"
    path.write_bytes(bytes(data))
    return path


def test_recorded_tini_is_the_released_binary(tmp_path: Path) -> None:
    assert _sha(_binary(tmp_path).read_bytes()) == ARM64_SHA
    sums = (FIXTURES / "tini-static-arm64.sha256sum").read_text(encoding="utf-8")
    assert sums == f"{ARM64_SHA}  tini-static-arm64\n"


def test_shipped_tini_key_is_the_pinned_key() -> None:
    assert primary_fingerprint(load_key(TINI.key.file)) == TINI.key.pin.primary
    assert TINI.key.pin == GpgPin(
        "595E85A6B1B4779EA4DAAEC70B588DFF0527A9B7", "6380DC428747F6C393FEACA59A84159D7001A4E5"
    )


def test_real_gpgv_accepts_tini_with_the_pinned_pair(gpgv_tools: Tools, tmp_path: Path) -> None:
    signature = shutil.copy(FIXTURES / "tini-static-arm64.asc", tmp_path)
    gpgv_tools.gpgv(load_key(TINI.key.file), Path(signature), _binary(tmp_path), pin=TINI.key.pin)


def test_real_gpgv_rejects_a_changed_tini(gpgv_tools: Tools, tmp_path: Path) -> None:
    signature = Path(shutil.copy(FIXTURES / "tini-static-arm64.asc", tmp_path))
    with pytest.raises(VerificationError, match="rejected"):
        gpgv_tools.gpgv(
            load_key(TINI.key.file), signature, _binary(tmp_path, change=True), pin=TINI.key.pin
        )


def test_real_gpgv_rejects_tini_under_another_pair(gpgv_tools: Tools, tmp_path: Path) -> None:
    signature = Path(shutil.copy(FIXTURES / "tini-static-arm64.asc", tmp_path))
    other = GpgPin(TINI.key.pin.signing, RULESET_KEY.pin.primary)  # a real key, not tini's
    with pytest.raises(VerificationError, match="pinned key"):
        gpgv_tools.gpgv(load_key(TINI.key.file), signature, _binary(tmp_path), pin=other)


# --- verify_tini logic -------------------------------------------------------


class TiniWorld:
    def __init__(self, source: TiniSource = TINI, sums_differ: bool = False) -> None:
        self.files: dict[str, bytes] = {}
        self.pins: dict[str, TiniPin] = {}
        for arch, asset in source.assets.items():
            url = source.url(arch)
            data = f"tini {source.version} {arch}".encode()
            published = "0" * 64 if sums_differ else _sha(data)
            self.files |= {
                url: data,
                url + ".asc": b"sig",
                url + ".sha256sum": f"{published}  {asset}\n".encode(),
            }
            self.pins[arch] = TiniPin(url, _sha(data))

    def get(self, url: str, *, sha256: str | None = None, accept: str | None = None) -> bytes:
        return self.files[url]


class Gpg:
    def __init__(self, reject: bool = False) -> None:
        self.calls: list[tuple[str, GpgPin]] = []
        self.reject = reject

    def gpgv(self, key: bytes, signature: Path, data: Path, *, pin: GpgPin) -> None:
        self.calls.append((data.name, pin))
        if self.reject:
            msg = f"gpgv {data.name}: rejected (test)"
            raise VerificationError(msg)


def _pins(tini: dict[str, TiniPin]) -> DockerPins:
    image = ImagePin("docker.io", "library/python", "3.14.10-slim-trixie", "a" * 64, "python")
    return DockerPins(frontend=image, python=image, uv=image, tini=tini)  # type: ignore[arg-type]


def test_verify_tini_checks_gpg_and_three_sums(tmp_path: Path) -> None:
    world, gpg = TiniWorld(), Gpg()
    pins, report = verify_tini(_pins(world.pins), net=world, verifiers=gpg, work=tmp_path)  # type: ignore[arg-type]
    assert pins == world.pins
    assert [name for name, _ in gpg.calls] == ["tini-static-amd64", "tini-static-arm64"]
    assert {pin for _, pin in gpg.calls} == {TINI.key.pin}
    assert report == [f"tini {TINI.version} verified: gpg, sha256 x3"]


def test_tini_rejected_by_gpg(tmp_path: Path) -> None:
    world = TiniWorld()
    with pytest.raises(VerificationError, match="gpgv"):
        verify_tini(_pins(world.pins), net=world, verifiers=Gpg(reject=True), work=tmp_path)  # type: ignore[arg-type]


def test_tini_publisher_sums_must_match_the_download(tmp_path: Path) -> None:
    world = TiniWorld(sums_differ=True)
    with pytest.raises(VerificationError, match="differs from the publisher"):
        verify_tini(_pins(world.pins), net=world, verifiers=Gpg(), work=tmp_path)  # type: ignore[arg-type]


def test_dockerfile_sum_is_never_overwritten_for_the_same_version(tmp_path: Path) -> None:
    world = TiniWorld()
    pins = {**world.pins, "arm64": TiniPin(world.pins["arm64"].url, "f" * 64)}
    with pytest.raises(VerificationError, match="docker/Dockerfile pins sha256"):
        verify_tini(_pins(pins), net=world, verifiers=Gpg(), work=tmp_path)  # type: ignore[arg-type]


def test_another_download_url_for_the_same_version_is_rejected(tmp_path: Path) -> None:
    world = TiniWorld()
    url = world.pins["amd64"].url.replace("tini-static-amd64", "tini-amd64")
    pins = {**world.pins, "amd64": TiniPin(url, world.pins["amd64"].sha256)}
    with pytest.raises(VerificationError, match="comes from"):
        verify_tini(_pins(pins), net=world, verifiers=Gpg(), work=tmp_path)  # type: ignore[arg-type]


def test_a_new_tini_version_takes_verified_urls_and_sums(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = TiniWorld()
    newer = dataclasses.replace(TINI, version="0.19.1")
    monkeypatch.setattr(images, "TINI", newer)
    world = TiniWorld(newer)
    pins, _ = verify_tini(_pins(old.pins), net=world, verifiers=Gpg(), work=tmp_path)  # type: ignore[arg-type]
    assert pins == world.pins
    assert all("/v0.19.1/" in pin.url for pin in pins.values())


# --- registry indexes and the uv attestation ----------------------------------


class Registry:
    def __init__(self) -> None:
        self.manifests: dict[tuple[str, str, str], Manifest] = {}

    def publish(self, pin: ImagePin, body: Any, content_type: str = OCI_INDEX) -> str:
        data = json.dumps(body).encode()
        manifest = Manifest(content_type, data, _sha(data))
        self.manifests[(pin.registry, pin.repository, f"sha256:{_sha(data)}")] = manifest
        self.manifests[(pin.registry, pin.repository, pin.tag)] = manifest
        return _sha(data)

    def manifest(self, registry: str, repository: str, reference: str) -> Manifest:
        return self.manifests[(registry, repository, reference)]


class Attest:
    def __init__(self, reject: bool = False) -> None:
        self.images: list[tuple[str, str, str, str]] = []
        self.reject = reject

    def oci_attestation(self, image: str, *, repo: str, workflow: str, ref: str) -> None:
        self.images.append((image, repo, workflow, ref))
        if self.reject:
            msg = f"SLSA attestation {image}: rejected (test)"
            raise VerificationError(msg)


FRONTEND = ImagePin("docker.io", "docker/dockerfile", "1.28.0", "", "docker/dockerfile")
PYTHON = ImagePin("docker.io", "library/python", "3.14.10-slim-trixie", "", "python")
UV = ImagePin("ghcr.io", "astral-sh/uv", "0.13.7", "", "ghcr.io/astral-sh/uv")
VERSION = "org.opencontainers.image.version"


def _top(tag: str, build: int = 1) -> Any:
    return {"build": build, "annotations": {VERSION: tag}, "manifests": []}


def _per_platform(tag: str, build: int = 1) -> Any:
    return {
        "build": build,
        "manifests": [
            {"platform": {"os": "linux", "architecture": "amd64"}, "annotations": {VERSION: tag}},
            {"platform": {"os": "linux", "architecture": "arm64"}, "annotations": {VERSION: tag}},
            {"platform": {"os": "unknown", "architecture": "unknown"}},
        ],
    }


def _registry(**bodies: Any) -> tuple[Registry, DockerPins]:
    registry = Registry()
    found = {
        "frontend": dataclasses.replace(
            FRONTEND, digest=registry.publish(FRONTEND, bodies.get("frontend", _top("1.28.0")))
        ),
        "python": dataclasses.replace(
            PYTHON,
            digest=registry.publish(PYTHON, bodies.get("python", _per_platform(PYTHON.tag))),
        ),
        "uv": dataclasses.replace(UV, digest=registry.publish(UV, bodies.get("uv", {"m": []}))),
    }
    return registry, DockerPins(tini={}, **found)


def test_current_pins_are_reported_and_uv_is_attested() -> None:
    registry, pins = _registry()
    attest = Attest()
    new, report, _ = check_images(pins, net=registry, verifiers=attest, refresh=False)  # type: ignore[arg-type]
    assert new == pins
    assert report == [
        "image docker/dockerfile:1.28.0 current",
        "image python:3.14.10-slim-trixie current",
        "image ghcr.io/astral-sh/uv:0.13.7 verified: SLSA attestation",
        "image ghcr.io/astral-sh/uv:0.13.7 current",
    ]
    assert attest.images == [
        (
            f"ghcr.io/astral-sh/uv@sha256:{pins.uv.digest}",
            "astral-sh/uv",
            "astral-sh/uv/.github/workflows/publish-docker-image.yml",
            "refs/heads/main",
        )
    ]


def test_a_rebuilt_tag_is_stale_but_not_an_error() -> None:
    registry, pins = _registry()
    rebuilt = registry.publish(PYTHON, _per_platform(PYTHON.tag, build=2))
    new, report, stale = check_images(pins, net=registry, verifiers=Attest(), refresh=False)  # type: ignore[arg-type]
    assert new == pins  # nothing changes without --refresh-images
    assert f"image python:3.14.10-slim-trixie stale: registry has sha256:{rebuilt}" in report[1]
    assert stale == ["python:3.14.10-slim-trixie"]  # what --fail-on-stale fails on


def test_refresh_takes_the_new_digest_and_attests_a_new_uv() -> None:
    registry, pins = _registry()
    rebuilt = registry.publish(UV, {"m": [], "build": 2})
    attest = Attest()
    new, _, _ = check_images(pins, net=registry, verifiers=attest, refresh=True)  # type: ignore[arg-type]
    assert new.uv.digest == rebuilt
    assert [image for image, *_ in attest.images] == [
        f"ghcr.io/astral-sh/uv@sha256:{pins.uv.digest}",
        f"ghcr.io/astral-sh/uv@sha256:{rebuilt}",
    ]


def test_a_rejected_uv_attestation_stops_everything() -> None:
    registry, pins = _registry()
    with pytest.raises(VerificationError, match="SLSA attestation"):
        check_images(pins, net=registry, verifiers=Attest(reject=True), refresh=False)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("bodies", "match"),
    [
        ({"python": _per_platform("3.14.11-slim-trixie")}, "version '3.14.11-slim-trixie'"),
        ({"frontend": _top("1.29.0")}, "version '1.29.0'"),
        ({"python": {"manifests": [{"platform": {"os": "linux"}}]}}, "version None"),
        ({"frontend": {"manifests": []}}, "version none"),
    ],
    ids=["python-other-tag", "frontend-other-tag", "no-annotation", "empty-index"],
)
def test_the_pinned_digest_must_be_the_tag(bodies: dict[str, Any], match: str) -> None:
    registry, pins = _registry(**bodies)
    with pytest.raises(VerificationError, match=match):
        check_images(pins, net=registry, verifiers=Attest(), refresh=False)  # type: ignore[arg-type]


def test_a_response_that_is_not_an_index_is_rejected() -> None:
    registry, pins = _registry()
    key = ("docker.io", "library/python", f"sha256:{pins.python.digest}")
    registry.manifests[key] = dataclasses.replace(
        registry.manifests[key], content_type="application/vnd.oci.image.manifest.v1+json"
    )
    with pytest.raises(VerificationError, match="is not an image index"):
        check_images(pins, net=registry, verifiers=Attest(), refresh=False)  # type: ignore[arg-type]


def test_a_body_that_does_not_match_its_digest_is_rejected() -> None:
    registry, pins = _registry()
    key = ("docker.io", "docker/dockerfile", f"sha256:{pins.frontend.digest}")
    registry.manifests[key] = dataclasses.replace(registry.manifests[key], body=b"{}")
    with pytest.raises(VerificationError, match="the registry says"):
        check_images(pins, net=registry, verifiers=Attest(), refresh=False)  # type: ignore[arg-type]


# --- the registry allow-list ---------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://registry-1.docker.io/v2/library/python/manifests/3.14.10-slim-trixie",
        f"https://registry-1.docker.io/v2/docker/dockerfile/manifests/sha256:{'a' * 64}",
        "https://ghcr.io/v2/astral-sh/uv/manifests/0.13.7",
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull",
        "https://ghcr.io/token?scope=repository:astral-sh/uv:pull",
    ],
)
def test_registry_urls_allowed(url: str) -> None:
    assert checked_registry_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://registry-1.docker.io/v2/library/python/manifests/3.14",
        "https://registry.docker.io/v2/library/python/manifests/3.14",
        "https://registry-1.docker.io/v2/python/manifests/3.14",
        "https://registry-1.docker.io/v2/library/python/blobs/sha256:" + "a" * 64,
        "https://registry-1.docker.io/v2/library/python/manifests/../x",
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:push",
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull,push",
        "https://ghcr.io/token?scope=repository:astral-sh/uv:pull&x=1",
        "https://ghcr.io.evil.example/v2/astral-sh/uv/manifests/0.13.7",
        "https://github.com/astral-sh/uv/releases/download/0.13.7/uv.tar.gz",
    ],
)
def test_registry_urls_refused(url: str) -> None:
    with pytest.raises(LockgenError, match="refusing to query"):
        checked_registry_url(url)


# --- impl review r1 -------------------------------------------------------------


def test_a_changed_tag_is_refused_in_check_and_taken_by_refresh() -> None:
    registry, pins = _registry()
    new_tag = dataclasses.replace(pins.python, tag="3.14.11-slim-trixie")
    newer = registry.publish(new_tag, _per_platform(new_tag.tag))
    changed = dataclasses.replace(pins, python=new_tag)  # tag edited, digest still the old one
    with pytest.raises(VerificationError, match="change the tag and the digest together"):
        check_images(changed, net=registry, verifiers=Attest(), refresh=False)  # type: ignore[arg-type]
    refreshed, _, _ = check_images(changed, net=registry, verifiers=Attest(), refresh=True)  # type: ignore[arg-type]
    assert refreshed.python.digest == newer
    assert refreshed.python.tag == "3.14.11-slim-trixie"


def test_refresh_still_needs_the_new_index_to_name_the_tag() -> None:
    registry, pins = _registry()
    registry.publish(PYTHON, _per_platform("3.14.12-slim-trixie", build=2))  # tag moved oddly
    with pytest.raises(VerificationError, match=r"version '3.14.12-slim-trixie'"):
        check_images(pins, net=registry, verifiers=Attest(), refresh=True)  # type: ignore[arg-type]


def test_another_index_for_the_pinned_digest_is_rejected() -> None:
    registry, pins = _registry()
    other = registry.manifests[("docker.io", "library/python", "3.14.10-slim-trixie")]
    body = other.body + b" "
    registry.manifests[("docker.io", "library/python", f"sha256:{pins.python.digest}")] = Manifest(
        OCI_INDEX, body, _sha(body)
    )
    with pytest.raises(VerificationError, match="the registry served sha256:"):
        check_images(pins, net=registry, verifiers=Attest(), refresh=False)  # type: ignore[arg-type]


def test_version_annotations_do_not_depend_on_entry_order() -> None:
    tagged = {"platform": {"os": "linux", "architecture": "amd64"}, "annotations": {VERSION: "1"}}
    bare = {"platform": {"os": "linux", "architecture": "arm64"}}
    forward = images._versions({"manifests": [tagged, bare]})
    backward = images._versions({"manifests": [bare, tagged]})
    assert forward == backward == {"1", None}
    with_top = {"annotations": {VERSION: "1"}, "manifests": [bare, tagged]}
    assert images._versions(with_top) == {"1"}


def test_tini_from_another_repository_is_tampering(tmp_path: Path) -> None:
    world = TiniWorld()
    url = world.pins["amd64"].url.replace("krallin/tini", "evil/tini").replace("v0.19.0", "v0.20.0")
    pins = {**world.pins, "amd64": TiniPin(url, world.pins["amd64"].sha256)}
    with pytest.raises(VerificationError, match="comes from"):
        verify_tini(_pins(pins), net=world, verifiers=Gpg(), work=tmp_path)  # type: ignore[arg-type]


# --- the registry channel (net.py) -------------------------------------------


class _Response:
    def __init__(self, body: bytes, headers: dict[str, str]) -> None:
        self.body, self.headers = body, headers

    def read(self, limit: int) -> bytes:
        return self.body[:limit]

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _Opener:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.requests: list[Any] = []

    def open(self, request: Any, timeout: float) -> _Response:
        self.requests.append(request)
        answer = self.responses[request.full_url]
        if isinstance(answer, Exception):
            raise answer
        return answer  # type: ignore[no-any-return]


AUTH_URL = (
    "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull"
)
MANIFEST_URL = "https://registry-1.docker.io/v2/library/python/manifests/3.14.10-slim-trixie"


def _online(monkeypatch: pytest.MonkeyPatch, responses: dict[str, Any]) -> tuple[Any, _Opener]:
    from infra.adapters.tools._lockgen import net

    opener = _Opener(responses)
    handlers: list[Any] = []

    def build_opener(*args: Any) -> _Opener:
        handlers.extend(args)
        return opener

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    online = net.Online(None, Path())  # type: ignore[arg-type]
    return (online, handlers), opener


def _token() -> _Response:
    return _Response(json.dumps({"token": "t0k3n"}).encode(), {})


def test_manifest_reads_with_a_pull_token_and_no_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    from infra.adapters.tools._lockgen import net

    body = b'{"manifests": []}'
    responses = {
        AUTH_URL: _token(),
        MANIFEST_URL: _Response(
            body, {"Content-Type": OCI_INDEX, "Docker-Content-Digest": f"sha256:{_sha(body)}"}
        ),
    }
    (online, handlers), opener = _online(monkeypatch, responses)
    manifest = online.manifest("docker.io", "library/python", "3.14.10-slim-trixie")
    assert manifest == Manifest(OCI_INDEX, body, _sha(body))
    assert handlers == [net._NoRedirect, net._NoRedirect]
    assert opener.requests[1].get_header("Authorization") == "Bearer t0k3n"
    assert "application/vnd.oci.image.index.v1+json" in opener.requests[1].get_header("Accept")


def test_a_redirect_is_a_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    redirect = urllib.error.HTTPError(MANIFEST_URL, 307, "redirect", {}, io.BytesIO())  # type: ignore[arg-type]
    (online, _), _ = _online(monkeypatch, {AUTH_URL: _token(), MANIFEST_URL: redirect})
    with pytest.raises(VerificationError, match="redirects are not followed"):
        online.manifest("docker.io", "library/python", "3.14.10-slim-trixie")


def test_an_oversized_response_is_a_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    big = _Response(b"x" * (2**20 + 10), {"Content-Type": OCI_INDEX})
    (online, _), _ = _online(monkeypatch, {AUTH_URL: _token(), MANIFEST_URL: big})
    with pytest.raises(VerificationError, match="larger than"):
        online.manifest("docker.io", "library/python", "3.14.10-slim-trixie")


@pytest.mark.parametrize(
    "token",
    [b"not json", b'{"access": "x"}', b'{"token": 7}'],
    ids=["not-json", "no-token", "not-text"],
)
def test_a_bad_token_response_is_an_error(token: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    (online, _), _ = _online(monkeypatch, {AUTH_URL: _Response(token, {})})
    with pytest.raises(LockgenError, match="no pull token") as raised:
        online.manifest("docker.io", "library/python", "3.14.10-slim-trixie")
    assert not isinstance(raised.value, VerificationError)


def test_an_http_error_is_an_error_not_a_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    denied = urllib.error.HTTPError(MANIFEST_URL, 429, "too many", {}, io.BytesIO())  # type: ignore[arg-type]
    (online, _), _ = _online(monkeypatch, {AUTH_URL: _token(), MANIFEST_URL: denied})
    with pytest.raises(LockgenError, match="HTTP 429") as raised:
        online.manifest("docker.io", "library/python", "3.14.10-slim-trixie")
    assert not isinstance(raised.value, VerificationError)
