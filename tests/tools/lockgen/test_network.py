"""Every online check accepts the real release and rejects a changed byte (plan Z1.1.6b, proof 4).

Needs the network, gh 2.102.0 or newer with a login, gpgv and about 300 MB of
downloads (cached in ~/.cache/infra-lockgen), so it runs only with
INFRA_NETWORK_TESTS=1; CI does not set it.
"""

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.tools._lockgen.__main__ import prepare_cosign
from infra.adapters.tools._lockgen.errors import VerificationError
from infra.adapters.tools._lockgen.net import Online
from infra.adapters.tools._lockgen.sources import CHECKOV, SOURCES, CosignCheck
from infra.adapters.tools._lockgen.verify import Tools, require
from infra.adapters.tools.lock import load_lock
from uv_pins import UV_VERSION, current_texts, readme_sums, workflow_pins

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("INFRA_NETWORK_TESTS") != "1", reason="set INFRA_NETWORK_TESTS=1 to run"
    ),
    # The only tests that may lift the session's network block (plan Z1.1.13, P3).
    pytest.mark.network,
]

CACHE = Path.home() / ".cache" / "infra-lockgen"
LOCK = load_lock()


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Online, Tools, Path]]:
    work = tmp_path_factory.mktemp("lockgen-network")
    gh, gpgv = require("gh"), require("gpgv")
    checker = Tools(gh=gh, gpgv=gpgv, work=work)
    checker.check_gh()
    online = Online(checker, CACHE)
    cosign = prepare_cosign(online, checker, CACHE)  # also checks cosign's release attestation
    yield online, Tools(gh=gh, gpgv=gpgv, cosign=cosign, work=work), work


def _asset(world: tuple[Online, Tools, Path], tool: str, name: str) -> Path:
    online, _, work = world
    source = SOURCES[tool]  # type: ignore[index]
    tag = source.tag.format(version=LOCK.tools[tool].version)  # type: ignore[index]
    assets = {a["name"]: a["digest"] for a in online.release(source.repo, tag)["assets"]}
    url = f"https://github.com/{source.repo}/releases/download/{tag}/{name}"
    data = online.get(url, sha256=assets[name].removeprefix("sha256:"))
    path = work / name
    path.write_bytes(data)
    return path


def _changed(path: Path) -> Path:
    changed = path.with_name("changed-" + path.name)
    changed.write_bytes(path.read_bytes() + b"\0")
    return changed


def _archive(tool: str) -> str:
    platforms = LOCK.tools[tool].platforms  # type: ignore[index]
    assert platforms is not None
    return platforms["linux_amd64"].archive.name


@pytest.mark.parametrize("tool", ["tofu", "tflint"])
def test_cosign(tool: str, world: tuple[Online, Tools, Path]) -> None:
    source = SOURCES[tool]  # type: ignore[index]
    version = LOCK.tools[tool].version  # type: ignore[index]
    check = next(c for c in source.checks if isinstance(c, CosignCheck))
    sums_name = source.sums.format(version=version)
    sums = _asset(world, tool, sums_name)
    signature = _asset(world, tool, check.signature.format(sums=sums_name))
    certificate = _asset(world, tool, check.certificate.format(sums=sums_name))
    identity = check.identity.format(version=version, major_minor=".".join(version.split(".")[:2]))
    tools = world[1]
    tools.cosign(sums, signature, certificate, identity=identity)
    with pytest.raises(VerificationError):
        tools.cosign(_changed(sums), signature, certificate, identity=identity)
    with pytest.raises(VerificationError):
        tools.cosign(
            sums, signature, certificate, identity=identity.rsplit("@", 1)[0] + "@refs/heads/main"
        )


def test_slsa_conftest(world: tuple[Online, Tools, Path]) -> None:
    archive = _asset(world, "conftest", _archive("conftest"))
    tools, repo = world[1], SOURCES["conftest"].repo
    workflow = "open-policy-agent/conftest/.github/workflows/release.yaml"
    ref = f"refs/tags/v{LOCK.tools['conftest'].version}"
    tools.slsa(archive, repo=repo, workflow=workflow, ref=ref)
    with pytest.raises(VerificationError):
        tools.slsa(_changed(archive), repo=repo, workflow=workflow, ref=ref)
    with pytest.raises(VerificationError):
        tools.slsa(archive, repo=repo, workflow=workflow.replace("release", "ci"), ref=ref)


@pytest.mark.parametrize("tool", ["tflint", "tflint-ruleset-aws", "infracost"])
def test_release_attestation(tool: str, world: tuple[Online, Tools, Path]) -> None:
    archive = _asset(world, tool, _archive(tool))
    source = SOURCES[tool]  # type: ignore[index]
    tag = source.tag.format(version=LOCK.tools[tool].version)  # type: ignore[index]
    tools = world[1]
    tools.release_asset(archive, repo=source.repo, tag=tag)
    with pytest.raises(VerificationError):
        tools.release_asset(_changed(archive), repo=source.repo, tag=tag)


def test_pep740_checkov(world: tuple[Online, Tools, Path]) -> None:
    online, tools, work = world
    entry = LOCK.tools["checkov"]
    assert entry.wheel is not None
    version, wheel = entry.version, entry.wheel
    meta = online.get(f"https://pypi.org/pypi/checkov/{version}/json")
    url = next(u["url"] for u in json.loads(meta)["urls"] if u["filename"] == wheel.name)
    path = work / wheel.name
    path.write_bytes(online.get(url, sha256=wheel.sha256))
    provenance = online.get(
        f"https://pypi.org/integrity/checkov/{version}/{wheel.name}/provenance",
        accept="application/vnd.pypi.integrity.v1+json",
    )
    pinned = {
        "repository": CHECKOV.repository,
        "workflow": CHECKOV.workflow,
        "environment": CHECKOV.environment,
    }
    tools.pep740(path, provenance, **pinned)
    changed = work / "changed" / wheel.name
    changed.parent.mkdir()
    changed.write_bytes(path.read_bytes() + b"\0")
    with pytest.raises(VerificationError):
        tools.pep740(changed, provenance, **pinned)
    with pytest.raises(VerificationError):
        tools.pep740(path, provenance, **{**pinned, "workflow": "release.yml"})
    with pytest.raises(VerificationError):
        tools.pep740(path, provenance, **{**pinned, "environment": "staging"})


# --- image pins (Z1.1.6c) ----------------------------------------------------


def _dockerfile_pins() -> Any:
    from infra.adapters.tools._lockgen.dockerfile import read_pins

    root = Path(__file__).resolve().parents[3]
    return read_pins((root / "docker" / "Dockerfile").read_bytes().decode("utf-8"))


def test_registry_indexes_match_their_digest(world: tuple[Online, Tools, Path]) -> None:
    import hashlib

    from infra.adapters.tools._lockgen.net import INDEX_TYPES

    online = world[0]
    for pin in _dockerfile_pins().images().values():
        manifest = online.manifest(pin.registry, pin.repository, f"sha256:{pin.digest}")
        assert manifest.content_type in INDEX_TYPES
        assert hashlib.sha256(manifest.body).hexdigest() == manifest.digest == pin.digest
        # The tag's current digest may be newer (a rebuilt tag): that is "stale", not a failure.
        current = online.manifest(pin.registry, pin.repository, pin.tag)
        assert hashlib.sha256(current.body).hexdigest() == current.digest


def test_uv_image_attestation(world: tuple[Online, Tools, Path]) -> None:
    from infra.adapters.tools._lockgen.sources import UV_IMAGE_ATTESTATION as uv

    pin = _dockerfile_pins().uv
    image = f"{pin.registry}/{pin.repository}@sha256:{pin.digest}"
    tools = world[1]
    tools.oci_attestation(image, repo=uv.repo, workflow=uv.workflow, ref=uv.ref)
    with pytest.raises(VerificationError):
        tools.oci_attestation(image, repo=uv.repo, workflow=uv.workflow, ref="refs/heads/other")


def test_tini_release(world: tuple[Online, Tools, Path]) -> None:
    from infra.adapters.tools._lockgen.images import verify_tini

    online, tools, work = world
    pins = _dockerfile_pins()
    verified, _ = verify_tini(pins, net=online, verifiers=tools, work=work)
    assert verified == pins.tini
    url = pins.tini["amd64"].url
    from infra.adapters.tools._lockgen.keys import load_key
    from infra.adapters.tools._lockgen.sources import TINI

    binary = work / "tini-static-amd64"
    binary.write_bytes(online.get(url) + b"\0")
    signature = work / "tini-static-amd64.asc"
    signature.write_bytes(online.get(url + ".asc"))
    with pytest.raises(VerificationError):
        tools.gpgv(load_key(TINI.key.file), signature, binary, pin=TINI.key.pin)


def test_uv_sums_in_the_workflows_and_readme_match_the_release(
    world: tuple[Online, Tools, Path],
) -> None:
    # Plan Z1.1.13, P8: setup-uv and README pin uv's archives by these sums.
    online, _, _ = world
    release = online.release("astral-sh/uv", UV_VERSION)
    digests = {a["name"]: a["digest"].removeprefix("sha256:") for a in release["assets"]}
    url = f"https://github.com/astral-sh/uv/releases/download/{UV_VERSION}/sha256.sum"
    published: dict[str, str] = {}
    text = online.get(url, sha256=digests["sha256.sum"]).decode()
    for line in filter(None, text.splitlines()):
        digest, name = line.split(maxsplit=1)
        published[name.lstrip("*")] = digest
    texts, readme = current_texts()
    pins, problems = workflow_pins(texts)
    assert problems == []
    pinned = {(archive, digest) for _, _, archive, digest in pins} | set(
        readme_sums(readme).items()
    )
    assert pinned
    for archive, digest in sorted(pinned):
        assert (archive, published[archive], digests[archive]) == (archive, digest, digest)
