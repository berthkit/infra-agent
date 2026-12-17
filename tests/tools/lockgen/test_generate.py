"""Building the lockfile from releases, and the command around it (plan Z1.1.6b, P4, P7-P10).

A fake world stands in for GitHub and PyPI: small real archives, checksum files
and API data, with verifiers that record what they were asked and can reject.
"""

import dataclasses
import gzip
import hashlib
import importlib.resources
import io
import json
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.tools._lockgen import __main__ as cli
from infra.adapters.tools._lockgen import generate, net
from infra.adapters.tools._lockgen.dockerfile import (
    DockerPins,
    TiniPin,
    read_pins,
    replace_pins,
    with_digest,
)
from infra.adapters.tools._lockgen.emit import dump_lock
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.generate import (
    CHECKOV_COMMAND,
    CHECKOV_OVERRIDES,
    build_lock,
    check_checkov_lock,
    check_checkov_markers,
    checkov_lock_date,
    lock_versions,
    versions,
)
from infra.adapters.tools._lockgen.net import Manifest, Online, checked_url
from infra.adapters.tools._lockgen.sources import CHECKOV, SOURCES, TINI, GpgCheck
from infra.adapters.tools._lockgen.verify import GpgPin
from infra.adapters.tools.lock import PLATFORMS, ToolName, parse_lock
from infra.adapters.tools.runner import ToolRun
from infra.domain.results import Failed, Finding

ROOT = Path(__file__).resolve().parents[3]
SHIPPED_DOCKERFILE = (ROOT / "docker" / "Dockerfile").read_bytes().decode("utf-8")
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
# A fixed lockfile (tofu 1.13.8, tflint 0.65.0): these tests do not follow version bumps
# of the shipped tools.lock.yaml (plan Z1.1.6c, P2).
FIXTURE_LOCK = parse_lock(
    (Path(__file__).with_name("fixtures") / "lock-1.13.8.yaml").read_text(encoding="utf-8")
)
VERSIONS: dict[ToolName, str] = {n: e.version for n, e in FIXTURE_LOCK.tools.items()}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _archive(name: str, member: str, content: bytes) -> bytes:
    """A small archive with fixed timestamps, so two worlds have the same checksums."""
    buffer = io.BytesIO()
    if name.endswith(".zip"):
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr(zipfile.ZipInfo(member, date_time=(1980, 1, 1, 0, 0, 0)), content)
    else:
        with (
            gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as gz,
            tarfile.open(fileobj=gz, mode="w") as tf,
        ):
            info = tarfile.TarInfo(member)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class World:
    """Releases of every tool at the given versions, as GitHub and PyPI would serve them."""

    def __init__(self, *versions_list: dict[ToolName, str]) -> None:
        self.releases: dict[tuple[str, str], list[dict[str, str]]] = {}
        self.files: dict[str, bytes] = {}
        self.binaries: dict[tuple[str, str, str], bytes] = {}
        for wanted in versions_list or (VERSIONS,):
            for name, source in SOURCES.items():
                self._github(name, source, wanted[name])
            self._pypi(wanted["checkov"])
        self.manifests: dict[tuple[str, str, str], Manifest] = {}
        self.pins = self._image_pins(read_pins(SHIPPED_DOCKERFILE))

    def _github(self, name: str, source: Any, version: str) -> None:
        tag = source.tag.format(version=version)
        base = f"https://github.com/{source.repo}/releases/download/{tag}/"
        assets: dict[str, bytes] = {}
        lines = []
        for platform in PLATFORMS:
            archive = source.archives[platform].format(version=version)
            member = source.members[platform].format(version=version)
            content = f"{name} {version} {platform}".encode()
            self.binaries[(name, version, platform)] = content
            assets[archive] = _archive(archive, member, content)
            lines.append(f"{_sha(assets[archive])}  {archive}\n")
            if "{archive}" in source.sums:
                assets[source.sums.format(archive=archive)] = lines[-1].encode()
        if "{archive}" not in source.sums:
            sums = source.sums.format(version=version)
            if name == "tofu":
                lines.append(f"{'0' * 64}  tofu_{version}_amd64.deb\n")
            assets[sums] = "".join(lines).encode()
            for suffix in (".gpgsig", ".sig", ".pem", ".keyless.sig"):
                assets[sums + suffix] = b"signature"
        self.releases[(source.repo, tag)] = [
            {"name": n, "digest": f"sha256:{_sha(d)}", "browser_download_url": base + n}
            for n, d in assets.items()
        ]
        self.files.update({base + n: d for n, d in assets.items()})

    def _pypi(self, version: str) -> None:
        wheel = CHECKOV.wheel.format(version=version)
        data = f"wheel {version}".encode()
        url = f"https://files.pythonhosted.org/packages/ab/cd/{wheel}"
        self.files[url] = data
        meta = {"urls": [{"filename": wheel, "digests": {"sha256": _sha(data)}, "url": url}]}
        self.files[f"https://pypi.org/pypi/checkov/{version}/json"] = json.dumps(meta).encode()
        provenance = f"https://pypi.org/integrity/checkov/{version}/{wheel}/provenance"
        self.files[provenance] = b"{}"

    def _image_pins(self, shipped: DockerPins) -> DockerPins:
        """Fake tini downloads and registry indexes; the pins a matching Dockerfile has."""
        tini: dict[str, TiniPin] = {}
        for arch, asset in TINI.assets.items():
            url = TINI.url(arch)
            data = f"tini {TINI.version} {arch}".encode()
            self.files[url] = data
            self.files[url + ".asc"] = b"signature"
            self.files[url + ".sha256sum"] = f"{_sha(data)}  {asset}\n".encode()
            tini[arch] = TiniPin(url, _sha(data))
        images = {}
        for key, pin in shipped.images().items():
            digest = self.publish(pin, key, f"{pin.tag} build 1")
            images[key] = with_digest(pin, digest)
        return DockerPins(tini=tini, **images)  # type: ignore[arg-type]

    def publish(self, pin: Any, key: str, build: str, version: str | None = None) -> str:
        """Push an index for ``pin``'s tag (moving the tag) and return its digest."""
        annotations = (
            {} if key == "uv" else {"org.opencontainers.image.version": version or pin.tag}
        )
        body = json.dumps(
            {
                "build": build,
                "manifests": [
                    {
                        "platform": {"os": "linux", "architecture": "amd64"},
                        "annotations": annotations,
                    },
                    {"platform": {"os": "unknown", "architecture": "unknown"}},
                ],
            }
        ).encode()
        manifest = Manifest(OCI_INDEX, body, _sha(body))
        self.manifests[(pin.registry, pin.repository, f"sha256:{_sha(body)}")] = manifest
        self.manifests[(pin.registry, pin.repository, pin.tag)] = manifest
        return _sha(body)

    def dockerfile(self) -> str:
        return replace_pins(SHIPPED_DOCKERFILE, self.pins)

    def manifest(self, registry: str, repository: str, reference: str) -> Manifest:
        return self.manifests[(registry, repository, reference)]

    def asset(self, repo: str, tag: str, name: str) -> dict[str, str]:
        return next(a for a in self.releases[(repo, tag)] if a["name"] == name)

    # Net
    def release(self, repo: str, tag: str) -> Any:
        return {"assets": self.releases[(repo, tag)]}

    def get(self, url: str, *, sha256: str | None = None, accept: str | None = None) -> bytes:
        return self.files[checked_url(url)]


class Verifiers:
    def __init__(self, reject: str | None = None) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.reject = reject

    def _record(self, kind: str, path: Path, **kwargs: Any) -> None:
        self.calls.append((kind, path.name, kwargs))
        if kind == self.reject:
            msg = f"{kind} {path.name}: rejected (test)"
            raise VerificationError(msg)

    def gpgv(self, key: bytes, signature: Path, data: Path, *, pin: GpgPin) -> None:
        assert key.startswith(b"\x99") or key[0] & 0x80
        self._record("gpgv", data, pin=pin, signature=signature.name)

    def cosign(self, blob: Path, signature: Path, certificate: Path, *, identity: str) -> None:
        self._record("cosign", blob, identity=identity, signature=signature.name)

    def slsa(self, artifact: Path, *, repo: str, workflow: str, ref: str) -> None:
        assert artifact.is_file()
        self._record("slsa", artifact, repo=repo, workflow=workflow, ref=ref)

    def release_asset(self, artifact: Path, *, repo: str, tag: str) -> None:
        assert artifact.is_file()
        self._record("release_asset", artifact, repo=repo, tag=tag)

    def oci_attestation(self, image: str, *, repo: str, workflow: str, ref: str) -> None:
        self._record("oci_attestation", Path(image), repo=repo, workflow=workflow, ref=ref)

    def pep740(
        self, wheel: Path, provenance: bytes, *, repository: str, workflow: str, environment: str
    ) -> None:
        assert wheel.is_file()
        self._record(
            "pep740", wheel, repository=repository, workflow=workflow, environment=environment
        )


# --- build_lock ----------------------------------------------------------------


def test_build_lock_records_verified_sums_and_binaries(tmp_path: Path) -> None:
    world, verifiers = World(), Verifiers()
    lock, report = build_lock(VERSIONS, net=world, verifiers=verifiers, work=tmp_path)
    tofu = lock.tools["tofu"].platforms
    assert tofu is not None
    entry = tofu["linux_amd64"]
    assert entry.archive.name == "tofu_1.13.8_linux_amd64.tar.gz"
    url = "https://github.com/opentofu/opentofu/releases/download/v1.13.8/" + entry.archive.name
    assert entry.archive.sha256 == _sha(world.files[url])
    assert entry.binary.sha256 == _sha(world.binaries[("tofu", "1.13.8", "linux_amd64")])
    assert lock.tools["checkov"].release == "https://pypi.org/project/checkov/3.4.3/"
    assert report["tofu"] == ["sha256 x3", "gpg", "cosign", "versioned names"]
    assert report["checkov"] == ["sha256 x2", "PEP 740"]
    assert not list(tmp_path.glob("*.zip")) and not list(tmp_path.glob("*.tar.gz"))


def test_build_lock_asks_for_every_check_with_pinned_values(tmp_path: Path) -> None:
    verifiers = Verifiers()
    build_lock(VERSIONS, net=World(), verifiers=verifiers, work=tmp_path)
    calls = verifiers.calls
    cosign = {name: kw["identity"] for kind, name, kw in calls if kind == "cosign"}
    assert cosign == {
        "tofu_1.13.8_SHA256SUMS": (
            "https://github.com/opentofu/opentofu/.github/workflows/release.yml@refs/heads/v1.13"
        ),
        "checksums.txt": (
            "https://github.com/terraform-linters/tflint/.github/workflows/release.yml"
            "@refs/tags/v0.65.0"
        ),
    }
    gpg = [(name, kw["pin"]) for kind, name, kw in calls if kind == "gpgv"]
    ruleset = SOURCES["tflint-ruleset-aws"].checks[0]
    assert isinstance(ruleset, GpgCheck)
    assert ("checksums.txt", ruleset.key.pin) in gpg
    assert len(gpg) == 2
    slsa = [kw for kind, _, kw in calls if kind == "slsa"]
    assert len(slsa) == len(PLATFORMS)  # one Conftest archive per platform
    assert {kw["ref"] for kw in slsa} == {"refs/tags/v0.71.1"}
    assert {kw["workflow"] for kw in slsa} == {
        "open-policy-agent/conftest/.github/workflows/release.yaml"
    }
    attested = {(kw["repo"], kw["tag"]) for kind, _, kw in calls if kind == "release_asset"}
    assert attested == {
        ("terraform-linters/tflint", "v0.65.0"),
        ("terraform-linters/tflint-ruleset-aws", "v0.50.0"),
        ("infracost/infracost", "v0.10.47"),
    }
    # tflint, the ruleset and Infracost, each on every platform
    assert sum(kind == "release_asset" for kind, _, _ in calls) == 3 * len(PLATFORMS)
    pep740 = [kw for kind, _, kw in calls if kind == "pep740"]
    assert pep740 == [
        {"repository": "bridgecrewio/checkov", "workflow": "build.yml", "environment": "release"}
    ]


@pytest.mark.parametrize("kind", ["gpgv", "cosign", "slsa", "release_asset", "pep740"])
def test_any_rejection_stops_the_build(kind: str, tmp_path: Path) -> None:
    with pytest.raises(VerificationError, match=f"{kind} .*rejected"):
        build_lock(VERSIONS, net=World(), verifiers=Verifiers(reject=kind), work=tmp_path)


def test_api_digest_must_match_the_publisher_and_the_download(tmp_path: Path) -> None:
    world = World()
    world.asset("open-policy-agent/conftest", "v0.71.1", "conftest_0.71.1_Linux_arm64.tar.gz")[
        "digest"
    ] = "sha256:" + "f" * 64
    with pytest.raises(VerificationError, match="differs between the download"):
        build_lock(VERSIONS, net=world, verifiers=Verifiers(), work=tmp_path)


def test_an_archive_missing_from_the_checksum_file_is_rejected(tmp_path: Path) -> None:
    world = World()
    url = "https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/checksums.txt"
    text = world.files[url].decode()
    world.files[url] = "".join(
        line + "\n" for line in text.splitlines() if "Windows" not in line
    ).encode()
    world.asset("open-policy-agent/conftest", "v0.71.1", "checksums.txt")["digest"] = (
        "sha256:" + _sha(world.files[url])
    )
    with pytest.raises(VerificationError, match="not in the publisher's checksum file"):
        build_lock(VERSIONS, net=world, verifiers=Verifiers(), work=tmp_path)


def test_a_tofu_checksum_file_of_another_version_is_rejected(tmp_path: Path) -> None:
    world = World()
    url = "https://github.com/opentofu/opentofu/releases/download/v1.13.8/tofu_1.13.8_SHA256SUMS"
    world.files[url] += f"{'1' * 64}  tofu_1.13.7_linux_amd64.tar.gz\n".encode()
    world.asset("opentofu/opentofu", "v1.13.8", "tofu_1.13.8_SHA256SUMS")["digest"] = (
        "sha256:" + _sha(world.files[url])
    )
    with pytest.raises(VerificationError, match=r"does not carry version 1.13.8"):
        build_lock(VERSIONS, net=world, verifiers=Verifiers(), work=tmp_path)


def test_an_asset_served_from_elsewhere_is_rejected(tmp_path: Path) -> None:
    world = World()
    asset = world.asset("infracost/infracost", "v0.10.47", "infracost-linux-amd64.tar.gz")
    asset["browser_download_url"] = "https://github.com/evil/infracost/releases/download/v0.10.47/x"
    with pytest.raises(VerificationError, match="is served from"):
        build_lock(VERSIONS, net=world, verifiers=Verifiers(), work=tmp_path)


def test_an_asset_without_digest_is_rejected(tmp_path: Path) -> None:
    world = World()
    world.asset("terraform-linters/tflint", "v0.65.0", "checksums.txt.pem")["digest"] = None  # type: ignore[assignment]
    with pytest.raises(VerificationError, match=r"no asset checksums.txt.pem with a sha256"):
        build_lock(VERSIONS, net=world, verifiers=Verifiers(), work=tmp_path)


def test_a_missing_member_is_rejected(tmp_path: Path) -> None:
    world = World()
    name = "tflint_windows_amd64.zip"
    url = f"https://github.com/terraform-linters/tflint/releases/download/v0.65.0/{name}"
    world.files[url] = _archive(name, "other.exe", b"x")
    digest = _sha(world.files[url])
    world.asset("terraform-linters/tflint", "v0.65.0", name)["digest"] = "sha256:" + digest
    sums = "https://github.com/terraform-linters/tflint/releases/download/v0.65.0/checksums.txt"
    lines = [line for line in world.files[sums].decode().splitlines() if name not in line]
    world.files[sums] = "".join(line + "\n" for line in [*lines, f"{digest}  {name}"]).encode()
    world.asset("terraform-linters/tflint", "v0.65.0", "checksums.txt")["digest"] = (
        "sha256:" + _sha(world.files[sums])
    )
    with pytest.raises(VerificationError, match=r"cannot read tflint.exe"):
        build_lock(VERSIONS, net=world, verifiers=Verifiers(), work=tmp_path)


def test_versions_apply_set_and_reject_bad_input() -> None:
    lock = {name: entry.version for name, entry in FIXTURE_LOCK.tools.items()}
    assert versions(lock, {"tofu": "1.13.9"})["tofu"] == "1.13.9"
    assert versions(lock, {})["tofu"] == "1.13.8"
    with pytest.raises(LockgenError, match="unknown tool"):
        versions(lock, {"terraform": "1.0.0"})
    with pytest.raises(LockgenError, match="not a version"):
        versions(lock, {"tofu": "latest"})


# --- the Checkov lock ----------------------------------------------------------

# The installed package's lock: the image's test stage has no src/ (Z1.1.9a).
CHECKOV_LOCK = Path(
    str(importlib.resources.files("infra.adapters.tools") / "checkov.requirements.txt")
)


def test_checkov_command_reproduces_the_shipped_header() -> None:
    text = CHECKOV_LOCK.read_text(encoding="utf-8")
    date = checkov_lock_date(text)
    assert text.split("\n")[1] == "#    " + CHECKOV_COMMAND.format(date=date)


def _checkov_lock_text(version: str, wheel_sha256: str, date: str = "2026-11-08") -> str:
    """A small Checkov lock in the shape uv writes, independent of the shipped one."""
    return (
        "# This file was autogenerated by uv via the following command:\n"
        f"#    {CHECKOV_COMMAND.format(date=date)}\n"
        "aiodns==3.6.1 \\\n"
        f"    --hash=sha256:{'1' * 64}\n"
        f"checkov=={version} \\\n"
        f"    --hash=sha256:{'2' * 64} \\\n"
        f"    --hash=sha256:{wheel_sha256}\n"
        "click==8.5.1 \\\n"
        f"    --hash=sha256:{'3' * 64}\n"
    )


def test_checkov_lock_must_list_the_wheel_hash() -> None:
    wheel = FIXTURE_LOCK.tools["checkov"].wheel
    assert wheel is not None
    text = _checkov_lock_text("3.4.3", wheel.sha256)
    check_checkov_lock(text, "3.4.3", wheel.sha256)
    with pytest.raises(VerificationError, match="does not list the wheel"):
        check_checkov_lock(text, "3.4.3", "0" * 64)
    with pytest.raises(VerificationError, match=r"does not pin checkov==3.4.4"):
        check_checkov_lock(text, "3.4.4", wheel.sha256)


def test_checkov_lock_without_a_date_is_an_error() -> None:
    with pytest.raises(LockgenError, match="no --exclude-newer"):
        checkov_lock_date("# header\n#    uv pip compile -\n")


class FakeUv:
    """Stands in for uv pip compile: records the call and writes the lock it was given."""

    def __init__(self, output: bytes, returncode: int = 0) -> None:
        self.output = output
        self.returncode = returncode
        self.calls: list[tuple[list[str], bytes | None]] = []
        self.overrides: list[bytes] = []

    def __call__(self, executable: Path, args: Sequence[str | Path], **kwargs: Any) -> ToolRun:
        argv = [str(a) for a in args]
        self.calls.append((argv, kwargs.get("stdin_data")))
        # The relative --overrides path, resolved from cwd as uv does.
        overrides = Path(kwargs["cwd"]) / argv[argv.index("--overrides") + 1]
        self.overrides.append(overrides.read_bytes())
        Path(argv[argv.index("-o") + 1]).write_bytes(self.output)
        return ToolRun(executable, tuple(argv), self.returncode, b"", b"uv failed", False, None)


# --- the command -------------------------------------------------------------


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository root with the lockfile the fake world produces and a matching Checkov lock."""
    root = tmp_path / "repo"
    (root / "src" / "infra" / "adapters" / "tools").mkdir(parents=True)
    (root / "docker").mkdir()
    (root / "pyproject.toml").write_text('[project]\nname = "berthkit"\n', encoding="utf-8")
    lock, _ = build_lock(VERSIONS, net=World(), verifiers=Verifiers(), work=tmp_path)
    (root / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml").write_bytes(dump_lock(lock))
    wheel = lock.tools["checkov"].wheel
    assert wheel is not None
    (root / "src" / "infra" / "adapters" / "tools" / "checkov.requirements.txt").write_bytes(
        _checkov_lock_text(VERSIONS["checkov"], wheel.sha256).encode()
    )
    (root / "docker" / "Dockerfile").write_bytes(WORLD_DOCKERFILE.encode("utf-8"))
    (root / CHECKOV_OVERRIDES).write_bytes(OVERRIDES)
    monkeypatch.chdir(root)
    return root


OVERRIDES = b"# a test override\nasteval>=1.0.9\n"


WORLD_DOCKERFILE = World().dockerfile()  # every World() publishes the same indexes


def _setup(verifiers: Verifiers, world: World | None = None) -> Any:
    def setup(cache: Path, work: Path) -> tuple[Any, Any, Path]:
        return world or World(), verifiers, work

    return setup


def _uv(monkeypatch: pytest.MonkeyPatch, repo: Path) -> FakeUv:
    fake = FakeUv(
        (repo / "src" / "infra" / "adapters" / "tools" / "checkov.requirements.txt").read_bytes()
    )
    monkeypatch.setattr(generate, "run", fake)
    return fake


def test_check_reports_identical_and_runs_uv_without_config(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    uv = _uv(monkeypatch, repo)
    assert cli.main([], setup=_setup(Verifiers())) == 0
    out = capsys.readouterr().out
    assert out.endswith("identical\n")
    assert "tofu 1.13.8 verified: sha256 x3, gpg, cosign, versioned names" in out
    argv, stdin = uv.calls[0]
    assert argv[:4] == ["--no-config", "pip", "compile", "-"]
    assert stdin == b"checkov==3.4.3\n"
    command = argv[argv.index("--custom-compile-command") + 1]
    header = (repo / "src" / "infra" / "adapters" / "tools" / "checkov.requirements.txt").read_text(
        encoding="utf-8"
    )
    assert "#    " + command == header.split("\n")[1]
    assert argv[argv.index("--exclude-newer") + 1] == checkov_lock_date(header)
    # The overrides reach uv by the repository-relative path (plan Z1.1.9, P3).
    assert argv[argv.index("--overrides") + 1] == CHECKOV_OVERRIDES
    assert f"--overrides {CHECKOV_OVERRIDES} " in command
    assert uv.overrides == [OVERRIDES]


def test_the_overrides_file_is_required(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    (repo / CHECKOV_OVERRIDES).unlink()
    assert cli.main([], setup=_setup(Verifiers())) == 1
    assert "checkov.overrides.txt" in capsys.readouterr().err


def test_a_changed_override_reaches_uv(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    uv = _uv(monkeypatch, repo)
    (repo / CHECKOV_OVERRIDES).write_bytes(b"asteval>=1.0.10\n")
    cli.main([], setup=_setup(Verifiers()))
    assert uv.overrides == [b"asteval>=1.0.10\n"]


HASH_LINE = f"    --hash=sha256:{'1' * 64}"


@pytest.mark.parametrize(
    "pin",
    [
        "asteval==1.0.10 \\",
        "pywin32==312 ; sys_platform == 'win32' \\",
        "pycparser==3.12 ; implementation_name != 'PyPy' \\",
    ],
)
def test_markers_infra_can_evaluate_pass(pin: str) -> None:
    check_checkov_markers("\n".join(["# header", pin, HASH_LINE, "    # via checkov", ""]))


@pytest.mark.parametrize(
    "pin",
    [
        "foo==1 ; python_version < '3.15' \\",
        "foo==1 ; platform_machine == 'x86_64' \\",
        "foo==1 ; sys_platform == 'win32' and implementation_name == 'cpython' \\",
        "foo>=1 \\",
        "-e ./local \\",
    ],
)
def test_other_markers_and_lines_are_rejected(pin: str) -> None:
    # doctor evaluates the markers itself, so an unknown one must stop the generator.
    with pytest.raises(VerificationError):
        check_checkov_markers("\n".join([pin, HASH_LINE, ""]))


def test_the_shipped_checkov_lock_has_only_known_markers() -> None:
    check_checkov_markers(CHECKOV_LOCK.read_text(encoding="utf-8"))


def test_check_reports_a_difference_with_exit_2(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    lock = repo / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml"
    lock.write_bytes(lock.read_bytes().replace(b"# Pinned", b"# Hand-edited, pinned", 1))
    changed = lock.read_bytes()
    assert cli.main([], setup=_setup(Verifiers())) == 2
    captured = capsys.readouterr()
    assert captured.out.endswith("differs\n")
    assert "differs at line" in captured.err
    assert lock.read_bytes() == changed  # --check never writes


def test_write_replaces_nothing_when_a_check_rejects(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    lock = repo / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml"
    lock.write_bytes(lock.read_bytes() + b"# edited\n")
    before = lock.read_bytes()
    assert cli.main(["--write"], setup=_setup(Verifiers(reject="cosign"))) == 2
    assert "rejected: cosign" in capsys.readouterr().err
    assert lock.read_bytes() == before


def test_write_with_set_bumps_a_version(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _uv(monkeypatch, repo)
    world = World(VERSIONS, {**VERSIONS, "tofu": "1.13.9"})
    assert cli.main(["--write", "--set", "tofu=1.13.9"], setup=_setup(Verifiers(), world)) == 0
    text = (repo / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml").read_text(
        encoding="utf-8"
    )
    assert '"tofu_1.13.9_windows_amd64.zip"' in text
    assert "1.13.8" not in text
    assert not list((repo / "src" / "infra" / "adapters" / "tools").glob(".tools.lock.yaml.*"))


@pytest.mark.parametrize(
    ("argv", "match"),
    [
        (["--set", "tofu=1.13.9"], "needs --write"),
        (["--write", "--set", "tofu"], "expected NAME=VERSION"),
        (["--checkov-exclude-newer", "2026-11-09"], "needs --write"),
        (["--write", "--checkov-exclude-newer", "yesterday"], "expected a date"),
        (["--write", "--set", "checkov=3.4.4"], "needs --checkov-exclude-newer"),
        (["--lock", "missing.yaml"], "cannot read missing.yaml"),
    ],
)
def test_bad_arguments_exit_1(
    argv: list[str], match: str, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(argv, setup=_setup(Verifiers())) == 1
    assert match in capsys.readouterr().err


def test_outside_the_repository_root_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main([], setup=_setup(Verifiers())) == 1
    assert "root of the infra-agent repository" in capsys.readouterr().err


def test_a_failing_uv_is_an_error(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeUv(b"", returncode=2)
    monkeypatch.setattr(generate, "run", fake)
    assert cli.main([], setup=_setup(Verifiers())) == 1
    assert "uv pip compile failed" in capsys.readouterr().err


# --- cosign and the network layer --------------------------------------------


class _Checker:
    def __init__(self) -> None:
        self.verified: list[tuple[str, str, str]] = []

    def release_asset(self, artifact: Path, *, repo: str, tag: str) -> None:
        self.verified.append((artifact.name, repo, tag))


class _Bytes:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def release(self, repo: str, tag: str) -> Any:
        raise AssertionError

    def get(self, url: str, *, sha256: str | None = None, accept: str | None = None) -> bytes:
        checked_url(url)
        return self.data


def test_cosign_with_another_sha256_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Any supported host: on macOS (CI) prepare_cosign would stop at "unsupported host".
    monkeypatch.setattr(cli, "current_platform", lambda: "linux_amd64")
    checker = _Checker()
    with pytest.raises(VerificationError, match="differs from the pinned value"):
        cli.prepare_cosign(_Bytes(b"not cosign"), checker, tmp_path)  # type: ignore[arg-type]
    assert not checker.verified


def test_cosign_needs_a_supported_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unsupported() -> str:
        raise Failed(
            Finding(source="tools.doctor", severity="error", code="TOOL-PLATFORM-001", message="x")
        )

    monkeypatch.setattr(cli, "current_platform", unsupported)
    with pytest.raises(LockgenError, match="unsupported host"):
        cli.prepare_cosign(_Bytes(b""), _Checker(), tmp_path)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/opentofu/opentofu/releases/download/v1.13.8/tofu_1.13.8_SHA256SUMS",
        "https://files.pythonhosted.org/packages/66/6f/37/checkov-3.4.3-py3-none-any.whl",
        "https://pypi.org/pypi/checkov/3.4.3/json",
        "https://pypi.org/integrity/checkov/3.4.3/checkov-3.4.3-py3-none-any.whl/provenance",
    ],
)
def test_checked_url_accepts_the_four_shapes(url: str) -> None:
    assert checked_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/o/r/releases/download/v1/a.zip",
        "https://github.com.evil.example/o/r/releases/download/v1/a.zip",
        "https://github.com/o/r/releases/download/v1/../a.zip",
        "https://github.com/o/r/archive/v1.zip",
        "https://objects.githubusercontent.com/o/r/a.zip",
        "https://files.pythonhosted.org/packages/ab/checkov.tar.gz",
        "https://pypi.org/simple/checkov/",
        "https://pypi.org/integrity/checkov/3.4.3/x.whl/provenance?redirect=1",
        "file:///etc/passwd",
    ],
)
def test_checked_url_rejects_everything_else(url: str) -> None:
    with pytest.raises(LockgenError, match="refusing to download"):
        checked_url(url)


def test_online_cache_is_used_only_while_the_sha256_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    downloads: list[str] = []
    payload = {"data": b"archive"}

    def read(url: str, accept: str | None) -> bytes:
        downloads.append(url)
        return payload["data"]

    monkeypatch.setattr(net, "_read", read)
    online = Online(None, tmp_path / "cache")  # type: ignore[arg-type]
    url = "https://github.com/o/r/releases/download/v1/a.zip"
    good = _sha(b"archive")
    assert online.get(url, sha256=good) == b"archive"
    assert online.get(url, sha256=good) == b"archive"
    assert len(downloads) == 1
    cached = tmp_path / "cache" / f"{good}-a.zip"
    cached.write_bytes(b"tampered")
    assert online.get(url, sha256=good) == b"archive"
    assert len(downloads) == 2
    assert cached.read_bytes() == b"archive"
    payload["data"] = b"other"
    other = "1" * 64
    assert online.get(url, sha256=other) == b"other"  # returned for the caller to reject...
    assert not (tmp_path / "cache" / f"{other}-a.zip").exists()  # ...but never cached


# --- untrusted output, imports, writes (impl review, round 1) -----------------

ESCAPE = b"Error: \x1b[31mred\x1b[0m\nsecond line\n"


def test_gh_api_errors_are_sanitized(tmp_path: Path) -> None:
    class Gh:
        def gh(self, args: Sequence[str | Path], **_: Any) -> ToolRun:
            return ToolRun(tmp_path / "gh", tuple(map(str, args)), 1, b"", ESCAPE, False, None)

    online = Online(Gh(), tmp_path)  # type: ignore[arg-type]
    with pytest.raises(LockgenError) as raised:
        online.release("o/r", "v1")
    assert "\x1b" not in str(raised.value)
    assert "second line" not in str(raised.value)


def test_uv_errors_are_sanitized(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def failing_uv(executable: Path, args: Sequence[str | Path], **_: Any) -> ToolRun:
        return ToolRun(executable, (), 2, b"", ESCAPE, False, None)

    monkeypatch.setattr(generate, "run", failing_uv)
    with pytest.raises(LockgenError, match="uv pip compile failed") as raised:
        generate.checkov_lock("3.4.3", "2026-11-08", OVERRIDES, uv=repo / "uv", work=repo)
    assert "\x1b" not in str(raised.value)


def test_the_generator_imports_without_the_lockgen_group() -> None:
    # The image's test stage has neither pypi-attestations nor cryptography.
    code = (
        "import sys\n"
        "sys.modules['pypi_attestations'] = None\n"
        "sys.modules['cryptography'] = None\n"
        "import infra.adapters.tools._lockgen.__main__, infra.adapters.tools._lockgen.generate\n"
        "print('ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert result.stdout == "ok\n", result.stderr


def test_write_leaves_every_file_unchanged_when_one_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "a.yaml", tmp_path / "b.txt"
    first.write_bytes(b"old a")
    second.write_bytes(b"old b")
    real_stage = cli._stage

    def stage(path: Path, data: bytes) -> Path:
        if path == second:
            raise OSError(28, "No space left on device")
        return real_stage(path, data)

    monkeypatch.setattr(cli, "_stage", stage)
    with pytest.raises(OSError, match="No space"):
        cli._write_all([(first, b"new a"), (second, b"new b")])
    assert first.read_bytes() == b"old a"
    assert second.read_bytes() == b"old b"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.yaml", "b.txt"]


# --- image pins in the command (Z1.1.6c) ----------------------------------------


def test_check_reports_current_image_pins_and_tini(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    verifiers = Verifiers()
    assert cli.main([], setup=_setup(verifiers)) == 0
    out = capsys.readouterr().out
    assert "tini 0.19.0 verified: gpg, sha256 x3" in out
    tag = read_pins(SHIPPED_DOCKERFILE).python.tag
    assert f"image python:{tag} current" in out
    assert "image ghcr.io/astral-sh/uv:0.13.7 verified: SLSA attestation" in out
    assert out.endswith("identical\n")
    assert [kind for kind, *_ in verifiers.calls].count("oci_attestation") == 1


def test_a_stale_digest_is_reported_but_never_written_without_refresh(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    world = World()
    rebuilt = world.publish(world.pins.python, "python", "build 2")
    dockerfile = repo / "docker" / "Dockerfile"
    before = dockerfile.read_bytes()
    assert cli.main([], setup=_setup(Verifiers(), world)) == 0
    assert f"stale: registry has sha256:{rebuilt}" in capsys.readouterr().out
    assert cli.main(["--write"], setup=_setup(Verifiers(), world)) == 0
    assert dockerfile.read_bytes() == before
    assert cli.main(["--write", "--refresh-images"], setup=_setup(Verifiers(), world)) == 0
    assert f"@sha256:{rebuilt}" in dockerfile.read_text(encoding="utf-8")


def test_fail_on_stale_fails_the_check_on_a_newer_image(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The weekly run must notice a rebuilt base image (plan Z1.1.9, P11; audit D5).
    _uv(monkeypatch, repo)
    world = World()
    world.publish(world.pins.python, "python", "build 2")
    assert cli.main(["--check", "--fail-on-stale"], setup=_setup(Verifiers(), world)) == 2
    captured = capsys.readouterr()
    assert captured.out.endswith("identical\n")  # the files themselves still match
    assert f"stale: {world.pins.python.name}" in captured.err


def test_fail_on_stale_passes_when_every_image_is_current(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _uv(monkeypatch, repo)
    assert cli.main(["--fail-on-stale"], setup=_setup(Verifiers())) == 0


def test_fail_on_stale_does_not_apply_to_write(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    assert cli.main(["--write", "--fail-on-stale"], setup=_setup(Verifiers())) == 1
    assert "--fail-on-stale only applies to --check" in capsys.readouterr().err


def test_a_rejected_uv_attestation_writes_nothing(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    files = [
        repo / "docker" / "Dockerfile",
        repo / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml",
    ]
    files[1].write_bytes(files[1].read_bytes() + b"# edited\n")
    before = [f.read_bytes() for f in files]
    verifiers = Verifiers(reject="oci_attestation")
    assert cli.main(["--write", "--refresh-images"], setup=_setup(verifiers)) == 2
    assert "rejected: oci_attestation" in capsys.readouterr().err
    assert [f.read_bytes() for f in files] == before


def test_same_tini_version_with_another_checksum_writes_no_file(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _uv(monkeypatch, repo)
    dockerfile = repo / "docker" / "Dockerfile"
    pins = World().pins
    tampered = dataclasses.replace(
        pins, tini={**pins.tini, "arm64": TiniPin(pins.tini["arm64"].url, "f" * 64)}
    )
    dockerfile.write_text(replace_pins(SHIPPED_DOCKERFILE, tampered), encoding="utf-8", newline="")
    lock = repo / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml"
    lock.write_bytes(lock.read_bytes() + b"# edited\n")
    paths = [
        dockerfile,
        lock,
        repo / "src" / "infra" / "adapters" / "tools" / "checkov.requirements.txt",
    ]
    before = [p.read_bytes() for p in paths]
    assert cli.main(["--write"], setup=_setup(Verifiers())) == 2
    assert "docker/Dockerfile pins sha256" in capsys.readouterr().err
    assert [p.read_bytes() for p in paths] == before


def test_a_new_tini_version_differs_in_check_and_is_written_by_write(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from infra.adapters.tools._lockgen import images

    _uv(monkeypatch, repo)
    newer = dataclasses.replace(TINI, version="0.19.1")
    monkeypatch.setattr(images, "TINI", newer)
    world = World()
    for arch, asset in newer.assets.items():
        data = f"tini 0.19.1 {arch}".encode()
        world.files |= {
            newer.url(arch): data,
            newer.url(arch) + ".asc": b"sig",
            newer.url(arch) + ".sha256sum": f"{_sha(data)}  {asset}\n".encode(),
        }
    assert cli.main([], setup=_setup(Verifiers(), world)) == 2
    assert cli.main(["--write"], setup=_setup(Verifiers(), world)) == 0
    text = (repo / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert "/v0.19.1/tini-static-arm64" in text
    assert _sha(b"tini 0.19.1 arm64") in text


@pytest.mark.parametrize(
    ("argv", "match"),
    [
        (["--refresh-images"], "needs --write"),
        (["--write", "--refresh-images", "--set", "tofu=1.13.9"], "separate commits"),
        (["--dockerfile", "missing/Dockerfile"], "cannot read missing"),
    ],
)
def test_image_arguments_exit_1(
    argv: list[str], match: str, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(argv, setup=_setup(Verifiers())) == 1
    assert match in capsys.readouterr().err


# --- reading an existing lockfile (plan Z1.1.10a) --------------------------------


def _without_darwin(text: str) -> str:
    """The lockfile as it was before darwin_arm64: every darwin_arm64 block removed."""
    kept: list[str] = []
    skip_below: int | None = None
    for line in text.split("\n"):
        indent = len(line) - len(line.lstrip())
        if skip_below is not None and line.strip() and indent > skip_below:
            continue
        skip_below = None
        if line.strip() == "darwin_arm64:":
            skip_below = indent
            continue
        kept.append(line)
    return "\n".join(kept)


def test_lock_versions_reads_a_lockfile_in_an_older_shape() -> None:
    # A lockfile without darwin_arm64 no longer validates, but the generator must
    # still read its versions to regenerate it.
    text = (Path(__file__).with_name("fixtures") / "lock-1.13.8.yaml").read_text(encoding="utf-8")
    older = _without_darwin(text)
    with pytest.raises(ValueError, match="platforms must be exactly"):
        parse_lock(older)  # the full model refuses it
    found = lock_versions(older)
    assert found["tofu"] == "1.13.8"
    assert found["tflint"] == "0.65.0"
    assert set(found) == set(FIXTURE_LOCK.tools)


@pytest.mark.parametrize(
    "text",
    ["", "tools: []\n", 'tools:\n  tofu:\n    version: "1.13.8"\n', "tools: {tofu: {}}\n"],
)
def test_lock_versions_rejects_a_lockfile_without_every_version(text: str) -> None:
    with pytest.raises(LockgenError, match="cannot read the tool versions"):
        lock_versions(text)


def test_lock_versions_rejects_a_bad_version() -> None:
    text = (Path(__file__).with_name("fixtures") / "lock-1.13.8.yaml").read_text(encoding="utf-8")
    with pytest.raises(LockgenError, match="tofu has no version"):
        lock_versions(text.replace('version: "1.13.8"', 'version: "latest"'))
