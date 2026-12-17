"""Build tools.lock.yaml and the Checkov lock from verified releases (plan Z1.1.6b, P4, P10).

Nothing is trusted before it verifies: a release asset must be announced by the
API with a sha256, have that sha256 when downloaded and appear with it in the
publisher's checksum file; on top come the signatures and attestations listed
in sources.py. Any failure raises VerificationError and nothing is written.
"""

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from infra.adapters.tools._fetch import FetchError, member
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.keys import load_key
from infra.adapters.tools._lockgen.net import Net, checked_url
from infra.adapters.tools._lockgen.sources import (
    CHECKOV,
    SOURCES,
    CosignCheck,
    GpgCheck,
    ReleaseAttestationCheck,
    SlsaCheck,
    ToolSource,
    VersionedNamesCheck,
)
from infra.adapters.tools._lockgen.sums import agree, check_versioned_names, parse_sums
from infra.adapters.tools._lockgen.verify import Verifiers, run
from infra.adapters.tools.checkov_env import LOCK_NAME
from infra.adapters.tools.lock import (
    PLATFORMS,
    TOOL_NAMES,
    Archive,
    Binary,
    PlatformEntry,
    ToolEntry,
    ToolName,
    ToolsLock,
    Wheel,
)
from infra.domain.results import first_line

_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
_VERSION = re.compile(r"\d+\.\d+\.\d+")
_INTEGRITY = "application/vnd.pypi.integrity.v1+json"
CHECKOV_OVERRIDES = "src/infra/adapters/tools/checkov.overrides.txt"
CHECKOV_COMMAND = (
    "uv pip compile - --universal --generate-hashes --only-binary :all: "
    f"--python-version 3.14 --overrides {CHECKOV_OVERRIDES} "
    f"--exclude-newer {{date}} -o src/infra/adapters/tools/{LOCK_NAME}"
)
# The only environment markers infra evaluates in the Checkov lock (plan Z1.1.9, P13).
_MARKER = re.compile(r"(sys_platform|implementation_name) (==|!=) '[A-Za-z0-9_.-]+'")
_REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+?)(?: ; (.+?))? \\")
_CHECKOV_DATE = re.compile(r"--exclude-newer (\d{4}-\d{2}-\d{2})(?:\s|$)")
_UV_TIMEOUT = 600.0


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class _Release:
    """One GitHub release: its assets as announced by the API, downloaded on demand."""

    repo: str
    tag: str
    assets: Mapping[str, str]  # name -> sha256 from the API digest
    net: Net
    work: Path

    @classmethod
    def load(cls, net: Net, repo: str, tag: str, work: Path) -> _Release:
        data: Any = net.release(repo, tag)
        assets: dict[str, str] = {}
        try:
            for asset in data["assets"]:
                name, digest, url = asset["name"], asset["digest"], asset["browser_download_url"]
                if not isinstance(name, str) or not isinstance(digest, str | None):
                    raise TypeError
                expected = f"https://github.com/{repo}/releases/download/{tag}/{name}"
                if url != expected:
                    msg = f"{repo} {tag}: {name} is served from {url!r}, expected {expected}"
                    raise VerificationError(msg)
                match = _DIGEST.fullmatch(digest or "")
                if match:
                    assets[name] = match[1]
        except KeyError, TypeError:
            msg = f"{repo} {tag}: unexpected release data from the GitHub API"
            raise LockgenError(msg) from None
        return cls(repo, tag, assets, net, work)

    def fetch(self, name: str) -> tuple[bytes, str]:
        """The asset bytes and the API sha256; the caller compares the two."""
        api = self.assets.get(name)
        if api is None:
            msg = f"{self.repo} {self.tag}: no asset {name} with a sha256 digest"
            raise VerificationError(msg)
        url = f"https://github.com/{self.repo}/releases/download/{self.tag}/{name}"
        return self.net.get(checked_url(url), sha256=api), api

    def save(self, name: str) -> Path:
        """A small asset (checksum file, signature) saved for a verifier, its sha256 checked."""
        data, api = self.fetch(name)
        if _sha256(data) != api:
            msg = f"{name}: sha256 differs from the GitHub API digest"
            raise VerificationError(msg)
        path = self.work / name
        path.write_bytes(data)
        return path


def build_tool(
    name: ToolName, source: ToolSource, version: str, *, net: Net, verifiers: Verifiers, work: Path
) -> tuple[ToolEntry, list[str]]:
    """The lockfile entry of one GitHub release tool and the checks it passed."""
    tag = source.tag.format(version=version)
    major_minor = ".".join(version.split(".")[:2])
    release = _Release.load(net, source.repo, tag, work)
    archives = {p: source.archives[p].format(version=version) for p in PLATFORMS}
    passed: list[str] = ["sha256 x3"]

    sums: dict[str, str] = {}
    if "{archive}" in source.sums:
        if any(isinstance(c, GpgCheck | CosignCheck | VersionedNamesCheck) for c in source.checks):
            msg = f"{name}: checks of the checksum file need one checksum file per release"
            raise LockgenError(msg)
        for archive in archives.values():
            sums_name = source.sums.format(archive=archive)
            text = release.save(sums_name).read_text(encoding="utf-8")
            sums.update(parse_sums(text, sums_name))
    else:
        sums_name = source.sums.format(version=version)
        sums_path = release.save(sums_name)
        sums = parse_sums(sums_path.read_text(encoding="utf-8"), sums_name)
        for check in source.checks:
            match check:
                case GpgCheck(key=key, signature=signature):
                    sig = release.save(signature.format(sums=sums_name))
                    verifiers.gpgv(load_key(key.file), sig, sums_path, pin=key.pin)
                    passed.append("gpg")
                case CosignCheck(signature=signature, certificate=certificate, identity=identity):
                    verifiers.cosign(
                        sums_path,
                        release.save(signature.format(sums=sums_name)),
                        release.save(certificate.format(sums=sums_name)),
                        identity=identity.format(version=version, major_minor=major_minor),
                    )
                    passed.append("cosign")
                case VersionedNamesCheck():
                    check_versioned_names(sums, version, set(archives.values()), sums_name)
                    passed.append("versioned names")
                case _:
                    pass

    platforms: dict[str, PlatformEntry] = {}
    for platform in PLATFORMS:
        archive = archives[platform]
        data, api = release.fetch(archive)
        if archive not in sums:
            msg = f"{archive} is not in the publisher's checksum file"
            raise VerificationError(msg)
        sha = agree(archive, downloaded=_sha256(data), api=api, publisher=sums[archive])
        path = work / archive
        path.write_bytes(data)
        for check in source.checks:
            match check:
                case SlsaCheck(workflow=workflow, ref=ref):
                    verifiers.slsa(
                        path, repo=source.repo, workflow=workflow, ref=ref.format(version=version)
                    )
                case ReleaseAttestationCheck():
                    verifiers.release_asset(path, repo=source.repo, tag=tag)
                case _:
                    pass
        path.unlink()
        name_in_archive = source.members[platform].format(version=version)
        try:
            binary = member(data, archive, name_in_archive)
        except FetchError as exc:
            raise VerificationError(str(exc)) from None
        platforms[platform] = PlatformEntry(
            archive=Archive(name=archive, sha256=sha),
            binary=Binary(member=name_in_archive, sha256=_sha256(binary)),
        )
    for check in source.checks:
        if isinstance(check, SlsaCheck):
            passed.append("SLSA attestation")
        elif isinstance(check, ReleaseAttestationCheck):
            passed.append("release attestation")
    entry = ToolEntry.model_validate(
        {
            "install": source.install,
            "version": version,
            "release": f"https://github.com/{source.repo}/releases/tag/{tag}",
            "platforms": platforms,
        }
    )
    return entry, passed


def build_checkov(
    version: str, *, net: Net, verifiers: Verifiers, work: Path
) -> tuple[ToolEntry, list[str]]:
    """The Checkov wheel: PyPI's sha256, the download, and PEP 740 provenance."""
    project = CHECKOV.project
    wheel = CHECKOV.wheel.format(version=version)
    meta: Any = _json(net.get(f"https://pypi.org/pypi/{project}/{version}/json"), project)
    try:
        files = [u for u in meta["urls"] if u["filename"] == wheel]
        if len(files) != 1:
            msg = f"PyPI lists {len(files)} files named {wheel}"
            raise VerificationError(msg)
        api, url = files[0]["digests"]["sha256"], files[0]["url"]
    except KeyError, TypeError:
        msg = f"{project} {version}: unexpected data from the PyPI JSON API"
        raise LockgenError(msg) from None
    if not isinstance(api, str) or not isinstance(url, str) or not url.endswith("/" + wheel):
        msg = f"{project} {version}: unexpected wheel entry from the PyPI JSON API"
        raise LockgenError(msg)
    data = net.get(checked_url(url), sha256=api)
    if _sha256(data) != api:
        msg = f"{wheel}: sha256 differs from PyPI's digest"
        raise VerificationError(msg)
    path = work / wheel
    path.write_bytes(data)
    provenance = net.get(
        f"https://pypi.org/integrity/{project}/{version}/{wheel}/provenance", accept=_INTEGRITY
    )
    verifiers.pep740(
        path,
        provenance,
        repository=CHECKOV.repository,
        workflow=CHECKOV.workflow,
        environment=CHECKOV.environment,
    )
    path.unlink()
    entry = ToolEntry(
        install="pypi",
        version=version,
        release=f"https://pypi.org/project/{project}/{version}/",
        wheel=Wheel(name=wheel, sha256=api),
    )
    return entry, ["sha256 x2", "PEP 740"]


def _json(data: bytes, label: str) -> Any:
    try:
        return json.loads(data)
    except ValueError:
        msg = f"{label}: not JSON"
        raise LockgenError(msg) from None


def lock_versions(text: str) -> dict[ToolName, str]:
    """The tool versions of an existing lockfile, without validating the rest.

    The generator builds the lock from scratch, so it needs only the versions; a
    lockfile in an older shape (e.g. before a new platform, plan Z1.1.10a) must
    still be readable to be regenerated.
    """
    try:
        data = YAML(typ="safe", pure=True).load(text)
        tools = data["tools"]
        found = {name: str(tools[name]["version"]) for name in TOOL_NAMES}
    except (YAMLError, KeyError, TypeError) as exc:
        msg = f"tools.lock.yaml: cannot read the tool versions ({type(exc).__name__})"
        raise LockgenError(msg) from None
    for name, version in found.items():
        if not _VERSION.fullmatch(version):
            msg = f"tools.lock.yaml: {name} has no version like 1.2.3"
            raise LockgenError(msg)
    return found


def versions(current: Mapping[ToolName, str], sets: Mapping[str, str]) -> dict[ToolName, str]:
    """The lockfile's versions with ``--set NAME=VERSION`` applied."""
    result: dict[ToolName, str] = dict(current)
    for name, version in sets.items():
        if name not in TOOL_NAMES:
            msg = f"--set: unknown tool {name!r}; expected one of {', '.join(TOOL_NAMES)}"
            raise LockgenError(msg)
        if not _VERSION.fullmatch(version):
            msg = f"--set {name}: {version!r} is not a version like 1.2.3"
            raise LockgenError(msg)
        result[name] = version
    return result


def build_lock(
    wanted: Mapping[ToolName, str], *, net: Net, verifiers: Verifiers, work: Path
) -> tuple[ToolsLock, dict[ToolName, list[str]]]:
    """Every tool, verified; the checks each passed, for the report."""
    tools: dict[ToolName, ToolEntry] = {}
    report: dict[ToolName, list[str]] = {}
    for name in TOOL_NAMES:
        if name == "checkov":
            entry, passed = build_checkov(wanted[name], net=net, verifiers=verifiers, work=work)
        else:
            entry, passed = build_tool(
                name, SOURCES[name], wanted[name], net=net, verifiers=verifiers, work=work
            )
        tools[name] = entry
        report[name] = passed
    lock = ToolsLock.model_validate({"apiVersion": "infra/v0", "kind": "ToolsLock", "tools": tools})
    return lock, report


# --- the Checkov lock (P10) --------------------------------------------------


def checkov_lock_date(text: str) -> str:
    """The --exclude-newer date in the header of the Checkov lock.

    The lock is src/infra/adapters/tools/checkov.requirements.txt.
    """
    lines = text.split("\n")
    match = _CHECKOV_DATE.search(lines[1]) if len(lines) > 1 else None
    if match is None:
        msg = (
            "src/infra/adapters/tools/checkov.requirements.txt: "
            "no --exclude-newer date in its header"
        )
        raise LockgenError(msg)
    return match[1]


def checkov_lock(version: str, date: str, overrides: bytes, *, uv: Path, work: Path) -> bytes:
    """src/infra/adapters/tools/checkov.requirements.txt as uv compiles it, header included.

    The overrides go to the same relative path as in the repository, with uv running in
    ``work``: the lock's ``# via --override`` lines then match a run from the repository
    root, and the header command reproduces the lock (plan Z1.1.9, P3).
    """
    copy = work / CHECKOV_OVERRIDES
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_bytes(overrides)
    output = work / "checkov.requirements.txt"
    result = run(
        uv,
        [
            "--no-config",  # a developer's uv.toml must not change the index or the date
            "pip",
            "compile",
            "-",
            "--universal",
            "--generate-hashes",
            "--only-binary",
            ":all:",
            "--python-version",
            "3.14",
            "--overrides",
            CHECKOV_OVERRIDES,
            "--exclude-newer",
            date,
            "-o",
            output,
            "--custom-compile-command",
            CHECKOV_COMMAND.format(date=date),
        ],
        cwd=work,
        timeout=_UV_TIMEOUT,
        stdin_data=f"checkov=={version}\n".encode(),
    )
    if result.returncode != 0:
        msg = f"uv pip compile failed: {first_line(result.stderr_text(), 'no output')}"
        raise LockgenError(msg)
    return output.read_bytes()


def check_checkov_lock(text: str, version: str, wheel_sha256: str) -> None:
    """The lock pins ``checkov==version`` with the wheel's sha256 among its hashes."""
    lines = text.split("\n")
    start = next(
        (i for i, line in enumerate(lines) if line.startswith(f"checkov=={version} ")), None
    )
    if start is None:
        msg = f"the Checkov lock does not pin checkov=={version}"
        raise VerificationError(msg)
    hashes = []
    for line in lines[start + 1 :]:
        if not line.startswith("    --hash="):
            break
        hashes.append(line.split("sha256:", 1)[-1].rstrip(" \\"))
    if wheel_sha256 not in hashes:
        msg = f"the Checkov lock does not list the wheel sha256 {wheel_sha256}"
        raise VerificationError(msg)


def check_checkov_markers(text: str) -> None:
    """Every pin is plain or has one marker infra can evaluate (plan Z1.1.9, P13)."""
    for line in text.split("\n"):
        if not line or line.startswith(("#", " ")):
            continue
        match = _REQUIREMENT.fullmatch(line)
        if match is None:
            msg = f"the Checkov lock has a line infra cannot read: {first_line(line, '')}"
            raise VerificationError(msg)
        marker = match[3]
        if marker is not None and _MARKER.fullmatch(marker) is None:
            msg = f"the Checkov lock pins {match[1]} with a marker infra cannot evaluate: {marker}"
            raise VerificationError(msg)
