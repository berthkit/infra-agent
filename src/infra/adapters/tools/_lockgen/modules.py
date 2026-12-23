"""python -m infra.adapters.tools._lockgen.modules: check or extend the lock of modules
(plan Z1.5.1a, D2, D6, D7; docs/modules-lock.md).

Every entry of ``src/infra/modules.lock.yaml`` is a release of a module of the public
repository berthkit/infra-modules. Before anything is written, and again on every
``--check``, each entry passes, in this order and fail-closed: (1) its tag has the form of
``TAG``; (2) the commit is the one the tag names in the GitHub API; (3) the digest is the
sha256 of the manifest under the OCI tag, and the registry's header says the same; (4) gh
verifies the build provenance of that digest, from ``SIGNER_WORKFLOW`` for this commit and
this tag on a runner hosted by GitHub; (5) the commit is an ancestor of main.

The constants below are the trust anchors: the generator never takes them from the file.
Only gh is needed, and an empty lock is checked without gh and without the network.

Exit codes: 0 identical or written; 1 the generator could not run; 2 something did not
verify, the lock is broken, --check found a difference, or the tag of an entry names another
commit or digest than the lock. That last refusal helps the maintainer, a hand edit of the file
skips it: the limits are the attestation, the ancestor of main and the review.
"""

import argparse
import hashlib
import json
import re
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Protocol

from infra.adapters import modules_lock
from infra.adapters.modules_lock import parse_modules_lock
from infra.adapters.tools._lockgen.__main__ import _check_root, _first_difference, _write
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.net import Online
from infra.adapters.tools._lockgen.verify import Tools, require
from infra.domain.render import ModulePackage
from infra.domain.results import first_line

REPOSITORY: Final = "ghcr.io/berthkit/infra-modules"
GITHUB: Final = "berthkit/infra-modules"
SIGNER_WORKFLOW: Final = f"{GITHUB}/.github/workflows/release.yml"
MAIN: Final = "refs/heads/main"
TAG: Final = (
    r"(aws|scaleway)/[a-z0-9][a-z0-9-]{1,62}/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
)
COMMIT: Final = r"[0-9a-f]{40}"
OCI_MANIFEST: Final = "application/vnd.oci.image.manifest.v1+json"
LOCK: Final = Path("src", "infra", modules_lock.LOCK_FILE)
HEADER: Final = (
    "# The packages of the modules this release of infra renders. Written only by\n"
    "# python -m infra.adapters.tools._lockgen.modules; the job lockgen checks it in CI.\n"
)

_TAG = re.compile(TAG)
_COMMIT = re.compile(COMMIT)
_API = re.escape(f"repos/{GITHUB}/")
_API_PATHS = (
    re.compile(rf"{_API}git/ref/tags/{TAG}"),
    re.compile(rf"{_API}git/tags/{COMMIT}"),
    re.compile(rf"{_API}compare/{COMMIT}\.\.\.{re.escape(MAIN)}"),
)
_JSON_LIMIT = 16 * 2**20


class ModuleSources(Protocol):
    """Steps (2)-(5) for one tag; each raises VerificationError when it does not verify."""

    def tag_commit(self, tag: str) -> str: ...

    def manifest_digest(self, tag: str) -> str: ...

    def attestation(self, digest: str, *, commit: str, tag: str) -> None: ...

    def ancestor(self, commit: str) -> None: ...


Setup = Callable[[Path], ModuleSources]


def oci_tag(tag: str) -> str:
    """The tag of the package in the registry: the git tag with ``/`` as ``_``."""
    return tag.replace("/", "_")


def _target(body: Any, tag: str) -> tuple[str, str]:
    """The type and sha of the object a ref or an annotated tag points to."""
    target = body.get("object") if isinstance(body, dict) else None
    kind = target.get("type") if isinstance(target, dict) else None
    sha = target.get("sha") if isinstance(target, dict) else None
    if type(kind) is not str or type(sha) is not str or not _COMMIT.fullmatch(sha):
        msg = f"{tag}: the GitHub API names no object with a type and a sha"
        raise VerificationError(msg)
    return kind, sha


class OnlineModules:
    """The real sources: gh api for the tag and main, ghcr.io for the manifest, gh for the
    attestation. The answers are untrusted data: patterns before any use."""

    def __init__(self, tools: Tools, online: Online) -> None:
        self._tools = tools
        self._online = online

    def _api(self, path: str) -> Any:
        if not any(pattern.fullmatch(path) for pattern in _API_PATHS):
            msg = f"refusing to query {path}"
            raise LockgenError(msg)
        result = self._tools.gh(["api", path])
        if result.returncode != 0:
            reason = first_line(result.stderr_text(), "no output")
            # gh prints "gh: <message> (HTTP <code>)" on stderr: cli/cli v2.103.3,
            # pkg/cmd/api/api.go:685 (read 2026-12-22). Any other form is an error, code 1.
            if reason.endswith("(HTTP 404)"):
                msg = f"gh api {path}: not found"
                raise VerificationError(msg)
            msg = f"gh api {path} failed: {reason}"
            raise LockgenError(msg)
        if len(result.stdout) > _JSON_LIMIT:
            msg = f"gh api {path}: response too large"
            raise LockgenError(msg)
        try:
            return json.loads(result.stdout)
        except ValueError:
            msg = f"gh api {path}: not JSON"
            raise VerificationError(msg) from None

    def tag_commit(self, tag: str) -> str:
        body = self._api(f"repos/{GITHUB}/git/ref/tags/{tag}")
        if not isinstance(body, dict) or body.get("ref") != f"refs/tags/{tag}":
            msg = f"{tag}: the GitHub API answered for another ref"
            raise VerificationError(msg)
        kind, sha = _target(body, tag)
        if kind == "tag":  # an annotated tag: followed once, never to another tag
            body = self._api(f"repos/{GITHUB}/git/tags/{sha}")
            if not isinstance(body, dict) or body.get("tag") != tag:
                msg = f"{tag}: the annotated tag has another name"
                raise VerificationError(msg)
            kind, sha = _target(body, tag)
        if kind != "commit":
            msg = f"{tag}: the tag does not name a commit"
            raise VerificationError(msg)
        return sha

    def manifest_digest(self, tag: str) -> str:
        registry, repository = REPOSITORY.split("/", 1)
        manifest = self._online.manifest(registry, repository, oci_tag(tag), accept=OCI_MANIFEST)
        if manifest.content_type.split(";")[0].strip() != OCI_MANIFEST:
            msg = f"{tag}: the package in {REPOSITORY} is not an OCI image manifest"
            raise VerificationError(msg)
        digest = hashlib.sha256(manifest.body).hexdigest()
        if manifest.digest and manifest.digest != digest:
            msg = f"{tag}: the manifest has sha256 {digest}, the registry says another digest"
            raise VerificationError(msg)
        return f"sha256:{digest}"

    def attestation(self, digest: str, *, commit: str, tag: str) -> None:
        self._tools.module_attestation(
            f"{REPOSITORY}@{digest}",
            repo=GITHUB,
            workflow=SIGNER_WORKFLOW,
            commit=commit,
            ref=f"refs/tags/{tag}",
        )

    def ancestor(self, commit: str) -> None:
        # status is main against the commit: ahead or identical when the commit is in main.
        body = self._api(f"repos/{GITHUB}/compare/{commit}...{MAIN}")
        base = body.get("merge_base_commit") if isinstance(body, dict) else None
        if not (
            isinstance(body, dict)
            and body.get("status") in ("ahead", "identical")
            and isinstance(base, dict)
            and base.get("sha") == commit
        ):
            msg = f"{commit}: not an ancestor of {MAIN} of {GITHUB}"
            raise VerificationError(msg)


def _online(work: Path) -> ModuleSources:
    tools = Tools(gh=require("gh"), work=work)
    tools.check_gh()
    return OnlineModules(tools, Online(tools, work))


def verify_entry(tag: str, sources: ModuleSources) -> ModulePackage:
    """The package of ``tag`` after steps (2)-(5), in that order."""
    commit = sources.tag_commit(tag)
    digest = sources.manifest_digest(tag)
    sources.attestation(digest, commit=commit, tag=tag)
    sources.ancestor(commit)
    return ModulePackage(REPOSITORY, digest, tag, commit)


def modules_lock_bytes(packages: Mapping[str, ModulePackage]) -> bytes:
    """The bytes of the lock: sorted, LF, every value quoted; they parse to ``packages``."""
    lines = [f'apiVersion: "infra/v0"\nkind: "ModulesLock"\nrepository: "{REPOSITORY}"\n']
    lines.append("modules:\n" if packages else "modules: {}\n")
    for module, package in sorted(packages.items()):
        if package.repository != REPOSITORY:
            msg = "the lock holds only packages of infra-modules"
            raise ValueError(msg)
        if package.tag.rsplit("/", 1)[0] != module:
            msg = "an entry of the lock is the package of its module"
            raise ValueError(msg)
        lines.append(
            f'  "{module}":\n    tag: "{package.tag}"\n    commit: "{package.commit}"\n'
            f'    digest: "{package.digest}"\n'
        )
    data = (HEADER + "".join(lines)).encode("utf-8")
    if parse_modules_lock(data) != dict(packages):  # pragma: no cover - a bug of the emitter
        msg = "the emitted lock of modules does not read back to the same packages"
        raise AssertionError(msg)
    return data


def _version(tag: str) -> tuple[int, ...]:
    return tuple(int(number) for number in tag.rsplit("/v", 1)[1].split("."))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m infra.adapters.tools._lockgen.modules")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify and compare (default)")
    mode.add_argument("--write", action="store_true", help="write the lock after verifying")
    parser.add_argument("--set", metavar="TAG", help="with --write: add or change to TAG")
    return parser


def run(argv: Sequence[str] | None = None, *, setup: Setup = _online) -> int:
    args = _parser().parse_args(argv)
    _check_root()
    if args.set is not None and not args.write:
        msg = "--set adds an entry and needs --write"
        raise LockgenError(msg)
    if args.set is not None and not _TAG.fullmatch(args.set):
        msg = "--set: expected the tag of a release of a module, <platform>/<module>/vX.Y.Z"
        raise LockgenError(msg)
    try:
        current = LOCK.read_bytes()
    except OSError as exc:
        msg = f"cannot read {LOCK.as_posix()}: {exc.strerror}"
        raise LockgenError(msg) from None
    try:
        entries = parse_modules_lock(current)
    except ValueError as exc:
        raise VerificationError(f"{LOCK.as_posix()}: {exc}") from None
    tags = {module: package.tag for module, package in entries.items()}
    if args.set is not None:
        tags[args.set.rsplit("/", 1)[0]] = args.set
    packages: dict[str, ModulePackage] = {}
    if tags:
        with tempfile.TemporaryDirectory(prefix="infra-lockgen-modules-") as scratch:
            sources = setup(Path(scratch))
            for module, tag in sorted(tags.items()):
                packages[module] = verify_entry(tag, sources)
    for module, package in packages.items():
        old = entries.get(module)
        if old is not None and old.tag == package.tag and old != package:
            msg = (
                f"{module}: {package.tag} now names commit {package.commit} and digest "
                f"{package.digest}; the lock has {old.commit} and {old.digest}"
            )
            raise VerificationError(msg)
        print(f"{module} {package.tag} verified: commit, digest, attestation, ancestor")
        if old is not None and old.tag != package.tag:
            lower = " (downgrade)" if _version(package.tag) < _version(old.tag) else ""
            print(f"{module}: {old.tag} -> {package.tag}{lower}")
    new = modules_lock_bytes(packages)
    if args.write:
        if new != current:
            _write(LOCK, new)
        print("written")
        return 0
    if new != current:
        print(f"{LOCK.as_posix()}: differs at {_first_difference(current, new)}", file=sys.stderr)
        print("differs")
        return 2
    print("identical")
    return 0


def main(argv: Sequence[str] | None = None, *, setup: Setup = _online) -> int:
    try:
        return run(argv, setup=setup)
    except VerificationError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 2
    except LockgenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # a bug: fail closed, the type alone and never a text of a file
        print(f"error: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
