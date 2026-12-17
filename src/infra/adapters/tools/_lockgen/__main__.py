"""python -m infra.adapters.tools._lockgen: check or rewrite tools.lock.yaml (plan Z1.1.6b, P9).

Also the pins of docker/Dockerfile (plan Z1.1.6c): tini and the image digests.

Exit codes: 0 identical or written; 1 the generator could not run; 2 something
did not verify, or --check found a difference.
"""

import argparse
import hashlib
import os
import re
import sys
import tempfile
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from infra.adapters.tools import checkov_env, lock
from infra.adapters.tools._lockgen.dockerfile import read_pins, replace_pins
from infra.adapters.tools._lockgen.emit import dump_lock
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.generate import (
    build_lock,
    check_checkov_lock,
    check_checkov_markers,
    checkov_lock,
    checkov_lock_date,
    lock_versions,
    versions,
)
from infra.adapters.tools._lockgen.images import check_images, verify_tini
from infra.adapters.tools._lockgen.net import Net, Online
from infra.adapters.tools._lockgen.sources import COSIGN, COSIGN_REPO, COSIGN_VERSION
from infra.adapters.tools._lockgen.verify import Tools, Verifiers, require
from infra.adapters.tools.lock import PLATFORMS, current_platform
from infra.domain.results import Failed

_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")

Setup = Callable[[Path, Path], tuple[Net, Verifiers, Path]]
_PACKAGE = Path("src", "infra", "adapters", "tools")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m infra.adapters.tools._lockgen", description=__doc__
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare only (default)")
    mode.add_argument("--write", action="store_true", help="replace the files after verifying")
    parser.add_argument("--set", action="append", default=[], metavar="NAME=VERSION")
    parser.add_argument("--checkov-exclude-newer", metavar="YYYY-MM-DD")
    # The files the loaders read, by the loaders' own names: a pull request that points
    # load_lock at another file moves this check with it (plan Z1.1.11, review r2, W1).
    parser.add_argument("--lock", type=Path, default=_PACKAGE / lock.LOCK_FILE)
    parser.add_argument("--checkov-lock", type=Path, default=_PACKAGE / checkov_env.LOCK_NAME)
    parser.add_argument(
        "--checkov-overrides",
        type=Path,
        default=Path("src/infra/adapters/tools/checkov.overrides.txt"),
    )
    parser.add_argument("--dockerfile", type=Path, default=Path("docker/Dockerfile"))
    parser.add_argument(
        "--refresh-images",
        action="store_true",
        help="with --write: take the current digests of the image tags",
    )
    parser.add_argument(
        "--fail-on-stale",
        action="store_true",
        help="with --check: exit 2 when an image tag points to a newer digest",
    )
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "infra-lockgen")
    return parser


def _check_root() -> None:
    try:
        name = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]["name"]
    except OSError, KeyError, tomllib.TOMLDecodeError:
        name = None
    if name != "berthkit":
        msg = "run the generator from the root of the infra-agent repository"
        raise LockgenError(msg)


def _sets(values: Sequence[str]) -> dict[str, str]:
    sets: dict[str, str] = {}
    for value in values:
        name, sep, version = value.partition("=")
        if not sep:
            msg = f"--set {value!r}: expected NAME=VERSION"
            raise LockgenError(msg)
        sets[name] = version
    return sets


def prepare_cosign(net: Net, checker: Tools, cache: Path) -> Path:
    """cosign for this host: pinned sha256, then its release attestation (P6)."""
    try:
        platform = current_platform()
    except Failed:
        msg = f"unsupported host: the generator runs on {', '.join(PLATFORMS)}"
        raise LockgenError(msg) from None
    asset, pinned = COSIGN[platform]
    tag = f"v{COSIGN_VERSION}"
    url = f"https://github.com/{COSIGN_REPO}/releases/download/{tag}/{asset}"
    path = cache / f"cosign-{COSIGN_VERSION}" / asset
    # The installed binary is the cache: kept only while it has the pinned sha256.
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != pinned:
        data = net.get(url)
        if hashlib.sha256(data).hexdigest() != pinned:
            msg = f"{asset}: sha256 differs from the pinned value"
            raise VerificationError(msg)
        path.parent.mkdir(parents=True, exist_ok=True)
        _write(path, data)
        path.chmod(0o755)
    checker.release_asset(path, repo=COSIGN_REPO, tag=tag)
    return path


def _online(cache: Path, work: Path) -> tuple[Net, Verifiers, Path]:
    gh, gpgv, uv = require("gh"), require("gpgv"), require("uv")
    checker = Tools(gh=gh, gpgv=gpgv, work=work)
    checker.check_gh()
    net = Online(checker, cache)
    cosign = prepare_cosign(net, checker, cache)
    return net, Tools(gh=gh, gpgv=gpgv, cosign=cosign, work=work), uv


def _stage(path: Path, data: bytes) -> Path:
    """``data`` in a temporary file next to ``path``, ready for os.replace."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return Path(temporary)


def _write(path: Path, data: bytes) -> None:
    """Replace ``path`` atomically: a temporary file in the same directory, then os.replace."""
    _write_all([(path, data)])


def _write_all(files: Sequence[tuple[Path, bytes]]) -> None:
    """Write every file before replacing any: a failed write leaves all of them unchanged.

    Only the renames remain, one per file; os.replace in one directory rarely fails.
    """
    staged: list[tuple[Path, Path]] = []
    try:
        for path, data in files:
            staged.append((_stage(path, data), path))
        for temporary, path in staged:
            temporary.replace(path)
    finally:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)


def _first_difference(old: bytes, new: bytes) -> str:
    old_lines, new_lines = old.decode("utf-8").split("\n"), new.decode("utf-8").split("\n")
    for number, (a, b) in enumerate(zip(old_lines, new_lines, strict=False), start=1):
        if a != b:
            return f"line {number}: {a!r} -> {b!r}"
    return f"length: {len(old_lines)} -> {len(new_lines)} lines"


def run(argv: Sequence[str] | None = None, *, setup: Setup = _online) -> int:
    args = _parser().parse_args(argv)
    _check_root()
    sets = _sets(args.set)
    if sets and not args.write:
        msg = "--set changes the lockfile and needs --write"
        raise LockgenError(msg)
    if args.refresh_images and not args.write:
        msg = "--refresh-images rewrites docker/Dockerfile and needs --write"
        raise LockgenError(msg)
    if args.fail_on_stale and args.write:
        msg = "--fail-on-stale only applies to --check"
        raise LockgenError(msg)
    if args.refresh_images and sets:
        msg = "--refresh-images and --set go in separate commits (ADR-019); run them apart"
        raise LockgenError(msg)
    if args.checkov_exclude_newer is not None:
        if not args.write:
            msg = "--checkov-exclude-newer needs --write"
            raise LockgenError(msg)
        if not _DATE.fullmatch(args.checkov_exclude_newer):
            msg = "--checkov-exclude-newer: expected a date like 2026-11-08"
            raise LockgenError(msg)
    try:
        current_text = args.lock.read_bytes()
        checkov_text = args.checkov_lock.read_bytes()
        overrides = args.checkov_overrides.read_bytes()
        docker_text = args.dockerfile.read_bytes()
    except OSError as exc:
        msg = f"cannot read {exc.filename}: {exc.strerror}"
        raise LockgenError(msg) from None
    current = lock_versions(current_text.decode("utf-8"))
    wanted = versions(current, sets)
    if wanted["checkov"] != current["checkov"] and not args.checkov_exclude_newer:
        msg = "a new Checkov version needs --checkov-exclude-newer YYYY-MM-DD"
        raise LockgenError(msg)
    date = args.checkov_exclude_newer or checkov_lock_date(checkov_text.decode("utf-8"))

    with tempfile.TemporaryDirectory(prefix="infra-lockgen-") as scratch:
        work = Path(scratch)
        net, verifiers, uv = setup(args.cache, work)
        lock, report = build_lock(wanted, net=net, verifiers=verifiers, work=work)
        wheel = lock.tools["checkov"].wheel
        assert wheel is not None  # noqa: S101 - build_checkov always sets it
        new_checkov = checkov_lock(wanted["checkov"], date, overrides, uv=uv, work=work)
        # Bytes decoded as is: line endings and every unmatched byte stay (plan P5).
        docker = docker_text.decode("utf-8")
        pins = read_pins(docker)
        tini, tini_report = verify_tini(pins, net=net, verifiers=verifiers, work=work)
        image_pins, image_report, stale = check_images(
            pins, net=net, verifiers=verifiers, refresh=args.refresh_images
        )
        new_docker = replace_pins(docker, replace(image_pins, tini=tini)).encode("utf-8")
    check_checkov_lock(new_checkov.decode("utf-8"), wanted["checkov"], wheel.sha256)
    check_checkov_markers(new_checkov.decode("utf-8"))
    new_lock = dump_lock(lock)
    for name, passed in sorted(report.items()):
        print(f"{name} {wanted[name]} verified: {', '.join(passed)}")
    for line in [*tini_report, *image_report]:
        print(line)

    files = [
        (args.lock, current_text, new_lock),
        (args.checkov_lock, checkov_text, new_checkov),
        (args.dockerfile, docker_text, new_docker),
    ]
    if args.write:
        _write_all([(path, new) for path, old, new in files if new != old])
        print("written")
        return 0
    differences = [(path, old, new) for path, old, new in files if new != old]
    for path, old, new in differences:
        print(f"{path}: differs at {_first_difference(old, new)}", file=sys.stderr)
    print("differs" if differences else "identical")
    if args.fail_on_stale:
        # The weekly run: a newer base, uv or frontend image needs --refresh-images (P11).
        for image in stale:
            print(f"stale: {image}", file=sys.stderr)
        if stale:
            return 2
    return 2 if differences else 0


def main(argv: Sequence[str] | None = None, *, setup: Setup = _online) -> int:
    try:
        return run(argv, setup=setup)
    except VerificationError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 2
    except LockgenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
