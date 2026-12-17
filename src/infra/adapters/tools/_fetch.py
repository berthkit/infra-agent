"""Fetch and check the archive tools of tools.lock.yaml (plans Z1.1.6a, Z1.1.10b).

Every archive is checked twice: its sha256 against ``archive.sha256``, then the member
taken out of it in memory against ``binary.sha256``. Nothing downloaded is executed,
archive members are never extracted by their own path, and a checked binary reaches its
place only through a temporary file next to it and ``os.replace``: a new inode, so
macOS never runs a binary whose cached code signature belongs to older bytes.

``python -m infra.adapters.tools._fetch`` installs the tools into the container image (Linux);
``infra tools install`` (infra.adapters.tools.install) installs them on a host.
"""

import argparse
import contextlib
import hashlib
import io
import os
import re
import secrets
import ssl
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, Literal
from urllib.parse import urlsplit

from infra.adapters.tools.lock import Platform, ToolEntry, ToolName, ToolsLock, load_lock

RULESET_DIR = Path("github.com", "terraform-linters", "tflint-ruleset-aws")
_ARCHES: dict[str, Platform] = {"amd64": "linux_amd64", "arm64": "linux_arm64"}
_DOWNLOAD_URL = re.compile(
    r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/releases/download/"
    r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+"
)
# GitHub serves release assets through a redirect to its asset hosts (research Z1.1.10, F26).
REDIRECT_HOSTS = frozenset(
    {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)
DOWNLOAD_LIMIT = 512 * 2**20
_TIMEOUT = 300.0
TEMP_MARK = ".infra-tmp-"

Download = Callable[[str], bytes]
FetchKind = Literal["checksum", "download", "error"]


class FetchError(Exception):
    """A tool could not be fetched exactly as tools.lock.yaml pins it.

    ``kind`` says why: ``checksum`` (the bytes differ from the lock: a possible
    substitution), ``download`` (network, HTTP, size, TLS) or ``error``.
    """

    def __init__(self, message: str, kind: FetchKind = "error") -> None:
        super().__init__(message)
        self.kind: FetchKind = kind


def platform_for(arch: str) -> Platform:
    """The lockfile platform for a Docker TARGETARCH (amd64 or arm64)."""
    try:
        return _ARCHES[arch]
    except KeyError:
        msg = f"unsupported architecture {arch!r}; expected one of {', '.join(_ARCHES)}"
        raise FetchError(msg) from None


def archive_url(entry: ToolEntry, platform: Platform) -> str:
    """The release asset URL: the release page with /tag/ replaced by /download/."""
    if entry.platforms is None:
        msg = f"{entry.release}: no platform archives (install: {entry.install})"
        raise FetchError(msg)
    name = entry.platforms[platform].archive.name
    url = entry.release.replace("/releases/tag/", "/releases/download/", 1) + "/" + name
    if not _DOWNLOAD_URL.fullmatch(url):
        msg = f"{url}: not a GitHub release download URL"
        raise FetchError(msg)
    return url


def check_redirect(url: str) -> None:
    """FetchError (download) unless ``url`` is https on a GitHub asset host."""
    target = urlsplit(url)
    if target.scheme != "https" or target.hostname not in REDIRECT_HOSTS:
        msg = f"refused a redirect to {target.scheme}://{target.hostname}"
        raise FetchError(msg, "download")


class _GitHubRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to an https GitHub asset host."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        check_redirect(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_GitHubRedirects)


def _failure(exc: OSError) -> str:
    """What went wrong, for the user: urllib wraps the real cause in URLError.reason.

    A certificate that cannot be verified arrives as URLError(SSLCertVerificationError)
    (implementation review r1, U1), so the hint about SSL_CERT_FILE looks inside it.
    """
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        return f"download failed (HTTP {code})"
    cause: object = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(cause, ssl.SSLCertVerificationError):
        return "the TLS certificate could not be verified; set SSL_CERT_FILE to a CA bundle"
    if isinstance(cause, BaseException):
        detail = str(cause).strip().splitlines()[0][:120] if str(cause).strip() else ""
        name = type(cause).__name__
        return f"download failed ({name}: {detail})" if detail else f"download failed ({name})"
    return f"download failed ({str(cause)[:120]})"


def _download(url: str) -> bytes:
    """The asset at ``url`` (a github.com release download, see archive_url)."""
    try:
        with _opener().open(url, timeout=_TIMEOUT) as response:
            data: bytes = response.read(DOWNLOAD_LIMIT + 1)
    except FetchError:
        raise
    except OSError as exc:  # URLError, HTTPError, timeouts, connection errors
        raise FetchError(f"{url}: {_failure(exc)}", "download") from None
    if len(data) > DOWNLOAD_LIMIT:
        msg = f"{url}: larger than {DOWNLOAD_LIMIT} bytes"
        raise FetchError(msg, "download")
    return data


def member(data: bytes, archive: str, name: str) -> bytes:
    """One member of a .zip or .tar.gz archive, read in memory."""
    try:
        if archive.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                return zf.read(name)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            handle = tf.extractfile(name)
            if handle is None:
                msg = f"{archive}: {name} is not a regular file"
                raise FetchError(msg)
            return handle.read()
    except (KeyError, zipfile.BadZipFile, tarfile.TarError) as exc:
        msg = f"{archive}: cannot read {name} ({type(exc).__name__})"
        raise FetchError(msg) from exc


def fetch(
    name: ToolName, entry: ToolEntry, platform: Platform, *, download: Download | None = None
) -> bytes:
    """The tool binary for ``platform``, with both checksums verified."""
    url = archive_url(entry, platform)
    assert entry.platforms is not None  # noqa: S101 - checked by archive_url
    pinned = entry.platforms[platform]
    data = (download or _download)(url)
    check_sha256(name, pinned.archive.name, data, pinned.archive.sha256)
    binary = member(data, pinned.archive.name, pinned.binary.member)
    check_sha256(name, pinned.binary.member, binary, pinned.binary.sha256)
    return binary


def check_sha256(name: str, label: str, data: bytes, pinned: str) -> None:
    """FetchError (kind checksum) unless ``data`` has the sha256 ``pinned``."""
    got = hashlib.sha256(data).hexdigest()
    if got != pinned:
        msg = f"{name}: {label} has sha256 {got}, tools.lock.yaml pins {pinned}"
        raise FetchError(msg, "checksum")


def target_path(
    name: ToolName, entry: ToolEntry, platform: Platform, bin_dir: Path, plugin_dir: Path
) -> Path:
    """Where a tool goes: the ruleset into tflint's plugin tree, the rest into bin_dir.

    The file is named after the tool, with ``.exe`` where the archive member has it
    (e.g. infracost-linux-amd64 is installed as infracost, infracost.exe as infracost.exe).
    """
    assert entry.platforms is not None  # noqa: S101 - archive tools have platforms
    binary = entry.platforms[platform].binary.member
    if entry.install == "tflint-plugin":
        return plugin_dir / RULESET_DIR / entry.version / binary
    return bin_dir / (f"{name}.exe" if binary.endswith(".exe") else name)


def write_temp(target: Path, data: bytes) -> Path:
    """``data`` in a new file next to ``target`` (``.<name>.infra-tmp-<random>``), mode 0o755."""
    temp = target.with_name(f".{target.name}{TEMP_MARK}{secrets.token_hex(8)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(temp, flags, 0o700)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        temp.chmod(0o755)
    except BaseException:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise
    return temp


def install(
    lock: ToolsLock,
    platform: Platform,
    bin_dir: Path,
    plugin_dir: Path,
    *,
    download: Download | None = None,
) -> list[Path]:
    """Install every archive tool, all or nothing; PyPI tools (Checkov) have their own lock."""
    staged: list[tuple[Path, Path]] = []
    try:
        for name, entry in sorted(lock.tools.items()):
            if entry.install == "pypi":
                continue
            binary = fetch(name, entry, platform, download=download)
            target = target_path(name, entry, platform, bin_dir, plugin_dir)
            target.parent.mkdir(parents=True, exist_ok=True)
            staged.append((write_temp(target, binary), target))
        for temp, target in staged:
            temp.replace(target)
    finally:
        for temp, _target in staged:
            with contextlib.suppress(OSError):
                temp.unlink(missing_ok=True)
    return [target for _temp, target in staged]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m infra.adapters.tools._fetch", description=__doc__
    )
    parser.add_argument("--arch", required=True, help="Docker TARGETARCH: amd64 or arm64")
    parser.add_argument("--bin", required=True, type=Path, help="directory for the tools")
    parser.add_argument("--plugins", required=True, type=Path, help="tflint plugin directory")
    args = parser.parse_args(argv)
    try:
        for path in install(load_lock(), platform_for(args.arch), args.bin, args.plugins):
            print(path)
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
