"""Checkov's virtual environment must match the hash-pinned lock (plan Z1.1.9b, P12).

Checkov comes from PyPI, so no binary checksum identifies it. Before infra runs
anything from it, this module ties the ``checkov`` script found on PATH to a virtual
environment and that environment to ``checkov.requirements.txt`` shipped in the
package, by reading files only:

0. the script, after symlinks, is in the environment's ``bin`` (``Scripts`` on
   Windows) and is listed with a matching sha256 in checkov's ``RECORD``; on Windows
   a ``checkov.exe`` or ``checkov.com`` is refused;
1. its first line names the ``python`` of that same environment;
2. ``pyvenv.cfg`` has ``include-system-site-packages = false`` and Python 3.14;
3. POSIX: ``bin/python`` resolves to a regular file in ``home``, outside the
   environment, that is not a script. The Windows ``python.exe`` is uv's launcher and
   cannot be tied to the base interpreter (plan R6);
4. the installed distributions are exactly the lock's pins for this host;
5. every ``RECORD`` entry stays inside the environment, is a regular file and has a
   matching sha256 (only ``RECORD`` itself may have none);
6. no file in ``site-packages`` is missing from every ``RECORD``, except compiled
   ``__pycache__/*.pyc``.

The first difference raises EnvironmentMismatch. This proves the environment is the
lock's, not that nobody with write access changed a file together with its RECORD
line (plan R6).
"""

import base64
import csv
import hashlib
import importlib.resources
import io
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

LOCK_NAME = "checkov.requirements.txt"
PYTHON_VERSION = "3.14"
MAX_RECORD_ROWS = 100_000
MAX_FILE_BYTES = 256 * 2**20
MAX_RECORD_BYTES = 16 * 2**20
_SHEBANG_LIMIT = 4096
_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+?)(?: ; (.+?))? \\")
_MARKER = re.compile(r"(sys_platform|implementation_name) (==|!=) '([A-Za-z0-9_.-]+)'")
_UV_TRAMPOLINE = re.compile(rb"'''exec' '(/[^']+)' \"\$0\" \"\$@\"")
_POSIX_PYTHON = re.compile(r"python(3(\.\d+)?)?")
_VERSION_INFO = re.compile(r"3\.14(\.\d+)?")


class EnvironmentMismatch(Exception):
    """The script or its environment differs from the lock; the message says how."""


@dataclass(frozen=True, slots=True)
class CheckovEnvironment:
    """A verified environment: run Checkov as ``python -I -m checkov.main`` (P16)."""

    root: Path
    python: Path


def shipped_lock_path() -> Path:
    """The Checkov lock in the installed package (P2)."""
    return Path(str(importlib.resources.files("infra.adapters.tools") / LOCK_NAME))


def shipped_lock_text() -> str:
    return shipped_lock_path().read_text(encoding="utf-8")


def data_root() -> Path:
    """infra's own data directory: %LOCALAPPDATA%\\infra, else $XDG_DATA_HOME/infra (Z1.1.10b)."""
    if _windows():
        base = os.environ.get("LOCALAPPDATA", "")
        fallback = Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_DATA_HOME", "")
        fallback = Path.home() / ".local" / "share"
    # A relative value is ignored, as the XDG specification asks.
    return (Path(base) if base and Path(base).is_absolute() else fallback) / "infra"


def default_location(version: str) -> Path:
    """Where ``infra tools install`` builds the environment of this Checkov version (P4)."""
    return data_root() / f"checkov-{version}"


def script_in(root: Path) -> Path:
    """The checkov script of the environment at ``root``."""
    return root / ("Scripts" if _windows() else "bin") / "checkov"


def normalize(name: str) -> str:
    """The PEP 503 form of a project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _marker_holds(marker: str) -> bool:
    match = _MARKER.fullmatch(marker)
    if match is None:
        msg = f"the lock has a marker infra cannot evaluate: {marker}"
        raise EnvironmentMismatch(msg)
    actual = sys.platform if match[1] == "sys_platform" else sys.implementation.name
    return (actual == match[3]) == (match[2] == "==")


def lock_pins(text: str) -> dict[str, str]:
    """normalized name -> version for this host, from a hash-pinned lock (P13)."""
    pins: dict[str, str] = {}
    for line in text.split("\n"):
        if not line or line.startswith(("#", " ")):
            continue
        match = _PIN.fullmatch(line)
        if match is None:
            msg = f"the lock has a line infra cannot read: {line[:80]}"
            raise EnvironmentMismatch(msg)
        if match[3] is None or _marker_holds(match[3]):
            pins[normalize(match[1])] = match[2]
    return pins


def _windows() -> bool:
    return sys.platform == "win32"


def _same(a: Path | str, b: Path | str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # another drive on Windows
        return False


def same_path(a: Path | str, b: Path | str) -> bool:
    """The same file once links are resolved, case-insensitively where the system is."""
    return _same(a, b)


def inside(path: Path | str, root: Path | str) -> bool:
    """Whether ``path`` lies in ``root``, both resolved; never raises for another drive."""
    real, base = os.path.realpath(path), os.path.realpath(root)
    return _inside(os.path.normcase(real), os.path.normcase(base))


def _decode(data: bytes, where: Path) -> str:
    """Text the check must read; bytes that are not UTF-8 are a mismatch, not a crash."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        msg = f"{where} is not UTF-8 text"
        raise EnvironmentMismatch(msg) from None


def _interpreter(script: Path) -> Path:
    """The interpreter named by the script's first line (or uv's /bin/sh trampoline)."""
    with script.open("rb") as handle:
        head = handle.read(_SHEBANG_LIMIT).split(b"\n")
    first = head[0].rstrip(b"\r")
    if not first.startswith(b"#!"):
        msg = f"{script} does not start with #! naming its Python"
        raise EnvironmentMismatch(msg)
    if not _windows() and first == b"#!/bin/sh":
        match = _UV_TRAMPOLINE.fullmatch(head[1].rstrip(b"\r")) if len(head) > 1 else None
        if match is None:
            msg = f"{script} is a shell script, not uv's Python launcher"
            raise EnvironmentMismatch(msg)
        return Path(_decode(match[1], script))
    text = _decode(first[2:].strip(), script)
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    python = Path(text)
    valid = (
        python.name.lower() == "python.exe"
        if _windows()
        else _POSIX_PYTHON.fullmatch(python.name) is not None and " " not in text
    )
    if not python.is_absolute() or not valid:
        msg = f"{script} does not name an absolute path to a Python interpreter"
        raise EnvironmentMismatch(msg)
    return python


def _config(root: Path) -> dict[str, str]:
    config = {}
    config_file = root / "pyvenv.cfg"
    for line in _decode(config_file.read_bytes(), config_file).splitlines():
        key, sep, value = line.partition("=")
        if sep:
            config[key.strip().lower()] = value.strip()
    return config


def _check_base_python(python: Path, root: Path, home: str) -> None:
    """POSIX: the environment's python is the base interpreter in ``home`` (point 3)."""
    real = os.path.realpath(python)
    if not stat.S_ISREG(Path(real).stat().st_mode):
        msg = f"{python} is not a regular file"
        raise EnvironmentMismatch(msg)
    if _inside(real, str(root)) or not _same(Path(real).parent, home):
        msg = f"{python} resolves to {real}, not to the interpreter in home = {home}"
        raise EnvironmentMismatch(msg)
    with open(real, "rb") as handle:  # noqa: PTH123 - the resolved string path
        if handle.read(2) == b"#!":
            msg = f"{python} resolves to a script, not to a Python interpreter"
            raise EnvironmentMismatch(msg)


def _site_packages(root: Path) -> Path:
    if _windows():
        return root / "Lib" / "site-packages"
    return root / "lib" / f"python{PYTHON_VERSION}" / "site-packages"


def _installed(site: Path) -> dict[str, tuple[str, Path]]:
    """normalized name -> (version, .dist-info directory)."""
    if not site.is_dir():  # an environment without packages is not the lock's
        msg = f"{site} is missing"
        raise EnvironmentMismatch(msg)
    found: dict[str, tuple[str, Path]] = {}
    for entry in sorted(site.iterdir()):
        if not entry.name.endswith(".dist-info"):
            continue
        name, sep, version = entry.name.removesuffix(".dist-info").rpartition("-")
        if not sep or not name or normalize(name) in found:
            msg = f"unexpected distribution directory {entry.name}"
            raise EnvironmentMismatch(msg)
        found[normalize(name)] = (version, entry)
    return found


def _compare(installed: dict[str, tuple[str, Path]], pins: dict[str, str]) -> None:
    for name in sorted(set(installed) | set(pins)):
        if name not in installed:
            msg = f"{name}=={pins[name]} from the lock is not installed"
            raise EnvironmentMismatch(msg)
        if name not in pins:
            msg = f"{name} {installed[name][0]} is installed but not in the lock"
            raise EnvironmentMismatch(msg)
        if installed[name][0] != pins[name]:
            msg = f"{name} {installed[name][0]} is installed, the lock pins {pins[name]}"
            raise EnvironmentMismatch(msg)


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:  # noqa: PTH123 - the resolved string path
        for chunk in iter(lambda: handle.read(2**20), b""):
            digest.update(chunk)
    return base64.urlsafe_b64encode(digest.digest()).decode("ascii").rstrip("=")


def _check_record(dist_info: Path, site: Path, root: str) -> set[str]:
    """Verify one RECORD (point 5); return the resolved files it lists."""
    record = dist_info / "RECORD"
    if not record.is_file():
        msg = f"{record} is missing"
        raise EnvironmentMismatch(msg)
    if record.stat().st_size > MAX_RECORD_BYTES:
        msg = f"{record} is larger than {MAX_RECORD_BYTES} bytes"
        raise EnvironmentMismatch(msg)
    try:
        rows = list(csv.reader(io.StringIO(_decode(record.read_bytes(), record))))
    except csv.Error:
        msg = f"{record} is not readable CSV"
        raise EnvironmentMismatch(msg) from None
    if len(rows) > MAX_RECORD_ROWS:
        msg = f"{record} has more than {MAX_RECORD_ROWS} entries"
        raise EnvironmentMismatch(msg)
    listed = set()
    record_path = os.path.normcase(os.path.abspath(record))  # noqa: PTH100
    for row in rows:
        if len(row) != 3:
            msg = f"{record} has a malformed line"
            raise EnvironmentMismatch(msg)
        relative, digest, _size = row
        # Absolute in any form, also a Windows drive path read on POSIX and vice versa.
        windows = PureWindowsPath(relative)
        if Path(relative).is_absolute() or windows.drive or windows.root:
            msg = f"{record} lists an absolute path {relative}"
            raise EnvironmentMismatch(msg)
        # The entry's own path, not its target: no link may stand between the environment
        # and a file it lists (plan Z1.1.12, P7). root is already a real path, so a path
        # with a link in it differs from its realpath.
        real = os.path.abspath(site / relative)  # noqa: PTH100
        if not _inside(os.path.normcase(real), os.path.normcase(root)):
            msg = f"{record} lists {relative}, which is outside the environment"
            raise EnvironmentMismatch(msg)
        if os.path.normcase(os.path.realpath(real)) != os.path.normcase(real):
            msg = f"{record} lists {relative}, which is reached through a link"
            raise EnvironmentMismatch(msg)
        listed.add(os.path.normcase(real))
        if os.path.normcase(real) == record_path and digest == "":
            continue
        if not digest.startswith("sha256="):
            msg = f"{record} lists {relative} without a sha256"
            raise EnvironmentMismatch(msg)
        try:
            info = Path(real).stat()
        except FileNotFoundError:
            msg = f"{relative} from {record.parent.name} is missing"
            raise EnvironmentMismatch(msg) from None
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            msg = f"{relative} from {record.parent.name} is not a regular file under the limit"
            raise EnvironmentMismatch(msg)
        if _sha256(real) != digest.removeprefix("sha256="):
            msg = f"{relative} from {record.parent.name} differs from its RECORD sha256"
            raise EnvironmentMismatch(msg)
    return listed


def _check_unlisted(site: Path, listed: set[str]) -> None:
    """Point 6: everything under site-packages is in some RECORD, or a compiled .pyc.

    No link of any kind: a symlink or, on Windows, a junction (which os.path.islink does
    not report and os.walk enters) to a listed file or directory would pass otherwise
    (plan Z1.1.12, P7; research F21, F22).
    """
    for directory, dirnames, filenames in os.walk(site, followlinks=False):
        for name in [*dirnames, *filenames]:
            path = os.path.join(directory, name)  # noqa: PTH118
            if os.path.islink(path) or os.path.isjunction(path):  # noqa: PTH114
                msg = f"{path} is a link"
                raise EnvironmentMismatch(msg)
        for name in filenames:
            path = os.path.join(directory, name)  # noqa: PTH118
            if os.path.normcase(os.path.abspath(path)) in listed:  # noqa: PTH100
                continue
            compiled = Path(directory).name == "__pycache__" and name.endswith(".pyc")
            if compiled:
                continue
            msg = f"{path} is not listed in any RECORD"
            raise EnvironmentMismatch(msg)


def verify(script: Path, lock_text: str) -> CheckovEnvironment:
    """Tie the checkov script to an environment that matches the lock, or raise.

    EnvironmentMismatch names the first difference; OSError means a file could not be
    read. Nothing from the environment runs here.
    """
    if _windows() and script.suffix.lower() in {".exe", ".com"}:
        msg = f"{script} is an executable, not the checkov script of a uv environment"
        raise EnvironmentMismatch(msg)
    real_script = Path(os.path.realpath(script))
    scripts = real_script.parent
    root = scripts.parent
    expected_dir = "Scripts" if _windows() else "bin"
    if scripts.name != expected_dir or not (root / "pyvenv.cfg").is_file():
        msg = f"{script} is not in the {expected_dir} directory of a virtual environment"
        raise EnvironmentMismatch(msg)
    python = _interpreter(real_script)  # point 1
    if not _same(python.parent, scripts) or not python.exists():
        msg = f"{script} runs {python}, not the Python of its own environment {root}"
        raise EnvironmentMismatch(msg)
    config = _config(root)  # point 2
    if config.get("include-system-site-packages") != "false":
        msg = f"{root / 'pyvenv.cfg'}: include-system-site-packages must be false"
        raise EnvironmentMismatch(msg)
    if _VERSION_INFO.fullmatch(config.get("version_info", "")) is None:
        msg = f"{root / 'pyvenv.cfg'}: the environment is not Python {PYTHON_VERSION}"
        raise EnvironmentMismatch(msg)
    if not _windows():  # point 3
        _check_base_python(python, root, config.get("home", ""))
    site = _site_packages(root)
    installed = _installed(site)  # point 4
    _compare(installed, lock_pins(lock_text))
    root_real = os.path.realpath(root)
    listed: set[str] = set()
    for name, (_version, dist_info) in sorted(installed.items()):  # point 5
        files = _check_record(dist_info, site, root_real)
        if name == "checkov" and os.path.normcase(str(real_script)) not in files:
            msg = f"{script} is not listed in checkov's RECORD"  # point 0
            raise EnvironmentMismatch(msg)
        listed |= files
    _check_unlisted(site, listed)  # point 6
    return CheckovEnvironment(root, python)
