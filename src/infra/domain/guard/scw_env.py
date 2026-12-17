"""The rules on infra's environment for a Scaleway stage (plan Z1.2.5j, J10; ADR-029 A2b).

A2b: no variable outside the allow-list changes the route, the TLS trust, the endpoint or
the credentials of any network client. Every name the Scaleway SDK reads starts with
``SCW_`` or ``SCALEWAY_`` (FJ10), so every such variable other than ``SCW_PROFILE`` and
``SCW_CONFIG_PATH`` blocks (``GUARD-ENV-004``; names only, never values; compared as in
``env_names``). Proxies and own CAs are not checked here: ``SCW_TLS`` is the sum of the
AWS lists and A2b's ``ALL_PROXY``, and the offline phase of the backend account gives one
``GUARD-TLS-001`` and one ``GUARD-TLS-002`` with it (J2, W-R3).

``config_paths`` finds the configuration file as the SDK does (``scw/path.go`` at
``7c38d6fc4f3c``): a non-empty ``SCW_CONFIG_PATH``; else ``<XDG_CONFIG_HOME>/scw``; else
``<home>/.config/scw`` (``USERPROFILE`` on Windows, ``HOME`` elsewhere), with ``config.yml``
as the fallback of the two defaults (``scw/config.go``). Nothing is expanded; the SDK only
applies ``filepath.Clean``. The variable that gives the path must already be an absolute
path that ``filepath.Clean`` leaves as it is: otherwise tofu, run in another directory,
could read another file, or the SDK another file than the guard. Such a variable, or a
missing home directory where the home gives the path, is ``GUARD-ENV-005`` (W-R5, W-P5,
W-J4). A variable that does not give the path never blocks (W-P6). Part k reads the file.

``OPENSSL_CONF``, ``OPENSSL_CONF_INCLUDE``, ``OPENSSL_MODULES`` and ``OPENSSL_ENGINES`` are
read by OpenSSL itself, whatever the client builds, and change the parameters of every TLS
context of the process (plan Z1.2.5h, FH13, FH14): set, even empty, they block every
Scaleway stage with one ``GUARD-ENV-006`` and no approval (plan Z1.2.5h, D18; human decision
2026-12-08). This is no barrier against whoever controls the process environment: a module
named in such a file loads at ``import ssl``, before the guard (D18, point 7).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from infra.domain.guard.aws_env import AWS_TLS, SOURCE, TlsVariables
from infra.domain.guard.env_names import key, listed, present, value, with_prefix
from infra.domain.results import Finding, Location

ENV_SCALEWAY: Final = "GUARD-ENV-004"
ENV_PATH: Final = "GUARD-ENV-005"
ENV_OPENSSL: Final = "GUARD-ENV-006"

# Plan Z1.2.5h, D18: the variables OpenSSL reads for its configuration and its modules.
OPENSSL_VARIABLES: Final = (
    "OPENSSL_CONF",
    "OPENSSL_CONF_INCLUDE",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
)

CONFIG_PATH: Final = "SCW_CONFIG_PATH"
XDG_CONFIG_HOME: Final = "XDG_CONFIG_HOME"
ALLOWED: Final = frozenset({"SCW_PROFILE", CONFIG_PATH})
PREFIXES: Final = ("SCW_", "SCALEWAY_")
# ADR-029 A2b: the corporate exception of a Scaleway stage is the AWS lists and ALL_PROXY.
SCW_TLS: Final = TlsVariables(AWS_TLS.trust, (*AWS_TLS.proxy, "ALL_PROXY", "all_proxy"))

_DRIVE = re.compile(r"[A-Za-z]:\\")


@dataclass(frozen=True)
class ConfigPaths:
    """Where the SDK reads the file: ``primary``, then ``fallback`` when ``primary`` is
    missing (only for the two defaults); ``variable`` gave the path."""

    primary: str
    fallback: str | None
    variable: str


def _clean_absolute(path: str, windows: bool) -> bool:
    """Absolute, and equal to Go's ``filepath.Clean`` of itself: no empty, ``.`` or ``..``
    segment, no separator at the end except the root's; on Windows a drive and ``\\`` only
    (Clean turns ``/`` into ``\\``; ``\\foo`` and ``C:foo`` are not absolute)."""
    if "\x00" in path:
        return False
    if windows:
        if "/" in path or not _DRIVE.match(path):
            return False
        rest, separator = path[3:], "\\"
    else:
        if not path.startswith("/"):
            return False
        rest, separator = path[1:], "/"
    if rest == "":
        return True
    return all(part not in ("", ".", "..") for part in rest.split(separator))


def _join(directory: str, windows: bool, *parts: str) -> str:
    separator = "\\" if windows else "/"
    base = directory if directory.endswith(separator) else directory + separator
    return base + separator.join(parts)


def _path_finding(name: str, windows: bool) -> Finding:
    if name in (CONFIG_PATH, XDG_CONFIG_HOME):
        fix = f"Give {name} as an absolute path without ., .. or repeated separators, or unset it."
    else:
        fix = f"Set {name} to your home directory as such an absolute path."
    if windows:
        # impl-rv Z1.2.5j r1, note 3: a drive letter is required, a UNC path blocks.
        fix += " On Windows the path starts with a drive letter (C:\\...); UNC paths block."
    message = (
        f"{name} is missing, empty or not a clean absolute path, so the Scaleway"
        " configuration file cannot be found as the Scaleway SDK finds it, and tofu could read"
        f" another one. {fix}"
    )
    location = Location(field=name)
    return Finding(
        source=SOURCE, severity="blocked", code=ENV_PATH, message=message, location=location
    )


def config_paths(environ: Mapping[str, str], windows: bool) -> ConfigPaths | Finding:
    """The SDK's configuration file of this environment, or ``GUARD-ENV-005`` naming the
    variable that gives the path (J10)."""
    explicit = value(environ, CONFIG_PATH, windows)
    if explicit:
        if not _clean_absolute(explicit, windows):
            return _path_finding(CONFIG_PATH, windows)
        return ConfigPaths(explicit, None, CONFIG_PATH)
    xdg = value(environ, XDG_CONFIG_HOME, windows)
    parts: tuple[str, ...]
    if xdg:
        name, directory, parts = XDG_CONFIG_HOME, xdg, ("scw",)
    else:
        name = "USERPROFILE" if windows else "HOME"
        directory, parts = value(environ, name, windows) or "", (".config", "scw")
    if not _clean_absolute(directory, windows):
        return _path_finding(name, windows)
    return ConfigPaths(
        _join(directory, windows, *parts, "config.yaml"),
        _join(directory, windows, *parts, "config.yml"),
        name,
    )


def scw_env_findings(environ: Mapping[str, str], windows: bool) -> list[Finding]:
    """Every rule of a Scaleway stage on infra's own environment at once (A2b); the TLS
    findings come from the offline phase of the backend account with ``SCW_TLS`` (J2)."""
    found: list[Finding] = []
    names = [
        name
        for name in with_prefix(environ, PREFIXES, windows)
        if key(name, windows) not in ALLOWED
    ]
    if names:
        message = (
            "Scaleway variables are set and would change the identity, endpoint or TLS of"
            f" the Scaleway SDK and provider: {listed(names)}. Unset them; the profile is"
            " chosen with --scw-profile and the file with SCW_CONFIG_PATH."
        )
        found.append(Finding(source=SOURCE, severity="blocked", code=ENV_SCALEWAY, message=message))
    openssl = present(environ, OPENSSL_VARIABLES, windows)
    if openssl:
        # W-X7: names found go only through listed; the fix names the fixed list.
        posix = " ".join(f"-u {name}" for name in OPENSSL_VARIABLES)
        powershell = ", ".join(f"Env:{name}" for name in OPENSSL_VARIABLES)
        message = (
            "OpenSSL configuration variables are set and would change the TLS of every"
            f" connection infra makes on this stage: {listed(openssl)}. Unset them for the"
            f" command: in a POSIX shell env {posix} infra ...; in PowerShell"
            f' powershell -NoProfile -Command "Remove-Item {powershell}'
            ' -ErrorAction Ignore; infra ...". There is no approval for them (ADR-029 A2b).'
        )
        found.append(Finding(source=SOURCE, severity="blocked", code=ENV_OPENSSL, message=message))
    paths = config_paths(environ, windows)
    if isinstance(paths, Finding):
        found.append(paths)
    return found
