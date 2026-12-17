"""tools.lock.yaml: pinned versions and checksums of external tools (ADR-019, ADR-020).

The file ships inside the package, so ``infra doctor`` finds it in a wheel too.
Every value is quoted in the file: unquoted ``1.10`` would be read as the number
1.1, and the ``str`` fields below reject numbers instead of guessing.
"""

import platform as host
import sys
from importlib import resources
from typing import Annotated, Any, Literal, Self, get_args

from pydantic import BaseModel, ConfigDict, Field, model_validator
from ruamel.yaml import YAML

from infra.domain.results import Failed, Finding, sanitize_text

Platform = Literal["darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"]
PLATFORMS: tuple[Platform, ...] = get_args(Platform)
Install = Literal["archive", "tflint-plugin", "pypi"]
ToolName = Literal["checkov", "conftest", "infracost", "tflint", "tflint-ruleset-aws", "tofu"]
TOOL_NAMES: tuple[ToolName, ...] = get_args(ToolName)

Version = Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
FileName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")]
ReleaseUrl = Annotated[str, Field(pattern=r"^https://(github\.com|pypi\.org)/[A-Za-z0-9._/-]+$")]

# The generator checks this same file by default (plan Z1.1.11, implementation review r2, W1).
LOCK_FILE = "tools.lock.yaml"

# (sys.platform, normalized machine) -> lockfile platform; a table, not branches,
# so mypy checks every entry on every host.
_HOSTS: dict[tuple[str, str], Platform] = {
    ("darwin", "arm64"): "darwin_arm64",  # plan Z1.1.10a; macOS on Intel stays unsupported
    ("win32", "amd64"): "windows_amd64",
    ("linux", "amd64"): "linux_amd64",
    ("linux", "arm64"): "linux_arm64",
}
_MACHINES = {"amd64": "amd64", "x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Archive(_Frozen):
    """A release asset, checked with the publisher's sha256 before unpacking."""

    name: FileName
    sha256: Sha256


class Binary(_Frozen):
    """The file inside the archive, as installed; its sha256 is what infra doctor checks."""

    member: FileName
    sha256: Sha256


class PlatformEntry(_Frozen):
    archive: Archive
    binary: Binary


class Wheel(_Frozen):
    """A Python wheel from PyPI, installed in an environment of its own."""

    name: FileName
    sha256: Sha256


class ToolEntry(_Frozen):
    install: Install
    version: Version
    release: ReleaseUrl
    platforms: dict[Platform, PlatformEntry] | None = None
    wheel: Wheel | None = None

    @model_validator(mode="after")
    def _matches_install(self) -> Self:
        if self.install == "pypi":
            if self.wheel is None or self.platforms is not None:
                msg = "a pypi tool has a wheel and no platforms"
                raise ValueError(msg)
        elif self.wheel is not None or self.platforms is None:
            msg = "an archive or tflint-plugin tool has platforms and no wheel"
            raise ValueError(msg)
        elif set(self.platforms) != set(PLATFORMS):
            msg = f"platforms must be exactly {', '.join(PLATFORMS)}"
            raise ValueError(msg)
        return self


class ToolsLock(_Frozen):
    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["ToolsLock"]
    tools: dict[ToolName, ToolEntry]

    @model_validator(mode="after")
    def _all_tools(self) -> Self:
        if set(self.tools) != set(TOOL_NAMES):
            msg = f"tools must be exactly {', '.join(TOOL_NAMES)}"
            raise ValueError(msg)
        return self


def parse_lock(text: str) -> ToolsLock:
    """Parse lockfile text; duplicate keys and numbers where text belongs are errors."""
    data: Any = YAML(typ="safe", pure=True).load(text)
    return ToolsLock.model_validate(data)


def load_lock() -> ToolsLock:
    """The lockfile shipped with infra."""
    text = resources.files("infra.adapters.tools").joinpath(LOCK_FILE).read_text(encoding="utf-8")
    return parse_lock(text)


def current_platform() -> Platform:
    """The lockfile platform of this host; Failed with TOOL-PLATFORM-001 if unsupported."""
    machine = host.machine().lower()
    found = _HOSTS.get((sys.platform, _MACHINES.get(machine, machine)))
    if found is None:
        label = sanitize_text(f"{sys.platform}/{machine or 'unknown'}")
        raise Failed(
            Finding(
                source="tools.doctor",  # --json output data, not a module path (ADR-010)
                severity="error",
                code="TOOL-PLATFORM-001",
                message=(
                    f"External tools are not supported on {label}. Supported platforms: "
                    f"{', '.join(PLATFORMS)}; run infra in its container image instead."
                ),
            )
        )
    return found
