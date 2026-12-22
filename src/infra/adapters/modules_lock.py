"""The lock of modules of this release of infra: ``src/infra/modules.lock.yaml`` (ADR-005;
plan Z1.5.1a, D1).

Each entry is the package of one module in the one OCI repository of infra-modules: the git
tag of its release, the commit of the tag and the digest of the package. Only the generator
``python -m infra.adapters.tools._lockgen.modules`` writes the file, after it verified every
entry, and the job ``lockgen`` checks it again in CI (docs/modules-lock.md).

The file ships inside the package, like the catalogues: no flag, variable or path of a
client repository replaces it. A broken file is a bug of infra: ``ValueError`` with a message
of its own, exit code 1, never an empty lock and never a value of the file (Security W5).
"""

from collections.abc import Mapping
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field
from ruamel.yaml import YAML

from infra.domain.render.stack import ModulePackage

__all__ = ["LOCK_FILE", "REPOSITORY", "load_modules_lock", "parse_modules_lock"]

LOCK_FILE: Final = "modules.lock.yaml"
# The OCI repository of infra-modules. The generator holds the trust anchor of the same
# value (_lockgen/modules.py); tests/tools/lockgen/test_modules.py keeps the two equal.
REPOSITORY: Final = "ghcr.io/berthkit/infra-modules"
_PREFIX: Final = "the lock of modules of infra "


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _Entry(_Strict):
    tag: str
    commit: str
    digest: str


class _Lock(_Strict):
    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["ModulesLock"]
    repository: str
    modules: dict[str, _Entry]


def _broken(reason: str) -> ValueError:
    return ValueError(_PREFIX + reason)


def parse_modules_lock(data: bytes) -> Mapping[str, ModulePackage]:
    """The packages of the file's bytes by module, sorted; ``ValueError`` for any fault."""
    try:
        loaded: Any = YAML(typ="safe", pure=True).load(data.decode("utf-8"))
        lock = _Lock.model_validate(loaded)
    except Exception:  # any error of the library, e.g. RecursionError or 2001-13-45 (W5)
        raise _broken("does not match its format") from None
    if lock.repository != REPOSITORY:
        raise _broken("names another repository than the one of infra-modules")
    packages: dict[str, ModulePackage] = {}
    for module, entry in sorted(lock.modules.items()):
        try:
            package = ModulePackage(lock.repository, entry.digest, entry.tag, entry.commit)
        except ValueError:
            raise _broken("has an entry with a value of the wrong form") from None
        if package.tag.rsplit("/", 1)[0] != module:
            raise _broken("has an entry whose tag belongs to another module")
        packages[module] = package
    return MappingProxyType(packages)


@cache
def load_modules_lock() -> Mapping[str, ModulePackage]:
    """The lock shipped with infra; loaded once, and an error is raised again every time."""
    try:
        data = resources.files("infra").joinpath(LOCK_FILE).read_bytes()
    except OSError:
        raise _broken("is missing from the package") from None
    return parse_modules_lock(data)
