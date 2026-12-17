"""The blueprints shipped in the package: ``src/infra/blueprints/<name>/`` (plan Z1.3.10c, D6;
the pattern of ``infra.adapters.catalog``).

Each directory holds exactly ``blueprint.yaml`` and ``README.md``, and its name is the
blueprint's ``metadata.name``. The files are data of the package read through
``importlib.resources``, so a wheel finds them too. A broken blueprint (YAML, model, a name
that differs from its directory, a problem of ``blueprint_problems``) is a bug of infra:
``ValueError``, exit code 1, never a finding of a client (O6). The files are immutable, so
the result is loaded once.
"""

from collections.abc import Mapping
from functools import cache
from importlib import resources
from importlib.resources.abc import Traversable
from types import MappingProxyType

from infra.domain.blueprints import Blueprint, blueprint_problems, parse_blueprint

BLUEPRINT_DIR = "blueprints"
BLUEPRINT_FILE = "blueprint.yaml"
FILES = ("README.md", BLUEPRINT_FILE)


def blueprint_dir() -> Traversable:
    """The directory of the blueprints in the installed package."""
    return resources.files("infra").joinpath(BLUEPRINT_DIR)


def blueprint_names() -> tuple[str, ...]:
    """The names of the blueprints, sorted: one directory each; ``ValueError`` for a file."""
    entries = list(blueprint_dir().iterdir())
    if not all(entry.is_dir() for entry in entries):
        msg = "the directory of the blueprints holds directories only"
        raise ValueError(msg)
    return tuple(sorted(entry.name for entry in entries))


def blueprint_from_text(name: str, text: str) -> Blueprint:
    """The blueprint of the directory ``name``; ``ValueError`` when it is broken."""
    blueprint = parse_blueprint(text)
    if blueprint.metadata.name != name:
        msg = f"the directory {name} holds the blueprint {blueprint.metadata.name}"
        raise ValueError(msg)
    problems = blueprint_problems(blueprint)
    if problems:
        msg = f"the blueprint {name} is not whole: " + "; ".join(problems)
        raise ValueError(msg)
    return blueprint


@cache
def load_blueprints() -> Mapping[str, Blueprint]:
    """Every blueprint of the package by name; ``ValueError`` for a broken one."""
    found: dict[str, Blueprint] = {}
    for name in blueprint_names():
        directory = blueprint_dir().joinpath(name)
        if sorted(entry.name for entry in directory.iterdir()) != list(FILES):
            msg = f"the directory of the blueprint {name} must hold exactly {', '.join(FILES)}"
            raise ValueError(msg)
        text = directory.joinpath(BLUEPRINT_FILE).read_text(encoding="utf-8")
        found[name] = blueprint_from_text(name, text)
    return MappingProxyType(found)


__all__ = [
    "BLUEPRINT_DIR",
    "FILES",
    "blueprint_dir",
    "blueprint_from_text",
    "blueprint_names",
    "load_blueprints",
]
