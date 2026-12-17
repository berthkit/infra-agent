"""The rules of ``infra blueprint expand`` that need no file (plan Z1.3.10c, D1, D3, D4).

``parse_sets`` turns the texts of ``--set`` into values by the kind of the parameter and the
kind of its leaf (``Leaf.kind``), never with a YAML parser: ``postgresVersion=17`` stays the
text ``"17"``. The domains of the parameters stay with ``resolve``. ``stage_collisions``
compares the stages of an expansion with the entries of ``stages/`` letter case aside (P5).
Messages and locations never carry a value of ``--set``, of a flag or a name from the disk
(invariant 9): a name from the disk goes to ``path`` only in canonical form.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath
from types import MappingProxyType

from infra.domain.blueprints.expand import Expansion
from infra.domain.blueprints.models import Blueprint, ParamValue, uses
from infra.domain.blueprints.params import SOURCE
from infra.domain.repo_paths import rel_problem
from infra.domain.results import Failed, Finding, Location, Severity
from infra.domain.spec.layout import StageListing
from infra.domain.spec.names import NAME_COLLISION
from infra.domain.spec.platform import LEAVES
from infra.domain.spec.rules import NETWORK as OVERLAP

NAME = "BLUEPRINT-NAME-001"
SET = "BLUEPRINT-SET-001"
STAGE_TAKEN = "BLUEPRINT-STAGE-002"
EXISTING = "BLUEPRINT-EXISTING-001"
NETWORK = "BLUEPRINT-NETWORK-001"
OTHERS = "BLUEPRINT-EXISTING-002"
# A whole number in decimal ASCII digits without a sign or leading zeros (condition R5).
_DECIMAL = re.compile(r"0|[1-9][0-9]*", re.ASCII)
_TAKEN = (
    "A stage of this identifier, letter case aside, already exists in this environment: give "
    "the new stage another identifier with --set. An expansion never changes an existing stage."
)
_IN_THE_WAY = (
    "An entry of this name, letter case aside, without spec.yaml is in stages/ (for example "
    "left by an interrupted command): inspect it and remove it, or give the new stage another "
    "identifier with --set."
)
_NETWORK = (
    "A network of the expansion overlaps a network of another stage of this environment: "
    "give another block with --set, together with new identifiers of the stages."
)
_EXISTING = (
    "The stages already in this environment do not pass the validation on their own (the "
    "findings with their files): fix them first, then expand again. A stage whose dependsOn "
    "or reference names a stage this expansion would create counts too: add that entry after "
    "the expansion."
)
OTHERS_MESSAGE = (
    "The resource names of the new stages were not compared with every stage of the other "
    "environments of the project: a file or a directory at this place cannot be read or has "
    "errors. Run infra validate and fix its findings before the first apply of the new stages."
)


def _finding(
    code: str, message: str, location: Location | None, severity: Severity = "error"
) -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def unknown_blueprint(names: Sequence[str]) -> Failed:
    """``BLUEPRINT-NAME-001``: the names of the package only, never the name given."""
    message = f"No blueprint of this name in this release of infra: use one of {', '.join(names)}."
    return Failed(_finding(NAME, message, Location(field="NAME")))


def _leaf_kind(blueprint: Blueprint, name: str) -> str | None:
    use = next((u for u in uses(blueprint) if u.param == name and u.kind == "leaf"), None)
    if use is None or use.component is None:
        return None
    kind = blueprint.stages[use.stage].components[use.component].get("type")
    leaves = LEAVES.get(kind, ()) if isinstance(kind, str) else ()
    return next((leaf.kind for leaf in leaves if leaf.path == use.path), None)


def typed(blueprint: Blueprint, name: str, text: str) -> ParamValue:
    """The value of ``--set`` by the kind of its leaf: a whole number only for decimal digits,
    and ``null`` (never, in a field that takes it), a bool only for ``true`` and ``false``;
    anything else stays text for the domain (D1)."""
    parameter = blueprint.parameter(name)
    kind = None if parameter is None or parameter.kind != "field" else _leaf_kind(blueprint, name)
    if kind == "int" and _DECIMAL.fullmatch(text):
        return int(text)
    if kind == "int" and text == "null":
        return None
    if kind == "bool" and text in {"true", "false"}:
        return text == "true"
    return text


def parse_sets(blueprint: Blueprint, sets: Sequence[str]) -> Mapping[str, ParamValue]:
    """The values of ``--set NAME=VALUE``, split at the first ``=``; ``Failed`` with
    ``BLUEPRINT-SET-001`` for each pair without ``=``, name or value, or with a name given
    before (P8: never "the last one wins")."""
    found: list[Finding] = []
    values: dict[str, ParamValue] = {}
    for number, item in enumerate(sets, 1):
        name, equals, text = item.partition("=")
        if not equals or not name or not text or name in values:
            message = (
                f"The --set number {number} is not NAME=VALUE with a name and a value, each "
                "parameter once: correct that --set."
            )
            found.append(_finding(SET, message, Location(field="--set")))
            continue
        values[name] = typed(blueprint, name, text)
    if found:
        raise Failed(*found)
    return MappingProxyType(values)


def stage_taken(field: str | None, path: str, *, existing: bool) -> Finding:
    """``BLUEPRINT-STAGE-002`` at the parameter of the stage and the entry in the way."""
    shown = path if rel_problem(path) is None else None
    location = Location(path=shown, field=field) if shown or field else None
    return _finding(STAGE_TAKEN, _TAKEN if existing else _IN_THE_WAY, location)


def stage_collisions(
    blueprint: Blueprint, expansion: Expansion, listing: StageListing
) -> list[Finding]:
    """Each stage of the expansion with an entry of ``stages/`` of its name (D3)."""
    found: list[Finding] = []
    for template, stage in zip(blueprint.stages, expansion.stages, strict=True):
        entry = listing.in_the_way(stage.stage)
        if entry is not None:
            path = (PurePosixPath(stage.path).parent.parent / entry.name).as_posix()
            existing = entry.directory and entry.has_spec
            found.append(stage_taken(f"parameters.{template.stage.param}", path, existing=existing))
    return found


def network_hint(blueprint: Blueprint, findings: Iterable[Finding]) -> Finding | None:
    """``BLUEPRINT-NETWORK-001`` at the block of the network when the networks overlap and no
    name collides (D12): with ``SPEC-NAME-001`` a new block alone does not help (P7)."""
    codes = {finding.code for finding in findings}
    cidr = next(
        (
            use.param
            for use in uses(blueprint)
            if use.kind == "leaf"
            and use.component is not None
            and use.path == ("cidr",)
            and blueprint.stages[use.stage].components[use.component].get("type") == "network"
        ),
        None,
    )
    if cidr is None or OVERLAP not in codes or NAME_COLLISION in codes:
        return None
    return _finding(NETWORK, _NETWORK, Location(field=f"parameters.{cidr}"), "info")


def existing_failed() -> Finding:
    """``BLUEPRINT-EXISTING-001`` beside the findings of the stages already there (D4)."""
    return _finding(EXISTING, _EXISTING, None, "info")


def others_unchecked(place: str) -> Finding:
    """``BLUEPRINT-EXISTING-002`` at the directory of another environment of project.yaml, or
    at ``envs/``, whose names are not all known (plan Z1.3.9b, D4)."""
    return _finding(OTHERS, OTHERS_MESSAGE, Location(path=place), "info")


__all__ = [
    "EXISTING",
    "NAME",
    "NETWORK",
    "OTHERS",
    "OTHERS_MESSAGE",
    "SET",
    "STAGE_TAKEN",
    "existing_failed",
    "network_hint",
    "others_unchecked",
    "parse_sets",
    "stage_collisions",
    "stage_taken",
    "typed",
    "unknown_blueprint",
]
