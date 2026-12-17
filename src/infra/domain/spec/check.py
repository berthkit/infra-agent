"""Check spec.yaml from its text (plan Z1.3.1, D4, D8, D11, D12; plan Z1.3.2, D7, D9).

The adapter that reads the file is ``infra.adapters.fs`` (``infra validate``, plan Z1.3.9;
ADR-028). Here: the text and the file's path relative to the root of the client
repository, in POSIX form as written on disk, give the model and every finding.

``check_stack_text`` runs the shared check of a human's file (``infra.domain.human_file``),
the place of the file and the rules of one file. ``stack_in`` adds the rules against
client.yaml and project.yaml and the rules of the catalogue of the stage's platform
(``platform.py``, plan Z1.3.4, D4; plan Z1.3.5, D4, D2) and of the names of resources
(``names.py``, plan Z1.3.6, D5), and raises ``Failed`` with every
finding of the file when one is an error; otherwise it returns the stack with its warnings
(``Validated``, plan Z1.3.5, D3).
The rules between the stages of an environment are in ``environment.py`` (plan Z1.3.3).
The catalogues have no default: a caller without them cannot reach a model (review r1 of
plan Z1.3.4, condition 4).
"""

import datetime as dt
from collections.abc import Mapping

from infra.domain import human_file
from infra.domain.catalog.models import Catalogs
from infra.domain.human_file import FileCheck, HumanFile, Validated, raise_findings
from infra.domain.results import Finding
from infra.domain.spec.models import FIELD_NAMES, Stack
from infra.domain.spec.names import name_rule
from infra.domain.spec.platform import platform_rules, region_rule, require_date, version_rule
from infra.domain.spec.rules import file_rules, place_rule, stage_dirs, tenancy_rules
from infra.domain.tenancy.check import Tenancy
from infra.domain.yaml_input import DataPath

KEY_NAME_CODE = "SPEC-SECRET-001"
VALUE_CODE = "SPEC-SECRET-002"
_UNREACHABLE = "a file without findings must have validated"

_CREDENTIALS = "a secret goes into spec.yaml only as a reference, never as a value."
# ADR-037: the budget is per environment in project.yaml, not per stage (plan Z1.3.1, D12).
_BUDGET = (
    "spec.yaml has no budget: the budget belongs to the environment in project.yaml "
    "(ADR-037). Remove this field."
)
# ADR-008, ADR-046 (changes of 2026-12-03): notification routes are per project and per
# environment in project.yaml, never per stage (plan Z1.3.7, D9).
_MONITORING = (
    "spec.yaml has no notification routes: routes are in project.yaml, in the project's "
    "section monitoring or an environment's (ADR-008). Remove this field."
)
_OTHER_CLOUDS = (
    " Other clouds are not supported in this version (ADR-027); see docs/formats/spec.md."
)
_CLOUD_MISSING = "This field is required: cloud selects the platform of the stage."
_TYPE_MISSING = (
    "This field is required: type selects the kind of component (network, postgres or bucket)."
)
_SELECTOR = ("spec", "cloud")


# Known names of fields that components do not have (plan Z1.3.2, D7): protections that
# are always on, fields of one platform only, and other names of existing fields. The
# names and texts are fixed data, never input, so they may appear in a message.
_SEE = " See docs/formats/spec.md."
_ALWAYS_PRIVATE = "Not a field: a bucket is always private, with public access blocked." + _SEE
_ALWAYS_ENCRYPTED = "Not a field: encryption at rest is always on." + _SEE
_ALWAYS_PROTECTED = (
    "Not a field: resources with data are always protected from deletion (prevent_destroy)." + _SEE
)
_ONE_PLATFORM = (
    "Not supported: this exists on one platform only, and the fields of a component mean "
    "the same on every platform." + _SEE
)
_HIGH_AVAILABILITY = (
    "Unknown field: use highAvailability (true or false) for a standby with automatic "
    "failover." + _SEE
)
# Fields of the network of one platform (plan Z1.3.3, D10). The texts are true in any type
# of component (review r1, condition 11): a network has no such fields either.
_NETWORK_OF_MODULE = (
    "Not a field: subnets, security groups and their identifiers come from the network "
    "module of each platform. A database takes its network as network: "
    '{ref: "stage.<stage>.<network>.privateNetwork"}.' + _SEE
)
_NEVER_PUBLIC = (
    "Not a field: no component is ever publicly accessible. A database is reached only "
    "from its private network (network: {ref: …}), and a bucket is always private." + _SEE
)
COMPONENT_HINTS: Mapping[str, str] = {
    "subnets": _NETWORK_OF_MODULE,
    "subnetIds": _NETWORK_OF_MODULE,
    "subnetId": _NETWORK_OF_MODULE,
    "dbSubnetGroupName": _NETWORK_OF_MODULE,
    "vpc": _NETWORK_OF_MODULE,
    "vpcId": _NETWORK_OF_MODULE,
    "vpcSecurityGroupIds": _NETWORK_OF_MODULE,
    "securityGroups": _NETWORK_OF_MODULE,
    "securityGroupIds": _NETWORK_OF_MODULE,
    "privateNetwork": _NETWORK_OF_MODULE,
    "privateNetworkId": _NETWORK_OF_MODULE,
    "publiclyAccessible": _NEVER_PUBLIC,
    "multiAz": _HIGH_AVAILABILITY,
    "multi_az": _HIGH_AVAILABILITY,
    "public": _ALWAYS_PRIVATE,
    "publicAccess": _ALWAYS_PRIVATE,
    "encrypted": _ALWAYS_ENCRYPTED,
    "encryption": _ALWAYS_ENCRYPTED,
    "storageEncrypted": _ALWAYS_ENCRYPTED,
    "deletionProtection": _ALWAYS_PROTECTED,
    "crossAccount": _ONE_PLATFORM,
    "zones": _ONE_PLATFORM,
    "azs": _ONE_PLATFORM,
    "availabilityZones": _ONE_PLATFORM,
    "allocatedStorage": "Unknown field: use storageGb, the allocated disk in GB." + _SEE,
}


def _in_component(path: DataPath) -> bool:
    """A field of a component, at any depth: spec.components[i]. …"""
    return len(path) >= 4 and path[:2] == ("spec", "components") and isinstance(path[2], int)


def _unknown_field(path: DataPath) -> str | None:
    if _in_component(path):
        name = path[-1]
        return COMPONENT_HINTS.get(name) if isinstance(name, str) else None
    if path in {("monitoring",), ("spec", "monitoring")}:
        return _MONITORING
    budget = bool(path) and path[-1] == "budget"
    at_envelope = len(path) == 1 or (len(path) == 2 and path[0] in {"metadata", "spec"})
    return _BUDGET if budget and at_envelope else None


def _other_variant(path: DataPath) -> str:
    return _OTHER_CLOUDS if path == _SELECTOR else ""


def _selector_missing(path: DataPath) -> str:
    if path == _SELECTOR:
        return _CLOUD_MISSING
    if len(path) == 4 and _in_component(path) and path[-1] == "type":
        return _TYPE_MISSING
    return human_file.SELECTOR_MISSING


SPEC = HumanFile(
    source="spec",
    key_name_code=KEY_NAME_CODE,
    value_code=VALUE_CODE,
    credentials=_CREDENTIALS,
    field_names=FIELD_NAMES,
    quote_example="16",  # version: 16 is the usual case in spec.yaml (plan Z1.3.2, D9)
    unknown_field=_unknown_field,
    other_variant=_other_variant,
    selector_missing=_selector_missing,
)


def check_stack_text(text: str, shown: str) -> FileCheck[Stack]:
    """The check of one spec.yaml: the shared file check, its place and its own rules.

    ``shown`` is the file's path relative to the root of the client repository, in POSIX
    form and spelled as on disk (the adapter's job, Z1.3.9).
    """
    stack, findings, parsed = human_file.check_text(text, shown, Stack, SPEC)
    findings = [*findings, *place_rule(shown)]
    if stack is not None and parsed is not None:
        findings.extend(file_rules(stack, shown, human_file.locator(parsed, SPEC)))
    return stack, findings, parsed


def stack_findings(
    check: FileCheck[Stack], tenancy: Tenancy, catalogs: Catalogs, *, today: dt.date
) -> list[Finding]:
    """Every finding of the checked file within its client, project and platform.

    ``tenancy`` must be the project of the file's place: a file paired with another
    project's tenancy is a bug of the caller (review r1 of the plan, condition 5).
    ``catalogs`` are the catalogues by platform (``infra.adapters.catalog``); the rule of
    the catalogue runs for every file with a model, also outside the layout of a stage
    (review r1 of plan Z1.3.4, condition 4). ``today`` is the day of the check, given by
    the caller (the CLI gives the date in UTC, Z1.3.9): the domain reads no clock (plan
    Z1.3.5, D1), and it has no default, like ``catalogs``.
    """
    require_date(today)
    stack, findings, parsed = check
    found = list(findings)
    if parsed is not None:
        dirs = stage_dirs(parsed.path)
        if dirs is not None and dirs.project_dir != tenancy.project_dir:
            msg = "the tenancy belongs to another project than the spec.yaml"
            raise ValueError(msg)
        if stack is not None:
            locate = human_file.locator(parsed, SPEC)
            if dirs is not None:
                found.extend(tenancy_rules(stack, tenancy.client, tenancy.project, dirs, locate))
            found.extend(platform_rules(stack, catalogs, locate))
            found.extend(region_rule(stack, catalogs, locate))
            found.extend(version_rule(stack, catalogs, today, locate))
            found.extend(name_rule(stack, tenancy, catalogs, dirs, locate))
    return found


def stack_in(
    check: FileCheck[Stack], tenancy: Tenancy, catalogs: Catalogs, *, today: dt.date
) -> Validated[Stack]:
    """The checked stack within its client, project and platform, with its warnings;
    raises ``Failed`` with every finding, warnings included, when one is an error
    (``stack_findings``; plan Z1.3.5, D3). The rules between stages are
    ``environment.stacks_in``."""
    stack = check[0]
    warnings = raise_findings(stack_findings(check, tenancy, catalogs, today=today))
    if stack is None:  # no error means the model validated
        raise RuntimeError(_UNREACHABLE)
    return Validated(stack, warnings)


__all__ = [
    "COMPONENT_HINTS",
    "KEY_NAME_CODE",
    "SPEC",
    "VALUE_CODE",
    "check_stack_text",
    "stack_findings",
    "stack_in",
]
