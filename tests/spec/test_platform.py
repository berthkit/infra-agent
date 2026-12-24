"""The rule of the catalogue (plan Z1.3.4, D4; review r1, conditions 3-6, 12, 15).

The second half of the criterion: "a field a cloud does not support gives an error of
validation, not a silent gap". Each case has its code, ``Location.path``, the line and
the field's path. Hits and misses use the real catalogues of the package and test
catalogues edited from the real AWS data (``catalog.catalog_data``).
"""

import ast
import datetime as dt
import inspect
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

import infra
from catalog.catalog_data import catalog, data, postgres_fields
from infra.domain import human_file
from infra.domain.catalog.models import (
    AWS_SERVICES,
    PRIORITY_ASPECTS,
    SERVICE_PARAMETERS,
    AwsService,
    Catalogs,
    FieldVersions,
    ModuleSupport,
)
from infra.domain.results import Failed, Finding
from infra.domain.spec import check as check_module
from infra.domain.spec import environment as environment_module
from infra.domain.spec.check import SPEC, check_stack_text, stack_findings, stack_in
from infra.domain.spec.environment import StageFile, stacks_in
from infra.domain.spec.models import Stack
from infra.domain.spec.platform import (
    CATALOG_FIELD,
    CATALOG_TYPE,
    CATALOG_VALUE,
    REGION_DATA,
    SUPPORT_LEAD_DAYS,
    VERSION_ENDED,
    VERSION_ENDING,
    component_findings,
    platform_rules,
    region_rule,
    version_findings,
    version_rule,
)
from spec.eu_data import named_sources
from spec.spec_repo import (
    DATA_SHOWN,
    DATA_TEXT,
    SHOWN,
    TEXT,
    TODAY,
    catalogs,
    edit,
    failures,
    tenancy,
)

PG = "spec.components[0]"
BUCKET = "spec.components[1]"


def _line(text: str, needle: str) -> int:
    """The line of the only occurrence of ``needle`` in ``text``."""
    assert text.count(needle) == 1, needle
    return text[: text.index(needle)].count("\n") + 1


def _stack(text: str = DATA_TEXT, shown: str = DATA_SHOWN) -> tuple[Stack, human_file.Locate]:
    stack, findings, parsed = check_stack_text(text, shown)
    assert stack is not None, findings
    assert parsed is not None
    return stack, human_file.locator(parsed, SPEC)


def _rule(
    text: str = DATA_TEXT, with_catalogs: Catalogs | None = None, shown: str = DATA_SHOWN
) -> list[Finding]:
    stack, locate = _stack(text, shown)
    return platform_rules(stack, catalogs() if with_catalogs is None else with_catalogs, locate)


def _where(found: list[Finding]) -> list[tuple[str, str | None, int | None, str | None]]:
    return [
        (
            f.code,
            f.location.path if f.location else None,
            f.location.line if f.location else None,
            f.location.field if f.location else None,
        )
        for f in found
    ]


def _aws(value: Any) -> Catalogs:
    return MappingProxyType({"aws": catalog(value)})


# --- misses: the fixtures and the page pass ------------------------------------------------


@pytest.mark.parametrize(("text", "shown"), [(DATA_TEXT, DATA_SHOWN), (TEXT, SHOWN)])
def test_the_fixtures_pass_the_catalogue_of_aws(text: str, shown: str) -> None:
    stack, locate = _stack(text, shown)
    assert platform_rules(stack, catalogs(), locate) == []
    assert (
        stack_in(check_stack_text(text, shown), tenancy(), catalogs(), today=TODAY).value == stack
    )


def test_the_environment_of_the_fixtures_passes() -> None:
    files = [StageFile(DATA_SHOWN, check_stack_text(DATA_TEXT, DATA_SHOWN))]
    files.append(StageFile(SHOWN, check_stack_text(TEXT, SHOWN)))
    assert sorted(stacks_in(files, tenancy(), catalogs(), today=TODAY).value) == ["data", "net"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('version: "16"', 'version: "15"'),
        ('version: "16"', 'version: "17"'),
        ('size: "small"', 'size: "medium"'),
        ('size: "small"', 'size: "large"'),
        ("storageGb: 20", "storageGb: 65535"),
        ("retentionDays: 7", "retentionDays: 35"),
        ("highAvailability: false", "highAvailability: true"),
    ],
)
def test_values_within_the_catalogue_of_aws_pass(old: str, new: str) -> None:
    assert _rule(edit((old, new), text=DATA_TEXT)) == []


# --- hits on AWS: SPEC-CATALOG-003 ---------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "field", "says"),
    [
        ("storageGb: 20", "storageGb: 15", "storageGb", "from 20 to 65536 GiB on aws"),
        ("storageGb: 20", "storageGb: 65540", "storageGb", "from 20 to 65536 GiB on aws"),
        ('version: "16"', 'version: "14"', "version", '"15", "16", "17"'),
        ('version: "16"', 'version: "13"', "version", '"15", "16", "17"'),
        ('version: "16"', 'version: "19"', "version", '"15", "16", "17"'),
    ],
)
def test_values_outside_the_catalogue_of_aws(old: str, new: str, field: str, says: str) -> None:
    text = edit((old, new), text=DATA_TEXT)
    found = _rule(text)
    assert _where(found) == [(CATALOG_VALUE, DATA_SHOWN, _line(text, new), f"{PG}.{field}")]
    message = found[0].message
    if "GiB" in says:
        assert "Not within the limits of aws: from 20 to 65536 GiB." in message
    else:
        assert f"Not offered on aws: use one of {says}," in message
    assert "docs/catalog.md" in message


def test_the_stage_fails_with_every_finding() -> None:
    text = edit(
        ("storageGb: 20", "storageGb: 15"), ('version: "16"', 'version: "14"'), text=DATA_TEXT
    )
    with pytest.raises(Failed) as caught:
        stack_in(check_stack_text(text, DATA_SHOWN), tenancy(), catalogs(), today=TODAY)
    assert [(f.code, f.location.field if f.location else None) for f in caught.value.findings] == [
        (CATALOG_VALUE, f"{PG}.version"),  # canonical order: by line
        (CATALOG_VALUE, f"{PG}.storageGb"),
    ]


# --- hits: SPEC-CATALOG-002 (unsupported and without an assessment) ------------------------


def _unsupported(key: str, milestone: str | None = "M5.9") -> Catalogs:
    value = data()
    fields = (
        postgres_fields(value)
        if key in postgres_fields(value)
        else value["components"]["bucket"]["supported"]["fields"]
    )
    fields[key] = {
        "kind": "unsupported",
        "reason": "The platform keeps no versions of objects.",
        "milestone": milestone,
    }
    _drop_unused_sources(value)
    return _aws(value)


def _drop_unused_sources(value: Any) -> None:
    used: set[str] = set()
    for entry in value["components"].values():
        for field in entry["supported"].get("fields", {}).values():
            used.update(field.get("sources", []))
    used.update(value["cost"]["sources"])
    used.update(value["regions"]["sources"])
    for allowed in value["modules"].values():  # the lists of types (Z1.3.3b)
        used.update(allowed["sources"])
    naming = value["naming"] or {"kinds": {}, "bucketNamespace": None}  # Z1.3.6
    for rules in naming["kinds"].values():
        used.update(rules["sources"])
    used.update((naming["bucketNamespace"] or {"sources": []})["sources"])
    used.update((value["tags"] or {"sources": []})["sources"])  # Z1.3.6d
    for source in list(value["sources"]):
        if source not in used:
            del value["sources"][source]


def test_an_unsupported_field_with_a_value() -> None:
    found = _rule(with_catalogs=_unsupported("lifecycle.noncurrentExpireAfterDays"))
    needle = "noncurrentExpireAfterDays: 90"
    field = f"{BUCKET}.lifecycle.noncurrentExpireAfterDays"
    assert _where(found) == [(CATALOG_FIELD, DATA_SHOWN, _line(DATA_TEXT, needle), field)]
    assert found[0].message == (
        "Not supported on aws (planned: M5.9): The platform keeps no versions of objects. "
        "Remove the value or use another platform for this stage. See docs/catalog.md."
    )


def test_an_unsupported_field_with_null_passes() -> None:
    """D4: null means "not used"; the data stage has expireAfterDays: null."""
    assert _rule(with_catalogs=_unsupported("lifecycle.expireAfterDays")) == []


def test_an_unsupported_field_without_a_milestone() -> None:
    found = _rule(with_catalogs=_unsupported("versioning", milestone=None))
    assert _where(found) == [
        (CATALOG_FIELD, DATA_SHOWN, _line(DATA_TEXT, "versioning: true"), f"{BUCKET}.versioning")
    ]
    assert found[0].message.startswith("Not supported on aws: The platform")


def test_a_field_without_an_assessment_fails_closed() -> None:
    """D4: a missing entry is a finding, never a silent pass; its own text (condition 12)."""
    value = data()
    del postgres_fields(value)["highAvailability"]
    del value["sources"]["rds-multi-az"]
    found = _rule(with_catalogs=_aws(value))
    needle = "highAvailability: false"
    assert _where(found) == [
        (CATALOG_FIELD, DATA_SHOWN, _line(DATA_TEXT, needle), f"{PG}.highAvailability")
    ]
    assert "has no entry for this field" in found[0].message
    assert "fail-closed" in found[0].message
    assert "Not supported on" not in found[0].message


# --- hits: SPEC-CATALOG-001 ----------------------------------------------------------------


def test_a_planned_type_gives_one_finding_at_its_type() -> None:
    """Condition 3: the path and line through platform_rules, with a test catalogue of aws."""
    value = data()
    value["components"]["postgres"]["supported"] = {"status": "planned", "milestone": "MD.6"}
    _drop_unused_sources(value)
    found = _rule(with_catalogs=_aws(value))
    line = _line(DATA_TEXT, 'type: "postgres"')
    assert _where(found) == [(CATALOG_TYPE, DATA_SHOWN, line, f"{PG}.type")]
    assert found[0].message == (
        "postgres is not supported on aws in this version (planned: MD.6); use another "
        "platform for this stage or wait for that milestone. See docs/catalog.md."
    )


def test_the_types_of_the_eu_provider() -> None:
    """Condition 3: the real scaleway.yaml through component_findings. The bucket has a
    module and passes its fields (Z1.3.4b); every other type is planned, without field
    findings."""
    scaleway = catalogs()["scaleway"]
    stack, _ = _stack()
    net, _ = _stack(TEXT, SHOWN)
    kinds = []
    for component in (*stack.spec.components, *net.spec.components):
        kinds.append(component.type)
        found = component_findings(component, scaleway)
        if component.type == "bucket":
            assert found == []
            continue
        assert [(path, code) for path, code, _ in found] == [(("type",), CATALOG_TYPE)]
        assert "(planned: MD.6)" in found[0][2]
        assert "on scaleway in this version" in found[0][2]
    assert set(kinds) == {"bucket", "network", "postgres"}


def test_a_type_without_an_entry() -> None:
    value = data()
    del value["components"]["bucket"]
    _drop_unused_sources(value)
    found = _rule(with_catalogs=_aws(value))
    line = _line(DATA_TEXT, 'type: "bucket"')
    assert _where(found) == [(CATALOG_TYPE, DATA_SHOWN, line, f"{BUCKET}.type")]
    assert found[0].message.startswith("bucket has no entry in the catalogue of aws")


def test_a_platform_without_a_catalogue() -> None:
    """Condition 4: an empty map is a finding at spec.cloud, not a pass."""
    found = _rule(with_catalogs=MappingProxyType({}))
    line = _line(DATA_TEXT, 'cloud: "aws"')
    assert _where(found) == [(CATALOG_TYPE, DATA_SHOWN, line, "spec.cloud")]
    only_scaleway = MappingProxyType({"scaleway": catalogs()["scaleway"]})
    assert _where(_rule(with_catalogs=only_scaleway)) == _where(found)


# --- the caller (conditions 3, 4) ----------------------------------------------------------


def test_a_catalogue_under_another_key_is_a_bug_of_the_caller() -> None:
    stack, locate = _stack()
    wrong = MappingProxyType({"aws": catalogs()["scaleway"]})
    with pytest.raises(ValueError, match="under the key of another platform"):
        platform_rules(stack, wrong, locate)


@pytest.mark.parametrize(
    ("module", "name"),
    [
        (check_module, "stack_findings"),
        (check_module, "stack_in"),
        (environment_module, "stacks_in"),
    ],
)
def test_catalogs_have_no_default(module: object, name: str) -> None:
    parameter = inspect.signature(getattr(module, name)).parameters["catalogs"]
    assert parameter.default is inspect.Parameter.empty
    # Plan Z1.3.5, D1: the day is named and required, like the catalogues.
    today = inspect.signature(getattr(module, name)).parameters["today"]
    assert today.default is inspect.Parameter.empty
    assert today.kind is inspect.Parameter.KEYWORD_ONLY


def test_the_rule_runs_outside_the_layout_of_a_stage() -> None:
    """Condition 4: without the client's rules (dirs is None) the catalogue still runs."""
    text = edit(("storageGb: 20", "storageGb: 15"), text=DATA_TEXT)
    shown = "projects/shop/spec.yaml"
    found = stack_findings(check_stack_text(text, shown), tenancy(), catalogs(), today=TODAY)
    assert (CATALOG_VALUE, f"{PG}.storageGb") in [
        (f.code, f.location.field if f.location else None) for f in found
    ]


def test_stacks_in_reports_the_catalogue_with_the_environment() -> None:
    """Integration: SPEC-CATALOG-* with the rules between stages, in one Failed."""
    data_text = edit(('version: "16"', 'version: "14"'), text=DATA_TEXT)
    files = [StageFile(DATA_SHOWN, check_stack_text(data_text, DATA_SHOWN))]  # no net stage
    with pytest.raises(Failed) as caught:
        stacks_in(files, tenancy(), catalogs(), today=TODAY)
    codes = {f.code for f in caught.value.findings}
    assert {CATALOG_VALUE, "SPEC-DEPENDS-002"} <= codes


# --- messages and order (conditions 6, 12, 15) ---------------------------------------------


def test_messages_carry_no_value_from_the_file() -> None:
    """Invariant 9: sentinels in the name, the version and the size of the disk."""
    text = edit(
        ('name: "db"', 'name: "qqsentinel"'),
        ('version: "16"', 'version: "91"'),
        ("storageGb: 20", "storageGb: 99995"),
        text=DATA_TEXT,
    )
    found = _rule(text)
    assert [f.code for f in found] == [CATALOG_VALUE, CATALOG_VALUE]
    for finding in found:
        assert "qqsentinel" not in finding.message
        assert "91" not in finding.message
        assert "99995" not in finding.message


def _planned_postgres() -> Catalogs:
    value = data()
    value["components"]["postgres"]["supported"] = {"status": "planned", "milestone": "MD.6"}
    _drop_unused_sources(value)
    return _aws(value)


def _without_bucket() -> Catalogs:
    value = data()
    del value["components"]["bucket"]
    _drop_unused_sources(value)
    return _aws(value)


def _without_storage() -> Catalogs:
    value = data()
    del postgres_fields(value)["storageGb"]
    _drop_unused_sources(value)
    return _aws(value)


@pytest.mark.parametrize(
    ("make", "code"),
    [
        (_planned_postgres, CATALOG_TYPE),
        (_without_bucket, CATALOG_TYPE),
        (lambda: MappingProxyType({}), CATALOG_TYPE),
        (lambda: _unsupported("lifecycle.noncurrentExpireAfterDays"), CATALOG_FIELD),
        (_without_storage, CATALOG_FIELD),
    ],
    ids=["a planned type", "a type without an entry", "no catalogue", "unsupported", "no entry"],
)
def test_messages_of_types_and_fields_carry_no_value_from_the_file(make: Any, code: str) -> None:
    """Invariant 9 for SPEC-CATALOG-001 and -002 (review of the implementation r1, remark 5):
    sentinels in the names of both components and in the values of the fields that give
    these findings, absent from every message and every Location.field."""
    sentinels = ("qqsentineldb", "qqsentinelassets", "99995", "36493")
    text = edit(
        ('name: "db"', 'name: "qqsentineldb"'),
        ('name: "assets"', 'name: "qqsentinelassets"'),
        ("storageGb: 20", "storageGb: 99995"),
        ("noncurrentExpireAfterDays: 90", "noncurrentExpireAfterDays: 36493"),
        text=DATA_TEXT,
    )
    found = _rule(text, make())
    assert code in [f.code for f in found]
    for finding in found:
        field = finding.location.field if finding.location else ""
        for sentinel in sentinels:
            assert sentinel not in finding.message, (finding.code, sentinel)
            assert sentinel not in (field or ""), (finding.code, sentinel)


def test_the_allowed_values_have_a_fixed_order() -> None:
    """Condition 6: versions rise by number and sizes follow Size, whatever the file's order."""
    value = data()
    versions = postgres_fields(value)["version"]["versions"]
    postgres_fields(value)["version"]["versions"] = dict(reversed(list(versions.items())))
    sizes = postgres_fields(value)["size"]["sizes"]
    postgres_fields(value)["size"]["sizes"] = dict(reversed(list(sizes.items())))
    reordered = _aws(value)
    text = edit(('version: "16"', 'version: "14"'), text=DATA_TEXT)
    assert _rule(text, reordered) == _rule(text)
    assert '"15", "16", "17"' in _rule(text)[0].message


def test_the_findings_come_in_canonical_order() -> None:
    text = edit(
        ("storageGb: 20", "storageGb: 15"),
        ('version: "16"', 'version: "14"'),
        ("retentionDays: 7", "retentionDays: 1"),
        text=DATA_TEXT,
    )
    found = _rule(text)
    assert found == sorted(found, key=Finding.sort_key)
    assert [f.location.field if f.location else None for f in found] == [
        f"{PG}.version",
        f"{PG}.storageGb",
    ]


def test_the_rule_reads_only_the_axis_supported() -> None:
    """Condition 15, ADR-038: regions and cost do not change the result."""
    value = data()
    value["regions"]["dataClasses"]["personal"]["regions"] = ["eu-north-1"]
    value["regions"]["known"] = {"kind": "any"}
    value["cost"]["source"] = "unknown"
    text = edit(("storageGb: 20", "storageGb: 15"), text=DATA_TEXT)
    assert _rule(text, _aws(value)) == _rule(text)
    assert _rule(DATA_TEXT, _aws(value)) == []


def _equivalents(platform: str, variant: str) -> Any:
    """The data of ``platform`` with another axis equivalent (plan Z2.7b.1, condition 9):
    empty, every service none, or the opposite of the packaged one, with every planned type
    full. Of Z2.7b.1c: the other options recommended with the effects turned, or no profile. The
    switches, which follow the options, are gone from every variant."""
    value = data(platform)
    used = set(named_sources([value["equivalents"], value["switches"]]))
    value["switches"] = {}
    source = value["cost"]["sources"][0]
    option = {
        **dict.fromkeys(("id", "target", "component", "milestone", "note", "parameters")),
        "profile": None,
        "value": "none",
        "differences": [],
        "sources": [source],
    }
    full = {**option, "id": "other", "target": "Other", "value": "full"}
    types: dict[AwsService, str] = {s: "postgres" for s in AWS_SERVICES if "postgres" in s}
    types["vpc"] = "network"
    same = {"state": "same", "sources": [source], "reason": None}
    chosen = {
        s: {**full, "component": kind, "parameters": dict.fromkeys(SERVICE_PARAMETERS[s], same)}
        for s, kind in types.items()
    }
    if variant == "no profile":
        chosen = {s: {**e["options"][0], "profile": None} for s, e in value["equivalents"].items()}
    if variant == "turned":
        _turn(value["equivalents"])
    else:
        value["equivalents"] = {
            service: _only(option if variant == "none" else chosen.get(service, option))
            for service in (AWS_SERVICES if variant != "empty" else ())
        }
    for unused in used - set(named_sources({k: v for k, v in value.items() if k != "sources"})):
        del value["sources"][unused]
    return value


def _only(option: dict[str, Any]) -> dict[str, Any]:
    chosen = {"option": option["id"], "aspects": [], "conditions": [], "weaker": []}
    recommended = dict.fromkeys(PRIORITY_ASPECTS, chosen if option["id"] else None)
    return {"recommended": recommended, "options": [option]}


def _turn(equivalents: Any) -> None:
    """Every loss a gain, no protective aspect known, and the other option recommended."""
    for service in (e for e in equivalents.values() if len(e["options"]) > 1):
        for entry in (entry for o in service["options"] for entry in o["profile"].values()):
            if "text" not in entry:
                entry.update(effect="unknown", differences=[], sources=[])
            elif entry["effect"] == "loss":
                entry["effect"] = "gain"
        for chosen in service["recommended"].values():
            (other,) = {option["id"] for option in service["options"]} - {chosen["option"]}
            chosen.update(option=other, conditions=[], weaker=["outside-infra"])


@pytest.mark.parametrize("variant", ["empty", "none", "opposite", "turned", "no profile"])
@pytest.mark.parametrize("case", ["a bucket", "a planned type", "a network", "a field"])
def test_the_axis_equivalent_does_not_change_the_findings(case: str, variant: str) -> None:
    """The criterion of Z2.7b.1: validation reads only the axis supported. The whole findings
    are equal: full opens no planned type, and none closes no bucket; nor does it read a switch."""
    text = edit(("storageGb: 20", "storageGb: 15"), text=DATA_TEXT)
    if case != "a field":
        eu = (('cloud: "aws"', 'cloud: "scaleway"'), ('"eu-west-1"', '"fr-par"'))
        text = edit(*eu, text=TEXT if case == "a network" else DATA_TEXT)
        head, item, rest = text.partition('    - type: "postgres"\n')
        postgres, bucket_item, bucket = rest.partition('    - type: "bucket"\n')
        text = head + (bucket_item + bucket if case == "a bucket" else item + postgres)
    expected = {"a bucket": [], "a field": [CATALOG_VALUE]}.get(case, [CATALOG_TYPE])
    changed = MappingProxyType({p: catalog(_equivalents(p, variant)) for p in catalogs()})
    found = _rule(text)
    assert [finding.code for finding in found] == expected
    assert _rule(text, changed) == found


# Who reads the axis equivalent in src/infra (plan Z2.7b.1, condition 10): the model and the
# check of the file. A new reader joins this list on purpose; no rule of validation may.
EQUIVALENT_READERS = {
    "domain/catalog/models.py": {"Catalog", "DifferenceFact", "Equivalent", "_parameters_problem"},
    "domain/spec/platform.py": {
        "_equivalent_problems",
        "_protection_problem",
        "_recommendation_problems",
        "_weaker",
    },
}


def _names_equivalents(node: ast.AST) -> bool:
    if isinstance(node, ast.ImportFrom) and node.module == "infra.domain.catalog.models":
        return "ParameterState" in [alias.name for alias in node.names]
    # A function that takes an option reads its profile, or what is weaker (Z2.7b.1c).
    if isinstance(node, ast.arg) and "EquivalentOption" in ast.dump(node):
        return True
    named = (getattr(node, key, None) for key in ("attr", "id", "arg", "value"))
    axis = {"equivalents", "concerns", "recommended", "switches"}
    return bool(axis & {name for name in named if isinstance(name, str)})


def test_only_the_check_of_the_file_reads_the_axis_equivalent() -> None:
    root = Path(inspect.getfile(infra)).parent
    readers: dict[str, set[str]] = {}
    for path in root.rglob("*.py"):
        # A report has its own switches, and test_readiness_boundary.py holds that this package
        # never reaches the catalogue.
        if path.parent == root / "domain" / "readiness":
            continue
        for top in ast.parse(path.read_text(encoding="utf-8")).body:
            if any(_names_equivalents(node) for node in ast.walk(top)):
                name = getattr(top, "name", "module level")
                readers.setdefault(path.relative_to(root).as_posix(), set()).add(name)
    assert readers == EQUIVALENT_READERS


def test_the_order_of_the_file_does_not_change_the_findings() -> None:
    """Condition 6: components and keys in reverse order give the same findings, sorted."""
    text = edit(
        ("storageGb: 20", "storageGb: 15"), ('version: "16"', 'version: "14"'), text=DATA_TEXT
    )
    postgres_item, bucket_item = '    - type: "postgres"\n', '    - type: "bucket"\n'
    head, _, rest = text.partition(postgres_item)
    postgres, _, bucket = rest.partition(bucket_item)
    keys: list[str] = []  # each key of the postgres item with the lines nested under it
    for line in postgres.splitlines(keepends=True):
        if line.startswith("      ") and not line.startswith("       "):
            keys.append(line)
        else:
            keys[-1] += line
    reordered = (
        head
        + bucket_item
        + bucket
        + "    - "
        + "".join(reversed(keys)).lstrip()
        + ('      type: "postgres"\n')
    )
    assert check_stack_text(reordered, DATA_SHOWN)[1] == []
    found, again = _rule(text), _rule(reordered)
    assert again == sorted(again, key=Finding.sort_key)
    assert sorted((f.code, f.message) for f in again) == sorted((f.code, f.message) for f in found)
    # The keys are reversed, so storageGb now comes before version.
    assert [f.location.field if f.location else None for f in again] == [
        "spec.components[1].storageGb",
        "spec.components[1].version",
    ]


def test_eval_scenario_catalogue() -> None:
    """The scenario of Z1.12.3 for the catalogue (plan Z1.3.4, step 8(b)): storageGb 10 and
    version "14" on AWS give SPEC-CATALOG-003 at both fields, without the values."""
    text = edit(
        ("storageGb: 20", "storageGb: 10"), ('version: "16"', 'version: "14"'), text=DATA_TEXT
    )
    with pytest.raises(Failed) as caught:
        stack_in(check_stack_text(text, DATA_SHOWN), tenancy(), catalogs(), today=TODAY)
    found = caught.value.findings
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        (CATALOG_VALUE, f"{PG}.version"),
        (CATALOG_VALUE, f"{PG}.storageGb"),
    ]
    assert '"15", "16", "17"' in found[0].message
    assert "from 20 to 65536 GiB" in found[1].message
    assert not any("14" in f.message or "10 " in f.message for f in found)


# --- values and null (review of the implementation r1, remark 1; condition 5) -------------


def _network_field(key: str, assessment: dict[str, Any]) -> Catalogs:
    value = data()
    value["components"]["network"]["supported"]["fields"][key] = assessment
    return _aws(value)


@pytest.mark.parametrize(
    ("key", "allowed", "source", "within", "outside", "needle"),
    [
        (
            "egress",
            "none",
            "nat-pricing",
            edit(('egress: "nat"', 'egress: "none"'), text=TEXT),
            TEXT,
            'egress: "nat"',
        ),
        (
            "cidr",
            "10.0.0.0/20",
            "vpc-cidr",
            TEXT,
            edit(('cidr: "10.0.0.0/20"', 'cidr: "10.1.0.0/20"'), text=TEXT),
            'cidr: "10.1.0.0/20"',
        ),
    ],
    ids=["an enumeration", "a text"],
)
def test_the_values_of_the_platform(
    key: str, allowed: str, source: str, within: str, outside: str, needle: str
) -> None:
    """A value the list of the platform does not hold gives SPEC-CATALOG-003; one it holds
    passes. The packaged catalogues use no values yet."""
    catalogs_ = _network_field(
        key, {"kind": "values", "values": [allowed], "sources": [source], "note": None}
    )
    assert _rule(within, catalogs_, SHOWN) == []
    found = _rule(outside, catalogs_, SHOWN)
    line = _line(outside, needle)
    assert _where(found) == [(CATALOG_VALUE, SHOWN, line, f"spec.components[0].{key}")]
    assert found[0].message == (
        f'Not offered on aws: use one of "{allowed}", or another platform for this stage. '
        "See docs/catalog.md."
    )


def _expire_after_days(assessment: dict[str, Any]) -> Catalogs:
    value = data()
    fields = value["components"]["bucket"]["supported"]["fields"]
    fields["lifecycle.expireAfterDays"] = {
        **assessment,
        "sources": ["tf-aws-s3-lifecycle"],
        "note": None,
    }
    return _aws(value)


_DAYS = {"kind": "range", "min": 1, "max": 30, "unit": "days"}


@pytest.mark.parametrize(
    "assessment",
    [_DAYS, {"kind": "values", "values": ["30"]}, {"kind": "any"}],
    ids=["range", "values", "any"],
)
def test_null_passes_every_assessment(assessment: dict[str, Any]) -> None:
    """D4: null means "not used"; the data stage has expireAfterDays: null. The load refuses
    values on a number (test_load); this test catalogue skips the load, so the case shows that
    the rule reads null before the kind of the assessment."""
    assert _rule(with_catalogs=_expire_after_days(assessment)) == []


def test_a_number_outside_a_range_next_to_null() -> None:
    """The same field and range as above: a number within passes, one outside does not."""
    catalogs_ = _expire_after_days(_DAYS)
    within = edit(("expireAfterDays: null", "expireAfterDays: 30"), text=DATA_TEXT)
    assert _rule(within, catalogs_) == []
    outside = edit(("expireAfterDays: null", "expireAfterDays: 31"), text=DATA_TEXT)
    found = _rule(outside, catalogs_)
    line = _line(outside, "expireAfterDays: 31")
    field = f"{BUCKET}.lifecycle.expireAfterDays"
    assert _where(found) == [(CATALOG_VALUE, DATA_SHOWN, line, field)]
    assert found[0].message == (
        "Not within the limits of aws: from 1 to 30 days. Use a value within them or another "
        "platform for this stage. See docs/catalog.md."
    )


# --- SPEC-REGION-002: the region for the class of data (plan Z1.3.5, D4; condition 6) -----


def _regions(stack_text: str, with_catalogs: Catalogs | None = None) -> list[Finding]:
    stack, locate = _stack(stack_text)
    return region_rule(stack, catalogs() if with_catalogs is None else with_catalogs, locate)


_LONDON = edit(('region: "eu-west-1"', 'region: "eu-west-2"'), text=DATA_TEXT)


def test_personal_data_outside_the_regions_of_the_eu() -> None:
    """The hit: personal in London. Through stack_in it comes with SPEC-REGION-001, because
    client.yaml of the fixture does not allow the region either."""
    found = _regions(_LONDON)
    line = _line(_LONDON, 'region: "eu-west-2"')
    assert _where(found) == [(REGION_DATA, DATA_SHOWN, line, "spec.region")]
    assert found[0].message == (
        "The class of data of this stage (dataClass) may be kept on aws only in "
        '"eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-3": '
        "choose one of these regions, or correct dataClass if the stage keeps no such data. "
        "See docs/catalog.md."
    )
    assert "eu-west-2" not in found[0].message
    codes = {f.code for f in failures(_LONDON, DATA_SHOWN)}
    assert codes == {REGION_DATA, "SPEC-REGION-001"}


def test_personal_data_in_a_region_of_the_eu_passes() -> None:
    assert _regions(DATA_TEXT) == []


def test_internal_data_outside_the_list_of_personal_passes() -> None:
    internal = edit(('dataClass: "personal"', 'dataClass: "internal"'), text=_LONDON)
    assert _regions(internal) == []


def test_the_rule_reads_the_list_of_the_catalogue() -> None:
    """Condition 6: another list in the catalogue changes the result."""
    value = data()
    value["regions"]["dataClasses"]["personal"]["regions"] = ["eu-north-1"]
    found = _regions(DATA_TEXT, _aws(value))
    assert [f.code for f in found] == [REGION_DATA]
    assert 'only in "eu-north-1":' in found[0].message
    value["regions"]["dataClasses"]["personal"]["regions"] = ["eu-west-2"]
    assert _regions(_LONDON, _aws(value)) == []


def test_a_class_of_data_without_an_entry_fails_closed() -> None:
    """Condition 6: a copy of the catalogue without the class gives the finding."""
    value = data()
    del value["regions"]["dataClasses"]["personal"]
    found = _regions(DATA_TEXT, _aws(value))
    assert _where(found) == [
        (REGION_DATA, DATA_SHOWN, _line(DATA_TEXT, 'region: "eu-west-1"'), "spec.region")
    ]
    assert "allows no region" in found[0].message
    assert "fail-closed" in found[0].message


# Plan Z1.2.8c, D5 (review r1, condition 7): a region outside its platform's known regions.
SCW_REGIONS = '"fr-par", "it-mil", "nl-ams", "pl-waw"'


def _eu_regions(region: str, data_class: str = "personal") -> list[Finding]:
    text = edit(
        ('cloud: "aws"', 'cloud: "scaleway"'),
        ('region: "eu-west-1"', f'region: "{region}"'),
        ('dataClass: "personal"', f'dataClass: "{data_class}"'),
        text=DATA_TEXT,
    )
    return _regions(text)


@pytest.mark.parametrize("data_class", ["internal", "personal"])
def test_a_region_the_eu_provider_does_not_have(data_class: str) -> None:
    """The hit: one SPEC-REGION-002 with the catalogue's list, sorted, and no word on the
    class of data; never the region from the file."""
    found = _eu_regions("fr-pra", data_class)
    assert _where(found) == [(REGION_DATA, DATA_SHOWN, _line(DATA_TEXT, "region:"), "spec.region")]
    assert found[0].message == (
        f"This region is not a region of scaleway in its catalogue: {SCW_REGIONS}. Choose one "
        "of these regions, or correct spec.cloud if the stage belongs to another platform. "
        "See docs/catalog.md."
    )
    assert "fr-pra" not in found[0].message
    assert "dataClass" not in found[0].message


@pytest.mark.parametrize("region", ["fr-par", "it-mil", "nl-ams", "pl-waw"])
def test_a_region_of_the_eu_provider_passes(region: str) -> None:
    assert _eu_regions(region) == []


def test_a_region_outside_known_and_the_class_of_data() -> None:
    """A trial catalogue whose list of personal is narrower than known: a known region
    outside it keeps the message of the class of data."""
    value = data("scaleway")
    value["regions"]["dataClasses"]["personal"]["regions"] = ["fr-par"]
    eu = MappingProxyType({**catalogs(), "scaleway": catalog(value)})
    text = edit(
        ('cloud: "aws"', 'cloud: "scaleway"'),
        ('region: "eu-west-1"', 'region: "nl-ams"'),
        text=DATA_TEXT,
    )
    (found,) = _regions(text, eu)
    assert found.message.startswith("The class of data of this stage (dataClass) may be kept")
    (unknown,) = _regions(text.replace('"nl-ams"', '"fr-pra"'), eu)
    assert unknown.message.startswith("This region is not a region of scaleway")


def test_a_platform_without_a_catalogue_gives_no_region_finding() -> None:
    """SPEC-CATALOG-001 reports the missing catalogue at spec.cloud."""
    assert _regions(_LONDON, MappingProxyType({})) == []


# --- SPEC-VERSION-001 and -002: the end of standard support (plan Z1.3.5, D2; cond. 5, 8) --

_FIFTEEN = edit(('version: "16"', 'version: "15"'), text=DATA_TEXT)
_END_15 = dt.date(2028, 2, 29)  # the end of standard support of "15" in aws.yaml


def _versions(
    day: dt.date, text: str = _FIFTEEN, with_catalogs: Catalogs | None = None
) -> list[Finding]:
    stack, locate = _stack(text)
    return version_rule(stack, catalogs() if with_catalogs is None else with_catalogs, day, locate)


@pytest.mark.parametrize(
    ("days", "expected"),
    [(-181, []), (-180, [VERSION_ENDING]), (0, [VERSION_ENDING]), (1, [VERSION_ENDED])],
    ids=["end-181", "end-180", "end", "end+1"],
)
def test_the_boundaries_of_the_end_of_support(days: int, expected: list[str]) -> None:
    """The date in the catalogue is the last day of standard support; never both codes."""
    found = _versions(_END_15 + dt.timedelta(days=days))
    assert [f.code for f in found] == expected
    for finding in found:
        line = _line(_FIFTEEN, 'version: "15"')
        assert _where([finding]) == [(finding.code, DATA_SHOWN, line, f"{PG}.version")]
        assert finding.severity == ("error" if finding.code == VERSION_ENDED else "warning")


def test_the_messages_of_the_end_of_support() -> None:
    ending = _versions(_END_15)[0].message
    assert ending == (
        "The standard support of this version on aws ends on 2028-02-29: plan the change of "
        "version before that day; after that day the platform may charge for extended "
        "support (RDS Extended Support on aws) or upgrade the version on its own. "
        "See docs/catalog.md."
    )
    ended = _versions(_END_15 + dt.timedelta(days=1))[0].message
    assert ended.startswith("The standard support of this version on aws ended on 2028-02-29;")
    assert ended.endswith('Change version to one of "16", "17". See docs/catalog.md.')


def test_the_list_holds_only_supported_versions_in_rising_order() -> None:
    value = data()
    versions = postgres_fields(value)["version"]["versions"]
    postgres_fields(value)["version"]["versions"] = dict(reversed(list(versions.items())))
    after = dt.date(2029, 3, 1)  # 15 and 16 have ended
    found = _versions(after, with_catalogs=_aws(value))
    assert 'one of "17".' in found[0].message
    assert found == _versions(after)


def test_the_list_holds_a_version_on_the_last_day_of_its_support() -> None:
    """The end of another version is its last supported day, as for the version itself."""
    found = _versions(dt.date(2029, 2, 28))  # the end of standard support of "16"
    assert 'one of "16", "17".' in found[0].message


def test_no_supported_version_left() -> None:
    found = _versions(dt.date(2030, 3, 1), edit(('version: "16"', 'version: "17"'), text=DATA_TEXT))
    assert [f.code for f in found] == [VERSION_ENDED]
    assert "No version has standard support on aws any more." in found[0].message
    assert "one of" not in found[0].message


def test_a_version_outside_the_catalogue_is_the_catalogues_finding() -> None:
    text = edit(('version: "16"', 'version: "14"'), text=DATA_TEXT)
    assert _versions(dt.date(2031, 1, 1), text) == []
    found = stack_findings(
        check_stack_text(text, DATA_SHOWN), tenancy(), catalogs(), today=dt.date(2031, 1, 1)
    )
    assert {f.code for f in found} >= {CATALOG_VALUE}
    assert not {f.code for f in found} & {VERSION_ENDED, VERSION_ENDING}


def test_no_version_finding_for_a_planned_type_or_without_a_catalogue() -> None:
    late = dt.date(2031, 1, 1)
    assert _versions(late, with_catalogs=_planned_postgres()) == []
    assert _versions(late, with_catalogs=MappingProxyType({})) == []
    stack, _ = _stack(_FIFTEEN)
    assert version_findings(stack.spec.components[0], catalogs()["scaleway"], late) == []


def test_version_findings_of_one_component() -> None:
    """The rule of one component, for the parameters of blueprints (Z1.3.10)."""
    stack, _ = _stack(_FIFTEEN)
    postgres, bucket = stack.spec.components
    found = version_findings(postgres, catalogs()["aws"], _END_15)
    assert [(path, severity, code) for path, severity, code, _ in found] == [
        (("version",), "warning", VERSION_ENDING)
    ]
    assert version_findings(bucket, catalogs()["aws"], _END_15) == []


def test_today_is_a_date_not_a_datetime() -> None:
    stack, locate = _stack(_FIFTEEN)
    moment = dt.datetime(2026, 11, 25, tzinfo=dt.UTC)
    with pytest.raises(TypeError, match="not a datetime"):
        version_rule(stack, catalogs(), moment, locate)
    with pytest.raises(TypeError, match="not a datetime"):
        stack_in(check_stack_text(_FIFTEEN, DATA_SHOWN), tenancy(), catalogs(), today=moment)
    with pytest.raises(TypeError, match="not a datetime"):
        stacks_in([], tenancy(), catalogs(), today=moment)


def test_a_warning_reaches_the_caller_and_an_error_fails() -> None:
    """D3: the warning comes with the model; after the end the error comes in Failed."""
    result = stack_in(check_stack_text(_FIFTEEN, DATA_SHOWN), tenancy(), catalogs(), today=_END_15)
    assert [f.code for f in result.warnings] == [VERSION_ENDING]
    assert result.value.spec.components[0].type == "postgres"
    with pytest.raises(Failed) as caught:
        stack_in(
            check_stack_text(_FIFTEEN, DATA_SHOWN),
            tenancy(),
            catalogs(),
            today=_END_15 + dt.timedelta(days=1),
        )
    assert [f.code for f in caught.value.findings] == [VERSION_ENDED]


def test_the_day_of_the_tests_gives_no_warning_of_a_version() -> None:
    """Condition 8: TODAY is a literal far enough before the earliest end of support, so the
    tests that load the fixtures stay independent of the refresh of the catalogue."""
    ends = [
        entry.standard_support_end
        for catalog_ in catalogs().values()
        for component in catalog_.components.values()
        if isinstance(component.supported, ModuleSupport)
        for field in component.supported.fields.values()
        if isinstance(field, FieldVersions)
        for entry in field.versions.values()
    ]
    assert TODAY + dt.timedelta(days=SUPPORT_LEAD_DAYS) < min(ends), (
        "spec_repo.TODAY is now within SUPPORT_LEAD_DAYS of the end of a version in the "
        "catalogue: move TODAY to a day before the new horizon"
    )
