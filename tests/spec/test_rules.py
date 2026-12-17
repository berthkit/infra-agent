"""Rules of spec.yaml: reserved stages, dependsOn, place and context (plan Z1.3.1, D4, D5).

Each rule has a hit and a miss. Context findings carry no value from the file, no
directory name and no value from client.yaml or project.yaml (review r1, condition 12):
the tests write marker values and look for them in every message and field path.
"""

import dataclasses
import datetime as dt

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain import human_file
from infra.domain.results import Failed, Finding
from infra.domain.spec import rules
from infra.domain.spec.check import SPEC, check_stack_text, stack_findings, stack_in
from infra.domain.tenancy.check import Tenancy
from spec.eu_data import eu_file, eu_tenancy, stage_file
from spec.spec_repo import (
    DATA_SHOWN,
    DATA_TEXT,
    SHOWN,
    TEXT,
    TODAY,
    catalogs,
    check,
    edit,
    failures,
    load,
    tenancy,
    warnings_of,
)
from spec.test_environment import bucket


def _codes(findings: tuple[Finding, ...] | list[Finding]) -> list[tuple[str, str | None]]:
    return [(f.code, f.location.field if f.location else None) for f in findings]


def _stage(stage: str) -> tuple[str, str]:
    """The fixture with another stage, in that stage's directory."""
    return edit(('stage: "net"', f'stage: "{stage}"')), SHOWN.replace("/net/", f"/{stage}/")


@pytest.mark.parametrize("stage", ["bootstrap", "bootstrap-dev", "bootstrapx"])
def test_reserved_stages(stage: str) -> None:
    found = failures(*_stage(stage))
    assert _codes(found) == [(rules.STAGE, "metadata.stage")]
    if stage != "bootstrap":  # the message names the reserved prefix itself
        assert stage not in found[0].message


@pytest.mark.parametrize("stage", ["boot", "boots", "net-bootstrap"])
def test_other_stages_are_not_reserved(stage: str) -> None:
    assert load(*_stage(stage)).metadata.stage == stage


@pytest.mark.parametrize(
    ("depends", "index"),
    [('["net"]', 0), ('["db", "bootstrap-dev"]', 1), ('["bootstrap"]', 0)],
)
def test_depends_on_itself_or_bootstrap(depends: str, index: int) -> None:
    found = failures(TEXT + f"  dependsOn: {depends}\n")
    assert _codes(found) == [(rules.DEPENDS, f"spec.dependsOn[{index}]")]


def test_depends_on_other_stages() -> None:
    assert load(TEXT + '  dependsOn: ["db", "boot"]\n').spec.depends_on == ("db", "boot")


MARK = "zq"  # a marker that occurs in no message


@pytest.mark.parametrize(
    ("field", "old"),
    [("project", '"shop"'), ("environment", '"dev"'), ("stage", '"net"')],
)
def test_metadata_differs_from_the_directory(field: str, old: str) -> None:
    value = f"{MARK}{field}"[:20]
    found = failures(edit((f"{field}: {old}", f'{field}: "{value}"')))
    codes = _codes(found)
    assert (rules.CONTEXT, f"metadata.{field}") in codes
    if field == "environment":  # zqenvironment is also not in project.yaml
        assert codes == [
            (rules.CONTEXT, "metadata.environment"),
            (rules.ENVIRONMENT, "metadata.environment"),
        ]
    else:
        assert codes == [(rules.CONTEXT, f"metadata.{field}")]
    for finding in found:
        assert MARK not in finding.message
        assert old.strip('"') not in finding.message


def test_metadata_client_differs_from_client_yaml() -> None:
    found = failures(edit(('client: "acme"', f'client: "{MARK}client"')))
    assert _codes(found) == [(rules.CONTEXT, "metadata.client")]
    assert MARK not in found[0].message
    assert "acme" not in found[0].message


def test_directory_spelled_in_another_case() -> None:
    """``stages/Net`` with ``stage: net``: an error, not the same stage on NTFS or APFS."""
    found = failures(TEXT, SHOWN.replace("/net/", "/Net/"))
    assert _codes(found) == [(rules.CONTEXT, "metadata.stage")]
    assert "Net" not in found[0].message


@pytest.mark.parametrize(
    "shown",
    [
        "projects/shop/envs/dev/stages/net/sub/spec.yaml",
        "projects/shop/envs/dev/stages/net/stack.yaml",
        "projects/shop/envs/dev/stages/spec.yaml",
        "projects/shop/bootstrap/spec.yaml",
        "projects/shop/envs/dev/spec.yaml",
        "spec.yaml",
        "project/shop/envs/dev/stages/net/spec.yaml",
    ],
)
def test_a_file_outside_the_layout(shown: str) -> None:
    found = failures(TEXT, shown)
    assert [f.code for f in found] == [rules.CONTEXT]
    location = found[0].location
    assert location is not None
    assert (location.path, location.line, location.field) == (shown, None, None)
    assert "shop" not in found[0].message


def test_stage_dirs_takes_exactly_the_stage_layout() -> None:
    assert rules.stage_dirs(SHOWN) == rules.StageDirs("shop", "dev", "net")
    assert rules.stage_dirs("projects/shop/envs/dev/stages/net/sub/spec.yaml") is None


@pytest.mark.parametrize(
    "shown",
    [
        "./projects/shop/envs/dev/stages/net/spec.yaml",
        "projects//shop/envs/dev/stages/net/spec.yaml",
        "projects/shop/envs/dev/stages/net/./spec.yaml",
        "projects/shop/envs/dev/stages/net/spec.yaml/",
    ],
)
def test_stage_dirs_takes_only_the_exact_spelling(shown: str) -> None:
    # A path that only normalizes to the layout is outside it, and Location.path takes
    # canonical paths only, so the caller's error is loud, never a pass (review r1 of the
    # implementation, note 2).
    assert rules.stage_dirs(shown) is None
    with pytest.raises(ValueError, match="canonical"):
        check_stack_text(TEXT, shown)


def test_environment_not_in_project_yaml() -> None:
    shown = SHOWN.replace("/dev/", f"/{MARK}env/")
    found = failures(edit(('environment: "dev"', f'environment: "{MARK}env"')), shown)
    assert _codes(found) == [(rules.ENVIRONMENT, "metadata.environment")]
    assert MARK not in found[0].message


def test_environment_in_project_yaml() -> None:
    shown = SHOWN.replace("/dev/", "/prod/")
    assert load(edit(('environment: "dev"', 'environment: "prod"')), shown).metadata.environment


AWS_REGION_MESSAGE = (
    "This region is not among the client's allowed AWS regions in client.yaml "
    "(clouds.aws.regions); add it there or correct the spec."
)


def test_region_outside_client_yaml() -> None:
    found = failures(edit(('region: "eu-west-1"', 'region: "us-east-2"')))
    assert _codes(found) == [(rules.REGION, "spec.region")]
    # Plan Z1.2.8c, D4 (review r1, condition 6): the message of AWS keeps its bytes.
    assert found[0].message == AWS_REGION_MESSAGE
    assert "us-east-2" not in found[0].message
    assert "eu-west-1" not in found[0].message


def test_region_without_aws_in_client_yaml_fails_closed() -> None:
    own = tenancy()
    client = own.client.model_copy(
        update={"clouds": own.client.clouds.model_copy(update={"aws": None})}
    )
    other = dataclasses.replace(own, client=client)
    with pytest.raises(Failed) as caught:
        stack_in(check(), other, catalogs(), today=TODAY)
    assert _codes(caught.value.findings) == [(rules.REGION, "spec.region")]


# --- SPEC-REGION-001 per platform (plan Z1.2.8c, D4; review r1, condition 6) ---------------


def _eu_region(region: str, own: Tenancy | None = None) -> list[Finding]:
    file = eu_file("aa", bucket("uploads"), region=region)
    stack, _, parsed = file.check
    assert stack is not None
    assert parsed is not None
    client = (own or eu_tenancy()).client
    return rules.allowed_region_rule(stack, client, human_file.locator(parsed, SPEC))


def test_a_region_of_the_eu_provider_outside_client_yaml() -> None:
    """The hit: pl-waw is a region of scaleway, but not in clouds.scaleway.regions."""
    found = _eu_region("pl-waw")
    assert _codes(found) == [(rules.REGION, "spec.region")]
    assert found[0].message == (
        "This region is not among the client's allowed Scaleway regions in client.yaml "
        "(clouds.scaleway.regions); add it there or correct the spec."
    )
    assert "pl-waw" not in found[0].message


@pytest.mark.parametrize("region", ["fr-par", "nl-ams"])
def test_a_region_of_the_eu_provider_in_client_yaml(region: str) -> None:
    assert _eu_region(region) == []


def test_a_client_without_the_section_of_the_eu_provider_fails_closed() -> None:
    """The client of s3 has clouds.aws only: no region of scaleway is allowed."""
    found = _eu_region("fr-par", tenancy())
    assert _codes(found) == [(rules.REGION, "spec.region")]
    assert "clouds.scaleway.regions" in found[0].message


def test_an_aws_stage_reads_only_the_section_of_aws() -> None:
    """A region of AWS listed nowhere in clouds.aws.regions is no pass through scaleway's."""
    file = stage_file("aa", bucket("uploads"), env="dev", region="eu-west-3")
    stack, _, parsed = file.check
    assert stack is not None
    assert parsed is not None
    found = rules.allowed_region_rule(stack, eu_tenancy().client, human_file.locator(parsed, SPEC))
    assert [f.message for f in found] == [AWS_REGION_MESSAGE]


def test_a_platform_without_a_section_in_client_yaml_fails_loudly() -> None:
    stack, _, parsed = eu_file("aa", bucket("uploads")).check
    assert stack is not None
    assert parsed is not None
    other = stack.model_copy(update={"spec": stack.spec.model_copy(update={"cloud": "zz"})})
    with pytest.raises(RuntimeError, match="without its section in client"):
        rules.allowed_region_rule(other, eu_tenancy().client, human_file.locator(parsed, SPEC))


def test_every_finding_comes_at_once_sorted() -> None:
    text = edit(
        ('client: "acme"', 'client: "zqother"'),
        ('stage: "net"', 'stage: "bootstrap"'),
        ('region: "eu-west-1"', 'region: "us-east-2"'),
        text=TEXT + '  dependsOn: ["bootstrap"]\n',
    )
    found = failures(text)
    assert sorted(_codes(found)) == sorted(
        [
            (rules.CONTEXT, "metadata.client"),
            (rules.CONTEXT, "metadata.stage"),
            (rules.STAGE, "metadata.stage"),
            (rules.DEPENDS, "spec.dependsOn[0]"),
            (rules.REGION, "spec.region"),
        ]
    )
    assert list(found) == sorted(found, key=Finding.sort_key)


def test_stack_in_refuses_another_projects_tenancy() -> None:
    other = Tenancy(tenancy().client, tenancy().project, "projects/other")
    with pytest.raises(ValueError, match="another project"):
        stack_in(check(), other, catalogs(), today=TODAY)


def test_stack_in_with_a_file_outside_the_layout_reports_the_place() -> None:
    other = Tenancy(tenancy().client, tenancy().project, "projects/other")
    with pytest.raises(Failed) as caught:
        stack_in(
            check_stack_text(TEXT, "projects/shop/bootstrap/spec.yaml"),
            other,
            catalogs(),
            today=TODAY,
        )
    assert [f.code for f in caught.value.findings] == [rules.CONTEXT]


# --- SPEC-BACKUP-001: retention in production (plan Z1.3.5, D6; review r1, condition 2) ---


def _data_in(environment: str, *, metadata: str | None = None, days: int = 7) -> tuple[str, str]:
    """The data stage in the directory of ``environment``, with ``metadata`` (default: the
    same environment) in metadata.environment and ``days`` of retention."""
    text = edit(
        ('environment: "dev"', f'environment: "{metadata or environment}"'),
        ("retentionDays: 7", f"retentionDays: {days}"),
        text=DATA_TEXT,
    )
    return text, DATA_SHOWN.replace("/envs/dev/", f"/envs/{environment}/")


RETENTION = "spec.components[0].backup.retentionDays"


def test_short_retention_in_production() -> None:
    found = failures(*_data_in("prod", days=6))
    assert _codes(found) == [(rules.BACKUP, RETENTION)]
    assert found[0].message == (
        "A database of a production environment (production: true in project.yaml) keeps "
        "automated backups for at least 7 days (AWS Security Hub RDS.11); set "
        "backup.retentionDays to 7 or more."
    )


def test_seven_days_in_production_pass() -> None:
    assert load(*_data_in("prod", days=7)).spec.components


def test_short_retention_outside_production_passes() -> None:
    assert load(*_data_in("dev", days=1)).spec.components


@pytest.mark.parametrize(
    ("directory", "metadata"), [("prod", "dev"), ("dev", "prod")], ids=["dir", "metadata"]
)
def test_production_from_either_the_directory_or_the_metadata(
    directory: str, metadata: str
) -> None:
    """The stricter of the two counts: a mismatch never lets a short retention through."""
    found = failures(*_data_in(directory, metadata=metadata, days=6))
    assert _codes(found) == [
        (rules.BACKUP, RETENTION),
        (rules.CONTEXT, "metadata.environment"),
    ]


def test_an_environment_outside_project_yaml_gives_no_backup_finding() -> None:
    found = failures(*_data_in("qa", days=1))
    assert _codes(found) == [(rules.ENVIRONMENT, "metadata.environment")]


def test_only_a_database_has_a_retention() -> None:
    """The network stage and the bucket of the data stage give nothing in production."""
    net = edit(('environment: "dev"', 'environment: "prod"'))
    assert load(net, SHOWN.replace("/envs/dev/", "/envs/prod/")).spec.components
    found = failures(*_data_in("prod", days=1))
    assert [f.location.field if f.location else None for f in found] == [RETENTION]


# --- SPEC-LIFECYCLE-001: expiry of versions without versioning (plan Z1.3.5, D7) ----------

NONCURRENT = "spec.components[1].lifecycle.noncurrentExpireAfterDays"
_SUSPENDED = edit(("versioning: true", "versioning: false"), text=DATA_TEXT)


def test_expiry_of_versions_without_versioning_is_a_warning() -> None:
    found = warnings_of(_SUSPENDED, DATA_SHOWN)
    assert _codes(found) == [(rules.LIFECYCLE, NONCURRENT)]
    assert found[0].severity == "warning"
    assert found[0].message == (
        "noncurrentExpireAfterDays acts only on a bucket whose versioning was on and is now "
        "suspended; on a bucket that never had versioning it does nothing, so set it to null "
        "there."
    )


def test_no_expiry_of_versions_without_versioning_passes() -> None:
    text = edit(
        ("noncurrentExpireAfterDays: 90", "noncurrentExpireAfterDays: null"), text=_SUSPENDED
    )
    assert load(text, DATA_SHOWN).spec.components
    assert load(DATA_TEXT, DATA_SHOWN).spec.components  # versioning: true with 90


def test_the_warning_travels_with_an_error() -> None:
    found = failures(edit(('client: "acme"', 'client: "zqother"'), text=_SUSPENDED), DATA_SHOWN)
    assert _codes(found) == [(rules.CONTEXT, "metadata.client"), (rules.LIFECYCLE, NONCURRENT)]


# --- the eval scenarios of Z1.12.3 (plan Z1.3.5, definition of done; condition 12) --------


@pytest.mark.parametrize(
    ("text", "shown", "day", "code", "exit_code"),
    [
        (
            edit(('region: "eu-west-1"', 'region: "eu-west-2"'), text=DATA_TEXT),
            DATA_SHOWN,
            TODAY,
            "SPEC-REGION-002",
            1,
        ),
        (*_data_in("prod", days=6), TODAY, rules.BACKUP, 1),
        (
            edit(('version: "16"', 'version: "15"'), text=DATA_TEXT),
            DATA_SHOWN,
            dt.date(2028, 3, 1),
            "SPEC-VERSION-001",
            1,
        ),
        (
            edit(('version: "16"', 'version: "15"'), text=DATA_TEXT),
            DATA_SHOWN,
            dt.date(2028, 2, 1),
            "SPEC-VERSION-002",
            0,
        ),
        (_SUSPENDED, DATA_SHOWN, TODAY, rules.LIFECYCLE, 0),
    ],
    ids=[
        "personal-in-london",
        "retention-6-in-prod",
        "version-ended",
        "version-ending",
        "expiry-no-versioning",
    ],
)
def test_eval_scenarios(text: str, shown: str, day: dt.date, code: str, exit_code: int) -> None:
    """Errors give exit code 1 without a model; warnings give exit code 0 with the model."""
    try:
        result = stack_in(check(text, shown), tenancy(), catalogs(), today=day)
    except Failed as failed:
        findings = failed.findings
    else:
        findings = result.warnings
        assert result.value.metadata.stage == "data"
    assert code in [f.code for f in findings]
    assert exit_code_for(findings) == exit_code


_SECOND = '    - type: "network"\n      name: "state"\n'
_SECOND += '      cidr: "10.0.16.0/20"\n      egress: "none"\n'


@pytest.mark.parametrize(
    ("text", "index"),
    [
        (edit(('name: "main"', 'name: "log"')), 0),
        (edit(('name: "main"', 'name: "state"')), 0),
        (edit(('name: "main"', 'name: "trail"')), 0),
        (TEXT + _SECOND, 1),
    ],
    ids=["log", "state", "trail", "second"],
)
def test_a_component_reserved_for_bootstrap(text: str, index: int) -> None:
    """SPEC-COMPONENT-002 (plan Z1.3.6, D8): a rule of one file, also outside the layout."""
    at = text.index("name:", text.index("  components:"))
    at = text.index("name:", at + 1) if index else at
    line = text.count("\n", 0, at) + 1
    found = failures(text)
    assert [(f.code, f.location.field, f.location.line) for f in found if f.location] == [
        (rules.COMPONENT_RESERVED, f"spec.components[{index}].name", line)
    ]
    assert found[0].message == (
        "The component identifiers log, state, trail are reserved for the resources of the "
        "bootstrap stages, which infra derives from project.yaml (ADR-033); choose another "
        "identifier for this component."
    )
    _, outside, _ = check_stack_text(text, "projects/shop/bootstrap/spec.yaml")
    assert rules.COMPONENT_RESERVED in [f.code for f in outside]


@pytest.mark.parametrize("name", ["state-a", "trails", "states", "logs", "app-log"])
def test_other_component_identifiers_are_not_reserved(name: str) -> None:
    assert load(edit(('name: "main"', f'name: "{name}"'))).spec.components[0].name == name


def test_messages_of_the_codes_of_z1_3_5_carry_no_value_from_the_file() -> None:
    """Invariants 8 and 9 (review r1, condition 9): sentinels in the names, the region, the
    numbers, the version and the blocks; none of them in a message or a field of the six
    codes. Days and lists come from the catalogue."""
    new = {"SPEC-REGION-002", rules.BACKUP, "SPEC-VERSION-001", "SPEC-VERSION-002"}
    new |= {rules.LIFECYCLE, rules.NETWORK}
    data, shown = _data_in("prod", days=3)
    data = edit(
        ('name: "db"', 'name: "qqsentineldb"'),
        ('name: "assets"', 'name: "qqsentinelassets"'),
        ('region: "eu-west-1"', 'region: "eu-west-2"'),
        ('version: "16"', 'version: "15"'),
        ("versioning: true", "versioning: false"),
        ("noncurrentExpireAfterDays: 90", "noncurrentExpireAfterDays: 36493"),
        text=data,
    )
    net = TEXT + '    - type: "network"\n      name: "qqsentinelnet"\n'
    net += '      cidr: "10.0.8.0/21"\n      egress: "none"\n'
    found = [
        finding
        for text, at, day in (
            (data, shown, dt.date(2028, 3, 1)),
            (data, shown, dt.date(2028, 2, 1)),
            (net, SHOWN, TODAY),
        )
        for finding in stack_findings(check(text, at), tenancy(), catalogs(), today=day)
        if finding.code in new
    ]
    assert {f.code for f in found} == new
    for finding in found:
        for sentinel in ("qqsentinel", "eu-west-2", "36493", "10.0.", '"15"', "shop"):
            assert sentinel not in finding.message, (finding.code, sentinel)
            assert sentinel not in (finding.location.field or "" if finding.location else "")
