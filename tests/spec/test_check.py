"""The text check of spec.yaml: secrets, YAML constructs, field paths, messages (plan Z1.3.1).

Secret-shaped values are built at run time, never written in a file (invariant 8).
"""

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain import human_file
from infra.domain.results import Failed
from infra.domain.spec import rules
from infra.domain.spec.base import _SpecModel
from infra.domain.spec.check import SPEC, check_stack_text, stack_in
from infra.domain.spec.models import FIELD_NAMES
from infra.domain.tenancy.check import TENANCY
from infra.domain.tenancy.secrets import render_path
from spec.spec_repo import SHOWN, TEXT, TODAY, catalogs, check, edit, tenancy

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def _hidden(findings: object, secret: str) -> None:
    text = repr(findings)
    assert secret not in text
    assert secret[4:] not in text


def test_a_secret_in_a_comment() -> None:
    stack, findings, _ = check(edit(("spec:\n", f"spec:  # {AWS_KEY}\n")))
    assert stack is not None  # the model is valid; the finding still fails the file
    assert [(f.code, f.source) for f in findings] == [("SPEC-SECRET-002", "spec")]
    _hidden(findings, AWS_KEY)
    with pytest.raises(Failed):
        stack_in((stack, findings, _), tenancy(), catalogs(), today=TODAY)


def test_a_secret_in_a_value() -> None:
    _, findings, _ = check(edit(('"platform-team"', f'"{AWS_KEY}"')))
    assert {f.code for f in findings} == {"SPEC-SECRET-002", "INPUT-SCHEMA-001"}
    _hidden(findings, AWS_KEY)


def test_a_secret_hidden_by_an_escape() -> None:
    escaped = "\\x41" + AWS_KEY[1:]
    _, findings, _ = check(edit(('"platform-team"', f'"{escaped}"')))
    assert [f.code for f in findings].count("SPEC-SECRET-002") == 1
    _hidden(findings, AWS_KEY)


@pytest.mark.parametrize(
    "key", ["token", "password", "clientSecret", "aws_secret_access_key", "scw_access_key"]
)
def test_a_key_named_like_a_credential(key: str) -> None:
    _, findings, _ = check(TEXT + f'  {key}: "x"\n')
    by_code = {f.code: f for f in findings}
    assert set(by_code) == {"SPEC-SECRET-001", "INPUT-SCHEMA-001"}
    assert by_code["SPEC-SECRET-001"].location is not None
    assert by_code["SPEC-SECRET-001"].location.field == "spec.<key>"
    assert "reference" in by_code["SPEC-SECRET-001"].message


@pytest.mark.parametrize(
    "construct",
    [
        ('owner: "platform-team"', 'owner: &o "platform-team"'),
        ('dataClass: "internal"', 'dataClass: !!str "internal"'),
        ('region: "eu-west-1"', 'region: !region "eu-west-1"'),
    ],
)
def test_yaml_constructs(construct: tuple[str, str]) -> None:
    stack, findings, _ = check(edit(construct))
    assert stack is None
    assert [(f.code, f.source) for f in findings] == [("INPUT-YAML-002", "input")]


def test_spec_field_names_are_shown() -> None:
    assert render_path(("spec", "dataClass"), FIELD_NAMES) == "spec.dataClass"
    assert render_path(("spec", "dependsOn", 1), FIELD_NAMES) == "spec.dependsOn[1]"
    assert render_path(("spec", "dataClass")) == "spec.<key>"  # tenancy names by default


@pytest.mark.parametrize("field", ["owner", "client"])
def test_a_missing_field_named_like_a_neighbours_value(field: str) -> None:
    """``stage: owner`` without ``owner`` points at metadata.owner (condition 2)."""
    lines = [line for line in TEXT.splitlines(keepends=True) if f"  {field}:" not in line]
    text = edit(('stage: "net"', f'stage: "{field}"'), text="".join(lines))
    _, findings, _ = check(text)
    assert [(f.code, f.location.field if f.location else None) for f in findings] == [
        ("INPUT-SCHEMA-001", f"metadata.{field}")
    ]


def test_a_missing_cloud_names_the_field() -> None:
    """Condition 3: the message names cloud; tenancy keeps "type or method"."""
    _, findings, _ = check(edit(('  cloud: "aws"\n', "")))
    (finding,) = findings
    assert finding.location is not None
    assert finding.location.field == "spec.cloud"
    assert finding.message == "This field is required: cloud selects the platform of the stage."
    assert TENANCY.selector_missing(("backend", "type")) == human_file.SELECTOR_MISSING
    assert "type or method" in human_file.SELECTOR_MISSING


class _Sized(_SpecModel):
    size: float


def test_infinity_is_a_finding_not_an_exception() -> None:
    """1e400 is inf in YAML 1.2; the spec models refuse it (plan Z1.3.1, D13)."""
    model, findings, _ = human_file.check_text("size: 1e400\n", SHOWN, _Sized, SPEC)
    assert model is None
    assert [(f.code, f.message) for f in findings] == [
        ("INPUT-SCHEMA-001", "Must be a finite number.")
    ]


def test_eval_scenario_bootstrap_other_project_and_a_key() -> None:
    """The unit test of the Z1.12.3 scenario: a bootstrap stage, another project's metadata
    and an AWS key give exit code 1 with three codes and no value in the output."""
    shown = SHOWN.replace("/net/", "/bootstrap/")
    text = edit(
        ('stage: "net"', 'stage: "bootstrap"'),
        ('project: "shop"', 'project: "zqproj"'),
        ("spec:\n", f"spec:  # {AWS_KEY}\n"),
    )
    with pytest.raises(Failed) as caught:
        stack_in(check_stack_text(text, shown), tenancy(), catalogs(), today=TODAY)
    findings = caught.value.findings
    assert {f.code for f in findings} == {rules.STAGE, rules.CONTEXT, "SPEC-SECRET-002"}
    assert exit_code_for(findings) == 1
    _hidden(findings, AWS_KEY)
    assert AWS_KEY not in str(caught.value)
    assert all("zqproj" not in f.message for f in findings)


def test_a_scaleway_access_key_in_spec_yaml() -> None:
    """Plan Z1.2.8b, W10: the pattern of the key covers spec.yaml too."""
    key = "SC" + "W" + "Q7" * 8 + "Z"
    _, findings, _ = check(edit(("spec:\n", f"spec:  # {key}\n")))
    assert [f.code for f in findings] == ["SPEC-SECRET-002"]
    _hidden(findings, key)
