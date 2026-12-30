"""The sections of a readiness report (plan Z2.7b.2a, M1-M12).

A value that may be missing is a union told apart by one field (``status``, ``value`` or
``kind``), so a mistake is reported at its own place and not once for each variant (M1). A
key is always written; only ``via``, ``targetRegion`` of a mapping and the attributes of a
resource may be left out.

The model holds the shape and the grammar of one value. Rules between sections (an
identifier that does not exist, a fact without a source, a rating without its proof) are not
here: they come with their own codes. ``ORDER`` of a row is the key its list is sorted by.
"""

from typing import Any, ClassVar, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationInfo, field_validator
from pydantic.alias_generators import to_camel

from infra.domain.digests import Sha256Hex
from infra.domain.readiness import values as v
from infra.domain.yaml_input import DataPath


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, alias_generator=to_camel)
    ORDER: ClassVar[tuple[str, ...]] = ("id",)


def _key(row: object) -> tuple[Any, ...]:
    """The sort key of a row: its fields ``ORDER`` (null as an empty text), then all of it, so
    rows with equal keys have one order too."""
    if not isinstance(row, Model):
        return (row,)
    return (*(getattr(row, name) or "" for name in row.ORDER), row.model_dump_json())


def ordered[T](value: T) -> T:
    """The same value with every list in the one order of the report."""
    made: object = value
    if isinstance(value, BaseModel):
        fields = {name: ordered(getattr(value, name)) for name in type(value).model_fields}
        made = value.model_copy(update=fields)
    elif isinstance(value, dict):
        made = {key: ordered(value[key]) for key in sorted(value)}
    elif isinstance(value, tuple):
        made = tuple(sorted((ordered(item) for item in value), key=_key))
    return cast(T, made)


class NotAssessed(Model):
    status: Literal["not_assessed"]
    reason: v.Reason


class Rows[Row: Model](Model):  # a list that was filled in, also an empty one
    status: Literal["assessed"]
    rows: v.Many[Row]


class _Claimed(Model):
    """Where a value comes from, what kind of statement it is and what it stands on."""

    origin: v.Origin
    claim: v.Claim
    sources: v.Distinct[v.Id]


class Statement(_Claimed):
    status: Literal["assessed"]
    text: v.Text


_STATUS = Field(discriminator="status")
_VALUE = Field(discriminator="value")


class Meta(Model):
    report_id: v.Id
    classification: Literal["confidential-customer-account-data"]
    redaction: Literal["collected"]
    mode: v.Mode
    synthetic: StrictBool
    priority: v.Priority
    language: Literal["en", "pl"]
    tool_version: v.Version | None
    catalog_version: v.Version | None
    scan_date: v.Day
    target: Literal["scaleway"]
    target_region: v.Region
    customer: v.Text


class Account(Model):
    ORDER = ("label",)
    label: v.AccountLabel
    role: v.Text


class IdentityCheck(Model):
    status: Literal["assessed"]
    method: v.Text
    result: Literal["match", "mismatch"]
    date: v.Day


class DataReadCheck(Model):  # how it was shown that nobody read the data of the customer
    status: Literal["policy_simulation", "declared"]
    evidence: v.Text


class Scope(Model):
    accounts: v.Many[Account] = Field(min_length=1)
    regions: v.Distinct[v.Region] = Field(min_length=1)
    access: v.Distinct[v.Access] = Field(min_length=1)
    identity_check: IdentityCheck | NotAssessed = _STATUS
    call_list: v.Version | None
    data_read_check: DataReadCheck | NotAssessed = _STATUS
    not_examined: v.Distinct[v.Text]


class Attributes(Model):  # a closed list; an attribute that was not read is left out
    engine: v.Id | None = None
    engine_version: v.Version | None = None
    aurora_mode: v.AuroraMode | None = None
    size_class: v.SizeClass | None = None
    aws_class: v.Version | None = None
    storage_gb: v.Gigabytes | None = None
    versioning: StrictBool | None = None
    encrypted: StrictBool | None = None
    high_availability: StrictBool | None = None


class DataClass(_Claimed):
    value: Literal["internal", "personal"]


class CriticalFunction(_Claimed):
    value: Literal["yes", "no"]


class Undeclared(Model):
    value: Literal["undeclared"]
    origin: v.Origin


class ManagedBy(_Claimed):
    value: Literal["cloudformation", "terraform", "none"]


class Unknown(Model):
    value: Literal["unknown"]
    origin: v.Origin


class DataVolume(_Claimed):
    status: Literal["assessed"]
    size_gb: v.Gigabytes
    object_count: v.Objects | None  # null: the resource holds no objects


class Item(Model):
    id: v.Id
    aws_service: v.Id
    resource_type: v.Id
    region: v.Region
    count: v.Count
    component: v.Component | None
    label: str
    attributes: Attributes
    data_class: DataClass | Undeclared = _VALUE
    critical_function: CriticalFunction | Undeclared = _VALUE
    data_volume: DataVolume | NotAssessed = _STATUS
    managed_by: ManagedBy | Unknown = _VALUE
    origin: v.Origin
    sources: v.Distinct[v.Id]

    @field_validator("label")
    @classmethod
    def _fits_count(cls, value: str, info: ValidationInfo) -> str:
        # Without a valid count its own finding is enough.
        problem = v.label_problem(value, info.data["count"]) if "count" in info.data else None
        if problem is not None:
            raise ValueError(problem)
        return value


class Unassessed(Model):
    ORDER = ("aws_service", "resource_type")
    aws_service: v.Id
    resource_type: v.Id
    count: v.Count
    origin: v.Origin


class Dependency(Model):
    ORDER = ("from_", "to", "kind")
    from_: v.Id = Field(alias="from")
    to: v.Id
    kind: v.Id
    origin: v.Origin


class Inventory(Model):
    items: v.Many[Item]
    unassessed: v.Many[Unassessed]
    dependencies: Rows[Dependency] | NotAssessed = _STATUS


class Difference(Model):
    kind: v.DifferenceKind
    text: v.Text
    sources: v.Distinct[v.Id]


class SwitchOption(Model):  # a setting at one option of the target
    state: v.SwitchState
    basis: v.SwitchBasis | None
    difference: v.Text | None
    caveat: v.Text | None
    sources: v.Distinct[v.Id]


class Switch(Model):  # the facts of one setting, once in the file
    row: v.Seq
    group: v.Id
    name: v.Text
    applies_to: v.Distinct[v.Id]
    aspects: v.Distinct[v.SwitchAspect]
    aws_sources: v.Distinct[v.Id]
    options: dict[v.Id, SwitchOption] = Field(max_length=v.LIST_MAX)
    origin: v.Origin


class SwitchUse(Model):  # whether one resource uses the setting
    ORDER = ("switch",)
    switch: v.Id
    used: v.Used
    origin: v.Origin
    sources: v.Distinct[v.Id]


class NotCompared(Model):  # the service of the resource has no table of settings
    status: Literal["not_compared"]


class SwitchEffect(Model):  # what the customer loses at one option
    ORDER = ("option",)
    option: v.Id
    loses: v.Text
    impact: v.Impact
    blocks_when: v.Text | None


class SwitchAssessment(Model):
    """What a person writes about a setting, away from its facts: infra writes no such entry."""

    ORDER = ("switch",)
    switch: v.Id
    gives: v.Text
    options: v.Many[SwitchEffect]
    origin: Literal["manual"]
    claim: Literal["assessment"]


class Equivalent(_Claimed):
    status: Literal["assessed"]
    value: v.Rating


class ModuleSupport(Model):
    status: Literal["module", "after_parameter_change"]
    module: v.Module
    min_tool_version: v.Version
    origin: v.Origin


class PlannedSupport(Model):
    status: Literal["planned"]
    milestone: v.Milestone
    origin: v.Origin


class OutsideSupport(Model):  # the catalogue has no component and no milestone
    status: Literal["outside"]
    origin: v.Origin


class ParameterRow(Model):
    ORDER = ("parameter",)
    parameter: v.Parameter
    state: v.ParameterState
    reason: v.Text | None
    sources: v.Distinct[v.Id]

    @field_validator("reason")
    @classmethod
    def _is_given(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None and info.data.get("state") in {"not-assessed", "not-applicable"}:
            raise ValueError("must be a text for the states not-assessed and not-applicable")
        return value


class ParameterRows(Model):
    status: Literal["assessed"]
    rows: v.Many[ParameterRow]

    @field_validator("rows")
    @classmethod
    def _every_parameter_once(cls, value: tuple[ParameterRow, ...]) -> tuple[ParameterRow, ...]:
        """A parameter left out would hide a missing protection, and one given twice would
        leave open which row counts (M11, condition 31)."""
        if sorted(row.parameter for row in value) != sorted(v.PARAMETERS):
            raise ValueError(f"must have each parameter once: {', '.join(v.PARAMETERS)}")
        return value


class _Option(Model):
    target_service: v.Text | None  # null: the target has no such service
    equivalent: Equivalent | NotAssessed = _STATUS
    differences: v.Distinct[v.Id]
    parameters: ParameterRows | NotAssessed = _STATUS


class Alternative(_Option):
    id: v.Id
    sources: v.Distinct[v.Id]


class OtherTarget(Model):
    ORDER = ("provider", "target_service")
    provider: v.Provider
    target_service: v.Text | None
    equivalent: Equivalent | NotAssessed = _STATUS
    tool_scope: Literal["outside"]


class OptionReason(Model):
    value: v.OptionReason
    text: v.Text | None


class Condition(Model):
    """Whether the resource fits a fact of its option, which stands in ``differences``."""

    ORDER = ("condition",)
    condition: v.Id
    met: v.Met
    origin: Literal["tool", "customer", "manual"]  # read or declared, never of the catalogue
    sources: v.Distinct[v.Id]


class AspectEffect(Model):
    effect: v.Effect
    text: v.Text
    sources: v.Distinct[v.Id]


class ProtectionEffect(Model):
    effect: v.ProtectionEffect
    differences: v.Distinct[v.Id]
    sources: v.Distinct[v.Id]


class Profile(Model):
    """The option against the AWS service: an assessment, by the catalogue or by a person."""

    origin: Literal["catalog", "manual"]
    claim: Literal["assessment"]
    compatibility: AspectEffect
    migration: AspectEffect
    operations: AspectEffect
    scaling: AspectEffect
    security: ProtectionEffect
    durability: ProtectionEffect
    availability: ProtectionEffect


class Mapping(_Option):
    ORDER = ("item",)
    item: v.Id
    target_region: v.Region | None = None  # left out: meta.targetRegion
    option: v.Id | None
    option_reason: OptionReason
    conditions: v.Many[Condition]
    profile: Profile | None  # null: the option has none
    weaker: v.Distinct[v.Aspect]
    supported: ModuleSupport | PlannedSupport | OutsideSupport = _STATUS
    alternatives: v.Many[Alternative]
    other_targets: v.Many[OtherTarget]
    switches: Rows[SwitchUse] | NotCompared = _STATUS


class Consent(Model):  # the customer accepts the gap
    date: v.Day
    sources: v.Distinct[v.Id] = Field(min_length=1)


class Gap(_Claimed):
    id: v.Id
    kind: v.GapKind
    items: v.Distinct[v.Id]
    covers: v.Distinct[v.Covered]
    text: v.Text
    severity: v.Severity
    treatment: v.Text | None
    switches: v.Distinct[v.Id]
    conditions: v.Distinct[v.Id]
    restores: StrictBool | None  # whether treatment restores the function and the control
    consent: Consent | None


class Store(Model):
    ORDER = ("item",)
    item: v.Id
    method: v.CopyMethod
    verification: v.Verification
    downtime_tolerance: Statement | NotAssessed = _STATUS
    point_of_no_return: v.Seq | None  # seq of a step of exitPlan


class UntilDate(Model):
    kind: Literal["date"]
    date: v.Day


class UntilAfterLastWrite(Model):
    kind: Literal["after_last_write"]
    days: v.Days


class UntilNotAssessed(Model):
    kind: Literal["not_assessed"]
    reason: v.Reason


class Remaining(Model):
    ORDER = ("resource",)
    resource: v.Text
    until: UntilDate | UntilAfterLastWrite | UntilNotAssessed = Field(discriminator="kind")
    origin: v.Origin
    sources: v.Distinct[v.Id]


class DataAndState(Model):
    stores: Rows[Store] | NotAssessed = _STATUS
    remains_in_aws: Rows[Remaining] | NotAssessed = _STATUS


class UnknownAmount(Model):
    status: Literal["unknown"]
    reason: v.Reason


class KnownAmount(_Claimed):
    status: Literal["known"]
    amount: v.Amount
    currency: v.Currency
    basis: v.Text


class Monthly(KnownAmount):
    period: v.Period
    method: v.CostMethod


class SourceCost(Model):
    ORDER = ("item", "aws_service")
    item: v.Id | None  # exactly one of item and awsService
    aws_service: v.Id | None
    monthly: Monthly | UnknownAmount = _STATUS


class TargetCost(Model):
    ORDER = ("item",)
    item: v.Id
    monthly: Monthly | UnknownAmount = _STATUS


class OneOff(Model):
    ORDER = ("kind", "text")
    kind: v.OneOffKind
    text: v.Text
    cost: KnownAmount | UnknownAmount = _STATUS


class Commitment(Model):
    ORDER = ("kind", "ends")
    kind: v.Text
    ends: v.Day
    origin: Literal["customer"]
    sources: v.Distinct[v.Id]


class Cost(Model):
    source: Rows[SourceCost] | NotAssessed = _STATUS
    target: Rows[TargetCost] | NotAssessed = _STATUS
    one_off: Rows[OneOff] | NotAssessed = _STATUS
    commitments: Rows[Commitment] | NotAssessed = _STATUS


class Step(Model):
    ORDER = ("seq",)
    seq: v.Seq
    kind: v.StepKind
    items: v.Distinct[v.Id]
    executor: Literal["human"]
    point_of_no_return: StrictBool
    rollback: v.Text
    requires: v.Distinct[v.Id]  # step-<seq> or the id of a gap


class Duration(Statement):
    claim: Literal["assessment"]


class ExitPlan(Model):
    status: Literal["assessed"]
    steps: v.Many[Step]
    duration: Duration | NotAssessed = _STATUS


class ExpectedEvidence(Model):
    status: Literal["assessed"]
    text: v.Text


class TestCase(_Claimed):
    id: v.Id
    items: v.Distinct[v.Id]
    scenario: v.Text
    expected_evidence: ExpectedEvidence | NotAssessed = _STATUS
    responsible_role: v.Text
    requires: v.Distinct[v.Id]


class Manifests(Model):
    source: Sha256Hex
    target: Sha256Hex
    object_count: v.Objects


class ToolVersion(Model):
    ORDER = ("name", "version")
    name: v.Id
    version: v.Version


class Test(Model):  # a test that ran, only on a sandbox and on synthetic data (condition 14)
    id: v.Id
    plan: v.Id | None  # id of a row of testPlan
    scope: v.Distinct[v.Id]
    environment: Literal["sandbox"]
    data_kind: Literal["synthetic"]
    executed_on: v.Day
    executor: v.Text
    manifests: Manifests | None
    row_checks: v.Text | None
    result: v.TestResult
    log_entries: v.Distinct[v.Text]
    tool_versions: v.Many[ToolVersion]


class Requirement(Model):
    ORDER = ("requirement", "source")
    requirement: v.Text
    source: v.Id
    evidence: v.Distinct[v.EvidenceRef]
    claim: Literal["assessment"]
    text: v.Text


class Evidence(Model):
    tested: StrictBool
    tests: v.Many[Test]
    requirements: v.Many[Requirement]


class Limitation(Model):
    id: v.Id
    text: v.Text
    origin: v.Origin


class Limitations(Model):
    manual: v.Many[Limitation]


class Source(Model):
    title: v.Text
    ref: v.Ref
    read: v.Day
    via: v.Via | None = None


class DeclarationProof(Model):
    method: v.Text
    digest: Sha256Hex


class NoCompensation(Model):
    value: Literal["none"]


class Compensation(Model):
    value: Literal["present"]
    text: v.Text


class Attestation(Model):
    prepared_by: v.Text
    reviewed_by: v.Text | None
    declaration_proof: DeclarationProof | None
    vendor_compensation: NoCompensation | Compensation = _VALUE


class Readiness(Model):  # readiness.yaml
    format: Literal["infra.readiness/v0"]
    meta: Meta
    scope: Scope
    inventory: Inventory
    differences: dict[v.Id, Difference] = Field(max_length=v.LIST_MAX)
    switches: dict[v.Id, Switch] = Field(max_length=v.LIST_MAX)
    mapping: v.Many[Mapping]
    gaps: v.Many[Gap]
    data_and_state: DataAndState
    cost: Cost
    exit_plan: ExitPlan | NotAssessed = _STATUS
    test_plan: Rows[TestCase] | NotAssessed = _STATUS
    evidence: Evidence
    limitations: Limitations
    sources: dict[v.Id, Source] = Field(max_length=v.LIST_MAX)
    attestation: Attestation
    switch_assessments: v.Many[SwitchAssessment]


# The maps of the file whose keys are identifiers.
IDENTIFIER_MAPS = frozenset({("sources",), ("differences",), ("switches",)})


def is_identifier_map(path: DataPath) -> bool:
    """Whether the keys at ``path`` are identifiers, also those of the options of a switch."""
    return path in IDENTIFIER_MAPS or (path[:1] == ("switches",) and path[2:] == ("options",))


def field_names(namespace: dict[str, object]) -> frozenset[str]:
    """The field names of the models of a module: only these, and valid identifiers, go into
    the path of a finding."""
    return frozenset(
        info.alias or name
        for model in tuple(namespace.values())
        if isinstance(model, type) and issubclass(model, Model)
        for name, info in model.model_fields.items()
    )


FIELD_NAMES = field_names(globals())
