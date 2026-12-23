"""The Scaleway profile checked offline (plan Z1.2.5k, K1, K4, K6-K8, K10; ADR-029 A2b).

SDK behaviour as of ``scaleway-sdk-go`` ``7c38d6fc4f3c`` (``GetProfile``, ``MergeProfiles``)
with the template of ``653c0d634a2c`` (FK2). Every value is synthetic; the access keys are
built at run time (W-K1).
"""

from collections.abc import Callable, Mapping

import pytest

from infra.domain.context import ScwProfile
from infra.domain.guard.scw_profile import (
    FIELDS,
    ScwGuardData,
    ScwProfileCheck,
    check_profile,
    choose_file,
)
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    ACCESS_KEY,
    ORGANIZATION,
    OTHER_PROJECT,
    PLAN_FIELDS,
    PROJECT,
    SECRET_KEY,
    scw_config,
    scw_tenancy,
    without_scaleway_identities,
)

OTHER_ORGANIZATION = "0a000000-0000-4000-8000-000000000002"
SDK_ONLY = (
    "api_url",
    "insecure",
    "s3_endpoint",
    "s3_use_path_style",
    "send_telemetry",
    "user_agent",
)


def check(data: bytes | str, name: str = "plan", environment: str | None = "eu") -> ScwProfileCheck:
    raw = data.encode() if isinstance(data, str) else data
    return check_profile(raw, ScwProfile(name, "flag"), scw_tenancy(), environment)


def codes(result: ScwProfileCheck) -> list[str]:
    return sorted(finding.code for finding in result.findings)


def fields(result: ScwProfileCheck) -> list[str | None]:
    return [None if f.location is None else f.location.field for f in result.findings]


def with_environments(*names: str) -> Tenancy:
    """The project with these environments; ``eu-2`` is a second one at Scaleway, which the
    tenancy rules exclude (model_copy skips them)."""
    tenancy = scw_tenancy()
    known = dict(tenancy.project.environments)
    chosen = {name: known[name.removesuffix("-2")] for name in names}
    project = tenancy.project.model_copy(update={"environments": chosen})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


def with_(changes: Mapping[str, str | None]) -> dict[str, str]:
    merged = {**PLAN_FIELDS, **changes}
    return {k: v for k, v in merged.items() if v is not None}


@pytest.mark.parametrize("name", ["plan", "default"])
def test_the_plan_profile_passes(name: str) -> None:
    result = check(scw_config(name=name, top="active_profile: other\n"), name)
    assert result.findings == ()
    assert result.data == ScwGuardData(name, ORGANIZATION, PROJECT)
    assert result.profile is not None
    assert (result.profile.access_key, result.profile.zone) == (ACCESS_KEY, "fr-par-1")


def test_the_bootstrap_stage_takes_the_project_of_the_one_eu_environment() -> None:
    # ``None``: the bootstrap stage; ``dev`` of the same project is in AWS.
    result = check(scw_config(), environment=None)
    assert (result.findings, result.data) == ((), ScwGuardData("plan", ORGANIZATION, PROJECT))
    changes = {"default_organization_id": OTHER_ORGANIZATION, "default_project_id": OTHER_PROJECT}
    result = check(scw_config(with_(changes)), environment=None)
    assert codes(result) == ["GUARD-ACCOUNT-001", "GUARD-PROJECT-001"]
    assert (result.profile, result.data) == (None, None)


def test_the_top_level_and_the_chosen_profile_are_merged_field_by_field() -> None:
    # MergeProfiles: the top level gives what the chosen profile leaves out; the chosen wins.
    top = (
        f"access_key: {ACCESS_KEY}\nsecret_key: {SECRET_KEY}\ndefault_project_id: {OTHER_PROJECT}\n"
    )
    own = {"default_organization_id": ORGANIZATION, "default_project_id": PROJECT}
    result = check(scw_config(own, top=top))
    assert result.findings == ()
    assert result.profile is not None
    assert (result.profile.access_key, result.profile.region) == (ACCESS_KEY, None)


# --- keys outside the list (A2b, W-P8, W-P11) ------------------------------------------------


@pytest.mark.parametrize("key", [*SDK_ONLY, "unknown_key"])
@pytest.mark.parametrize("level", ["top", "chosen", "default"])
def test_a_key_outside_the_list_blocks_with_its_name(key: str, level: str) -> None:
    name = "default" if level == "default" else "plan"
    text, line = f"{key}: x\n" + scw_config(name=name).decode(), 1
    if level == "chosen":
        text, line = scw_config().decode().replace("  plan:\n", f"  plan:\n    {key}: x\n"), 3
    result = check(text, name)
    assert codes(result) == ["GUARD-PROFILE-007"]
    assert fields(result) == [f"scw-config:{line} {key}"]
    assert "SCW_CONFIG_PATH" in result.findings[0].message


UNSAFE_KEYS = ["SCW" + "K" * 17, "0a000000-0000-4000-8000-0000000000ff", "Api_Url", "x" * 65]


@pytest.mark.parametrize("key", UNSAFE_KEYS, ids=["access-key", "uuid", "upper", "long"])
def test_a_key_of_an_unsafe_shape_is_never_named(key: str) -> None:
    text = scw_config(top=f"{key}: x\n").decode().replace("  plan:\n", f"  plan:\n    {key}: x\n")
    result = check(text)
    assert codes(result) == ["GUARD-PROFILE-007"] * 2
    assert fields(result) == ["scw-config:1", "scw-config:4"]
    assert key not in repr(result)


def test_a_profile_not_chosen_is_not_read() -> None:
    other = "  other:\n    api_url: x\n    1: x\n"
    assert check(scw_config().decode() + other).findings == ()
    assert (
        check(scw_config(name="default").decode() + "profiles:\n" + other, "default").findings == ()
    )


# --- the alphabet of the six fields (S1, K6, W-P7) -------------------------------------------

VALUES = [
    ("default_organization_id", ORGANIZATION.upper(), False),
    ("secret_key", SECRET_KEY.replace("-", ""), False),
    ("access_key", ACCESS_KEY + "@" + SECRET_KEY, False),
    ("access_key", ACCESS_KEY.lower(), False),
    ("default_zone", "fr-par-12", True),
    ("default_zone", "fr-par-123", False),
    ("default_zone", "fr-par", False),
    ("default_region", "FR-PAR", False),
    ("default_region", "nl-ams", True),
    ("default_project_id", "''", False),
    ("default_project_id", "", False),
    ("default_region", "~", False),
    ("default_region", "12", False),
    ("default_region", "{a: b}", False),
]


@pytest.mark.parametrize(("name", "value", "ok"), VALUES)
@pytest.mark.parametrize("profile", ["plan", "default"])
def test_each_field_keeps_to_its_alphabet(name: str, value: str, ok: bool, profile: str) -> None:
    result = check(scw_config(with_({name: value}), profile), profile)
    if ok:
        assert result.findings == ()
        return
    # The rejected field leaves the merge: no GUARD-PROFILE-009 and no comparison.
    line = list(PLAN_FIELDS).index(name) + (1 if profile == "default" else 3)
    assert (codes(result), fields(result)) == (["GUARD-PROFILE-008"], [f"scw-config:{line} {name}"])


def test_a_rejected_field_of_the_chosen_profile_does_not_fall_back_to_the_top_level() -> None:
    # MergeProfiles takes the chosen profile's value; the guard rejects it and compares nothing.
    top = f"default_organization_id: {OTHER_ORGANIZATION}\n"
    assert codes(check(scw_config(with_({"default_organization_id": "''"}), top=top))) == [
        "GUARD-PROFILE-008"
    ]
    # A rejected top-level value under a valid one of the chosen profile: only its -008.
    assert codes(check(scw_config(top="default_organization_id: x\n"))) == ["GUARD-PROFILE-008"]


# --- default, profiles.default and null profiles (W-R4, W-K4, FK1, FK8) -----------------------


def test_profiles_default_is_ambiguous_and_default_is_the_top_level() -> None:
    # W-R4: the values checked are the top level's, whatever profiles.default holds.
    top = scw_config(with_({"default_organization_id": OTHER_ORGANIZATION}), "default").decode()
    named = with_({"access_key": "SCW" + "9" * 17})
    text = top + scw_config(named).decode().replace("  plan:", "  default:")
    assert codes(check(text, "default")) == ["GUARD-ACCOUNT-001", "GUARD-PROFILE-005"]


@pytest.mark.parametrize("profiles", ["", "profiles:\n", "profiles: ~\n"])
def test_no_profiles_is_an_empty_mapping(profiles: str) -> None:
    text = scw_config(name="default").decode() + "active_profile: ~\n" + profiles
    assert check(text, "default").findings == ()
    result = check(text)
    assert (codes(result), result.findings[0].severity) == (["GUARD-PROFILE-001"], "error")


SHAPES = [
    ("- a\n", "GUARD-PROFILE-005"),
    ("42\n", "GUARD-PROFILE-005"),
    ("profiles: [a]\n", "GUARD-PROFILE-005"),
    ("profiles:\n  plan: [a]\n", "GUARD-PROFILE-005"),
    ("profiles:\n  plan: x\n", "GUARD-PROFILE-005"),
    ("profiles:\n  plan:\n", "GUARD-PROFILE-005"),  # null: the SDK panics (FK1)
    ("profiles:\n  plan: ~\n", "GUARD-PROFILE-005"),
    ("1: x\n", "GUARD-PROFILE-005"),
    ("true: x\n", "GUARD-PROFILE-005"),
    ("~: x\n", "GUARD-PROFILE-005"),
    ("2024-01-01: x\n", "GUARD-PROFILE-005"),
    ("profiles:\n  plan: {1: x}\n", "GUARD-PROFILE-005"),
    ("active_profile: [a]\n", "GUARD-PROFILE-005"),
    ("a: &x 1\nb: *x\n", "GUARD-PROFILE-005"),
    ("profiles: {}\nprofiles: {}\n", "GUARD-PROFILE-005"),
    ("access_key: !!str x\n", "GUARD-PROFILE-005"),
    ("# c\x85api_url: x\n", "GUARD-PROFILE-005"),
    ("default_region: fr-par\N{LINE SEPARATOR}api_url: x\n", "GUARD-PROFILE-005"),
    ("default_region: fr-par # c\N{PARAGRAPH SEPARATOR}api_url: x\n", "GUARD-PROFILE-005"),
    ("# c\rapi_url: x\n", "GUARD-PROFILE-007"),
]


@pytest.mark.parametrize(("text", "code"), SHAPES)
def test_every_shape_is_a_finding_never_an_exception(text: str, code: str) -> None:
    # W-J5, K7; W-K3: U+0085, U+2028 and U+2029 end a line in YAML 1.1 (the SDK's parser)
    # and not in YAML 1.2 (yaml_input), so they block; a lone CR ends a line in both.
    result = check(text)
    assert code in codes(result)
    assert set(codes(result)) <= {code, "GUARD-PROFILE-001", "GUARD-PROFILE-009"}
    assert (result.profile, result.data) == (None, None)


def test_a_profile_named_like_a_number_is_not_missing() -> None:
    # FK8: the SDK reads the key 123 as the name "123"; the guard reports the key instead.
    result = check(scw_config().decode().replace("  plan:", "  123:"), "123")
    assert codes(result) == ["GUARD-PROFILE-005"]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\xff\xfe", ["GUARD-PROFILE-005"]),
        ("\N{ZERO WIDTH NO-BREAK SPACE}access_key: x\n".encode(), ["GUARD-PROFILE-005"]),
        (b"", ["GUARD-PROFILE-009"] * 4),
        (b"# only a comment\n", ["GUARD-PROFILE-009"] * 4),
    ],
    ids=["not-utf-8", "bom", "empty", "comment"],
)
def test_encodings_and_empty_files(data: bytes, expected: list[str]) -> None:
    assert codes(check(data, "default")) == expected


# --- required fields and project.yaml (P13, K8, W-P12) ---------------------------------------


@pytest.mark.parametrize(
    "name", ["access_key", "secret_key", "default_organization_id", "default_project_id"]
)
def test_each_required_field_is_needed(name: str) -> None:
    result = check(scw_config(with_({name: None})))
    assert (codes(result), fields(result)) == (["GUARD-PROFILE-009"], [f"scw-config {name}"])


def test_the_organization_and_the_project_of_project_yaml() -> None:
    changes = {"default_organization_id": OTHER_ORGANIZATION, "default_project_id": OTHER_PROJECT}
    result = check(scw_config(with_(changes)))
    assert codes(result) == ["GUARD-ACCOUNT-001", "GUARD-PROJECT-001"]
    assert fields(result) == ["scw-config default_organization_id", "scw-config default_project_id"]
    assert "Scaleway organization" in result.findings[0].message
    assert (result.profile, result.data) == (None, None)


@pytest.mark.parametrize(
    ("tenancy", "environment"),
    [
        (lambda: without_scaleway_identities(scw_tenancy()), "eu"),
        (scw_tenancy, "dev"),
        (lambda: without_scaleway_identities(scw_tenancy()), None),
        (lambda: with_environments("dev"), None),
        (lambda: with_environments("eu", "eu-2"), None),
    ],
    ids=["no-identities", "no-project", "bootstrap-no-identities", "no-eu", "two-eu"],
)
def test_a_stage_without_the_scaleway_identity_is_a_bug_in_infra(
    tenancy: Callable[[], Tenancy], environment: str | None
) -> None:
    # K8: the tenancy rules exclude it; GUARD-ENFORCE-001 instead of a silent pass.
    result = check_profile(scw_config(), ScwProfile("plan", "flag"), tenancy(), environment)
    assert [(f.code, f.severity) for f in result.findings] == [("GUARD-ENFORCE-001", "error")]


# --- files in the layout of the SDK's template (W-P11, W-K4, FK2) ------------------------------

UUID_EXAMPLE = "11111111-1111-1111-1111-111111111111"
EXAMPLES = {
    "access_key": "SCW" + "1" * 17,
    "secret_key": UUID_EXAMPLE,
    "default_organization_id": UUID_EXAMPLE,
    "default_project_id": UUID_EXAMPLE,
    "default_region": "fr-par",
    "default_zone": "fr-par-1",
    "api_url": "https://api.scaleway.com",
    "s3_endpoint": "https://s3.fr-par.scw.cloud",
    "s3_use_path_style": "false",
    "user_agent": "scaleway-sdk-go/VERSION (GOVERSION; GOOS; ARCH)",
    "insecure": "false",
    "active_profile": "myProfile",
    "send_telemetry": "false",
}
SDK_TAIL = ("api_url", "s3_endpoint", "s3_use_path_style")
TOP_ORDER = (*PLAN_FIELDS, *SDK_TAIL, "user_agent", "insecure", "active_profile", "send_telemetry")
PROFILE_ORDER = (
    *list(PLAN_FIELDS)[:4],
    "default_zone",
    "default_region",
    *SDK_TAIL,
    "insecure",
    "user_agent",
    "send_telemetry",
)


def sdk_file(top: Mapping[str, str], profiles: Mapping[str, Mapping[str, str]]) -> str:
    """``configFileTemplate`` of ``scw/config.go`` (``653c0d634a2c``) as ``scw init`` writes
    it: a set field as ``key: value``, an unset one as the commented example."""

    def line(fields: Mapping[str, str], key: str, indent: str = "") -> str:
        value = fields.get(key)
        return f"{indent}{key}: {value}\n" if value else f"{indent}# {key}: {EXAMPLES[key]}\n"

    quote = "\N{RIGHT SINGLE QUOTATION MARK}"
    text = f"# Scaleway configuration file\n# Starting off, you{quote}ll work with default. \n\n"
    text += "".join(line(top, key) for key in TOP_ORDER)
    text += "\n# You can define a profile using the following syntax:\n"
    if not profiles:
        return text + f"# profiles:\n#   myProfile:\n#     access_key: {UUID_EXAMPLE}\n"
    text += "\nprofiles:"
    for name, own in profiles.items():
        text += f"\n  {name}:\n" + "".join(line(own, key, "    ") for key in PROFILE_ORDER)
    return text


TELEMETRY = {"send_telemetry": "true"}
TEMPLATES = [
    pytest.param({**PLAN_FIELDS, **TELEMETRY}, {}, "default", id="top-default"),
    pytest.param(TELEMETRY, {"plan": PLAN_FIELDS}, "plan", id="top-named"),
    pytest.param({}, {"plan": {**PLAN_FIELDS, **TELEMETRY}}, "plan", id="named-fk2"),
]


@pytest.mark.parametrize(("top", "profiles", "name"), TEMPLATES)
def test_the_sdk_template_with_send_telemetry_blocks_once(
    top: dict[str, str], profiles: dict[str, dict[str, str]], name: str
) -> None:
    text = sdk_file(top, profiles)
    line = text.splitlines().index(next(s for s in text.splitlines() if "send_telemetry: t" in s))
    result = check(text, name)
    assert (codes(result), fields(result)) == (
        ["GUARD-PROFILE-007"],
        [f"scw-config:{line + 1} send_telemetry"],
    )
    clean = {k: v for k, v in top.items() if k != "send_telemetry"}
    plain = {k: {f: v for f, v in p.items() if f != "send_telemetry"} for k, p in profiles.items()}
    assert check(sdk_file(clean, plain), name).findings == ()


def test_the_sdk_template_without_profiles() -> None:
    text = sdk_file(PLAN_FIELDS, {})
    assert check(text, "default").findings == ()
    assert codes(check(text)) == ["GUARD-PROFILE-001"]


# --- no value leaves the check (W1, W-R7, W-K6) ----------------------------------------------


def test_no_value_of_the_file_reaches_a_finding_or_a_repr() -> None:
    marks = {
        "access_key": "SCW" + "RECOGNIZABLE00000",
        "secret_key": "-".join(["5ec2e7ee", "5ec2", "4000", "8000", "5ec2e7ee5ec2"]),
        "default_organization_id": OTHER_ORGANIZATION,
    }
    bad = check(scw_config(with_(marks), top=f"api_url: {marks['secret_key']}\n"))
    assert codes(bad) == ["GUARD-ACCOUNT-001", "GUARD-PROFILE-007"]
    good = check(scw_config(with_({k: v for k, v in marks.items() if "org" not in k})))
    assert good.profile is not None
    shown = [
        repr(bad),
        repr(good),
        repr(good.profile),
        *(f.model_dump_json() for f in bad.findings),
    ]
    assert not [mark for mark in marks.values() for text in shown if mark in text]


# --- two files (K4, W-P9) ---------------------------------------------------------------------

FOUND = Finding(source="guard", severity="error", code="GUARD-PROFILE-001", message="m")


@pytest.mark.parametrize(
    ("primary", "fallback", "expected"),
    [
        (b"a", None, b"a"),
        (None, b"b", b"b"),
        (FOUND, None, FOUND),
        (None, FOUND, FOUND),
        (b"a", b"b", "GUARD-PROFILE-005"),
        (b"a", FOUND, "GUARD-PROFILE-005"),
        (None, None, "GUARD-PROFILE-001"),
    ],
)
def test_the_file_of_two_reads(
    primary: bytes | Finding | None, fallback: bytes | Finding | None, expected: object
) -> None:
    result = choose_file(primary, fallback)
    if isinstance(expected, str):
        assert isinstance(result, Finding)
        assert result.code == expected
    else:
        assert result == expected


def test_the_alphabets_cover_the_six_fields_of_a2b() -> None:
    assert sorted(FIELDS) == sorted(PLAN_FIELDS)
