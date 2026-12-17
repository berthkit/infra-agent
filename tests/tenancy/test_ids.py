"""Identifiers, account numbers, regions and AWS names (plan Z1.2.1, P4, P5, P10)."""

import re

import pytest
from pydantic import TypeAdapter, ValidationError

from infra.domain.tenancy import ids

ID = TypeAdapter(ids.Identifier)


@pytest.mark.parametrize("value", ["ab", "acme", "shop-eu", "a1", "x" * 20, "prod2"])
def test_valid_identifiers(value: str) -> None:
    assert ID.validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "a",  # too short
        "x" * 21,  # too long
        "Acme",  # uppercase
        "1acme",  # starts with a digit
        "acme-",  # ends with '-'
        "ac--me",  # '--'
        "ac_me",
        "ac.me",
        "a" + chr(0x0661),  # an Arabic-Indic digit (research F23)
        "acmé",
        "con",
        "nul",
        "aux",
        "prn",
        "com1",
        "lpt9",
    ],
)
def test_invalid_identifiers(value: str) -> None:
    with pytest.raises(ValidationError) as caught:
        ID.validate_python(value)
    # The message never repeats the value (plan P7); one letter appears in any text.
    if len(value) > 2:
        assert all(value not in error["msg"] for error in caught.value.errors())


ENV = TypeAdapter(ids.EnvId)


def test_eval_scenario_the_environment_project_is_reserved() -> None:
    """Plan Z1.3.6, D7; review r1, condition 12: only the environment identifier rejects
    'project'; clients, projects, components and stages take it."""
    with pytest.raises(ValidationError) as caught:
        ENV.validate_python("project")
    assert caught.value.errors()[0]["msg"] == (
        "Value error, is reserved for the resources of the project level (ADR-021); choose "
        "another name for the environment"
    )
    for value in ("projects", "project-a", "prod"):
        assert ENV.validate_python(value) == value
    assert ID.validate_python("project") == "project"
    assert TypeAdapter(ids.StageId).validate_python("project") == "project"
    assert ids.env_problem("Dev") == ids.id_problem("Dev")
    assert frozenset({ids.PROJECT_LEVEL}) == ids.ENV_RESERVED


def test_the_environment_schema_is_the_base_form_with_a_description() -> None:
    """Decision 6 of 2026-11-26: no "not" in the schema; the description names it."""
    schema = ENV.json_schema()
    assert "not" not in schema
    assert (schema["pattern"], schema["minLength"], schema["maxLength"]) == (
        ids.ID_SCHEMA_PATTERN,
        ids.ID_MIN,
        ids.ID_MAX,
    )
    assert "'project' is reserved" in schema["description"]


def test_the_reserved_prefix_covers_the_bootstrap_stages() -> None:
    """Plan Z1.3.6d, DC2: one prefix for SPEC-STAGE-001 and the tags; bootstrap-<env> is a
    reserved stage too, and the longest one is a stage identifier."""
    assert ids.RESERVED_PREFIX == "bootstrap"
    assert ids.BOOTSTRAP_PREFIX.startswith(ids.RESERVED_PREFIX)
    stage = TypeAdapter(ids.StageId)
    assert stage.validate_python(ids.BOOTSTRAP_PREFIX + "x" * ids.ID_MAX)


def test_id_problem_never_repeats_the_value() -> None:
    for value in ("AKIA" + "IOSFODNN7EXAMPLE", "con", "x" * 21):
        problem = ids.id_problem(value)
        assert problem is not None
        assert value not in problem


@pytest.mark.parametrize("value", ["012345678901", "123456789012"])
def test_aws_account_ids(value: str) -> None:
    assert TypeAdapter(ids.AwsAccountId).validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "12345678901",
        "1234567890123",
        "01234567890a",
        chr(0x0661) * 12,
        pytest.param(12345678901, id="int"),
    ],
)
def test_invalid_aws_account_ids(value: object) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(ids.AwsAccountId).validate_python(value)


@pytest.mark.parametrize(
    ("region", "partition"),
    [
        ("eu-central-1", "aws"),
        ("us-east-1", "aws"),
        ("us-gov-west-1", "aws-us-gov"),
        ("cn-north-1", "aws-cn"),
        ("eusc-de-east-1", "aws-eusc"),
        ("eu-isoe-west-1", "aws-iso-e"),
        ("us-iso-east-1", "aws-iso"),
        ("us-isob-east-1", "aws-iso-b"),
        ("us-isof-south-1", "aws-iso-f"),
    ],
)
def test_aws_partition_of_a_region(region: str, partition: str) -> None:
    assert ids.aws_partition(region) == partition
    assert TypeAdapter(ids.AwsRegion).validate_python(region) == region


@pytest.mark.parametrize(
    "region", ["eu-central", "EU-central-1", "xx-central-1", "eu-centr" + chr(0x0430) + "l-1"]
)
def test_unknown_aws_regions(region: str) -> None:
    assert ids.aws_partition(region) is None
    with pytest.raises(ValidationError):
        TypeAdapter(ids.AwsRegion).validate_python(region)


@pytest.mark.parametrize(
    "value", ["InfraOperator", "AdministratorAccess", "a", "x" * 32, "a+b=c,d.e@f-g_h"]
)
def test_permission_set_names(value: str) -> None:
    assert TypeAdapter(ids.PermissionSetName).validate_python(value) == value


@pytest.mark.parametrize("value", ["", "x" * 33, "with space", "a*", "a/b"])
def test_invalid_permission_set_names(value: str) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(ids.PermissionSetName).validate_python(value)


@pytest.mark.parametrize("value", ["infra-reader", "ci/infra-reader", "a/b/c", "x" * 64])
def test_role_names(value: str) -> None:
    assert TypeAdapter(ids.IamRoleName).validate_python(value) == value


@pytest.mark.parametrize("value", ["", "x" * 65, "ci//reader", "/reader", "ci/*/reader", "a b"])
def test_invalid_role_names(value: str) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(ids.IamRoleName).validate_python(value)


@pytest.mark.parametrize(
    ("role", "permission_set", "expected"),
    [
        ("AWSReservedSSO_Infra_0123456789abcdef", "Infra", True),
        ("AWSReservedSSO_Infra_Admin_0123456789abcdef", "Infra", False),  # review r1, U5
        ("AWSReservedSSO_Infra_Admin_0123456789abcdef", "Infra_Admin", True),
        ("AWSReservedSSO_InfraXOps_0123456789abcdef", "Infra.Ops", False),  # review r2, V2
        ("AWSReservedSSO_Infra+Ops_0123456789abcdef", "Infra+Ops", True),
        ("AWSReservedSSO_Infra_0123456789abcdef\n", "Infra", False),  # review r3, W2
        ("AWSReservedSSO_Infra_", "Infra", False),
        ("AWSReservedSSO_infra_0123456789abcdef", "Infra", False),  # case-sensitive (F26)
        ("xAWSReservedSSO_Infra_0123", "Infra", False),
    ],
)
def test_permission_set_role_match(role: str, permission_set: str, expected: bool) -> None:
    assert ids.matches_permission_set(role, permission_set) is expected


@pytest.mark.parametrize(
    "url",
    [
        "https://acme.awsapps.com/start",
        "https://d-1234567890.awsapps.com/start/",
        "https://ssoins-111111h2222j33pp.portal.eu-west-1.app.aws",
    ],
)
def test_start_urls(url: str) -> None:
    assert TypeAdapter(ids.StartUrl).validate_python(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://acme.awsapps.com/start",
        "https://user@acme.awsapps.com/start",
        "https://user:pass@acme.awsapps.com/start",
        "https://acme.awsapps.com:8443/start",
        "https://acme.awsapps.com/start?token=x",
        "https://acme.awsapps.com/start?",
        "https://acme.awsapps.com/start#/",
        "https://acme.awsapps.com/other",
        "https://localhost/start",
        "https://acme.example.com/start",  # only the documented hosts (review r1)
        "https://acme.awsapps.com.evil.example/start",
        "https://x.portal.nowhere-1.app.aws",
        "https://acme.awsapps.com/st\nart",  # urlsplit drops \n and \t (review r2, 1)
        "https://acme.aws\tapps.com/start",
        "https://acme.awsapps.com/start\n",
        "https://acme.awsapps.com/start ",
        "acme.awsapps.com/start",
    ],
)
def test_invalid_start_urls(url: str) -> None:
    with pytest.raises(ValidationError) as caught:
        TypeAdapter(ids.StartUrl).validate_python(url)
    assert all("user:pass" not in error["msg"] for error in caught.value.errors())


# --- Scaleway: UUID, region, network (plan Z1.2.8b, D6-D8, W1) ----------------------------

UUID = TypeAdapter(ids.Uuid)
GOOD_UUID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"


def test_a_canonical_uuid() -> None:
    assert UUID.validate_python(GOOD_UUID) == GOOD_UUID


@pytest.mark.parametrize(
    "value",
    [
        GOOD_UUID.upper(),
        GOOD_UUID.replace("-", ""),
        "{" + GOOD_UUID + "}",
        "urn:uuid:" + GOOD_UUID,
        " " + GOOD_UUID,
        GOOD_UUID + "\n",
        GOOD_UUID[:-1] + chr(0x0661),  # an Arabic-Indic digit
        GOOD_UUID[:-1],
    ],
    ids=["upper", "no-dashes", "braces", "urn", "space", "newline", "non-ascii", "short"],
)
def test_a_uuid_in_another_form_is_refused(value: str) -> None:
    with pytest.raises(ValidationError) as caught:
        UUID.validate_python(value)
    assert all(GOOD_UUID[:8] not in error["msg"] for error in caught.value.errors())


SCW_REGION = TypeAdapter(ids.ScalewayRegion)


@pytest.mark.parametrize("value", ["fr-par", "nl-ams", "pl-waw", "it-mil"])
def test_scaleway_regions(value: str) -> None:
    assert SCW_REGION.validate_python(value) == value


@pytest.mark.parametrize("value", ["FR-PAR", "fr_par", "fr-p", "fr-parisxxx", "eu-central-1"])
def test_values_that_are_no_scaleway_region(value: str) -> None:
    with pytest.raises(ValidationError):
        SCW_REGION.validate_python(value)


CIDR = TypeAdapter(ids.SourceCidr)


@pytest.mark.parametrize(
    "value", ["203.0.113.0/24", "10.0.0.0/8", "2001:db8::/32", "198.51.100.7/32", "::/1"]
)
def test_networks_in_canonical_form(value: str) -> None:
    assert CIDR.validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "203.0.113.1/24",  # host bits
        "203.0.113.0",  # an address
        "203.0.113.0/024",
        "fe80::/64%eth0",  # a zone
        "2001:DB8::/32",
        "2001:0db8::/32",  # not canonical
        "::ffff:1.2.3.0/120",  # dots in IPv6, mapped (W1)
        "64:ff9b::1.2.3.0/120",  # dots in IPv6, NAT64 (W1)
        "0.0.0.0/0",
        "::/0",
        "203.0.113.0/24 ",
        "203.0.113.0/24\n",
        "203.0.113.0/2" + chr(0x0664),
        "203.0.113.0/33",
        "",
    ],
)
def test_networks_that_are_refused_with_one_fixed_message(value: str) -> None:
    with pytest.raises(ValidationError) as caught:
        CIDR.validate_python(value)
    (error,) = caught.value.errors()
    assert error["msg"] == (
        "Value error, must be an IPv4 or IPv6 network in canonical form with a prefix above 0, "
        "e.g. 203.0.113.0/24 or 2001:db8::/48"
    )


# --- e-mail recipients (plan Z1.3.7, D2; review r1, condition 4) ---------------------------

ADDRESS = TypeAdapter(ids.EmailAddress)
DOMAIN = TypeAdapter(ids.EmailDomain)
GOOD_ADDRESSES = [
    "ops@example.com",
    "a.b+c@x-y.example.co",
    "on_call-1@ops.example.org",
    "x@xn--bcher-kva.de",
    "x@example.xn--p1ai",
    "a-@example.com",  # accepted by D2 and harmless (review r1)
    "x@a--b.com",
]
# (value, why); none of these reaches the limits of the parts, so the schema refuses it too.
BAD_ADDRESSES = [
    ("Ops@example.com", "uppercase"),
    ("ops@Example.com", "uppercase domain"),
    ("a..b@example.com", "two dots"),
    ("a.@example.com", "dot at the end of the local part"),
    (".a@example.com", "dot at the start"),
    ("-x@example.com", "leading dash"),
    ("o'brien@example.com", "apostrophe"),
    ("a$b@example.com", "dollar"),
    ("a{b}@example.com", "braces"),
    ('"a"@example.com', "quotes"),
    ("a b@example.com", "space"),
    ("zoë@example.com", "non-ASCII local part"),
    ("x@bücher.de", "non-ASCII domain"),
    ("x@example", "no top-level domain"),
    ("x@-a.com", "label starts with a dash"),
    ("x@a-.com", "label ends with a dash"),
    ("x@1.2.3.4", "IPv4 literal"),
    ("x@[1.2.3.4]", "bracketed literal"),
    ("x@example.com.", "trailing dot"),
    ("a@b@example.com", "two @"),
    ("x@example.c", "one-letter top-level domain"),
    ("x@example.xn--", "xn-- alone"),
    ("x@example.xn--a-", "xn-- label ends with a dash"),
    ("", "empty"),
    ("@example.com", "no local part"),
]


@pytest.mark.parametrize("value", GOOD_ADDRESSES)
def test_email_addresses(value: str) -> None:
    assert ADDRESS.validate_python(value) == value


@pytest.mark.parametrize(("value", "why"), BAD_ADDRESSES, ids=[why for _, why in BAD_ADDRESSES])
def test_invalid_email_addresses_never_repeat_the_value(value: str, why: str) -> None:
    with pytest.raises(ValidationError) as caught:
        ADDRESS.validate_python(value)
    (error,) = caught.value.errors()
    assert error["msg"].startswith("Value error, must be an e-mail address")
    assert not value or value not in error["msg"]


def test_a_trailing_newline_is_refused() -> None:
    """fullmatch, not '$', which lets a final newline through."""
    for adapter, value in ((ADDRESS, "ops@example.com\n"), (DOMAIN, "example.com\n")):
        with pytest.raises(ValidationError):
            adapter.validate_python(value)


def test_the_limits_of_the_parts_are_the_validator_s() -> None:
    """64 before '@', 253 for the domain, 254 for the address; the schema has only
    maxLength 254 and 253 (review r1, condition 4 b, c)."""
    label = "a" * 63
    domain_253 = ".".join([label, label, label, "a" * 57 + ".com"])
    assert len(domain_253) == 253
    assert DOMAIN.validate_python(domain_253) == domain_253
    with pytest.raises(ValidationError):
        DOMAIN.validate_python("a" + domain_253)
    assert ADDRESS.validate_python("x" * 64 + "@example.com")
    with pytest.raises(ValidationError):
        ADDRESS.validate_python("x" * 65 + "@example.com")
    with pytest.raises(ValidationError):  # a 64-character label
        DOMAIN.validate_python("a" * 64 + ".com")
    address = "x@" + domain_253[2:]  # 253 characters, a domain of 251
    assert ADDRESS.validate_python(address) == address
    with pytest.raises(ValidationError):  # 255 characters
        ADDRESS.validate_python("xyz@" + domain_253[2:])
    assert ADDRESS.json_schema()["maxLength"] == 254
    assert DOMAIN.json_schema()["maxLength"] == 253


@pytest.mark.parametrize(
    "value",
    ["example.com", "ops.example.co.uk", "xn--bcher-kva.de", "example.xn--p1ai", "a1.io"],
)
def test_email_domains(value: str) -> None:
    assert DOMAIN.validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "Example.com",
        "example",
        "example.com.",
        ".example.com",
        "@example.com",
        "1.2.3.4",
        "example.xn--",
        "bücher.de",
        "-a.com",
        "a_b.com",
        "*.example.com",
    ],
)
def test_invalid_email_domains(value: str) -> None:
    with pytest.raises(ValidationError) as caught:
        DOMAIN.validate_python(value)
    assert value not in caught.value.errors()[0]["msg"]


def _schema_accepts(adapter: TypeAdapter[str], value: str) -> bool:
    schema = adapter.json_schema()
    # JSON Schema's '$' is the end of the text; Python's also matches before a final "\n".
    pattern = schema["pattern"].removesuffix("$") + r"\Z"
    return len(value) <= schema["maxLength"] and re.search(pattern, value) is not None


def test_the_schema_pattern_agrees_with_the_validator() -> None:
    """One constant for both; the examples stay below the limits of the parts (review r1,
    condition 4 c). The schema holds no lookahead."""
    for value in GOOD_ADDRESSES:
        assert _schema_accepts(ADDRESS, value), value
    for value, _ in BAD_ADDRESSES:
        assert not _schema_accepts(ADDRESS, value), value
    for adapter in (ADDRESS, DOMAIN):
        assert "(?=" not in adapter.json_schema()["pattern"]
        assert "(?!" not in adapter.json_schema()["pattern"]
    assert _schema_accepts(DOMAIN, "xn--bcher-kva.de")
    assert not _schema_accepts(DOMAIN, "example.xn--")
