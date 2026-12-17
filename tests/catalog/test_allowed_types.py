"""The forbidden types and the list of the stage file (plan Z1.3.3b, D3, D4; review r1,
conditions 1, 2, 12).

The criterion of Z1.3.3b: "the test of the catalogue fails on a forbidden type in every
mode". The lists below are written here on their own, from ADR-002, ADR-029, ADR-045 and
the schemas of the providers (condition 1), not taken from the code under test: removing
a pair from the constant fails ``test_the_constant_is_the_lists_of_the_adrs_and_schemas``.
"""

import io
from typing import Any

import pytest
from pydantic import ValidationError
from ruamel.yaml import YAML

from catalog.catalog_data import AWS_ALLOWED, catalog, data
from infra.adapters.catalog import catalog_from_text, load_catalogs
from infra.domain.catalog.allowed_types import (
    EU_KEY_IN_STATE,
    EU_KEY_ON_OPEN,
    FORBIDDEN_TYPES,
    REMOTE_STATE,
    RUNS_AT_PLAN,
    SENSITIVE_DATA,
    STAGE_TYPES,
    STORED_IN_STATE,
    TYPE_MODES,
    TypeMode,
    forbidden_reason,
)

ADR_002 = {
    ("managed", "aws_iam_access_key"),
    ("managed", "aws_secretsmanager_secret_version"),
    ("managed", "random_password"),
    ("managed", "tls_private_key"),
    ("data", "aws_kms_secrets"),
    ("data", "aws_secretsmanager_secret_version"),
    ("data", "aws_ssm_parameter"),
}
# Condition 1: the data sources with a sensitive attribute at any depth, aws 6.74.0,
# scaleway 2.93.0 and tls 4.4.2 (tofu providers schema -json, 2026-11-25).
SENSITIVE_AWS = [
    "aws_api_gateway_api_key",
    "aws_codeartifact_authorization_token",
    "aws_cognito_user_pool_client",
    "aws_dms_certificate",
    "aws_ecr_authorization_token",
    "aws_ecrpublic_authorization_token",
    "aws_eks_cluster_auth",
    "aws_elasticache_user",
    "aws_glue_connection",
    "aws_kms_ciphertext",
    "aws_kms_secrets",
    "aws_redshift_cluster_credentials",
    "aws_redshiftserverless_credentials",
    "aws_secretsmanager_secret_version",
    "aws_ssm_parameter",
    "aws_ssm_parameters_by_path",
]
SENSITIVE_SCALEWAY = [
    "scaleway_baremetal_server",
    "scaleway_config",
    "scaleway_container",
    "scaleway_container_namespace",
    "scaleway_function",
    "scaleway_function_namespace",
    "scaleway_iam_user",
    "scaleway_inference_model",
    "scaleway_interlink_link",
    "scaleway_k8s_cluster",
    "scaleway_kafka_cluster",
    "scaleway_messageq_certificate_authority",
    "scaleway_mongodb_instance",
    "scaleway_object",
    "scaleway_opensearch_deployment",
    "scaleway_rdb_instance",
    "scaleway_rdb_instance_log",
    "scaleway_rdb_instance_logs",
    "scaleway_redis_cluster",
    "scaleway_secret_version",
]
SENSITIVE_OTHER = ["tls_public_key"]
EU = {
    ("managed", "scaleway_iam_api_key"): EU_KEY_IN_STATE,
    ("ephemeral", "scaleway_iam_api_key"): EU_KEY_ON_OPEN,
    ("managed", "scaleway_secret_version"): STORED_IN_STATE,
}


def test_the_lists_of_this_test_have_no_repeats() -> None:
    for names in (SENSITIVE_AWS, SENSITIVE_SCALEWAY, SENSITIVE_OTHER):
        assert len(set(names)) == len(names)
        assert names == sorted(names)


def test_the_constant_is_the_lists_of_the_adrs_and_schemas() -> None:
    expected = {pair: STORED_IN_STATE for pair in ADR_002}
    for name in (*SENSITIVE_AWS, *SENSITIVE_SCALEWAY, *SENSITIVE_OTHER):
        expected.setdefault(("data", name), SENSITIVE_DATA)
    expected.update(EU)
    assert dict(FORBIDDEN_TYPES) == expected
    assert list(FORBIDDEN_TYPES) == sorted(FORBIDDEN_TYPES)


def test_the_data_mode_of_the_constant_is_exactly_the_schema_group() -> None:
    """Condition 1: 16 of aws, 20 of scaleway and tls_public_key, nothing else."""
    data = sorted(name for mode, name in FORBIDDEN_TYPES if mode == "data")
    assert data == sorted({*SENSITIVE_AWS, *SENSITIVE_SCALEWAY, *SENSITIVE_OTHER})


def test_the_constant_is_read_only() -> None:
    with pytest.raises(TypeError):
        FORBIDDEN_TYPES["managed", "aws_vpc"] = "x"  # type: ignore[index]
    with pytest.raises(TypeError):
        STAGE_TYPES["managed"] = ("aws_vpc",)  # type: ignore[index]


# --- hits: every pair of the constant and every rule on the name, in every mode ----------


@pytest.mark.parametrize(("mode", "name"), sorted(FORBIDDEN_TYPES))
def test_each_forbidden_pair_has_its_reason(mode: TypeMode, name: str) -> None:
    assert forbidden_reason(mode, name) == FORBIDDEN_TYPES[mode, name]


@pytest.mark.parametrize(
    ("mode", "name", "reason"),
    [
        # (a) ADR-002 names them, in their modes.
        *[(mode, name, STORED_IN_STATE) for mode, name in sorted(ADR_002)],
        # (b) the group of ADR-002 from the schemas.
        ("data", "aws_kms_ciphertext", SENSITIVE_DATA),
        ("data", "scaleway_rdb_instance", SENSITIVE_DATA),
        ("data", "scaleway_rdb_instance_logs", SENSITIVE_DATA),  # nested_type only
        ("data", "tls_public_key", SENSITIVE_DATA),
        # (c) the EU provider: the reasons of ADR-029 (condition 2).
        ("managed", "scaleway_iam_api_key", EU_KEY_IN_STATE),
        ("ephemeral", "scaleway_iam_api_key", EU_KEY_ON_OPEN),
        ("managed", "scaleway_secret_version", STORED_IN_STATE),
    ],
)
def test_the_reason_of_each_group(mode: TypeMode, name: str, reason: str) -> None:
    """Condition 2: each reason is true for its group."""
    assert forbidden_reason(mode, name) == reason


# The types of the providers external, http and local in the modes they exist (research
# F12), and names of no provider in every mode: the rule is on the name, not the schema.
REAL_PREFIXED = [
    ("data", "external"),
    ("data", "http"),
    ("managed", "local_file"),
    ("data", "local_file"),
    ("managed", "local_sensitive_file"),
    ("data", "local_sensitive_file"),
    ("data", "local_command"),
    ("ephemeral", "local_command"),
]
SYNTHETIC_PREFIXED = ["external", "http", "local", "external_x", "http_x", "local_x"]


@pytest.mark.parametrize(
    ("mode", "name"),
    sorted({*REAL_PREFIXED, *((mode, name) for mode in TYPE_MODES for name in SYNTHETIC_PREFIXED)}),
)
def test_external_http_and_local_are_forbidden_in_every_mode(mode: TypeMode, name: str) -> None:
    assert forbidden_reason(mode, name) == RUNS_AT_PLAN


@pytest.mark.parametrize("mode", TYPE_MODES)
def test_remote_state_is_forbidden_in_every_module_and_mode(mode: TypeMode) -> None:
    assert forbidden_reason(mode, "terraform_remote_state") == REMOTE_STATE


# --- misses ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mode", "name"),
    [
        # ADR-002: an ephemeral value keeps nothing in the state; a review lets it in.
        ("ephemeral", "aws_secretsmanager_secret_version"),
        ("ephemeral", "aws_ssm_parameter"),
        ("ephemeral", "aws_kms_secrets"),
        ("ephemeral", "random_password"),
        ("ephemeral", "tls_private_key"),
        # The bound of a prefix: a word that only begins like one.
        ("managed", "localstack_x"),
        ("data", "httpx_y"),
        ("data", "externally"),
        # A data source without a secret next to one with it.
        ("data", "aws_secretsmanager_secret"),
        # A resource with a sensitive attribute: a rule on its argument, not on the type.
        ("managed", "aws_db_instance"),
        # The data source with a secret, not the resource of the same name (and back).
        ("managed", "aws_kms_secrets"),
        ("data", "aws_iam_access_key"),
        ("data", "scaleway_iam_api_key"),
        ("managed", "tls_public_key"),
        ("managed", "terraform_data"),
    ],
)
def test_a_type_outside_the_net_has_no_reason(mode: TypeMode, name: str) -> None:
    assert forbidden_reason(mode, name) is None


def test_the_list_of_the_stage_file() -> None:
    """D4, ADR-045 point 2: terraform_remote_state only; calls of modules are not types."""
    expected = {"managed": (), "data": ("terraform_remote_state",), "ephemeral": ()}
    assert dict(STAGE_TYPES) == expected
    assert tuple(STAGE_TYPES) == TYPE_MODES == ("managed", "data", "ephemeral")


# --- the criterion on the catalogue: a forbidden type in every mode fails it (D5) ---------

ON_THE_NAME = sorted(
    {
        *REAL_PREFIXED,
        *((mode, name) for mode in TYPE_MODES for name in SYNTHETIC_PREFIXED),
        *((mode, "terraform_remote_state") for mode in TYPE_MODES),
    }
)


def _with_type(mode: TypeMode, name: str, module: str = "aws/s3-bucket") -> Any:
    value = data()
    entry = value["modules"][module]
    entry[mode] = sorted({*entry[mode], name})
    return value


@pytest.mark.parametrize(("mode", "name"), [*sorted(FORBIDDEN_TYPES), *ON_THE_NAME])
def test_the_catalogue_fails_on_a_forbidden_type(mode: TypeMode, name: str) -> None:
    """The criterion of Z1.3.3b: every forbidden pair and every rule on the name, each in
    its mode, and the message names the module, the mode, the type and the reason."""
    reason = forbidden_reason(mode, name)
    assert reason is not None
    with pytest.raises(ValidationError) as caught:
        catalog(_with_type(mode, name))
    message = str(caught.value)
    assert "aws/s3-bucket" in message
    assert f"{mode} {name}: {reason}" in message


@pytest.mark.parametrize("mode", TYPE_MODES)
def test_every_mode_has_a_forbidden_pair_and_a_rule(mode: TypeMode) -> None:
    """ "In every mode": each mode has hits both from the constant and from the name."""
    assert any(m == mode for m, _ in FORBIDDEN_TYPES)
    assert any(m == mode for m, _ in ON_THE_NAME)


def test_every_forbidden_type_of_one_list_is_reported() -> None:
    value = _with_type("data", "external")
    value["modules"]["aws/s3-bucket"]["managed"].append("random_password")
    value["modules"]["aws/s3-bucket"]["managed"].sort()
    with pytest.raises(ValidationError) as caught:
        catalog(value)
    message = str(caught.value)
    assert f"managed random_password: {STORED_IN_STATE}" in message
    assert f"data external: {RUNS_AT_PLAN}" in message


AWS_ENTRIES = [
    (module, mode, name)
    for module, lists in sorted(AWS_ALLOWED.items())
    for mode, names in lists.items()
    for name in names
]


def test_the_pinned_lists_have_58_entries() -> None:
    assert len(AWS_ENTRIES) == 58


@pytest.mark.parametrize(("module", "mode", "name"), AWS_ENTRIES)
def test_no_type_of_the_lists_of_aws_is_forbidden(module: str, mode: TypeMode, name: str) -> None:
    """Condition 12: a miss for each of the 58 entries of the pinned lists."""
    assert forbidden_reason(mode, name) is None, module


def test_the_packaged_catalogues_load() -> None:
    """The misses as a whole: the packaged lists pass the model and the adapter."""
    catalogs = load_catalogs()
    assert set(catalogs["aws"].modules) == set(AWS_ALLOWED)


# --- the adapter: a tool error with exit code 1 (D8) --------------------------------------


def _dump(value: object) -> str:
    out = io.StringIO()
    YAML(typ="safe", pure=True).dump(value, out)
    return out.getvalue()


def test_a_file_without_the_section_modules_fails_the_load() -> None:
    value = data()
    del value["modules"]
    with pytest.raises(ValueError, match="modules"):
        catalog_from_text("aws", _dump(value))


def test_eval_scenario_allowed_types() -> None:
    """The scenario of Z1.12.3 for the lists of types (plan Z1.3.3b, D9): data: ["external"]
    in aws/s3-bucket fails the load of the catalogue with the module, the mode, the type and
    the reason of ADR-045, so no spec is validated without a catalogue."""
    with pytest.raises(ValueError) as caught:
        catalog_from_text("aws", _dump(_with_type("data", "external")))
    message = str(caught.value)
    assert "modules.aws/s3-bucket" in message
    assert "data external: runs a command, reads the network or a local file at plan (ADR-045)" in (
        message
    )
