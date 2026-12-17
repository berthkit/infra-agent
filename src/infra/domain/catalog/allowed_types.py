"""The types a module may use, and the types no module may ever use (plan Z1.3.3b, D2-D4).

ADR-002 and ADR-045 point 2: the catalogue lists, for each module, the allowed types of
OpenTofu in each mode, and a type outside the list is an error (fail-closed). This file
holds what the lists themselves must respect, in the code of infra ("the lists are in the
code of the tool and in the catalogue", ADR-045):

- the modes, named as the JSON of OpenTofu names them (``configuration`` and
  ``resource_changes``: ``managed``, ``data``, ``ephemeral``), so a policy compares them
  without a translation (D2). ``managed`` is the block ``resource`` of HCL;
- the forbidden types: a net for the review of the catalogue (ADR-002). A type that
  gets a reason from ``forbidden_reason`` can never be on a module's list, whatever
  the review says. Forbidding a type here is a change of code with a test;
- the list of the stage file (ADR-045 point 2: ``terraform_remote_state`` and calls of
  modules, which are not types), one for every platform (D4).

Rules on arguments (``backend`` of ``terraform_remote_state``, ``password`` of
``aws_db_instance``) cannot be said with a pair (mode, type); Z1.5.9 and Z1.8.2 make them.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Literal, get_args

from pydantic import Field

TypeMode = Literal["managed", "data", "ephemeral"]
TYPE_MODES: tuple[TypeMode, ...] = get_args(TypeMode)

# The name of a type: lower-case words of letters and digits joined by one "_", the form
# of every type of the providers read (aws, scaleway, external, http, local, null,
# random, tls). No wildcard, dot, capital, leading digit or empty word.
TYPE_NAME_PATTERN = r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$"
TYPE_NAME_MAX_LENGTH = 128
TypeName = Annotated[str, Field(pattern=TYPE_NAME_PATTERN, max_length=TYPE_NAME_MAX_LENGTH)]

# --- reasons: fixed texts, the only text a message adds to the data of the catalogue ---

STORED_IN_STATE = "stores a secret in the state (ADR-002)"
SENSITIVE_DATA = "a data source with a sensitive attribute stores a secret in the state (ADR-002)"
EU_KEY_IN_STATE = "stores a secret in the state (ADR-029)"
EU_KEY_ON_OPEN = "creates a key each time it is opened (ADR-029)"
RUNS_AT_PLAN = "runs a command, reads the network or a local file at plan (ADR-045)"
REMOTE_STATE = "reads another stack's state; only the stage file may (ADR-002, ADR-045)"

# --- (a) the types ADR-002 names, in the modes it names them ---------------------------
# ADR-002: the resources random_password, tls_private_key, aws_iam_access_key,
# aws_secretsmanager_secret_version and the data sources aws_secretsmanager_secret_version,
# aws_ssm_parameter, aws_kms_secrets. Their ephemeral types keep nothing in the state and
# ADR-002 lets them in through a review like any other type, so they are not here.
_ADR_002: Mapping[TypeMode, tuple[str, ...]] = {
    "managed": (
        "aws_iam_access_key",
        "aws_secretsmanager_secret_version",
        "random_password",
        "tls_private_key",
    ),
    "data": ("aws_kms_secrets", "aws_secretsmanager_secret_version", "aws_ssm_parameter"),
}

# --- (b) the data sources with a sensitive attribute ------------------------------------
# The group of ADR-002 "data sources that store the value of a secret in the state",
# filled from the schemas of the providers (decision P1(A) of 2026-11-25). Rule: a data
# source of which any attribute at any depth (block_types and the nested_type of an
# attribute alike) is "sensitive": true. Read with `tofu providers schema -json`
# (OpenTofu 1.13.8) on 2026-11-25 from hashicorp/aws 6.74.0, scaleway/scaleway 2.93.0
# and hashicorp/tls 4.4.2; external 2.4.2, http 3.6.3, null 3.3.2 and random 3.9.1 have
# none, and data.local_sensitive_file (local 2.9.1) falls under the prefix "local".
# Resources (managed) with a sensitive attribute are not forbidden as types (111 in aws,
# e.g. aws_db_instance with password): their rules are on arguments (Z1.5.9, Z1.8.2)
# and the check of the schema in CI of infra-modules (Z1.4.1), which refreshes this list
# when a provider is bumped.
_SENSITIVE_DATA_AWS = (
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
)
_SENSITIVE_DATA_SCALEWAY = (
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
)
_SENSITIVE_DATA_TLS = ("tls_public_key",)

# --- (c) the counterparts of the EU provider (invariant 6) ------------------------------
# scaleway_secret_version is the counterpart of aws_secretsmanager_secret_version. ADR-029
# forbids scaleway_iam_api_key in both modes: the resource stores the secret key in the
# state, the ephemeral type creates a key each time the plan opens it (invariant 2).
_EU_RESOURCES: Mapping[tuple[TypeMode, str], str] = {
    ("managed", "scaleway_secret_version"): STORED_IN_STATE,
    ("managed", "scaleway_iam_api_key"): EU_KEY_IN_STATE,
    ("ephemeral", "scaleway_iam_api_key"): EU_KEY_ON_OPEN,
}

# --- (d) rules on the name, in every mode -----------------------------------------------
# ADR-045 point 2: the types of the providers external, http and local run a command,
# read the network or a file of the workstation at plan. A type is theirs when its name
# is the prefix or starts with the prefix and "_" (no type of aws or scaleway does).
FORBIDDEN_PREFIXES: tuple[str, ...] = ("external", "http", "local")
# Only the stage file reads the state of other stacks, through the renderer and only the
# outputs of the catalogue (ADR-002); a module that read it itself would go round both
# limits, and its backend may be local or http. A tightening by decision of 2026-11-25.
STAGE_ONLY_TYPES: tuple[str, ...] = ("terraform_remote_state",)


def _forbidden_types() -> Mapping[tuple[TypeMode, str], str]:
    found: dict[tuple[TypeMode, str], str] = {}
    for mode, names in _ADR_002.items():
        for name in names:
            found[mode, name] = STORED_IN_STATE
    for name in (*_SENSITIVE_DATA_AWS, *_SENSITIVE_DATA_SCALEWAY, *_SENSITIVE_DATA_TLS):
        # The three of ADR-002 keep the reason that names them.
        found.setdefault(("data", name), SENSITIVE_DATA)
    for (mode, name), reason in _EU_RESOURCES.items():
        found[mode, name] = reason
    return MappingProxyType(dict(sorted(found.items())))


# Each forbidden pair (mode, type) with its reason, sorted; the rules on the name are not
# pairs, see forbidden_reason.
FORBIDDEN_TYPES: Mapping[tuple[TypeMode, str], str] = _forbidden_types()

# The list of the stage file (ADR-045 point 2); calls of modules are not types (D4).
STAGE_TYPES: Mapping[TypeMode, tuple[str, ...]] = MappingProxyType(
    {"managed": (), "data": ("terraform_remote_state",), "ephemeral": ()}
)


def has_forbidden_prefix(name: str) -> bool:
    """Whether ``name`` is a type of a provider external, http or local."""
    return any(name == prefix or name.startswith(prefix + "_") for prefix in FORBIDDEN_PREFIXES)


def forbidden_reason(mode: TypeMode, name: str) -> str | None:
    """The fixed reason why no module may use the type ``name`` in ``mode``, or ``None``."""
    if name in STAGE_ONLY_TYPES:
        return REMOTE_STATE
    if has_forbidden_prefix(name):
        return RUNS_AT_PLAN
    return FORBIDDEN_TYPES.get((mode, name))


__all__ = [
    "EU_KEY_IN_STATE",
    "EU_KEY_ON_OPEN",
    "FORBIDDEN_PREFIXES",
    "FORBIDDEN_TYPES",
    "REMOTE_STATE",
    "RUNS_AT_PLAN",
    "SENSITIVE_DATA",
    "STAGE_ONLY_TYPES",
    "STAGE_TYPES",
    "STORED_IN_STATE",
    "TYPE_MODES",
    "TYPE_NAME_MAX_LENGTH",
    "TYPE_NAME_PATTERN",
    "TypeMode",
    "TypeName",
    "forbidden_reason",
    "has_forbidden_prefix",
]
