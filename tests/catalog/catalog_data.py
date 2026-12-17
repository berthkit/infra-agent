"""The data of the packaged catalogue files, for edits in tests (plan Z1.3.4)."""

import copy
from typing import Any

from ruamel.yaml import YAML

from infra.adapters.catalog import catalog_dir
from infra.domain.catalog.models import Catalog


def text(platform: str) -> str:
    """The text of the packaged file of ``platform``."""
    return catalog_dir().joinpath(f"{platform}.yaml").read_text(encoding="utf-8")


_DATA = {
    platform: YAML(typ="safe", pure=True).load(text(platform)) for platform in ("aws", "scaleway")
}


def data(platform: str = "aws") -> Any:
    """A fresh copy of the parsed file of ``platform``, free to edit."""
    return copy.deepcopy(_DATA[platform])


def postgres_fields(value: Any) -> Any:
    """The assessments of postgres in ``value``, the data of a catalogue."""
    return value["components"]["postgres"]["supported"]["fields"]


def catalog(value: Any) -> Catalog:
    return Catalog.model_validate(value)


# The list of the bucket of the EU provider (plan Z1.3.4b, D2): the smallest set, predicted
# until the module of Z1.4.8; both types exist in the provider scaleway 2.92.1.
SCALEWAY_BUCKET_ALLOWED: dict[str, list[str]] = {
    "managed": [
        "scaleway_object_bucket",
        "scaleway_object_bucket_server_side_encryption_configuration",
    ],
    "data": [],
    "ephemeral": [],
}

# The lists of allowed types of AWS, written here on their own (plan Z1.3.3b, D6): a change
# of a list in aws.yaml changes this test in the same pull request. Predicted from the rows
# of Z1.4.4-Z1.4.6 (research F16); every type exists in aws 6.74.0.
AWS_ALLOWED: dict[str, dict[str, list[str]]] = {
    "aws/rds-postgres": {
        "managed": [
            "aws_cloudwatch_dashboard",
            "aws_cloudwatch_metric_alarm",
            "aws_db_instance",
            "aws_db_parameter_group",
            "aws_db_subnet_group",
            "aws_iam_role",
            "aws_iam_role_policy_attachment",
            "aws_kms_alias",
            "aws_kms_key",
            "aws_security_group",
            "aws_vpc_security_group_egress_rule",
            "aws_vpc_security_group_ingress_rule",
        ],
        "data": [
            "aws_caller_identity",
            "aws_iam_policy_document",
            "aws_partition",
            "aws_rds_engine_version",
            "aws_rds_orderable_db_instance",
            "aws_region",
            "aws_secretsmanager_secret",
            "aws_subnet",
            "aws_vpc",
        ],
        "ephemeral": [],
    },
    "aws/s3-bucket": {
        "managed": [
            "aws_cloudwatch_dashboard",
            "aws_cloudwatch_metric_alarm",
            "aws_s3_bucket",
            "aws_s3_bucket_lifecycle_configuration",
            "aws_s3_bucket_ownership_controls",
            "aws_s3_bucket_policy",
            "aws_s3_bucket_public_access_block",
            "aws_s3_bucket_server_side_encryption_configuration",
            "aws_s3_bucket_versioning",
        ],
        "data": ["aws_caller_identity", "aws_iam_policy_document", "aws_partition", "aws_region"],
        "ephemeral": [],
    },
    "aws/vpc-baseline": {
        "managed": [
            "aws_cloudwatch_dashboard",
            "aws_cloudwatch_log_group",
            "aws_cloudwatch_metric_alarm",
            "aws_default_network_acl",
            "aws_default_route_table",
            "aws_default_security_group",
            "aws_eip",
            "aws_flow_log",
            "aws_iam_role",
            "aws_iam_role_policy",
            "aws_internet_gateway",
            "aws_nat_gateway",
            "aws_route",
            "aws_route_table",
            "aws_route_table_association",
            "aws_subnet",
            "aws_vpc",
            "aws_vpc_endpoint",
            "aws_vpc_endpoint_route_table_association",
        ],
        "data": [
            "aws_availability_zones",
            "aws_caller_identity",
            "aws_iam_policy_document",
            "aws_partition",
            "aws_region",
        ],
        "ephemeral": [],
    },
}
