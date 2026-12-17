"""``bucket`` on AWS: the inputs of the module ``aws/s3-bucket`` (plan Z1.5.2a, D2).

Encryption, blocked public access, TLS only and ``prevent_destroy`` are no inputs: the module
always has them, so spec.yaml cannot turn them off.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from pydantic import JsonValue

from infra.domain.catalog.models import NameKind
from infra.domain.naming import ResourceName
from infra.domain.render.calls import InputField
from infra.domain.spec.components import Bucket

__all__ = ["BUCKET_INPUTS", "bucket_inputs"]

BUCKET_INPUTS: Final[Mapping[str, InputField]] = MappingProxyType(
    {
        "alarm_actions": InputField("list(string)", nullable=False),
        "base_name": InputField("string", nullable=False),
        "bucket_name": InputField("string", nullable=False),
        "bucket_namespace": InputField("string", nullable=False),
        "expire_after_days": InputField("number", nullable=True),
        "noncurrent_expire_after_days": InputField("number", nullable=True),
        "versioning": InputField("bool", nullable=False),
    }
)


def bucket_inputs(bucket: Bucket, names: Mapping[NameKind, ResourceName]) -> dict[str, JsonValue]:
    """The values for ``BUCKET_INPUTS``; ``contract_values`` checks them."""
    return {
        "alarm_actions": [],  # the routes of project.yaml come with Z1.4.3
        "base_name": names["base"].name,
        "bucket_name": names["bucket"].name,
        "bucket_namespace": names["bucket"].namespace,
        "expire_after_days": bucket.lifecycle.expire_after_days,
        "noncurrent_expire_after_days": bucket.lifecycle.noncurrent_expire_after_days,
        "versioning": bucket.versioning,
    }
