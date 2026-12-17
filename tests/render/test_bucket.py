"""``bucket`` on AWS, one test for each input (plan Z1.5.2a, T1, T4)."""

import dataclasses
from typing import Any

import pytest

from infra.domain.naming import ResourceName
from infra.domain.render.calls import contract_values
from infra.domain.render.mapping.aws.bucket import BUCKET_INPUTS, bucket_inputs
from infra.domain.spec.components import Bucket

BASE = ResourceName("base", "acme-shop-dev-assets", False, None, ("aws", "base"))
NAME = "acme-shop-dev-assets-123456789012-eu-west-1-an"
BUCKET = ResourceName("bucket", NAME, False, "account-regional", ("aws", "bucket"))


def inputs(
    *,
    versioning: bool = True,
    expire: int | None = None,
    noncurrent: int | None = None,
    named: ResourceName = BUCKET,
) -> dict[str, Any]:
    lifecycle = {"expireAfterDays": expire, "noncurrentExpireAfterDays": noncurrent}
    bucket = Bucket.model_validate(
        {"type": "bucket", "name": "assets", "versioning": versioning, "lifecycle": lifecycle}
    )
    values = bucket_inputs(bucket, {"base": BASE, "bucket": named})
    return contract_values(BUCKET_INPUTS, values)


def test_the_contract_is_the_one_agreed_with_the_module() -> None:
    """Written out: a change of it is a change of the module aws/s3-bucket (Z1.4.6a)."""
    assert {name: (field.type, field.nullable) for name, field in BUCKET_INPUTS.items()} == {
        "alarm_actions": ("list(string)", False),
        "base_name": ("string", False),
        "bucket_name": ("string", False),
        "bucket_namespace": ("string", False),
        "expire_after_days": ("number", True),
        "noncurrent_expire_after_days": ("number", True),
        "versioning": ("bool", False),
    }


@pytest.mark.parametrize("value", [True, False])
def test_versioning(value: bool) -> None:
    assert inputs(versioning=value)["versioning"] is value


@pytest.mark.parametrize("days", [None, 1, 36_500])
def test_expire_after_days(days: int | None) -> None:
    found = inputs(expire=days, noncurrent=7)
    assert (found["expire_after_days"], found["noncurrent_expire_after_days"]) == (days, 7)


@pytest.mark.parametrize("days", [None, 1, 36_500])
def test_noncurrent_expire_after_days(days: int | None) -> None:
    found = inputs(expire=7, noncurrent=days)
    assert (found["expire_after_days"], found["noncurrent_expire_after_days"]) == (7, days)


def test_base_name() -> None:
    assert inputs()["base_name"] == "acme-shop-dev-assets"


def test_bucket_name_and_namespace() -> None:
    found = inputs()
    assert (found["bucket_name"], found["bucket_namespace"]) == (NAME, "account-regional")


def test_alarm_actions_are_empty() -> None:
    assert inputs()["alarm_actions"] == []


def test_a_bucket_without_a_namespace_is_a_bug() -> None:
    """OpenTofu reads no namespace as global (research F21)."""
    with pytest.raises(ValueError, match="of its contract") as caught:
        inputs(named=dataclasses.replace(BUCKET, namespace=None))
    assert NAME not in str(caught.value)
