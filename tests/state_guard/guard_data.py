"""Shared data of the tests of the state guard (plan Z1.7.2a).

Every value is made up (FW5): the account is the documentation range, the lineages are
invented and ``Who`` is ``user@host.example``. ``SENTINEL`` stands for a sensitive value of
a decrypted state; it is not a secret and has no keyword of the secret scan.
"""

import json
from pathlib import Path
from typing import Any

from infra.domain.render.state import KeyOf, StateBackend

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "state"
SENTINEL = "SENTINEL-STATE-VALUE-0001"
KEY = "shop/prod/data.tfstate"
FULL_LINEAGE = "5d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6"
FIRST_LINEAGE = "0b6c3f6e-8f4a-4d2b-9a51-3c1e7d2f9a10"
EMPTY_LINEAGE = "9e8d7c6b-5a49-4382-a716-152433425160"
OTHER_LINEAGE = "7c6b5a49-3827-4615-a0f1-e2d3c4b5a697"
BUCKET_ADDRESS = "module.bucket.aws_s3_bucket.this"
VERSIONING_ADDRESS = "module.bucket.aws_s3_bucket_versioning.this"
FULL_ADDRESSES = (
    "aws_iam_role.worker[0]",
    'module.app[0].module.queue.aws_sqs_queue.jobs["a-b"]',
    'module.app[0].module.queue.aws_sqs_queue.jobs["c"]',
    BUCKET_ADDRESS,
    VERSIONING_ADDRESS,
)


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def backend(key: str = KEY, key_of: KeyOf = "environment") -> StateBackend:
    return StateBackend(
        bucket="infra-state-example",
        key=key,
        key_alias="shop-prod-state",
        account="123456789012",
        region="eu-central-1",
        credentials_account="123456789012",
        key_of=key_of,
    )


def resource(**fields: Any) -> dict[str, Any]:
    """One managed resource of the root module with one instance without a key."""
    base: dict[str, Any] = {"mode": "managed", "type": "aws_s3_bucket", "name": "this"}
    base["instances"] = [{"schema_version": 0, "attributes": {}}]
    return base | fields


def state(*resources: dict[str, Any], **fields: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"version": 4, "terraform_version": "1.13.12", "serial": 1}
    base |= {"lineage": FIRST_LINEAGE, "outputs": {}, "resources": list(resources)}
    return base | fields


def encoded(document: object) -> bytes:
    return json.dumps(document).encode("utf-8")


def replaced(document: Any, path: tuple[Any, ...], value: object) -> Any:
    """A copy of ``document`` with ``value`` at ``path``; ``...`` removes the key."""
    copy = json.loads(json.dumps(document))
    target = copy
    for step in path[:-1]:
        target = target[step]
    if value is ...:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return copy
