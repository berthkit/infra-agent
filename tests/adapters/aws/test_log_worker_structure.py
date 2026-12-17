"""The subprocess calls only the AWS operations on this list (plan Z1.11.7f, D1 a; plan
Z1.11.7b, condition 11; invariant 2, ADR-017, ADR-023).

An AST scan of the whole package ``infra.adapters.aws.worker``. Every attribute (and every
constant name given to ``getattr``) that is the name of an operation of ``s3``, ``sts`` or
``iam`` in botocore's own models counts, called or not, so a method passed on as a value is
seen too. The names found must equal ``ALLOWED``, each in one place: a new operation needs an
entry here, and one that is gone leaves the list. A client has no other way to the API in the
package: no generic call, paginator, waiter or presigned URL, no service outside the list and
no name computed at run time. ``put_object`` always carries ``IfNoneMatch="*"`` and
``ExpectedBucketOwner`` and never sets a retention of its own (plan Z1.11.7h, condition 21):
it is the only call that changes the cloud.
"""

import ast
from functools import cache
from pathlib import Path

import botocore.session
import pytest
from botocore import xform_name

import infra.adapters.aws.worker

PACKAGE = Path(infra.adapters.aws.worker.__file__).parent
ALLOWED = {
    "iam": {"get_role"},
    "s3": {
        "get_object",
        "get_object_lock_configuration",
        "head_bucket",
        "list_object_versions",
        "put_object",
    },
    "sts": {"assume_role", "get_caller_identity"},
}
# Ways to call an operation without its method's name.
BYPASSES = frozenset(
    {"_make_api_call", "_make_request", "_endpoint", "get_paginator", "get_waiter"}
    | {"generate_presigned_url", "generate_presigned_post"}
    | {"attrgetter", "methodcaller", "__getattr__", "__getattribute__", "__dict__", "vars"}
)


@cache
def operations(service: str) -> frozenset[str]:
    """The method names of ``service``, from botocore's model."""
    model = botocore.session.Session().get_service_model(service)
    return frozenset(xform_name(name) for name in model.operation_names)


def _constant(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _argument(call: ast.Call, position: int, name: str) -> str | None:
    """The constant string given by position or keyword; ``None`` for anything else."""
    if len(call.args) > position:
        return _constant(call.args[position])
    return next((_constant(k.value) for k in call.keywords if k.arg == name), None)


def _called(call: ast.Call) -> str | None:
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)


def names(source: str) -> list[str]:
    """Names of attributes in ``source``, with the constant names given to ``getattr``."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute):
            found.append(node.attr)
        elif isinstance(node, ast.Call) and _called(node) == "getattr":
            found += [name for name in [_argument(node, 1, "name")] if name is not None]
    return found


def used(source: str) -> list[str]:
    """``service.method`` for every name of an operation, repeated as often as it is used."""
    return sorted(
        f"{service}.{name}"
        for name in names(source)
        for service in ALLOWED
        if name in operations(service)
    )


def bypasses(source: str) -> list[str]:
    """Ways around the list: see ``BYPASSES``, a client of a service that is not a constant of
    the list, and ``getattr`` with a name computed at run time."""
    found = [name for name in names(source) if name in BYPASSES]
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            found += [alias.name for alias in node.names if alias.name in BYPASSES]
        if isinstance(node, ast.Name) and node.id in BYPASSES:
            found.append(node.id)
        if not isinstance(node, ast.Call):
            continue
        called = _called(node)
        if called == "create_client" and _argument(node, 0, "service_name") not in ALLOWED:
            found.append("create_client")
        if called == "getattr" and _argument(node, 1, "name") is None:
            found.append("getattr")
    return sorted(found)


def puts(source: str) -> list[str]:
    """One "ok" or line number for each call of ``put_object``."""
    result: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and _called(node) == "put_object":
            keywords = {k.arg: k.value for k in node.keywords}
            guarded = _constant(keywords.get("IfNoneMatch")) == "*"
            owned = "ExpectedBucketOwner" in keywords
            # A ``**mapping`` has the keyword None: what it carries cannot be seen here.
            plain = not any(name is None or name.startswith("ObjectLock") for name in keywords)
            result.append("ok" if guarded and owned and plain else f"line {node.lineno}")
    return result


def _package() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(PACKAGE.rglob("*.py"))}


def test_the_package_uses_exactly_the_listed_operations() -> None:
    found = [name for source in _package().values() for name in used(source)]
    allowed = [f"{service}.{name}" for service, listed in ALLOWED.items() for name in listed]
    assert sorted(found) == sorted(allowed)  # equal, and each in one place


def test_the_package_has_no_way_around_the_list() -> None:
    assert {name: found for name, source in _package().items() if (found := bypasses(source))} == {}


def test_the_package_writes_only_with_if_none_match() -> None:
    found = [f"{name}: {result}" for name, source in _package().items() for result in puts(source)]
    assert found == ["log.py: ok"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("s3.delete_object(Bucket=b)", ["s3.delete_object"]),
        ("s3.put_object_lock_configuration(Bucket=b)", ["s3.put_object_lock_configuration"]),
        ("call = s3.put_object_retention\ncall(Bucket=b)", ["s3.put_object_retention"]),
        ("getattr(s3, 'put_bucket_policy')(Bucket=b)", ["s3.put_bucket_policy"]),
        (
            "iam.create_role()\nsts.get_session_token()",
            ["iam.create_role", "sts.get_session_token"],
        ),
        ("s3.get_object()\ns3.get_object()", ["s3.get_object", "s3.get_object"]),
        ("path.open()\nbody.read(1)\nsession.create_client('s3')", []),
        ("delete_object = 1\nx = 'put_object'", []),
    ],
)
def test_the_scan_of_operations_hits_and_misses(source: str, expected: list[str]) -> None:
    assert used(source) == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("s3._make_api_call('DeleteObject', {})", ["_make_api_call"]),
        ("getattr(s3, '_make_api_call')('DeleteObject', {})", ["_make_api_call"]),
        ("s3.get_paginator('list_objects_v2')", ["get_paginator"]),
        ("s3.get_waiter('bucket_exists')", ["get_waiter"]),
        ("from operator import methodcaller", ["methodcaller"]),
        ("type(s3).__dict__['delete_object'](s3)", ["__dict__"]),
        ("vars(type(s3))['delete_object'](s3)", ["vars"]),
        ("look = vars", ["vars"]),
        ("session.create_client(name)", ["create_client"]),
        ("session.create_client('kms')", ["create_client"]),
        ("session.create_client(region_name=r)", ["create_client"]),
        ("getattr(s3, name)()", ["getattr"]),
        ("session.create_client('s3', region_name=r)", []),
        ("session.create_client(service_name='sts')", []),
        ("getattr(credentials, '_expiry_time', None)", []),
    ],
)
def test_the_scan_of_bypasses_hits_and_misses(source: str, expected: list[str]) -> None:
    assert bypasses(source) == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("s3.put_object(Bucket=b, IfNoneMatch='*', ExpectedBucketOwner=o)", ["ok"]),
        ("s3.put_object(Bucket=b, ExpectedBucketOwner=o)", ["line 1"]),
        ("s3.put_object(Bucket=b, IfNoneMatch=m, ExpectedBucketOwner=o)", ["line 1"]),
        ("s3.put_object(Bucket=b, IfNoneMatch='*')", ["line 1"]),
        (
            "s3.put_object(IfNoneMatch='*', ExpectedBucketOwner=o, ObjectLockMode='GOVERNANCE')",
            ["line 1"],
        ),
        ("s3.put_object(IfNoneMatch='*', ExpectedBucketOwner=o, **more)", ["line 1"]),
        ("s3.get_object(Bucket=b)", []),
    ],
)
def test_the_scan_of_writes_hits_and_misses(source: str, expected: list[str]) -> None:
    assert puts(source) == expected
