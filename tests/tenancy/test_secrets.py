"""Rejecting secrets in client.yaml and project.yaml (plan Z1.2.1, P7; proof 2).

Secret-shaped values are built here at run time, never written in a file: invariant 8
covers fixtures, and the repository's secret scanners would flag them.
"""

from pathlib import Path

import pytest

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.domain.results import Failed
from infra.domain.tenancy import secrets
from infra.domain.tenancy.models import FIELD_NAMES
from tenancy.tenancy_repo import Repo

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
SECRETS = {
    "aws-access-key": AWS_KEY,
    "aws-sts-key": "ASIA" + "ABCDEFGHIJKLMNOP",
    "cloudflare-token": "cfut_" + "a1B2" * 10,
    "cloudflare-global-key": "cfk_" + "Z9y8" * 10,
    "entra-secret": "abc" + "1Q~" + "x" * 32,
    "google-api-key": "AIza" + "b" * 35,
    "pem": "-----BEGIN " + "PRIVATE" + " KEY-----",
}
PERMISSION_SET = 'permission_set: "InfraBreakGlass"'


def _fail(root: Path) -> Failed:
    with pytest.raises(Failed) as caught:
        load_tenancy(RepoRoot.resolve(root), "shop")
    return caught.value


def _assert_hidden(error: Failed, secret: str) -> None:
    """The value is nowhere in the findings, their JSON or the exception text (proof 2)."""
    assert error.findings
    for finding in error.findings:
        assert secret not in finding.model_dump_json()
    assert secret not in str(error)
    assert secret[4:] not in "".join(f.model_dump_json() for f in error.findings)


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_each_pattern_matches(name: str) -> None:
    assert secrets.looks_secret(f"x {SECRETS[name]} y")


@pytest.mark.parametrize(
    "text",
    [
        "012345678901",
        "11111111-1111-1111-1111-111111111111",
        "023e105f4ecef8ad9ca31a8372d0c353",
        "https://acme.awsapps.com/start",
        "AdministratorAccess",
        "AWSReservedSSO_Infra_0123456789abcdef",
        "AKIASHORT",
        "cfut_short",
    ],
)
def test_ordinary_values_are_not_secrets(text: str) -> None:
    assert not secrets.looks_secret(text)


def test_a_secret_in_an_allowed_field(repo: Repo) -> None:
    # A permission set name accepts 20 upper-case characters, so the model alone would pass.
    root = repo(project=[(PERMISSION_SET, f'permission_set: "{AWS_KEY}"')])
    error = _fail(root)
    secret_hits = [f for f in error.findings if f.code == "TENANCY-SECRET-002"]
    assert len(secret_hits) == 1
    assert secret_hits[0].location is not None
    assert secret_hits[0].location.line == 32  # owner and three budgets (Z1.3.10b)
    _assert_hidden(error, AWS_KEY)


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_every_pattern_in_a_field_is_rejected(repo: Repo, name: str) -> None:
    value = SECRETS[name]
    root = repo(project=[(PERMISSION_SET, f"permission_set: {value!r}".replace("'", '"'))])
    error = _fail(root)
    assert "TENANCY-SECRET-002" in [f.code for f in error.findings]
    _assert_hidden(error, value)


@pytest.mark.parametrize(
    "key",
    [
        "aws_secret_access_key",
        "client_secret",
        "password",
        "api-token",
        "Token",
        "clientSecret",  # camelCase (implementation review r1)
        "apiKey",
        "AWSSecretAccessKey",
    ],
)
def test_a_key_named_like_a_credential(repo: Repo, key: str) -> None:
    root = repo(client=[("    login:\n", f'    {key}: "not-a-real-value"\n    login:\n')])
    error = _fail(root)
    found = {(f.code, f.location.field if f.location else None) for f in error.findings}
    assert ("TENANCY-SECRET-001", "clouds.aws.<key>") in found
    assert ("INPUT-SCHEMA-001", "clouds.aws.<key>") in found
    _assert_hidden(error, "not-a-real-value")


def test_an_environment_called_token_is_not_a_credential(repo: Repo) -> None:
    # Keys of identifier maps are directory names (review r1, U10).
    root = repo(project=[("  dev:\n", "  token:\n")])
    assert "token" in load_tenancy(RepoRoot.resolve(root), "shop").project.environments


@pytest.mark.parametrize("where", ["clouds", "environments", "unknown"])
def test_a_secret_used_as_a_key_stays_out_of_every_field_path(repo: Repo, where: str) -> None:
    # Review r1, U1: the key itself may be the secret.
    if where == "clouds":
        root = repo(client=[("clouds:\n", f"clouds:\n  {AWS_KEY}: {{}}\n")])
    elif where == "environments":
        root = repo(project=[("  dev:\n", f"  {AWS_KEY}:\n")])
    else:
        root = repo(project=[("metadata:\n", f"{AWS_KEY}: 1\nmetadata:\n")])
    error = _fail(root)
    assert "TENANCY-SECRET-002" in [f.code for f in error.findings]
    _assert_hidden(error, AWS_KEY)


def test_a_secret_in_a_comment(repo: Repo) -> None:
    root = repo(client=[("clouds:\n", f"clouds:  # old key {AWS_KEY}\n")])
    error = _fail(root)
    assert [f.code for f in error.findings] == ["TENANCY-SECRET-002"]
    _assert_hidden(error, AWS_KEY)


@pytest.mark.parametrize(
    "written",
    [
        '"\\x41KIAIOSFODNN7EXAMPLE"',  # an escape hides the prefix (review r2, V3)
        '"\\u0041KIAIOSFODNN7EXAMPLE"',
        '"AKIAIOSF\\\n      ODNN7EXAMPLE"',  # a line continuation
    ],
)
def test_a_hidden_secret_is_found_once_after_parsing(repo: Repo, written: str) -> None:
    root = repo(project=[(PERMISSION_SET, f"permission_set: {written}")])
    error = _fail(root)
    assert [f.code for f in error.findings].count("TENANCY-SECRET-002") == 1
    _assert_hidden(error, AWS_KEY)


def test_a_plain_secret_is_reported_once(repo: Repo) -> None:
    # The text scan and the scalar scan see the same value (review r3, W4).
    root = repo(project=[(PERMISSION_SET, f'permission_set: "{AWS_KEY}"')])
    assert [f.code for f in _fail(root).findings].count("TENANCY-SECRET-002") == 1


def test_a_secret_and_a_syntax_error_come_together(repo: Repo) -> None:
    # Review r1, U9 and r3, W3: the scans do not wait for valid YAML.
    root = repo(
        project=[
            # The error follows the secret: the parser's events stop at the error.
            (PERMISSION_SET + "}", 'permission_set: "\\x41KIAIOSFODNN7EXAMPLE"}\nbroken: ['),
        ]
    )
    error = _fail(root)
    assert {"INPUT-YAML-001", "TENANCY-SECRET-002"} <= {f.code for f in error.findings}
    _assert_hidden(error, AWS_KEY)


def test_a_secret_behind_a_tag(repo: Repo) -> None:
    root = repo(project=[(PERMISSION_SET, 'permission_set: !!str "\\x41KIAIOSFODNN7EXAMPLE"')])
    error = _fail(root)
    assert {"INPUT-YAML-002", "TENANCY-SECRET-002"} <= {f.code for f in error.findings}
    _assert_hidden(error, AWS_KEY)


def test_safe_segments() -> None:
    assert secrets.render_path(("identities", "aws", "apply", 0)) == "identities.aws.apply[0]"
    assert secrets.render_path(("environments", "prod", "aws")) == "environments.prod.aws"
    assert secrets.render_path(("environments", "token")) == "environments.<key>"
    assert secrets.render_path(("x", AWS_KEY)) == "<key>.<key>"
    assert secrets.render_path(("environments", "regoins")) == "environments.regoins"
    assert secrets.render_path(()) is None


# --- the EU provider (plan Z1.2.8b, A2, D15) ---------------------------------------------

# Built at run time: no constant in the shape of a key in the repository (W4, W5).
SCW_KEY = "SC" + "W" + "Q7" * 8 + "Z"
SCW_HIDDEN_UUID = "0e000000-0000-4000-8000-0000000000ff"  # a UUID like the secret key
SCW_ANCHOR = '    login: {method: "profile"}\n'
SCW_OPERATOR = '{user_id: "0c000000-0000-4000-8000-000000000001"}'


@pytest.mark.parametrize(
    "written", [SCW_KEY, f"{SCW_KEY}@{SCW_HIDDEN_UUID}"], ids=["key", "key@uuid"]
)
def test_the_scaleway_pattern_matches(written: str) -> None:
    assert secrets.looks_secret(f'access: "{written}"')
    assert secrets.scan_text(f"x {written}") == [(1, 3)]


@pytest.mark.parametrize(
    "text",
    ["x" + SCW_KEY, "_" + SCW_KEY, SCW_KEY[:-1], SCW_KEY + "A", "SCW_SECRET_KEY"],
    ids=["letter-before", "underscore-before", "16", "18", "env-name"],
)
def test_text_that_is_no_scaleway_key(text: str) -> None:
    assert not secrets.looks_secret(text)


@pytest.mark.parametrize("where", ["value", "key", "comment"])
@pytest.mark.parametrize("file", ["client", "project"])
def test_a_scaleway_key_in_either_file(repo: Repo, file: str, where: str) -> None:
    # A line inside the section scaleway of either file.
    anchor = SCW_ANCHOR if file == "client" else '    organization_id: "0a'
    added = {
        "value": f'    extra: "{SCW_KEY}"\n',
        "key": f"    {SCW_KEY}: 1\n",
        "comment": f"    # old key {SCW_KEY}@{SCW_HIDDEN_UUID}\n",
    }[where]
    edit = (anchor, added + anchor)
    root = repo("scaleway", **{file: [edit]})
    error = _fail(root)
    assert "TENANCY-SECRET-002" in [f.code for f in error.findings]
    _assert_hidden(error, SCW_KEY)
    assert SCW_HIDDEN_UUID not in "".join(f.model_dump_json() for f in error.findings)


@pytest.mark.parametrize("key", ["secret_key", "SCW_SECRET_KEY", "scw_access_key", "scwAccessKey"])
@pytest.mark.parametrize("file", ["client", "project"])
def test_a_scaleway_credential_named_by_its_field(repo: Repo, file: str, key: str) -> None:
    if file == "client":
        root = repo(
            "scaleway", client=[(SCW_ANCHOR, f'    {key}: "{SCW_HIDDEN_UUID}"\n' + SCW_ANCHOR)]
        )
    else:
        old = "      - " + SCW_OPERATOR
        new = "      - " + SCW_OPERATOR.replace("}", f', {key}: "{SCW_HIDDEN_UUID}"}}')
        root = repo("scaleway", project=[(old, new)])
    error = _fail(root)
    assert "TENANCY-SECRET-001" in [f.code for f in error.findings]
    assert SCW_HIDDEN_UUID not in "".join(f.model_dump_json() for f in error.findings)
    assert SCW_HIDDEN_UUID not in str(error)


def test_no_field_name_of_the_formats_is_named_like_a_credential() -> None:
    assert [name for name in sorted(FIELD_NAMES) if secrets.is_secret_key(name)] == []
