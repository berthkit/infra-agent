"""Contracts with botocore 1.43.127 (plan Z1.2.4, B25, B35, B41, R10, R11, R14, W1, W2).

The pinned botocore is read here, never in ``infra`` outside the subprocess. These tests
fail on a botocore bump and force a review of what the guard relies on:

- B25: ``botocore.configloader`` reads every generated file exactly as the generator wrote
  it, also in another locale encoding (the file is ASCII);
- B35: the full credential chain before the filter (R10), the shape of ``full_config``
  (R11) and every reference to the home directory or /etc in botocore's sources (R14);
- B41: pass 1 finds the sections ``configparser`` finds, botocore's ``build_profile_map``
  gives each section the name the guard gives it (W1), and the keys and values of the used
  profile are the same. The reference reads the text as UTF-8 explicitly, so the result
  does not depend on the runner's locale (W2);
- Z1.2.4c: ``_expiry_time`` of refreshable credentials (F29), the error shapes of STS,
  SSO and IAM that the classification of D28 relies on (D-F7, R16) and the text of the
  ``RuntimeError`` for credentials still expired after a refresh.
"""

import configparser
import os
import re
from pathlib import Path
from typing import Any

import botocore
import botocore.configloader
import botocore.exceptions
import botocore.session
import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE

from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_ini import IniDoc, parse_aws_ini
from infra.domain.guard.aws_isolation import IsolatedAwsConfig, botocore_target, isolate_profile
from infra.domain.results import Finding

pytestmark = BOTOCORE_READS_IN_LOCALE

GOLDEN = Path(__file__).resolve().parents[2] / "golden" / "aws_config"
STAGE = AwsStage(account="111122223333", region="eu-west-1", partition="aws")
SESSION = """\
[sso-session corp]
sso_start_url = https://corp.invalid/start#/
sso_region = eu-west-1
sso_registration_scopes = sso:account:access
"""
# The user's files behind tests/golden/aws_config (the same forms as tests/guard).
INPUTS = {
    "sso": "[profile app]\nsso_session = corp\nsso_account_id = 111122223333\n"
    "sso_role_name = AdministratorAccess\nregion = us-east-1\n\n" + SESSION,
    "sso-role": "[profile app]\nrole_arn = arn:aws:iam::111122223333:role/infra-plan\n"
    "source_profile = base\nrole_session_name = jan\n\n[profile base]\nsso_session = corp\n"
    "sso_account_id = 111122223333\nsso_role_name = AdministratorAccess\n\n" + SESSION,
    "process": "[profile app]\ncredential_process = /opt/helpers/aws-creds --account"
    " 111122223333\noutput = json\n",
    "legacy-sso": "[profile app]\nsso_start_url = https://corp.invalid/start\n"
    "sso_region = eu-west-1\nsso_account_id = 111122223333\nsso_role_name = AdministratorAccess\n",
}

# R10: the chain of a session with an explicit profile, before the filter of D15 (S3).
CHAIN_1_43_127 = [
    "assume-role",
    "assume-role-with-web-identity",
    "sso",
    "shared-credentials-file",
    "login",
    "custom-process",
    "config-file",
    "ec2-credentials-file",
    "boto-config",
    "container-role",
    "iam-role",
]

# R14: every line of botocore 1.43.127 (vendored code included) that names the home
# directory or /etc; (file, line without its number), so renumbering keeps the test green
# and a new reference fails it.
HOME_REFERENCES = {
    ("configloader.py", "path = os.path.expanduser(path)"),
    ("configprovider.py", "'config_file': (None, 'AWS_CONFIG_FILE', '~/.aws/config', None),"),
    ("configprovider.py", "'~/.aws/credentials',"),
    ("credentials.py", "full_path = os.path.expanduser("),
    ("credentials.py", "DEFAULT_CONFIG_FILENAMES = ['/etc/boto.cfg', '~/.boto']"),
    ("credentials.py", "_SSO_TOKEN_CACHE_DIR = os.path.expanduser("),
    ("credentials.py", "os.path.join('~', '.aws', 'sso', 'cache')"),
    ("loaders.py", "path = os.path.expanduser(os.path.expandvars(path))"),
    ("loaders.py", "os.path.expanduser('~'), '.aws', 'models'"),
    ("tokens.py", "_SSO_TOKEN_CACHE_DIR = os.path.expanduser("),
    ("tokens.py", 'os.path.join("~", ".aws", "sso", "cache")'),
    ("utils.py", "CACHE_DIR = os.path.expanduser(os.path.join('~', '.aws', 'boto', 'cache'))"),
    ("utils.py", "path = os.path.expanduser(path)"),
    ("utils.py", "return os.path.expanduser(os.path.join('~', '.aws', 'login', 'cache'))"),
}
_HOME = re.compile(r"""expanduser|['"]~/|/etc/|join\(\s*['"]~['"]""")


def _isolated(text: str) -> IsolatedAwsConfig:
    config = parse_aws_ini(text.encode("utf-8"), "config")
    assert isinstance(config, IniDoc), config
    isolated = isolate_profile(config, None, "app", STAGE, windows=False)
    assert isinstance(isolated, IsolatedAwsConfig), isolated
    return isolated


def _reader(encoding: str) -> type[configparser.RawConfigParser]:
    class Reader(configparser.RawConfigParser):
        def read(  # type: ignore[override]
            self, filenames: Any, encoding: str | None = encoding
        ) -> list[str]:
            return super().read(filenames, encoding=encoding)

    return Reader


@pytest.fixture
def read_as(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``raw_config_parse`` with an explicit encoding instead of the locale's (W2)."""

    def use(encoding: str) -> None:
        monkeypatch.setattr(configparser, "RawConfigParser", _reader(encoding))

    return use


# --- B25: botocore reads the generated files as written ---------------------------------------


@pytest.mark.parametrize("name", sorted(INPUTS))
@pytest.mark.parametrize("encoding", ["utf-8", "cp1250", "cp1252", "latin-1"])
def test_configloader_reads_every_golden_file_as_written(
    name: str, encoding: str, read_as: Any
) -> None:
    isolated = _isolated(INPUTS[name])
    golden = GOLDEN / f"{name}.config"
    assert golden.read_bytes().decode("ascii") == isolated.config_text
    read_as(encoding)
    loaded = botocore.configloader.load_config(str(golden))
    assert loaded == {**isolated.expected_sections, "services": {}}


@pytest.mark.parametrize("name", sorted(INPUTS))
def test_full_config_has_only_what_the_generator_wrote(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # R11: a session on the generated files; the empty credentials file adds nothing.
    isolated = _isolated(INPUTS[name])
    (tmp_path / "config").write_text(isolated.config_text, encoding="ascii", newline="\n")
    (tmp_path / "credentials").write_text("", encoding="ascii")
    _session_env(monkeypatch, tmp_path)
    session = botocore.session.Session(profile="infra")
    assert session.full_config == {**isolated.expected_sections, "services": {}}


def _session_env(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "BOTO")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(directory / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(directory / "credentials"))


# --- B35: the chain and the home directory -----------------------------------------------------


def test_the_full_chain_of_botocore_1_43_127(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config").write_text("[profile infra]\nregion = eu-west-1\n", encoding="ascii")
    (tmp_path / "credentials").write_text("", encoding="ascii")
    _session_env(monkeypatch, tmp_path)
    session = botocore.session.Session(profile="infra")
    providers = session.get_component("credential_provider").providers
    assert [provider.METHOD for provider in providers] == CHAIN_1_43_127


def test_the_pinned_version() -> None:
    assert botocore.__version__ == "1.43.127"


def test_every_home_directory_reference_in_botocore() -> None:
    package = Path(botocore.__file__).resolve().parent
    found = {
        (source.relative_to(package).as_posix(), line.strip())
        for source in package.rglob("*.py")
        for line in source.read_text(encoding="utf-8").splitlines()
        if _HOME.search(line)
    }
    assert found == HOME_REFERENCES


# --- B41: section boundaries against configparser, W1 and W2 ---------------------------------

USED = "[profile app]\ncredential_process = /opt/helper --a\n"
NBSP = "\N{NO-BREAK SPACE}"
IDEOGRAPHIC = "\N{IDEOGRAPHIC SPACE}"
NEL = "\x85"  # NEXT LINE
LSEP = chr(0x2028)  # LINE SEPARATOR

# Files that botocore reads without an error: pass 1 must agree with it.
AGREE = {
    "subsection": "[profile other]\ns3 =\n    addressing_style = path\n"
    "    signature_version = s3v4\n",
    "indented-header-after-value": "[profile other]\nfoo = bar\n  [profile app]\n",
    "indented-header-after-header": "[profile other]\n  [profile third]\nx = 1\n",
    "comment-inside-continuation": "[profile other]\ns3 =\n    a = 1\n# note\n    b = 2\n",
    "text-after-header": "[profile other] text\nx = 1\n",
    "colon-separator": "[profile other]\nkey: value\n",
    "tab-only-line": "[profile other]\nx = 1\n\t\ny = 2\n",
    "tab-and-hash-in-value": "[profile other]\nx = a\tb # c\n",
    "nel-in-value": f"[profile other]\nx = a{NEL}b\n",
    "line-separator-in-value": f"[profile other]\nx = a{LSEP}b\n",
    "unicode-space-at-line-end": f"[profile other]\nx = 1{NBSP}\n",
}
# botocore fails with ConfigParseError: pass 1 blocks for the same reason (R15, D29 (1)).
BOTOCORE_FAILS = {
    "text-before-header": "x = 1\n",
    "unrecognised-line": "[profile other]\nnot an option\n",
    "duplicate-section": "[profile other]\nx = 1\n[profile other]\ny = 2\n",
}
# White space outside ASCII in the indentation (W2): configparser on UTF-8 text takes it as
# indentation (after an option a continuation, right after a header a header), the AWS CLI
# in cp1250 fails; pass 1 blocks in both cases. Value: is "profile third" a section in UTF-8.
UNICODE_INDENT = {
    "nbsp-before-header-after-option": (
        f"[profile other]\nfoo = bar\n{NBSP}[profile third]\n",
        False,
    ),
    "ideographic-before-header-after-header": (
        f"[profile other]\n{IDEOGRAPHIC}[profile third]\nx = 1\n",
        True,
    ),
}
# W1: sections botocore merges into a used profile or sso-session.
MERGED = {
    "quoted-name": '[profile "app"]\nregion = x\n',
    "two-spaces": "[profile  app]\nregion = x\n",
    "trailing-space": "[profile app ]\nregion = x\n",
    "prefix-profilex": "[profilex app]\nregion = x\n",
    "prefix-sso-sessionx": "[sso-sessionx corp]\nsso_region = cn-north-1\n",
}


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config"
    path.write_bytes(text.encode("utf-8"))
    return path


def _botocore_sections(path: Path) -> dict[str, dict[str, Any]]:
    parsed: dict[str, dict[str, Any]] = botocore.configloader.raw_config_parse(str(path))
    return parsed


def _botocore_name(header: str) -> tuple[str, str] | None:
    """Where build_profile_map puts a section with this header."""
    mapped = botocore.configloader.build_profile_map({header: {"marker": "1"}})
    for what, key in (("profile", "profiles"), ("sso-session", "sso_sessions")):
        names = list(mapped[key])
        if names:
            return (what, names[0])
    return None


def _pass1(text: str) -> IniDoc | list[Finding]:
    return parse_aws_ini(text.encode("utf-8"), "config")


@pytest.mark.parametrize("case", sorted(AGREE))
def test_pass_1_finds_the_sections_configparser_finds(
    case: str, tmp_path: Path, read_as: Any
) -> None:
    text = AGREE[case] + "\n" + USED
    read_as("utf-8")
    reference = _botocore_sections(_write(tmp_path, text))
    doc = _pass1(text)
    assert isinstance(doc, IniDoc), doc
    headers = [section.header for section in doc.sections]
    assert sorted(headers) == sorted(reference)
    for header in headers:
        assert botocore_target(header, "config") == _botocore_name(header)
    # The used profile: the same keys and values as botocore reads them.
    isolated = isolate_profile(doc, None, "app", STAGE, windows=False)
    assert isinstance(isolated, IsolatedAwsConfig), isolated
    written = dict(isolated.expected_sections["profiles"]["infra"])
    del written["region"]
    assert written == reference["profile app"]


def test_default_next_to_the_used_section_blocks(tmp_path: Path, read_as: Any) -> None:
    # D29 (2): configparser adds [DEFAULT]'s keys to the used profile.
    text = "[DEFAULT]\nx = 1\n\n" + USED
    read_as("utf-8")
    assert _botocore_sections(_write(tmp_path, text))["profile app"] == {
        "x": "1",
        "credential_process": "/opt/helper --a",
    }
    doc = _pass1(text)
    assert isinstance(doc, IniDoc)
    found = isolate_profile(doc, None, "app", STAGE, windows=False)
    assert isinstance(found, list)
    assert {f.code for f in found} == {"GUARD-PROFILE-005"}


@pytest.mark.parametrize("case", sorted(BOTOCORE_FAILS))
def test_pass_1_blocks_where_botocore_cannot_read(case: str, tmp_path: Path, read_as: Any) -> None:
    text = BOTOCORE_FAILS[case] + "\n" + USED
    read_as("utf-8")
    with pytest.raises(botocore.exceptions.ConfigParseError):
        _botocore_sections(_write(tmp_path, text))
    found = _pass1(text)
    assert isinstance(found, list)
    assert {f.code for f in found} == {"GUARD-PROFILE-005"}


@pytest.mark.parametrize("case", sorted(UNICODE_INDENT))
def test_unicode_indentation_blocks_whatever_the_locale(
    case: str, tmp_path: Path, read_as: Any
) -> None:
    body, header_in_utf8 = UNICODE_INDENT[case]
    text = body + "\n" + USED
    path = _write(tmp_path, text)
    read_as("utf-8")
    assert ("profile third" in _botocore_sections(path)) == header_in_utf8
    read_as("cp1250")
    with pytest.raises(botocore.exceptions.ConfigParseError):
        _botocore_sections(path)
    found = _pass1(text)
    assert isinstance(found, list)
    assert {f.code for f in found} == {"GUARD-PROFILE-005"}


@pytest.mark.parametrize("case", sorted(MERGED))
def test_botocore_merges_these_sections_into_a_used_name_and_the_guard_blocks(
    case: str, tmp_path: Path, read_as: Any
) -> None:
    session = "[sso-session corp]\nsso_start_url = https://corp.invalid/s\nsso_region = eu-west-1\n"
    used = (
        "[profile app]\nsso_session = corp\nsso_account_id = 111122223333\n"
        "sso_role_name = Admin\n\n" + session
    )
    text = used + "\n" + MERGED[case]
    read_as("utf-8")
    raw = _botocore_sections(_write(tmp_path, text))
    extra = next(header for header in raw if header not in {"profile app", "sso-session corp"})
    assert _botocore_name(extra) in {("profile", "app"), ("sso-session", "corp")}
    assert botocore_target(extra, "config") == _botocore_name(extra)
    doc = _pass1(text)
    assert isinstance(doc, IniDoc)
    found = isolate_profile(doc, None, "app", STAGE, windows=False)
    assert isinstance(found, list)
    assert {f.code for f in found} == {"GUARD-PROFILE-005"}


# --- Z1.2.4c: expiry and error codes (F29, D-F7, R16) -----------------------------------------


def test_refreshable_credentials_keep_their_expiry_in_expiry_time() -> None:
    import datetime

    from botocore.credentials import Credentials, RefreshableCredentials

    from infra.adapters.aws.worker import logic

    when = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
    metadata = {
        "access_key": "ASIAEXAMPLEEXAMPLE00",
        "secret_key": "fake-secret-for-tests",
        "token": "fake-token-for-tests",
        "expiry_time": when.isoformat(),
    }
    refreshable = RefreshableCredentials.create_from_metadata(metadata, lambda: metadata, "x")
    assert logic._expiry(refreshable) == when
    plain = Credentials("AKIAIOSFODNN7EXAMPLE", "fake-secret-for-tests")
    assert logic._expiry(plain) is None
    # R16: credentials still expired after a refresh raise a RuntimeError; the subprocess
    # recognises it by its text as credentials-expired.
    past = {**metadata, "expiry_time": "2000-01-01T00:00:00+00:00"}
    expired = RefreshableCredentials.create_from_metadata(past, lambda: past, "x")
    with pytest.raises(RuntimeError) as error:
        expired.get_frozen_credentials()
    assert str(error.value) == logic._STILL_EXPIRED
    assert logic.classify(error.value, "credentials") == "credentials-expired"


def _errors(service: str, operation: str) -> dict[str, str]:
    from botocore.loaders import Loader

    model = Loader().load_service_model(service, "service-2")
    errors = model["operations"][operation].get("errors", [])
    shapes = model["shapes"]
    return {e["shape"]: shapes[e["shape"]].get("error", {}).get("code", e["shape"]) for e in errors}


def test_the_error_shapes_the_classification_relies_on() -> None:
    # STS: AssumeRole names ExpiredTokenException and RegionDisabledException with these
    # codes; GetCallerIdentity has no errors of its own (R16), so its codes are the common
    # errors of STS (ExpiredTokenException, UnrecognizedClientException; D-F7).
    assert _errors("sts", "AssumeRole") == {
        "MalformedPolicyDocumentException": "MalformedPolicyDocument",
        "PackedPolicyTooLargeException": "PackedPolicyTooLarge",
        "RegionDisabledException": "RegionDisabledException",
        "ExpiredTokenException": "ExpiredTokenException",
    }
    assert _errors("sts", "GetCallerIdentity") == {}
    # SSO portal: no ForbiddenException in the model; botocore turns UnauthorizedException
    # into UnauthorizedSSOTokenError.
    assert _errors("sso", "GetRoleCredentials") == {
        "InvalidRequestException": "InvalidRequestException",
        "UnauthorizedException": "UnauthorizedException",
        "TooManyRequestsException": "TooManyRequestsException",
        "ResourceNotFoundException": "ResourceNotFoundException",
    }
    assert _errors("iam", "GetRole") == {
        "NoSuchEntityException": "NoSuchEntity",
        "ServiceFailureException": "ServiceFailure",
    }
