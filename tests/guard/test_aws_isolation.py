"""Pass 2 and the generated AWS configuration (plan Z1.2.4, D13, D16, H8-H10, H15, W1).

Proofs B5b, B5c, B13 and B14 (profile), B20-B25 in the domain; the alphabet of every key
and the credential_process grammar, hit and no hit.
"""

import itertools
import re
from pathlib import Path

import pytest

from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_ini import IniDoc, parse_aws_ini
from infra.domain.guard.aws_isolation import (
    IsolatedAwsConfig,
    credential_process_findings,
    isolate_profile,
    profile_account_findings,
)
from infra.domain.results import Finding

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "aws_config"
STAGE = AwsStage(account="111122223333", region="eu-west-1", partition="aws")
OACUTE = "\N{LATIN SMALL LETTER O WITH ACUTE}"

ROLE_ARN = "arn:aws:iam::111122223333:role/infra-plan"
SSO_SESSION = """\
[sso-session corp]
sso_start_url = https://corp.invalid/start#/
sso_region = eu-west-1
sso_registration_scopes = sso:account:access
"""
# The chosen profile "app" assumes infra-plan from the SSO profile "base".
CHAIN = f"""\
[default]
region = eu-central-1
output = json

[profile app]
role_arn = {ROLE_ARN}
source_profile = base
role_session_name = jan
region = eu-central-1

[profile base]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = AdministratorAccess
output = json
cli_pager =

{SSO_SESSION}"""


def _parse(text: str | None, kind: str) -> IniDoc | None:
    if text is None:
        return None
    doc = parse_aws_ini(text.encode("utf-8"), "config" if kind == "config" else "credentials")
    assert isinstance(doc, IniDoc), doc
    return doc


def isolate(
    config: str | None,
    credentials: str | None = None,
    profile: str = "app",
    windows: bool = False,
    stage: AwsStage = STAGE,
) -> IsolatedAwsConfig | list[Finding]:
    return isolate_profile(
        _parse(config, "config"), _parse(credentials, "credentials"), profile, stage, windows
    )


def ok(config: str | None, credentials: str | None = None, **kwargs: object) -> IsolatedAwsConfig:
    result = isolate(config, credentials, **kwargs)  # type: ignore[arg-type]
    assert isinstance(result, IsolatedAwsConfig), [(f.code, f.location) for f in result]
    return result


def hits(config: str | None, credentials: str | None = None, **kwargs: object) -> list[Finding]:
    result = isolate(config, credentials, **kwargs)  # type: ignore[arg-type]
    assert isinstance(result, list), result
    return result


def places(found: list[Finding]) -> set[tuple[str, str]]:
    return {(f.code, f.location.field if f.location and f.location.field else "") for f in found}


def codes(found: list[Finding]) -> set[str]:
    return {f.code for f in found}


# --- the generated file (B25) -------------------------------------------------------------------

SSO_ONLY = (
    """\
[profile app]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = AdministratorAccess
region = us-east-1

"""
    + SSO_SESSION
)
PROCESS = """\
[profile app]
credential_process = /opt/helpers/aws-creds --account 111122223333
output = json
"""
LEGACY = """\
[profile app]
sso_start_url = https://corp.invalid/start
sso_region = eu-west-1
sso_account_id = 111122223333
sso_role_name = AdministratorAccess
"""
CASES = {"sso": SSO_ONLY, "sso-role": CHAIN, "process": PROCESS, "legacy-sso": LEGACY}


def _sections(text: str) -> list[str]:
    return re.split(r"\n(?=\[)", text.strip("\n"))


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_generated_config_equals_its_golden_file(name: str) -> None:
    isolated = ok(CASES[name])
    golden = (GOLDEN / f"{name}.config").read_bytes().decode("ascii")
    assert isolated.config_text == golden
    assert isolated.credentials_text == ""
    assert isolated.profile == "infra"
    assert isolated.config_text.isascii()
    assert "\r" not in isolated.config_text


@pytest.mark.parametrize("name", sorted(CASES))
def test_section_order_and_line_ends_do_not_change_the_result(name: str) -> None:
    text = CASES[name]
    reordered = "\n".join(reversed(_sections(text))) + "\n"
    first = ok(text)
    assert ok(reordered) == first
    assert ok(text.replace("\n", "\r\n")) == first


def test_the_expected_sections_hold_every_written_value() -> None:
    isolated = ok(CHAIN)
    assert isolated.expected_sections == {
        "profiles": {
            "infra": {
                "region": "eu-west-1",
                "role_arn": ROLE_ARN,
                "role_session_name": "jan",
                "source_profile": "infra-1",
            },
            "infra-1": {
                "region": "eu-west-1",
                "sso_account_id": "111122223333",
                "sso_role_name": "AdministratorAccess",
                "sso_session": "corp",
            },
        },
        "sso_sessions": {
            "corp": {"sso_region": "eu-west-1", "sso_start_url": "https://corp.invalid/start#/"}
        },
    }
    assert isolated.end_role_arn == ROLE_ARN
    assert isolated.sso_account_id == "111122223333"
    assert isolated.partitions == {"aws"}


def test_config_and_credentials_of_one_profile_are_merged() -> None:
    config = "[profile app]\nsso_account_id = 111122223333\nsso_role_name = Admin\n"
    credentials = "[app]\nsso_session = corp\n"
    isolated = ok(config + "\n" + SSO_SESSION, credentials)
    assert isolated.expected_sections["profiles"]["infra"]["sso_session"] == "corp"


def test_the_default_profile_in_both_header_forms() -> None:
    body = "credential_process = /opt/helper\n"
    for header in ("[default]", "[profile default]"):
        assert ok(f"{header}\n{body}", profile="default").profile == "infra"


# --- no hit: another profile with anything (H15) ------------------------------------------------

FOREIGN = f"""\
[profile other]
s3 =
    addressing_style = path
    signature_version = s3v4
region\t=\teu-west-1\t# tab
output = json # comment
output = text
Region = eu-west-1
note = z{OACUTE}{OACUTE}k
role_arn = "quoted"
endpoint_url = https://proxy.invalid
aws_secret_access_key = fake-secret-for-tests

"""


def test_a_foreign_profile_with_anything_does_not_block() -> None:
    assert ok(FOREIGN + PROCESS) == ok(PROCESS)


# --- hits: sources (B5b, B5c, B22, B23, D13) ------------------------------------------------------


@pytest.mark.parametrize(
    ("config", "credentials"),
    [
        pytest.param(
            "[profile app]\ncredential_process = /opt/helper\nrole_arn = "
            + ROLE_ARN
            + "\nsource_profile = base\n[profile base]\ncredential_process = /opt/h\n",
            None,
            id="process-and-role",
        ),
        pytest.param(
            "[profile app]\ncredential_process = /opt/helper\n",
            "[app]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = A\n",
            id="split-between-files",
        ),
    ],
)
def test_more_than_one_source(config: str, credentials: str | None) -> None:
    assert ("GUARD-PROFILE-002", "profile") in places(hits(config, credentials))


def test_more_than_one_source_in_a_chain_profile() -> None:
    config = CHAIN.replace(
        "sso_role_name = AdministratorAccess\n", "sso_role_name = A\ncredential_process = /opt/h\n"
    )
    assert ("GUARD-PROFILE-002", "source_profile[1]") in places(hits(config))


@pytest.mark.parametrize(
    "chain",
    [
        pytest.param(["app", "app"], id="loop-to-itself"),
        pytest.param(["app", "b", "app"], id="loop"),
        pytest.param(["app", "b", "c", "d", "e", "f"], id="longer-than-5"),
    ],
)
def test_loops_and_long_chains(chain: list[str]) -> None:
    sections: dict[str, str] = {}
    for name, nxt in itertools.pairwise(chain):
        body = f"role_arn = {ROLE_ARN}\nsource_profile = {nxt}\n"
        sections.setdefault(name, f"[profile {name}]\n{body}")
    sections.setdefault(chain[-1], f"[profile {chain[-1]}]\ncredential_process = /opt/h\n")
    found = hits("\n".join(sections.values()))
    assert "GUARD-PROFILE-002" in codes(found)


@pytest.mark.parametrize("where", ["config", "credentials"])
@pytest.mark.parametrize(
    "key", ["aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_security_token"]
)
@pytest.mark.parametrize("profile", ["app", "base"])
def test_static_keys_block_with_their_place(where: str, key: str, profile: str) -> None:
    line = f"{key} = fake-value-for-tests\n"
    if where == "config":
        config = CHAIN.replace(f"[profile {profile}]\n", f"[profile {profile}]\n{line}")
        found = hits(config)
    else:
        found = hits(CHAIN, f"[{profile}]\n{line}")
    role = "profile" if profile == "app" else "source_profile[1]"
    assert (
        "GUARD-PROFILE-006",
        f"{where}:{_line_of(found, 'GUARD-PROFILE-006')} {role}.{key}",
    ) in places(found)
    assert all("fake-value-for-tests" not in f.message for f in found)


def _line_of(found: list[Finding], code: str) -> str:
    field = next(
        f.location.field for f in found if f.code == code and f.location and f.location.field
    )
    return field.split(" ")[0].split(":")[1]


@pytest.mark.parametrize(
    ("key", "code", "severity"),
    [
        ("mfa_serial", "GUARD-PROFILE-003", "blocked"),
        ("credential_source", "GUARD-PROFILE-004", "blocked"),
        ("web_identity_token_file", "GUARD-PROFILE-004", "blocked"),
        ("login_session", "GUARD-SESSION-002", "blocked"),
        ("endpoint_url", "GUARD-ENDPOINT-001", "blocked"),
        ("services", "GUARD-ENDPOINT-001", "blocked"),
        ("ca_bundle", "GUARD-TLS-001", "approval_required"),
    ],
)
@pytest.mark.parametrize("profile", ["app", "base"])
def test_keys_with_a_code_of_their_own(key: str, code: str, severity: str, profile: str) -> None:
    config = CHAIN.replace(f"[profile {profile}]\n", f"[profile {profile}]\n{key} = x-value\n")
    found = [f for f in hits(config) if f.code == code]
    assert [f.severity for f in found] == [severity]
    role = "profile" if profile == "app" else "source_profile[1]"
    assert found[0].location is not None
    assert found[0].location.field is not None
    assert found[0].location.field.endswith(f"{role}.{key}")


@pytest.mark.parametrize(
    "key", ["tcp_keepalive", "s3_use_arn_region", "sdk_ua_app_id", "retry_mode"]
)
@pytest.mark.parametrize("section", ["[profile app]", "[profile base]", "[sso-session corp]"])
def test_a_key_outside_the_list_blocks_with_its_name(key: str, section: str) -> None:
    config = CHAIN.replace(f"{section}\n", f"{section}\n{key} = secret-ish-value\n")
    found = [f for f in hits(config) if f.code == "GUARD-PROFILE-007"]
    assert len(found) == 1
    assert found[0].location is not None
    assert found[0].location.field is not None
    assert found[0].location.field.endswith(f".{key}")
    assert "secret-ish-value" not in found[0].message


def test_skipped_keys_neither_block_nor_reach_the_file() -> None:
    isolated = ok(CHAIN)
    text = isolated.config_text
    for key in ("output", "cli_pager", "sso_registration_scopes", "eu-central-1"):
        assert key not in text


def test_a_profile_without_a_source() -> None:
    found = hits("[profile app]\noutput = json\n")
    assert ("GUARD-PROFILE-001", "profile") in places(found)
    assert {f.severity for f in found} == {"error"}


def test_the_profile_is_missing() -> None:
    assert places(hits("[profile other]\ncredential_process = /opt/h\n")) == {
        ("GUARD-PROFILE-001", "profile")
    }
    assert places(hits(None, None)) == {("GUARD-PROFILE-001", "profile")}


def test_a_source_profile_is_missing() -> None:
    found = hits(f"[profile app]\nrole_arn = {ROLE_ARN}\nsource_profile = gone\n")
    assert ("GUARD-PROFILE-001", "source_profile[1]") in places(found)


# --- hits: pass 2 in every used section (B24) ----------------------------------------------

SECTIONS = {
    "profile": ("[profile app]", "role_session_name", "jan"),
    "source_profile[1]": ("[profile base]", "sso_role_name", "AdministratorAccess"),
    "sso-session": ("[sso-session corp]", "sso_region", "eu-west-1"),
}
LINE_CASES = {
    "tab": "output\t= json",
    "subsection": "output =\n  addressing_style = path",
    "indented-comment": "  # note",
    "colon": "output: json",
    "upper-case-key": "Output = json",
    "dash-in-key": "cli-pager = x",
}


@pytest.mark.parametrize("case", sorted(LINE_CASES))
@pytest.mark.parametrize("role", sorted(SECTIONS))
def test_strict_lines_in_used_sections(case: str, role: str) -> None:
    header = SECTIONS[role][0]
    config = CHAIN.replace(f"{header}\n", f"{header}\n{LINE_CASES[case]}\n")
    found = hits(config)
    assert "GUARD-PROFILE-005" in codes(found)
    assert any(f.location and f.location.field and f.location.field.endswith(role) for f in found)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda v: v + " #c", id="space-hash"),
        pytest.param(lambda v: v + " ;c", id="space-semicolon"),
        pytest.param(lambda v: f'"{v}"', id="quoted"),
        pytest.param(lambda v: v + OACUTE, id="non-ascii"),
    ],
)
@pytest.mark.parametrize("role", sorted(SECTIONS))
def test_values_outside_the_alphabet_in_used_sections(change: object, role: str) -> None:
    _, key, value = SECTIONS[role]
    new = change(value)  # type: ignore[operator]
    config = CHAIN.replace(f"{key} = {value}\n", f"{key} = {new}\n", 1)
    found = hits(config)
    assert codes(found) == {"GUARD-PROFILE-005"}
    assert any(
        f.location and f.location.field and f.location.field.endswith(f"{role}.{key}")
        for f in found
    )
    assert all(str(new) not in f.message for f in found)


@pytest.mark.parametrize("role", ["profile", "source_profile[1]"])
def test_a_duplicate_key_and_a_key_in_both_files(role: str) -> None:
    header = SECTIONS[role][0]
    config = CHAIN.replace(f"{header}\n", f"{header}\nregion = a\nregion = b\n")
    assert codes(hits(config)) == {"GUARD-PROFILE-005"}
    name = "app" if role == "profile" else "base"
    key, value = SECTIONS[role][1:]
    found = hits(CHAIN, f"[{name}]\n{key} = {value}\n")
    assert codes(found) == {"GUARD-PROFILE-005"}


def test_a_duplicate_key_in_the_sso_session() -> None:
    config = CHAIN.replace(
        "sso_region = eu-west-1\n", "sso_region = eu-west-1\nsso_region = eu-west-1\n"
    )
    found = hits(config)
    assert codes(found) == {"GUARD-PROFILE-005"}
    assert {f.location.field.split(" ")[1] for f in found if f.location and f.location.field} == {
        "sso-session.sso_region"
    }


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param('[profile "app"]\nregion = x\n', id="quoted-name"),
        pytest.param("[profile  app]\nregion = x\n", id="two-spaces"),
        pytest.param("[profile app ]\nregion = x\n", id="trailing-space"),
        pytest.param("[profilex app]\nregion = x\n", id="prefix-profilex"),
        pytest.param("[app]\nregion = x\n", id="bare-name-in-config"),
        pytest.param("[sso-sessionx corp]\nsso_region = cn-north-1\n", id="prefix-sso-sessionx"),
        pytest.param('[sso-session "corp"]\nsso_region = cn-north-1\n', id="quoted-session"),
    ],
)
def test_headers_that_botocore_would_give_a_used_name(extra: str) -> None:
    # W1: next to the canonical section, every section botocore (or a looser reader) maps
    # to a used name is a finding.
    found = hits(CHAIN + "\n" + extra)
    assert codes(found) == {"GUARD-PROFILE-005"}


def test_text_after_the_header_of_a_used_section() -> None:
    found = hits(CHAIN.replace("[profile app]\n", "[profile app] text\n"))
    assert "GUARD-PROFILE-005" in codes(found)


def test_default_next_to_profile_default() -> None:
    config = "[default]\ncredential_process = /opt/h\n\n[profile default]\nregion = x\n"
    assert codes(hits(config, profile="default")) == {"GUARD-PROFILE-005"}


def test_a_bare_header_in_credentials_must_be_the_name() -> None:
    found = hits(CHAIN, "[profile app]\nregion = x\n")
    assert codes(found) == {"GUARD-PROFILE-005"}


def test_default_section_in_a_file_with_a_used_section() -> None:
    # D29 (2): configparser adds [DEFAULT]'s keys to every section of the file.
    found = hits("[DEFAULT]\nregion = x\n\n" + PROCESS)
    assert places(found) == {("GUARD-PROFILE-005", "config:1")}
    # Only in the file with a used section: credentials with [DEFAULT] alone is fine.
    assert ok(PROCESS, "[DEFAULT]\nregion = x\n[other]\nx = 1\n")


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(
            SSO_ONLY.replace("sso_role_name = AdministratorAccess\n", ""), id="sso-incomplete"
        ),
        pytest.param(
            SSO_ONLY.replace(
                "sso_session = corp\n", "sso_session = corp\nsso_region = eu-west-1\n"
            ),
            id="sso-region-next-to-sso-session",
        ),
        pytest.param(LEGACY.replace("sso_region = eu-west-1\n", ""), id="legacy-incomplete"),
        pytest.param(
            "[profile app]\nsource_profile = base\n[profile base]\ncredential_process = /opt/h\n",
            id="source-profile-without-role-arn",
        ),
        pytest.param(
            "[profile app]\ncredential_process = /opt/h\nrole_session_name = ab\n",
            id="role-option-without-role",
        ),
        pytest.param(SSO_ONLY.replace(SSO_SESSION, ""), id="sso-session-missing"),
        pytest.param(SSO_ONLY.replace("sso_region = eu-west-1\n", ""), id="sso-session-incomplete"),
        pytest.param(
            CHAIN.replace(ROLE_ARN, "arn:aws:iam::111122223333:user/infra-plan"),
            id="role-arn-of-a-user",
        ),
        pytest.param(
            CHAIN.replace("source_profile = base", "source_profile = b ase"),
            id="source-profile-name",
        ),
        pytest.param(CHAIN.replace("corp", "corp!"), id="session-name"),
    ],
)
def test_unsupported_forms(config: str) -> None:
    assert "GUARD-PROFILE-005" in codes(hits(config))


@pytest.mark.parametrize("name", ["my profile", "a" * 65, "x/y", f"z{OACUTE}"])
def test_a_profile_name_outside_the_alphabet(name: str) -> None:
    found = hits(PROCESS, profile=name)
    assert places(found) == {("GUARD-PROFILE-005", "aws profile")}
    assert all(name not in f.message for f in found)


# --- the alphabet of every key -------------------------------------------------------------------


def _with(key: str, value: str) -> str:
    """A configuration whose used sections carry ``key = value``."""
    if key in {"sso_start_url", "sso_region"}:
        return CHAIN.replace(
            {
                "sso_start_url": "sso_start_url = https://corp.invalid/start#/",
                "sso_region": "sso_region = eu-west-1",
            }[key],
            f"{key} = {value}",
        )
    if key in {"sso_account_id", "sso_role_name", "sso_session"}:
        old = {
            "sso_account_id": "sso_account_id = 111122223333",
            "sso_role_name": "sso_role_name = AdministratorAccess",
            "sso_session": "sso_session = corp",
        }[key]
        return CHAIN.replace(old, f"{key} = {value}")
    if key == "role_arn":
        return CHAIN.replace(f"role_arn = {ROLE_ARN}", f"role_arn = {value}")
    return CHAIN.replace("role_session_name = jan\n", f"{key} = {value}\n")


ALPHABET = {
    "sso_start_url": (
        ["https://d-1234567890.awsapps.com/start", "https://corp.invalid/start#/x?a=1&b=%20"],
        [
            "http://corp.invalid/start",
            "https://corp.invalid/st art",
            'https://x"y',
            "https://" + "a" * 505,
        ],
    ),
    "sso_region": (["eu-west-1", "us-gov-west-1"], ["eu-west", "EU-WEST-1", "mars-1"]),
    "sso_account_id": (["111122223333"], ["11112222333", "1111222233334", "11112222333a"]),
    "sso_role_name": (["AdministratorAccess", "a+b=c,d.e@f-g_h"], ["a b", "a/b", "a" * 65]),
    "role_arn": (
        [ROLE_ARN, "arn:aws:iam::111122223333:role/path/to/infra-plan"],
        [
            "arn:aws:iam::111122223333:role/a#b",
            "arn:aws:sts::111122223333:role/x",
            "arn:aws:iam::111122223333:role/a b",
        ],
    ),
    "role_session_name": (["ab", "a" * 64, "jan.kowalski@corp"], ["a", "a" * 65, "a b", "a/b"]),
    "external_id": (["ab", "a:b/c=d"], ["a", "a b", "a#b", "a" * 1225]),
    "duration_seconds": (["900", "3600", "43200"], ["899", "43201", "0900", "1h", "+900"]),
}


@pytest.mark.parametrize(
    ("key", "value", "fits"),
    [(k, v, True) for k, (good, _) in ALPHABET.items() for v in good]
    + [(k, v, False) for k, (_, bad) in ALPHABET.items() for v in bad],
)
def test_the_alphabet_of_each_key(key: str, value: str, fits: bool) -> None:
    result = isolate(_with(key, value))
    if fits:
        assert isinstance(result, IsolatedAwsConfig), result
    else:
        assert isinstance(result, list)
        assert "GUARD-PROFILE-005" in codes(result)


# --- credential_process grammar (S2) --------------------------------------------------------------

POSIX_GOOD = [
    "/opt/helper",
    "/usr/local/bin/aws-vault-helper --profile x --json",
    "/a/b.sh x=1 a:b",
]
POSIX_BAD = [
    "helper",  # relative
    "./helper",
    "/opt/my helper",  # two parts: "my" is fine, but see below
    "/opt/helper  --x",  # two spaces
    " /opt/helper",
    "/opt/helper ",
    '"/opt/helper"',
    "/opt/helper 'x'",
    "/opt/he\\lper",
    "/opt/helper %x",
    "/opt/helper ^x",
    "/opt/helper !x",
    "/opt/helper @x",
    "/opt/helper $HOME",
    "/opt/helper a;b",
    "/opt/helper a|b",
    "/opt/helper `x`",
    "/opt/helper " + " ".join(["a"] * 16),
    "/" + "a" * 1024,
]
WINDOWS_GOOD = [
    "C:\\tools\\helper.exe",
    "C:\\tools\\helper.EXE --profile x --json",
    "D:\\a\\b\\aws-helper.exe C:\\x\\y.json a=b",
]
WINDOWS_BAD = [
    "helper.exe",  # relative
    "\\\\server\\share\\helper.exe",  # UNC
    "C:\\tools\\t",  # no .exe
    "C:\\tools\\helper.cmd",
    "C:\\tools\\helper.bat",
    "C:/tools/helper.exe",
    "C:\\to=ols\\helper.exe",
    "C:\\to,ols\\helper.exe",
    "C:\\tools\\helper.exe C:\\x\\",  # backslash at the end
    "C:\\tools\\helper.exe  x",
    '"C:\\tools\\helper.exe"',
    "C:\\tools\\helper.exe %x%",
    "C:\\tools\\helper.exe ^x",
    "C:\\tools\\helper.exe !x",
    "C:\\tools\\helper.exe @x",
    "C:\\tools\\helper.exe a&b",
    "C:\\Program Files\\helper.exe",
    f"C:\\tools\\pom{OACUTE}c.exe",
]


@pytest.mark.parametrize("value", POSIX_GOOD)
def test_posix_grammar_no_hit(value: str) -> None:
    assert credential_process_findings(value, windows=False) == []


@pytest.mark.parametrize("value", [v for v in POSIX_BAD if v != "/opt/my helper"])
def test_posix_grammar_hit(value: str) -> None:
    assert credential_process_findings(value, windows=False) != []


@pytest.mark.parametrize("value", WINDOWS_GOOD)
def test_windows_grammar_no_hit(value: str) -> None:
    assert credential_process_findings(value, windows=True) == []


@pytest.mark.parametrize("value", WINDOWS_BAD)
def test_windows_grammar_hit(value: str) -> None:
    assert credential_process_findings(value, windows=True) != []


def test_a_posix_path_is_not_a_windows_program_and_back() -> None:
    assert credential_process_findings("/opt/helper", windows=True) != []
    assert credential_process_findings("C:\\tools\\helper.exe", windows=False) != []


@pytest.mark.parametrize("windows", [False, True])
def test_the_grammar_blocks_in_the_profile_and_the_chain(windows: bool) -> None:
    bad = "helper --x"
    found = hits(f"[profile app]\ncredential_process = {bad}\n", windows=windows)
    assert ("GUARD-PROFILE-005", "config:2 profile.credential_process") in places(found)
    chain = (
        f"[profile app]\nrole_arn = {ROLE_ARN}\nsource_profile = b\n"
        f"[profile b]\ncredential_process = {bad}\n"
    )
    in_chain = ("GUARD-PROFILE-005", "config:5 source_profile[1].credential_process")
    assert in_chain in places(hits(chain, windows=windows))


# --- account and partition of the profile, offline (Q1, S6; B20, B21, B21b) ----------------------


def test_the_role_arn_account_must_be_the_stage_account() -> None:
    other = CHAIN.replace(ROLE_ARN, "arn:aws:iam::444455556666:role/infra-plan")
    assert codes(profile_account_findings(ok(other), STAGE)) == {"GUARD-ACCOUNT-001"}
    assert profile_account_findings(ok(CHAIN), STAGE) == []


def test_without_role_arn_the_sso_account_counts() -> None:
    other = SSO_ONLY.replace("111122223333", "444455556666")
    assert codes(profile_account_findings(ok(other), STAGE)) == {"GUARD-ACCOUNT-001"}


def test_a_credential_process_profile_has_no_offline_account() -> None:
    assert profile_account_findings(ok(PROCESS), STAGE) == []


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(CHAIN.replace("arn:aws:iam", "arn:aws-cn:iam"), id="end-role-arn"),
        pytest.param(
            f"[profile app]\nrole_arn = {ROLE_ARN}\nsource_profile = mid\n"
            "[profile mid]\nrole_arn = arn:aws-cn:iam::111122223333:role/x\nsource_profile = end\n"
            "[profile end]\ncredential_process = /opt/h\n",
            id="role-arn-in-the-chain",
        ),
        pytest.param(
            SSO_ONLY.replace("sso_region = eu-west-1", "sso_region = cn-north-1"), id="sso-region"
        ),
        pytest.param(
            LEGACY.replace("sso_region = eu-west-1", "sso_region = cn-north-1"),
            id="legacy-sso-region",
        ),
    ],
)
def test_another_partition_than_the_stage(config: str) -> None:
    found = profile_account_findings(ok(config), STAGE)
    assert "GUARD-REGION-001" in codes(found)


def test_another_region_in_the_same_partition_is_fine() -> None:
    same = SSO_ONLY.replace("sso_region = eu-west-1", "sso_region = eu-central-1")
    assert profile_account_findings(ok(same), STAGE) == []


def test_the_region_of_every_profile_is_the_stage_region() -> None:
    isolated = ok(CHAIN, stage=AwsStage("111122223333", "eu-central-1", "aws"))
    for values in isolated.expected_sections["profiles"].values():
        assert values["region"] == "eu-central-1"


def test_messages_name_no_profile_and_no_value() -> None:
    config = CHAIN.replace(
        "[profile app]\n", "[profile app]\nsecret_thing = topsecret-123\nmfa_serial = arn:x\n"
    )
    for finding in hits(config):
        assert "topsecret-123" not in finding.message
        assert "app" not in finding.message.split()
