"""Pass 2 and the generator of the isolated AWS configuration (plan Z1.2.4, D13, D16, H8-H10).

Input: the sections of the user's ``config`` and ``credentials`` (pass 1, ``aws_ini``), the
profile name from the context and the stage. Output: a canonical ``config`` with the chosen
profile as ``[profile infra]``, its ``source_profile`` chain as ``[profile infra-1]`` and so
on, at most one ``[sso-session <name>]`` and an empty ``credentials`` (F64). Both SDKs read
only this file (variant A), so it holds only allow-listed keys with values from each key's
alphabet: printable ASCII without quotes or spaces at the ends (S1).

Used sections (the chosen profile, its chain and the sso-session it names, in both files)
are strict (H15): only ``key = value`` without indentation, comments from the start of a
line and blank lines; no tab, subsection, duplicate key or ``:`` separator. Sections are
assigned to profiles as botocore does it (``build_profile_map``: the header's prefix and
``shlex.split``), and every section that botocore or a looser reader would give a used name
must have the canonical header (W1). Sections the tool does not use are not read.

Every finding is ``GUARD-*`` with the file, line, the role of the section (``profile``,
``source_profile[N]``, ``sso-session``) and the key name when it is a valid key name, never
a value or a profile name from the files (H10, rule of Z1.2.3).
"""

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_ini import (
    DEFAULT_SECTION,
    FORMAT,
    FORMAT_ADVICE,
    SOURCE,
    FileKind,
    IniDoc,
    IniSection,
    where,
)
from infra.domain.results import Finding, Location, Severity
from infra.domain.tenancy.ids import aws_partition

PROFILE: Final = "infra"
MAX_CHAIN: Final = 5

MISSING: Final = "GUARD-PROFILE-001"
SOURCES: Final = "GUARD-PROFILE-002"
MFA: Final = "GUARD-PROFILE-003"
UNSUPPORTED_SOURCE: Final = "GUARD-PROFILE-004"
STATIC: Final = "GUARD-PROFILE-006"
UNKNOWN_KEY: Final = "GUARD-PROFILE-007"
LOGIN: Final = "GUARD-SESSION-002"
ENDPOINT: Final = "GUARD-ENDPOINT-001"
TLS_TRUST: Final = "GUARD-TLS-001"
ACCOUNT: Final = "GUARD-ACCOUNT-001"
PARTITION: Final = "GUARD-REGION-001"

# --- alphabets (AWS limits from botocore 1.43.127's models, R12) ---

# A user's profile name and an sso-session name: no white space, quotes, backslash, '#',
# ';' or brackets, so botocore's shlex.split and the Go SDK read the header the same way.
PROFILE_NAME: Final = re.compile(r"[A-Za-z0-9._@+-]{1,64}")
SSO_SESSION_NAME: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")
KEY_NAME: Final = re.compile(r"[a-z0-9_]{1,64}")
_START_URL: Final = re.compile(r"https://[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]+")
_MAX_START_URL: Final = 512
_ACCOUNT: Final = re.compile(r"[0-9]{12}")
_ROLE_NAME: Final = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
ROLE_ARN: Final = re.compile(
    r"arn:(?P<partition>aws|aws-cn|aws-us-gov):iam::(?P<account>[0-9]{12}):role/"
    r"(?P<path>(?:[A-Za-z0-9_+=,.@-]+/)*)(?P<name>[A-Za-z0-9_+=,.@-]{1,64})"
)
_MAX_ROLE_PATH: Final = 512
_SESSION_NAME: Final = re.compile(r"[A-Za-z0-9_+=,.@-]{2,64}")
_EXTERNAL_ID: Final = re.compile(r"[A-Za-z0-9_+=,.@:/-]{2,1224}")
_DURATION: Final = re.compile(r"[1-9][0-9]{2,4}")

# --- credential_process grammar (S2) -----------------------------------------------------

MAX_PROCESS_PARTS: Final = 16
MAX_PROCESS_LENGTH: Final = 1024
_POSIX_PROGRAM: Final = re.compile(r"/[A-Za-z0-9_./:+-]*")
_POSIX_ARGUMENT: Final = re.compile(r"[A-Za-z0-9_./:+=-]+")
# A drive letter, no UNC, no '/', '=' or ','; ".exe" required, so cmd.exe and botocore run
# the same file (PATHEXT; plan-rv r6).
_WINDOWS_PROGRAM: Final = re.compile(r"[A-Za-z]:\\[A-Za-z0-9_.\\+-]*\.[eE][xX][eE]")
_WINDOWS_ARGUMENT: Final = re.compile(r"[A-Za-z0-9_./:\\+=-]+")

# --- keys (D16, P2) ------------------------------------------------------------------------

STATIC_KEYS: Final = frozenset(
    {"aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_security_token"}
)
SSO_KEYS: Final = frozenset(
    {"sso_session", "sso_start_url", "sso_region", "sso_account_id", "sso_role_name"}
)
ROLE_KEYS: Final = frozenset({"role_arn", "source_profile"})
ROLE_OPTIONS: Final = frozenset({"role_session_name", "external_id", "duration_seconds"})
PROCESS_KEY: Final = "credential_process"
PROFILE_COPIED: Final = SSO_KEYS | ROLE_KEYS | ROLE_OPTIONS | {PROCESS_KEY}
SESSION_COPIED: Final = frozenset({"sso_start_url", "sso_region"})


def skipped_profile_key(key: str) -> bool:
    """Keys that neither reach the file nor block (P2): output, cli_*, the user's region."""
    return key in {"output", "region"} or key.startswith("cli_")


def skipped_session_key(key: str) -> bool:
    return key == "sso_registration_scopes"


# Keys with a code of their own (D16): code, severity, advice.
_OWN_CODES: Final[dict[str, tuple[str, Severity, str]]] = {
    "mfa_serial": (
        MFA,
        "blocked",
        "mfa_serial makes botocore ask for an MFA code on the terminal. Use credential_process"
        " with an Expiration, or an sso-session.",
    ),
    "credential_source": (
        UNSUPPORTED_SOURCE,
        "blocked",
        "credential_source is not supported. Use an sso-session, role_arn with source_profile"
        " or credential_process.",
    ),
    "web_identity_token_file": (
        UNSUPPORTED_SOURCE,
        "blocked",
        "web_identity_token_file is not supported. Use an sso-session, role_arn with"
        " source_profile or credential_process.",
    ),
    "login_session": (
        LOGIN,
        "blocked",
        "login_session (aws login) keeps a session up to 12 hours without proof of MFA. Use"
        " an sso-session or credential_process.",
    ),
    "endpoint_url": (
        ENDPOINT,
        "blocked",
        "endpoint_url redirects AWS calls. Remove it; the tool talks to the AWS endpoints only.",
    ),
    "services": (
        ENDPOINT,
        "blocked",
        "services redirects AWS calls. Remove it; the tool talks to the AWS endpoints only.",
    ),
    "ca_bundle": (
        TLS_TRUST,
        "approval_required",
        "ca_bundle changes the TLS trust. Until approvals exist (ADR-043) remove it; later it"
        " needs an approval bound to its value.",
    ),
}


@dataclass(frozen=True)
class IsolatedAwsConfig:
    """The generated configuration: ASCII ``config``, empty ``credentials`` (D16, S1, S6, V5)."""

    config_text: str
    credentials_text: str
    profile: str
    end_role_arn: str | None
    sso_account_id: str | None
    partitions: frozenset[str]
    expected_sections: Mapping[str, Mapping[str, Mapping[str, str]]]


@dataclass
class _Value:
    value: str
    kind: FileKind
    line: int


@dataclass
class _Profile:
    role: str  # "profile" or "source_profile[N]"
    keys: dict[str, _Value] = field(default_factory=dict)


Target = tuple[Literal["profile", "sso-session"], str]


def _finding(
    code: str, message: str, location: Location | None, severity: Severity = "blocked"
) -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def _format(location: Location, message: str) -> Finding:
    return _finding(FORMAT, message + FORMAT_ADVICE, location)


def _key_detail(role: str, key: str) -> str:
    return f"{role}.{key}" if KEY_NAME.fullmatch(key) else role


def _at(value: _Value, role: str, key: str) -> Location:
    return where(value.kind, value.line, _key_detail(role, key))


# --- which section is which -----------------------------------------------------------------


def _shlex(header: str) -> list[str] | None:
    try:
        return shlex.split(header)
    except ValueError:
        return None


def botocore_target(header: str, kind: FileKind) -> Target | None:
    """The profile or sso-session botocore gives a section (``build_profile_map``, W1)."""
    if kind == "credentials":
        return ("profile", header)
    if header == "default":
        return ("profile", "default")
    for prefix in ("profile", "sso-session"):
        if header.startswith(prefix):
            parts = _shlex(header)
            if parts is not None and len(parts) == 2:
                return ("profile" if prefix == "profile" else "sso-session", parts[1])
            return None
    return None


def _loose_targets(header: str) -> set[Target]:
    """Names a more lenient reader might give a section (trimmed, quotes, any prefix)."""
    parts = _shlex(header.strip()) or header.split()
    targets: set[Target] = set()
    if len(parts) == 1:
        targets.add(("profile", parts[0]))
    elif len(parts) == 2:
        prefix = parts[0].lower()
        if prefix.startswith("profile"):
            targets.add(("profile", parts[1]))
        elif prefix.startswith("sso-session"):
            targets.add(("sso-session", parts[1]))
    return targets


def _canonical(section: IniSection, kind: FileKind, target: Target) -> bool:
    what, name = target
    if kind == "credentials":
        headers = {name} if what == "profile" else set()
    elif what == "profile":
        headers = {f"profile {name}"} | ({"default"} if name == "default" else set())
    else:
        headers = {f"sso-session {name}"}
    return section.header in headers and section.header_text == f"[{section.header}]"


def _sections_for(doc: IniDoc | None, target: Target) -> list[IniSection]:
    if doc is None:
        return []
    return [
        section
        for section in doc.sections
        if botocore_target(section.header, doc.kind) == target
        or target in _loose_targets(section.header)
    ]


# --- pass 2 on one section ---------------------------------------------------------------------


def _read_section(
    section: IniSection, kind: FileKind, role: str, found: list[Finding]
) -> dict[str, _Value]:
    """Strict ``key = value`` lines (H15); findings for anything else."""
    keys: dict[str, _Value] = {}
    for line in section.lines:
        text = line.text
        here = where(kind, line.number, role)
        if "\t" in text:
            found.append(_format(here, "A tab is not allowed in a profile the tool uses."))
            continue
        if not text.strip(" "):
            continue
        if text.startswith(" "):
            found.append(
                _format(
                    here,
                    "An indented line (a subsection such as s3 =, a continuation or an indented"
                    " comment) is not allowed in a profile the tool uses.",
                )
            )
            continue
        if text.startswith(("#", ";")):
            continue
        equals, colon = text.find("="), text.find(":")
        if equals < 0 or (0 <= colon < equals):
            found.append(
                _format(here, "Only key = value lines are allowed; ':' is not a separator here.")
            )
            continue
        key = text[:equals].rstrip(" ")
        value = text[equals + 1 :].strip(" ")
        if not KEY_NAME.fullmatch(key):
            found.append(
                _format(here, "A key name must have 1 to 64 characters of a-z, 0-9 and _.")
            )
            continue
        if key in keys:
            twice = where(kind, line.number, f"{role}.{key}")
            found.append(_format(twice, "The key appears twice in the section."))
            continue
        keys[key] = _Value(value, kind, line.number)
    return keys


def _used_sections(
    doc: IniDoc | None, target: Target, role: str, found: list[Finding]
) -> list[IniSection]:
    """The sections of ``target`` in one file; every non-canonical one is a finding (W1)."""
    if doc is None:
        return []
    sections = _sections_for(doc, target)
    canonical = [s for s in sections if _canonical(s, doc.kind, target)]
    for section in sections:
        if section not in canonical:
            found.append(
                _format(
                    where(doc.kind, section.line, role),
                    "The section header must be exactly [profile <name>], [default] or"
                    " [sso-session <name>] in config and [<name>] in credentials.",
                )
            )
    if len(canonical) > 1:
        for section in canonical[1:]:
            found.append(
                _format(
                    where(doc.kind, section.line, role),
                    "[default] and [profile default] are both in the file; keep one of them.",
                )
            )
    return canonical


def _profile_keys(
    config: IniDoc | None, credentials: IniDoc | None, name: str, role: str, found: list[Finding]
) -> _Profile | None:
    """Keys of one used profile from both files; ``None`` when no section has it."""
    profile = _Profile(role)
    any_section = False
    for doc in (config, credentials):
        for section in _used_sections(doc, ("profile", name), role, found):
            any_section = True
            if doc is None:
                continue
            for key, value in _read_section(section, doc.kind, role, found).items():
                if key in profile.keys:
                    found.append(
                        _format(
                            _at(value, role, key),
                            "The key is in both config and credentials; keep it in one file.",
                        )
                    )
                    continue
                profile.keys[key] = value
    return profile if any_section else None


# --- values ------------------------------------------------------------------------------------


def credential_process_findings(value: str, windows: bool) -> list[str]:
    """Why ``value`` is outside the credential_process grammar (S2); empty when inside."""
    problems: list[str] = []
    if not value or len(value) > MAX_PROCESS_LENGTH:
        problems.append(f"it must have 1 to {MAX_PROCESS_LENGTH} characters")
        return problems
    parts = value.split(" ")
    if len(parts) > MAX_PROCESS_PARTS:
        problems.append(f"it has more than {MAX_PROCESS_PARTS} parts")
    if any(part == "" for part in parts):
        problems.append("its parts must be separated by single spaces, without spaces at the ends")
        return problems
    program, arguments = parts[0], parts[1:]
    if windows:
        if not _WINDOWS_PROGRAM.fullmatch(program):
            problems.append(
                "the program must be an absolute path with a drive letter, without spaces or"
                " other special characters, ending with .exe"
            )
        if any(not _WINDOWS_ARGUMENT.fullmatch(a) or a.endswith("\\") for a in arguments):
            problems.append(
                "arguments may use A-Z a-z 0-9 _ . / : \\ + = - only and must not end with \\"
            )
    else:
        if not _POSIX_PROGRAM.fullmatch(program) or program == "/":
            problems.append(
                "the program must be an absolute path without spaces or other special characters"
            )
        if any(not _POSIX_ARGUMENT.fullmatch(argument) for argument in arguments):
            problems.append("arguments may use A-Z a-z 0-9 _ . / : + = - only")
    return problems


def _value_problem(key: str, value: str, windows: bool) -> str | None:
    """Why ``value`` is outside the alphabet of ``key``; None when it fits."""
    ok: bool
    if key == "sso_session":
        ok = bool(SSO_SESSION_NAME.fullmatch(value))
    elif key == "source_profile":
        ok = bool(PROFILE_NAME.fullmatch(value))
    elif key == "sso_start_url":
        ok = bool(_START_URL.fullmatch(value)) and len(value) <= _MAX_START_URL
    elif key == "sso_region":
        ok = value.isascii() and aws_partition(value) is not None
    elif key == "sso_account_id":
        ok = bool(_ACCOUNT.fullmatch(value))
    elif key == "sso_role_name":
        ok = bool(_ROLE_NAME.fullmatch(value))
    elif key == "role_arn":
        match = ROLE_ARN.fullmatch(value)
        ok = match is not None and len("/" + match.group("path")) <= _MAX_ROLE_PATH
    elif key == "role_session_name":
        ok = bool(_SESSION_NAME.fullmatch(value))
    elif key == "external_id":
        ok = bool(_EXTERNAL_ID.fullmatch(value))
    elif key == "duration_seconds":
        ok = bool(_DURATION.fullmatch(value)) and 900 <= int(value) <= 43200
    elif key == PROCESS_KEY:
        problems = credential_process_findings(value, windows)
        if problems:
            return "credential_process is outside the supported form: " + "; ".join(problems) + "."
        ok = True
    else:
        ok = False
    if ok:
        return None
    return "The value does not have the form the tool accepts for this key."


# --- the profile chain -------------------------------------------------------------------------


@dataclass
class _Chain:
    profiles: list[_Profile] = field(default_factory=list)
    sso_session: tuple[str, dict[str, _Value]] | None = None


def _classify(profile: _Profile, found: list[Finding]) -> Literal["sso", "role", "process", None]:
    """Own-code keys, unknown keys and the one source of a profile (D13, D16)."""
    keys = profile.keys
    role = profile.role
    blocked = False
    for key, value in sorted(keys.items()):
        if key in STATIC_KEYS:
            message = (
                "Static access keys are not supported in a profile the tool uses: the tool"
                " does not copy secrets. Use an sso-session or credential_process."
            )
            found.append(_finding(STATIC, message, _at(value, role, key)))
            blocked = True
        elif key in _OWN_CODES:
            code, severity, message = _OWN_CODES[key]
            found.append(_finding(code, message, _at(value, role, key), severity))
            blocked = True
        elif key in PROFILE_COPIED or skipped_profile_key(key):
            continue
        else:
            message = (
                "The key is not on the tool's list for AWS profiles (docs/formats/client.md)."
                " Remove it, or use a separate profile for the tool."
            )
            found.append(_finding(UNKNOWN_KEY, message, _at(value, role, key)))
    sources: list[Literal["sso", "role", "process"]] = []
    if SSO_KEYS & keys.keys():
        sources.append("sso")
    if ROLE_KEYS & keys.keys():
        sources.append("role")
    if PROCESS_KEY in keys:
        sources.append("process")
    if len(sources) > 1:
        message = (
            "The profile has more than one source of credentials (SSO, role_arn,"
            " credential_process); botocore and the Go SDK would choose differently. Keep one."
        )
        found.append(_finding(SOURCES, message, Location(field=role)))
        return None
    if not sources:
        if not blocked:
            message = (
                "The profile has no source of credentials: add an sso-session, role_arn with"
                " source_profile or credential_process."
            )
            found.append(_finding(MISSING, message, Location(field=role), "error"))
        return None
    return sources[0]


def _check_values(profile: _Profile, windows: bool, found: list[Finding]) -> None:
    for key, value in sorted(profile.keys.items()):
        if key not in PROFILE_COPIED:
            continue
        problem = _value_problem(key, value.value, windows)
        if problem is not None:
            found.append(_format(_at(value, profile.role, key), problem))


def _source_form(profile: _Profile, source: str, found: list[Finding]) -> None:
    """The complete set of keys for the source (N8: an incomplete SSO set is unsupported)."""
    keys = profile.keys.keys()
    here = Location(field=profile.role)
    if source == "sso":
        if "sso_session" in keys:
            missing = {"sso_account_id", "sso_role_name"} - keys
            extra = {"sso_start_url", "sso_region"} & keys
            if missing or extra:
                found.append(
                    _format(
                        here,
                        "A profile with sso_session needs sso_account_id and sso_role_name, and"
                        " keeps sso_start_url and sso_region in the sso-session section.",
                    )
                )
        elif {"sso_start_url", "sso_region", "sso_account_id", "sso_role_name"} - keys:
            found.append(
                _format(
                    here,
                    "A profile in the old SSO format needs sso_start_url, sso_region,"
                    " sso_account_id and sso_role_name.",
                )
            )
    elif source == "role" and not keys >= ROLE_KEYS:
        found.append(_format(here, "role_arn and source_profile go together in a profile."))
    if source != "role" and ROLE_OPTIONS & keys:
        found.append(
            _format(
                here,
                "role_session_name, external_id and duration_seconds belong to a profile with"
                " role_arn.",
            )
        )


def _session_section(
    config: IniDoc | None, name: str, found: list[Finding]
) -> dict[str, _Value] | None:
    role = "sso-session"
    sections = _used_sections(config, ("sso-session", name), role, found)
    if not sections or config is None:
        found.append(
            _format(
                Location(field=role),
                "The sso-session section named by sso_session is not in the config file.",
            )
        )
        return None
    keys = _read_section(sections[0], config.kind, role, found)
    for key, value in sorted(keys.items()):
        if key in SESSION_COPIED:
            problem = _value_problem(key, value.value, windows=False)
            if problem is not None:
                found.append(_format(_at(value, role, key), problem))
        elif not skipped_session_key(key):
            if key in _OWN_CODES:
                code, severity, message = _OWN_CODES[key]
                found.append(_finding(code, message, _at(value, role, key), severity))
            else:
                message = (
                    "The key is not on the tool's list for sso-session sections"
                    " (docs/formats/client.md). Remove it."
                )
                found.append(_finding(UNKNOWN_KEY, message, _at(value, role, key)))
    if SESSION_COPIED - keys.keys():
        found.append(
            _format(
                Location(field=role), "The sso-session section needs sso_start_url and sso_region."
            )
        )
    return keys


def _used_targets(chain: _Chain, profile: str) -> set[Target]:
    targets: set[Target] = {("profile", profile)}
    for item in chain.profiles:
        source = item.keys.get("source_profile")
        if source is not None:
            targets.add(("profile", source.value))
    if chain.sso_session is not None:
        targets.add(("sso-session", chain.sso_session[0]))
    return targets


def _default_findings(
    config: IniDoc | None, credentials: IniDoc | None, used: set[Target], found: list[Finding]
) -> None:
    """[DEFAULT] in a file with a used section (D29 (2)): configparser adds its keys to every
    section of the file, and the Go SDK reads it as the profile default."""
    for doc in (config, credentials):
        if doc is None:
            continue
        if not any(_sections_for(doc, target) for target in used):
            continue
        for section in doc.sections:
            if section.header == DEFAULT_SECTION:
                found.append(
                    _format(
                        where(doc.kind, section.line),
                        "A [DEFAULT] section adds its keys to every section of the file.",
                    )
                )


def _resolve_chain(
    config: IniDoc | None,
    credentials: IniDoc | None,
    profile: str,
    windows: bool,
    found: list[Finding],
) -> _Chain | None:
    chain = _Chain()
    name = profile
    visited: list[str] = []
    while True:
        index = len(visited)
        role = "profile" if index == 0 else f"source_profile[{index}]"
        if name in visited or index >= MAX_CHAIN:
            message = (
                "The source_profile chain loops, repeats a profile or is longer than"
                f" {MAX_CHAIN} profiles."
            )
            found.append(_finding(SOURCES, message, Location(field=role)))
            return None
        visited.append(name)
        keys = _profile_keys(config, credentials, name, role, found)
        if keys is None:
            message = (
                "The profile from the context is not in the AWS config or credentials file."
                if index == 0
                else "source_profile names a profile that is not in the AWS config files."
            )
            found.append(_finding(MISSING, message, Location(field=role), "error"))
            return None
        chain.profiles.append(keys)
        source = _classify(keys, found)
        _check_values(keys, windows, found)
        if source is None:
            return None
        _source_form(keys, source, found)
        if source == "sso" and "sso_session" in keys.keys:
            session = keys.keys["sso_session"].value
            if SSO_SESSION_NAME.fullmatch(session):
                session_keys = _session_section(config, session, found)
                if session_keys is not None:
                    chain.sso_session = (session, session_keys)
        if source != "role" or "source_profile" not in keys.keys:
            return chain
        name = keys.keys["source_profile"].value
        if not PROFILE_NAME.fullmatch(name):
            return None


def _render(chain: _Chain, stage: AwsStage) -> tuple[str, dict[str, dict[str, dict[str, str]]]]:
    profiles: dict[str, dict[str, str]] = {}
    for index, profile in enumerate(chain.profiles):
        name = PROFILE if index == 0 else f"{PROFILE}-{index}"
        values = {key: value.value for key, value in profile.keys.items() if key in PROFILE_COPIED}
        if "source_profile" in values:
            values["source_profile"] = f"{PROFILE}-{index + 1}"
        values["region"] = stage.region
        profiles[name] = dict(sorted(values.items()))
    sessions: dict[str, dict[str, str]] = {}
    if chain.sso_session is not None:
        name, keys = chain.sso_session
        sessions[name] = {key: keys[key].value for key in sorted(keys) if key in SESSION_COPIED}
    blocks = [
        "".join([f"[profile {name}]\n", *(f"{k} = {v}\n" for k, v in values.items())])
        for name, values in profiles.items()
    ]
    blocks += [
        "".join([f"[sso-session {name}]\n", *(f"{k} = {v}\n" for k, v in values.items())])
        for name, values in sessions.items()
    ]
    return "\n".join(blocks), {"profiles": profiles, "sso_sessions": sessions}


def _partitions(chain: _Chain) -> frozenset[str]:
    found: set[str] = set()
    for profile in chain.profiles:
        arn = profile.keys.get("role_arn")
        if arn is not None and (match := ROLE_ARN.fullmatch(arn.value)):
            found.add(match.group("partition"))
        region = profile.keys.get("sso_region")
        if region is not None and (partition := aws_partition(region.value)):
            found.add(partition)
    if chain.sso_session is not None:
        region = chain.sso_session[1].get("sso_region")
        if region is not None and (partition := aws_partition(region.value)):
            found.add(partition)
    return frozenset(found)


def isolate_profile(
    config: IniDoc | None,
    credentials: IniDoc | None,
    profile: str,
    stage: AwsStage,
    windows: bool,
) -> IsolatedAwsConfig | list[Finding]:
    """Pass 2 on the used sections and the generated configuration (D16)."""
    if not PROFILE_NAME.fullmatch(profile):
        message = (
            "The AWS profile name must have 1 to 64 characters of A-Z a-z 0-9 . _ @ + - for"
            " the tool (docs/formats/client.md, AWS profile)."
        )
        return [_format(Location(field="aws profile"), message)]
    found: list[Finding] = []
    chain = _resolve_chain(config, credentials, profile, windows, found)
    if chain is not None:
        _default_findings(config, credentials, _used_targets(chain, profile), found)
    if chain is None or found:
        return _sorted(found)
    text, expected = _render(chain, stage)
    end = chain.profiles[0].keys.get("role_arn")
    sso_account = next(
        (p.keys["sso_account_id"].value for p in chain.profiles if "sso_account_id" in p.keys),
        None,
    )
    return IsolatedAwsConfig(
        config_text=text,
        credentials_text="",
        profile=PROFILE,
        end_role_arn=None if end is None else end.value,
        sso_account_id=sso_account,
        partitions=_partitions(chain),
        expected_sections=expected,
    )


def _sorted(found: list[Finding]) -> list[Finding]:
    return sorted(dict.fromkeys(found), key=Finding.sort_key)


def profile_account_findings(isolated: IsolatedAwsConfig, stage: AwsStage) -> list[Finding]:
    """The account and partitions of the profile against the stage, offline (Q1, S6)."""
    found: list[Finding] = []
    account: str | None = None
    if isolated.end_role_arn is not None:
        match = ROLE_ARN.fullmatch(isolated.end_role_arn)
        account = None if match is None else match.group("account")
    else:
        account = isolated.sso_account_id
    if account is not None and account != stage.account:
        message = (
            "The profile leads to another AWS account than the stage's account in project.yaml."
            " Use a profile of the stage's account."
        )
        found.append(_finding(ACCOUNT, message, Location(field="profile")))
    if any(partition != stage.partition for partition in isolated.partitions):
        message = (
            "A role_arn or sso_region of the profile is in another AWS partition than the"
            " stage's region. Use a profile in the stage's partition."
        )
        found.append(_finding(PARTITION, message, Location(field="profile")))
    return found


@dataclass(frozen=True)
class OfflineCheck:
    """The offline phase (D14 pkt 1): every finding, and the configuration only without
    ``error``, ``blocked`` or ``approval_required`` findings."""

    findings: tuple[Finding, ...]
    stage: AwsStage | None
    isolated: IsolatedAwsConfig | None
