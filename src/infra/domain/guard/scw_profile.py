"""The Scaleway profile of a stage, checked offline (plan Z1.2.5k, K1, K4-K8, K10; ADR-029
A2b, P13).

The file is the SDK's configuration (``scw/config.go`` at ``7c38d6fc4f3c``, template as of
``653c0d634a2c``): profile fields at the top level, ``active_profile`` and ``profiles``.
The guard checks the profile the provider would use, and may be stricter than the SDK, never
more lenient: the chosen name (``--scw-profile`` or ``SCW_PROFILE``; ``active_profile``
never chooses) where ``default`` is the top level (``GetProfile``) and any other name is the
top level merged with ``profiles.<name>`` field by field, the chosen profile's field winning
(``MergeProfiles``). ``profiles.default`` is ambiguous and blocks (W-R4).

Rules (A2b, D8): the top level may hold ``active_profile``, ``profiles`` and the six fields
of ``FIELDS``, the chosen profile only the six fields; any other key is
``GUARD-PROFILE-007``, also the fields of the SDK's ``Profile`` A2b leaves out (e.g.
``send_telemetry``, which ``scw init`` writes). The value of each of the six fields follows
its alphabet on both levels (S1, K6), else ``GUARD-PROFILE-008``; a rejected field leaves
the merge and the comparisons. The merged profile needs the key pair, the organization and
the project (``GUARD-PROFILE-009``), which must be those of ``project.yaml``
(``GUARD-ACCOUNT-001``, ``GUARD-PROJECT-001``). Every shape of the file is a finding, never
an exception (K7): keys that are not text, ``profiles`` or the chosen profile that are not a
mapping (also ``null``, where the SDK panics) are ``GUARD-PROFILE-005``. Profiles not chosen
are not read beyond their names. Keys in the profile are allowed (H9): the plan key lives at
most one hour (P1), which part h checks online.

No Pydantic model reads the file, so no ``ValidationError`` carries a value (W-R7).
Messages are fixed texts; a location is ``scw-config`` or ``scw-config:<line>`` with the
key's name only when it has the shape ``[a-z0-9_]{1,64}`` (W-P8), never the path, the name
of the profile or a value (W1, K10). The secret and the access key stay in
``IsolatedScwProfile`` without ``repr``; part k hands them to no one (K5), and part h sends
the secret only in the ``X-Auth-Token`` header of its two reads (plan Z1.2.5h, D17).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from infra.domain.context import ScwProfile
from infra.domain.guard.aws_env import SOURCE
from infra.domain.guard.enforce import enforce_finding
from infra.domain.results import Finding, Location, Severity
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import SCALEWAY_REGION_PATTERN, UUID_PATTERN
from infra.domain.tenancy.secrets import SCALEWAY_ACCESS_KEY
from infra.domain.yaml_input import DataPath, Position, parse

PROFILE_MISSING: Final = "GUARD-PROFILE-001"
PROFILE_FORMAT: Final = "GUARD-PROFILE-005"
PROFILE_FIELD: Final = "GUARD-PROFILE-007"
PROFILE_VALUE: Final = "GUARD-PROFILE-008"
PROFILE_REQUIRED: Final = "GUARD-PROFILE-009"
ACCOUNT: Final = "GUARD-ACCOUNT-001"
PROJECT: Final = "GUARD-PROJECT-001"

DEFAULT: Final = "default"
FILE: Final = "scw-config"
MAX_BYTES: Final = 1 << 20
SAFE_NAME: Final = re.compile(r"[a-z0-9_]{1,64}")
# The six fields of A2b and the alphabet of each (S1, K6): the SDK's validation/is.go, with
# UUIDs in canonical lowercase form and the access key without its @<UUID> form.
FIELDS: Final[Mapping[str, re.Pattern[str]]] = {
    "access_key": re.compile(SCALEWAY_ACCESS_KEY),
    "secret_key": UUID_PATTERN,
    "default_organization_id": UUID_PATTERN,
    "default_project_id": UUID_PATTERN,
    "default_region": SCALEWAY_REGION_PATTERN,
    "default_zone": re.compile(SCALEWAY_REGION_PATTERN.pattern + r"-[0-9]{1,2}"),
}
TOP_LEVEL: Final = frozenset({"active_profile", "profiles", *FIELDS})
REQUIRED_FIELDS: Final = (
    "access_key",
    "secret_key",
    "default_organization_id",
    "default_project_id",
)
_BREAKS: Final = ("\x85", "\N{LINE SEPARATOR}", "\N{PARAGRAPH SEPARATOR}")
_ADVICE: Final = (
    " Fix it as the issuer's instructions say, or point SCW_CONFIG_PATH at a separate file"
    " that holds only this profile."
)


@dataclass(frozen=True)
class ScwGuardData:
    """The EU identity of a Scaleway stage after the offline checks passed.

    The online fields (plan Z1.2.5h, D15, W-V7) are filled only when the online phase of the
    profile's key ran and found nothing: the plan application of the key, its lifetime and
    the seconds from the answer's ``Date`` to its expiry, rounded up. They describe the key, so
    a finding of the organization leaves them filled (plan Z1.2.5b, W-B13). ``None`` does not
    mean "checked": the phase did not run (a block of the AWS phase) or found something. The
    key of a bootstrap administrator, on the bootstrap stage only, fills ``user_id`` with the
    entry of ``project.yaml`` instead of ``application_id``. UUIDs and numbers only, never the
    key or the secret (A5).
    """

    profile: str
    organization_id: str
    project_id: str
    application_id: str | None = None
    key_lifetime_s: int | None = None
    expires_in_s: int | None = None
    user_id: str | None = None


@dataclass(frozen=True)
class IsolatedScwProfile:
    """The merged profile the provider would use; the key pair never in ``repr`` (W-K6)."""

    access_key: str = field(repr=False)
    secret_key: str = field(repr=False)
    organization_id: str
    project_id: str
    region: str | None
    zone: str | None


@dataclass(frozen=True)
class ScwProfileCheck:
    """Every finding of the profile at once; ``profile`` and ``data`` only without one."""

    findings: tuple[Finding, ...]
    profile: IsolatedScwProfile | None = None
    data: ScwGuardData | None = None


def _where(line: int | None = None, name: str | None = None) -> Location:
    place = FILE if line is None else f"{FILE}:{line}"
    if name is not None and SAFE_NAME.fullmatch(name):
        place = f"{place} {name}"
    return Location(field=place)


def _finding(
    code: str, message: str, location: Location, severity: Severity = "blocked"
) -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def format_finding(message: str, line: int | None = None) -> Finding:
    """``GUARD-PROFILE-005``: a form of the file the guard does not read (also the size)."""
    return _finding(PROFILE_FORMAT, message + _ADVICE, _where(line))


def unreadable_finding(message: str) -> Finding:
    """``GUARD-PROFILE-001`` of the adapter: anything but a regular file or no file."""
    advice = " Point SCW_CONFIG_PATH at a regular file, or fix the file's permissions."
    return _finding(PROFILE_MISSING, message + advice, _where(), "error")


def no_profile_finding() -> Finding:
    message = (
        "No Scaleway profile is chosen: give --scw-profile or set SCW_PROFILE. The"
        " active_profile of the configuration file never chooses the identity of a stage."
    )
    return _finding(PROFILE_MISSING, message, Location(field="--scw-profile"), "error")


def choose_file(
    primary: bytes | Finding | None, fallback: bytes | Finding | None
) -> bytes | Finding:
    """The file the SDK reads, from the reads of ``config.yaml`` and ``config.yml`` (K4);
    ``fallback`` is ``None`` also when it was not read."""
    if isinstance(primary, Finding):
        return primary
    if primary is not None:
        if fallback is None:
            return primary
        message = (
            "Next to config.yaml there is also config.yml in the Scaleway configuration"
            " directory, and the SDK reads only config.yaml. Remove or move one of them."
        )
        return format_finding(message)
    if fallback is not None:
        return fallback
    message = (
        "The Scaleway configuration file does not exist where the Scaleway SDK looks for it"
        " (SCW_CONFIG_PATH, else XDG_CONFIG_HOME/scw, else ~/.config/scw; config.yaml, then"
        " config.yml). Create the plan profile as the issuer's instructions say."
    )
    return _finding(PROFILE_MISSING, message, _where(), "error")


def _step(key: object) -> str | int:
    # As yaml_input records positions: text and integer keys as they are, others as text.
    return key if isinstance(key, (str, int)) else str(key)


def _line(positions: Mapping[DataPath, Position], path: DataPath) -> int | None:
    position = positions.get(path)
    return None if position is None else position[0]


def _not_text(where: str, line: int | None) -> Finding:
    message = (
        f"A key {where} of the Scaleway configuration file is not text (a number, true,"
        " false, null or a date), while the Scaleway SDK reads every key as text. Quote it"
        " or remove it."
    )
    return format_finding(message, line)


@dataclass
class _Level:
    """The fields of one level with a value in their alphabet, and those rejected."""

    values: dict[str, str] = field(default_factory=dict)
    rejected: set[str] = field(default_factory=set)


def _level(
    mapping: Mapping[object, object],
    allowed: frozenset[str],
    positions: Mapping[DataPath, Position],
    here: DataPath,
    where: str,
    found: list[Finding],
) -> _Level:
    level = _Level()
    for key, value in mapping.items():
        line = _line(positions, (*here, _step(key)))
        if not isinstance(key, str):
            found.append(_not_text(where, line))
            continue
        if key not in allowed:
            message = (
                f"A key is not allowed {where} of the Scaleway configuration file: only"
                f" {', '.join(sorted(FIELDS))} may set the plan identity (ADR-029, A2b)."
            )
            found.append(_finding(PROFILE_FIELD, message + _ADVICE, _where(line, key)))
            continue
        pattern = FIELDS.get(key)
        if pattern is None:
            continue
        if isinstance(value, str) and pattern.fullmatch(value):
            level.values[key] = value
            continue
        message = (
            f"The value of {key} {where} of the Scaleway configuration file is empty, not"
            " text or not in its alphabet (ADR-029, S1)."
        )
        found.append(_finding(PROFILE_VALUE, message + _ADVICE, _where(line, key)))
        level.rejected.add(key)
    return level


def _load(data: bytes) -> tuple[Mapping[object, object], Mapping[DataPath, Position]] | Finding:
    """The top level of the file and the positions of its keys, or ``GUARD-PROFILE-005``."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return format_finding("The Scaleway configuration file is not UTF-8.")
    if text.startswith("\N{ZERO WIDTH NO-BREAK SPACE}"):
        return format_finding("The Scaleway configuration file starts with a byte order mark.")
    if any(char in text for char in _BREAKS):
        # W-K3: line breaks of YAML 1.1 (the SDK's parser) only, which YAML 1.2 parsers read
        # differently; a lone CR ends a line in both.
        message = "The Scaleway configuration file holds U+0085, U+2028 or U+2029."
        return format_finding(message)
    parsed = parse(text, FILE)
    if parsed.findings:
        problem = parsed.findings[0]
        line = None if problem.location is None else problem.location.line
        message = (
            f"The Scaleway configuration file is not YAML of the accepted form. {problem.message}"
        )
        return format_finding(message, line)
    top = {} if parsed.data is None else parsed.data  # an empty file, as in the SDK
    if not isinstance(top, Mapping):
        return format_finding("The Scaleway configuration file is not a mapping of keys.")
    return top, parsed.keys


def _profiles(
    top: Mapping[object, object], positions: Mapping[DataPath, Position], found: list[Finding]
) -> tuple[Mapping[object, object], bool]:
    """``profiles`` (absent or ``null`` is empty, W-K4) and whether a lookup by name is
    sound: a key that is not text could be the chosen name to the SDK (FK8)."""
    profiles = top.get("profiles")
    if profiles is None:
        return {}, True
    if not isinstance(profiles, Mapping):
        message = "profiles in the Scaleway configuration file is not a mapping of profiles."
        found.append(format_finding(message, _line(positions, ("profiles",))))
        return {}, False
    sound = True
    for key in profiles:
        if not isinstance(key, str):
            found.append(_not_text("under profiles", _line(positions, ("profiles", _step(key)))))
            sound = False
    if DEFAULT in profiles:
        message = (
            "The Scaleway configuration file has a profile named default under profiles,"
            " while the SDK takes default as the top level, so the file is ambiguous."
            " Rename that profile."
        )
        found.append(format_finding(message, _line(positions, ("profiles", DEFAULT))))
    return profiles, sound


def _chosen(
    profiles: Mapping[object, object],
    sound: bool,
    name: str,
    positions: Mapping[DataPath, Position],
    found: list[Finding],
) -> Mapping[object, object] | None:
    """The chosen profile, or ``None`` with its finding (none when ``sound`` is false: the
    key that is not text already has one)."""
    if name not in profiles:
        if sound:
            message = (
                "The chosen Scaleway profile is not under profiles in the configuration file."
                " Give the name of the plan profile with --scw-profile."
            )
            found.append(_finding(PROFILE_MISSING, message, _where(), "error"))
        return None
    selected = profiles[name]
    if not isinstance(selected, Mapping):
        # null as well: the SDK's MergeProfiles dereferences it and panics (FK1).
        message = "The chosen Scaleway profile is not a mapping of keys (or it is null)."
        found.append(format_finding(message, _line(positions, ("profiles", name))))
        return None
    return selected


def _identity(tenancy: Tenancy, environment: str | None) -> tuple[str, str] | None:
    """``None`` as the environment is the bootstrap stage, which has the project of the only
    environment at the EU provider (``TENANCY`` rules: exactly one)."""
    project = tenancy.project
    identities = project.identities.scaleway
    blocks = [
        stage.scaleway
        for name, stage in project.environments.items()
        if stage.scaleway is not None and environment in (None, name)
    ]
    if identities is None or len(blocks) != 1:
        return None
    return identities.organization_id, blocks[0].project_id


def _compare(merged: Mapping[str, str], organization: str, project: str) -> list[Finding]:
    found: list[Finding] = []
    if merged.get("default_organization_id", organization) != organization:
        message = (
            "The Scaleway organization of the profile is not identities.scaleway."
            "organization_id of project.yaml. Choose the plan profile of this project's"
            " Scaleway organization."
        )
        found.append(_finding(ACCOUNT, message, _where(None, "default_organization_id")))
    if merged.get("default_project_id", project) != project:
        message = (
            "The Scaleway project of the profile is not the project of the environment in"
            " project.yaml (environments.<env>.scaleway.project_id). Choose the profile of this"
            " project; a bootstrap administrator gives it to scw login as project-id."
        )
        found.append(_finding(PROJECT, message, _where(None, "default_project_id")))
    return found


def check_profile(
    data: bytes, chosen: ScwProfile, tenancy: Tenancy, environment: str | None
) -> ScwProfileCheck:
    """The rules of K1 on the bytes of the configuration file, every finding at once;
    ``environment`` is ``None`` on the bootstrap stage."""
    identity = _identity(tenancy, environment)
    if identity is None:
        # K8: the tenancy rules require both on a Scaleway stage; a bug in infra otherwise.
        return ScwProfileCheck((enforce_finding(),))
    loaded = _load(data)
    if isinstance(loaded, Finding):
        return ScwProfileCheck((loaded,))
    top, positions = loaded
    found: list[Finding] = []
    upper = _level(top, TOP_LEVEL, positions, (), "at the top level", found)
    active = top.get("active_profile")
    if active is not None and not isinstance(active, str):
        message = "active_profile in the Scaleway configuration file is not a name."
        found.append(format_finding(message, _line(positions, ("active_profile",))))
    profiles, sound = _profiles(top, positions, found)
    merged, rejected = dict(upper.values), set(upper.rejected)
    if chosen.name != DEFAULT:
        selected = _chosen(profiles, sound, chosen.name, positions, found)
        if selected is None:
            return ScwProfileCheck(tuple(found))
        here = ("profiles", chosen.name)
        own = _level(selected, frozenset(FIELDS), positions, here, "in the chosen profile", found)
        # MergeProfiles: a field of the chosen profile wins, also a rejected one, which then
        # leaves the merge instead of falling back to the top level's value.
        for name in (*own.values, *own.rejected):
            merged.pop(name, None)
            rejected.discard(name)
        merged.update(own.values)
        rejected |= own.rejected
    for name in REQUIRED_FIELDS:
        if name not in merged and name not in rejected:
            message = (
                f"The chosen Scaleway profile has no {name}, also not at the top level, so the"
                " provider would take it from another source."
            )
            found.append(_finding(PROFILE_REQUIRED, message + _ADVICE, _where(None, name)))
    organization, project = identity
    found.extend(_compare(merged, organization, project))
    if found:
        return ScwProfileCheck(tuple(found))
    profile = IsolatedScwProfile(
        access_key=merged["access_key"],
        secret_key=merged["secret_key"],
        organization_id=organization,
        project_id=project,
        region=merged.get("default_region"),
        zone=merged.get("default_zone"),
    )
    return ScwProfileCheck((), profile, ScwGuardData(chosen.name, organization, project))
