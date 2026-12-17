"""The context of one call: client, project, environment, stage and profiles (Z1.2.3).

Pure rules, no IO (ADR-028). The directory gives the levels; flags only fill a level the
directory does not give, and a flag that contradicts the directory is an error, never a
switch (plan Z1.2.3, D3, D4). ``--client`` is an assertion (D6). The AWS profile comes
from ``--aws-profile`` or ``AWS_PROFILE``; ``AWS_DEFAULT_PROFILE`` that differs from it is
reported, because botocore and the Go SDK of OpenTofu read the two variables in opposite
order (D7). The Scaleway profile comes from ``--scw-profile`` or ``SCW_PROFILE`` (plan
Z1.2.5a, D4); ``active_profile`` of the Scaleway file never chooses it. Messages never
contain values from flags, variables or files.
"""

import unicodedata
from dataclasses import dataclass
from typing import Literal

from pydantic import JsonValue

from infra.domain.results import Failed, Finding, Location
from infra.domain.tenancy.ids import ENV_RESERVED, env_problem, id_problem

SOURCE = "context"
ARG = "CONTEXT-ARG-001"
CLIENT = "CONTEXT-CLIENT-001"
MISMATCH = "CONTEXT-MISMATCH-001"
PROJECT = "CONTEXT-PROJECT-001"
ENV = "CONTEXT-ENV-001"
ENV_REQUIRED = "CONTEXT-ENV-002"
PROFILE_CONFLICT = "CONTEXT-PROFILE-001"
PROFILE_NAME = "CONTEXT-PROFILE-002"

PROJECTS, ENVS, STAGES, BOOTSTRAP = "projects", "envs", "stages", "bootstrap"
MAX_PROFILE = 128
# Characters a profile name cannot have: they would forge output lines or break the
# [profile …] section syntax of ~/.aws/config. A space inside the name is allowed:
# botocore 1.44.3 reads [profile "my profile"] (plan Z1.2.3, D7, U15).
_PROFILE_FORBIDDEN = frozenset("[]\t\n\r")

ProfileSource = Literal["flag", "AWS_PROFILE"]
ScwProfileSource = Literal["flag", "SCW_PROFILE"]


@dataclass(frozen=True)
class DirLevels:
    """What the directory below the repository root says (D3)."""

    project: str | None = None
    environment: str | None = None
    stage: str | None = None


@dataclass(frozen=True)
class ContextRequest:
    """Flags and environment of one call. ``None`` means absent; ``""`` means present
    and empty, which never counts as absent (D7, U3)."""

    client: str | None = None
    project: str | None = None
    environment: str | None = None
    aws_profile_flag: str | None = None
    aws_profile_env: str | None = None
    aws_default_profile_env: str | None = None
    scw_profile_flag: str | None = None
    scw_profile_env: str | None = None


@dataclass(frozen=True)
class AwsProfile:
    name: str
    source: ProfileSource


@dataclass(frozen=True)
class ScwProfile:
    """The chosen Scaleway profile; ``default`` is the file's top level, as in the SDK."""

    name: str
    source: ScwProfileSource


def _profile_text(profile: AwsProfile | ScwProfile | None) -> str:
    return "-" if profile is None else f"{profile.name} ({profile.source})"


def _profile_data(profile: AwsProfile | ScwProfile | None) -> JsonValue:
    return None if profile is None else {"name": profile.name, "source": profile.source}


@dataclass(frozen=True)
class Context:
    client: str
    project: str | None
    environment: str | None
    stage: str | None
    aws_profile: AwsProfile | None
    scw_profile: ScwProfile | None = None

    def data(self) -> dict[str, JsonValue]:
        return {
            "client": self.client,
            "project": self.project,
            "environment": self.environment,
            "stage": self.stage,
            "profiles": {
                "aws": _profile_data(self.aws_profile),
                "scaleway": _profile_data(self.scw_profile),
            },
        }

    def text(self) -> str:
        lines = [
            f"client {self.client}",
            f"project {self.project or '-'}",
            f"environment {self.environment or '-'}",
            f"stage {self.stage or '-'}",
            f"aws profile {_profile_text(self.aws_profile)}",
            f"scaleway profile {_profile_text(self.scw_profile)}",
        ]
        return "".join(line + "\n" for line in lines)


def _finding(
    severity: Literal["error", "blocked", "warning"],
    code: str,
    message: str,
    field: str | None = None,
) -> Finding:
    location = None if field is None else Location(field=field)
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def levels_from_parts(parts: tuple[str, ...]) -> DirLevels:
    """projects/<p>/envs/<e>/stages/<s>/… and projects/<p>/bootstrap/… (D3)."""
    if len(parts) < 2 or parts[0] != PROJECTS:
        return DirLevels()
    project = parts[1]
    rest = parts[2:]
    if rest and rest[0] == BOOTSTRAP:
        return DirLevels(project=project, stage=BOOTSTRAP)
    if len(rest) < 2 or rest[0] != ENVS:
        return DirLevels(project=project)
    environment = rest[1]
    stage = rest[3] if len(rest) >= 4 and rest[2] == STAGES else None
    return DirLevels(project=project, environment=environment, stage=stage)


def _profile_problem(name: str) -> str | None:
    if not name:
        return "is empty"
    if name.strip() != name:
        return "starts or ends with a space"
    if len(name) > MAX_PROFILE:
        return f"is longer than {MAX_PROFILE} characters"
    for char in name:
        if char in _PROFILE_FORBIDDEN or unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}:
            return "contains a control character, a tab, a line break, '[' or ']'"
    return None


def argument_findings(request: ContextRequest) -> list[Finding]:
    """Flags and variables that cannot be used at all (U10, D7); errors, exit code 1."""
    found: list[Finding] = []
    for flag, value, check in (
        ("--client", request.client, id_problem),
        ("--project", request.project, id_problem),
        ("--env", request.environment, env_problem),
    ):
        problem = None if value is None else check(value)
        if problem is not None:
            found.append(_finding("error", ARG, f"The value of {flag} {problem}.", flag))
    for platform, where, value in (
        ("AWS", "--aws-profile", request.aws_profile_flag),
        ("AWS", "AWS_PROFILE", request.aws_profile_env),
        ("Scaleway", "--scw-profile", request.scw_profile_flag),
        ("Scaleway", "SCW_PROFILE", request.scw_profile_env),
    ):
        problem = None if value is None else _profile_problem(value)
        if problem is not None:
            message = (
                f"The {platform} profile name from {where} {problem}. Fix the name, or unset "
                "an empty variable."
            )
            found.append(_finding("error", PROFILE_NAME, message, where))
    return found


def client_finding(request: ContextRequest, client_id: str) -> Finding | None:
    """--client is an assertion, checked first (D6, U13); a block, never a switch."""
    if request.client is None or request.client == client_id:
        return None
    message = (
        "--client does not match metadata.id in client.yaml of this repository. Run the "
        "command in the repository of that client, or correct --client."
    )
    return _finding("blocked", CLIENT, message, "--client")


def merge_levels(levels: DirLevels, request: ContextRequest) -> DirLevels:
    """Fill the levels the directory does not give; raises ``Failed`` on a contradiction."""
    found: list[Finding] = []
    project = levels.project
    if request.project is not None:
        if project is not None and project != request.project:
            found.append(
                _finding(
                    "error",
                    MISMATCH,
                    "--project differs from the project of the current directory. Change to "
                    "a directory higher up, or drop the flag.",
                    "--project",
                )
            )
        project = project or request.project
    environment = levels.environment
    if request.environment is not None:
        if project is None:
            found.append(
                _finding(
                    "error",
                    PROJECT,
                    "--env needs a project: give --project or change to the project's directory.",
                    "--env",
                )
            )
        elif levels.stage == BOOTSTRAP and levels.environment is None:
            found.append(
                _finding(
                    "error",
                    MISMATCH,
                    "The bootstrap stage of a project has no environment; drop --env.",
                    "--env",
                )
            )
        elif environment is not None and environment != request.environment:
            found.append(
                _finding(
                    "error",
                    MISMATCH,
                    "--env differs from the environment of the current directory. Change to "
                    "a directory higher up, or drop the flag.",
                    "--env",
                )
            )
        else:
            environment = environment or request.environment
    if found:
        raise Failed(*found)
    return DirLevels(project=project, environment=environment, stage=levels.stage)


def environment_finding(environment: str, environments: frozenset[str]) -> Finding | None:
    """The environment is a key of environments. A directory envs/project names the
    reserved identifier, which no key can be (plan Z1.3.6, D7): it gets its own message."""
    if environment in ENV_RESERVED:
        message = (
            "The name of this directory is reserved: 'project' stands for the resources of "
            "the project level (ADR-021), so no environment can take it. Rename the directory "
            "to an environment of project.yaml."
        )
        return _finding("error", ENV, message, "environment")
    if environment in environments:
        return None
    message = (
        "The environment is not a key of environments in project.yaml. Add it there or "
        "correct the name."
    )
    return _finding("error", ENV, message, "environment")


def environment_required(context: Context) -> Finding | None:
    """A command that works in one environment needs a project and an environment
    (plan Z1.3.10c, D9); the stage of the directory does not matter to it."""
    if context.project is not None and context.environment is not None:
        return None
    message = (
        "This command works in an environment: change to projects/<project>/envs/<environment>/ "
        "or give --project and --env."
    )
    return _finding("error", ENV_REQUIRED, message, "environment")


def choose_profile(request: ContextRequest) -> tuple[AwsProfile | None, list[Finding]]:
    """The AWS profile and a conflict with AWS_DEFAULT_PROFILE as a warning (D7, U4).

    Call after ``argument_findings`` passed: names here are valid.
    """
    profile: AwsProfile | None = None
    if request.aws_profile_flag is not None:
        profile = AwsProfile(request.aws_profile_flag, "flag")
    elif request.aws_profile_env is not None:
        profile = AwsProfile(request.aws_profile_env, "AWS_PROFILE")
    default = request.aws_default_profile_env
    chosen = None if profile is None else profile.name
    if default is not None and default != chosen:
        message = (
            "AWS_DEFAULT_PROFILE is set and differs from the chosen AWS profile; botocore "
            "and OpenTofu would use different profiles. Unset AWS_DEFAULT_PROFILE or give "
            "it the same value. Commands that call AWS block on this (Z1.2.4)."
        )
        return profile, [_finding("warning", PROFILE_CONFLICT, message, "AWS_DEFAULT_PROFILE")]
    return profile, []


def choose_scw_profile(request: ContextRequest) -> ScwProfile | None:
    """The Scaleway profile: the flag, else ``SCW_PROFILE`` (plan Z1.2.5a, D4).

    Call after ``argument_findings`` passed: names here are valid.
    """
    if request.scw_profile_flag is not None:
        return ScwProfile(request.scw_profile_flag, "flag")
    if request.scw_profile_env is not None:
        return ScwProfile(request.scw_profile_env, "SCW_PROFILE")
    return None
