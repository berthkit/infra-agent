"""``infra spec show``: the specification of the bootstrap stages, offline (plan Z1.3.10b,
D8; ADR-033 asks for a preview by command).

Which stages: the argument, else the stage of the directory, else the bootstrap stage of
the environment (directory or ``--env``), else every bootstrap stage of the project. An
environment narrows the choice to its own ``bootstrap-<environment>``: a stage of another
environment, or ``bootstrap``, with an environment is ``CONTEXT-MISMATCH-001``. Nothing is
written.
"""

import json
from dataclasses import dataclass

from pydantic import JsonValue

from infra.app.context import resolve_context
from infra.domain.bootstrap.spec import BOOTSTRAP, bootstrap_spec, bootstrap_stages
from infra.domain.context import MISMATCH, PROJECT, ContextRequest
from infra.domain.results import Failed, Finding, Location
from infra.domain.serialization import dumps_json
from infra.domain.spec.canonical import canonical_json, spec_hash
from infra.domain.tenancy.ids import BOOTSTRAP_PREFIX, STAGE_MAX, id_problem
from infra.ports.repo_context import RepoContext

NOT_BOOTSTRAP = "SPEC-SHOW-001"
NO_SUCH_STAGE = "SPEC-SHOW-002"
_HUMAN = (
    "infra spec show shows the bootstrap stages only (bootstrap, bootstrap-<environment>). "
    "The specification of another stage is its spec.yaml; a preview of it comes later."
)


def _fail(code: str, message: str, field: str, source: str = "spec") -> Failed:
    location = Location(field=field)
    return Failed(
        Finding(source=source, severity="error", code=code, message=message, location=location)
    )


@dataclass(frozen=True)
class SpecShowResult:
    project: str
    stages: tuple[tuple[str, str, JsonValue], ...]  # (stage, spec_hash, canonical form)

    def data(self) -> dict[str, JsonValue]:
        stages: list[JsonValue] = [
            {"stage": stage, "spec_hash": digest, "spec": spec}
            for stage, digest, spec in self.stages
        ]
        return {"project": self.project, "stages": stages}

    def text(self) -> str:
        return "".join(
            f"stage {stage}\nspec_hash {digest}\n{dumps_json(spec)}\n"
            for stage, digest, spec in self.stages
        )


def _argument(stage: str) -> str:
    """The argument checked like an identifier; the message never repeats it."""
    problem = id_problem(stage, high=STAGE_MAX)
    if problem is not None:
        raise _fail(NOT_BOOTSTRAP, f"STAGE {problem}. " + _HUMAN, "STAGE")
    return stage


def run_spec_show(
    request: ContextRequest, stage_arg: str | None, repo: RepoContext
) -> tuple[SpecShowResult, list[Finding]]:
    """The result and the context's warnings; raises ``Failed`` or ``Blocked``."""
    argument = None if stage_arg is None else _argument(stage_arg)
    context, warnings = resolve_context(request, repo)
    if context.project is None:
        message = "infra spec show needs a project: give --project or change to its directory."
        raise _fail(PROJECT, message, "--project", source="context")
    if argument is not None and context.stage is not None and argument != context.stage:
        message = "STAGE differs from the stage of the current directory; drop one of them."
        raise _fail(MISMATCH, message, "STAGE", source="context")
    env = context.environment
    stage = argument or context.stage or (None if env is None else BOOTSTRAP_PREFIX + env)
    if stage is not None and stage != BOOTSTRAP and not stage.startswith(BOOTSTRAP_PREFIX):
        raise _fail(NOT_BOOTSTRAP, _HUMAN, "STAGE")
    if env is not None and stage != BOOTSTRAP_PREFIX + env:
        if request.environment is None:  # the environment of the current directory
            message = (
                "The environment of the current directory has no stage STAGE; drop STAGE or "
                "change to the project's directory."
            )
            raise _fail(MISMATCH, message, "STAGE", source="context")
        message = "The environment of this call has no stage STAGE; drop --env or STAGE."
        raise _fail(MISMATCH, message, "--env", source="context")
    tenancy = repo.tenancy(context.project)
    known = bootstrap_stages(tenancy)
    if stage is not None and stage not in known:
        message = (
            "The project has no such bootstrap stage: an environment in the account of the "
            "backend, or not in project.yaml, has its bootstrap resources in bootstrap. "
            f"Its bootstrap stages: {', '.join(known)}."
        )
        raise _fail(NO_SUCH_STAGE, message, "STAGE")
    shown: list[tuple[str, str, JsonValue]] = []
    for name in known if stage is None else (stage,):
        stack = bootstrap_spec(tenancy, name)
        shown.append((name, spec_hash(stack), json.loads(canonical_json(stack))))
    return SpecShowResult(context.project, tuple(shown)), warnings


__all__ = ["NOT_BOOTSTRAP", "NO_SUCH_STAGE", "SpecShowResult", "run_spec_show"]
