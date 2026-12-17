"""zizmor runs offline in the lint job on every workflow (plan Z1.1.16, D3, D4).

The test reads YAML only, so it also runs in the 3.15 job without the hooks group.
"""

import re
import shlex
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".pre-commit-config.yaml"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
WORKFLOW_PATHS = sorted(
    p.relative_to(ROOT).as_posix() for p in (ROOT / ".github" / "workflows").glob("*.yml")
)
HOOK = "zizmor"
LINT = "lint"
PRE_COMMIT = ["uv", "run", "--locked", "pre-commit", "run", "--all-files"]


def _load(path: Path) -> dict[str, Any]:
    data = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _hook(config: dict[str, Any]) -> dict[str, Any] | None:
    for repo in config.get("repos", []):
        for hook in repo.get("hooks", []):
            if hook.get("id") == HOOK:
                return {"repo": repo.get("repo"), **hook}
    return None


def _matches(pattern: str | None, path: str) -> bool:
    return pattern is not None and re.search(pattern, path) is not None


def _hook_problems(config: dict[str, Any]) -> list[str]:
    hook = _hook(config)
    if hook is None:
        return ["no zizmor hook"]
    problems = []
    if hook["repo"] != "local":
        problems.append("the hook is not local, so it does not run the locked zizmor")
    entry = shlex.split(str(hook.get("entry", "")))
    if entry[:4] != ["uv", "run", "--locked", "zizmor"]:
        problems.append(f"entry does not start with the locked zizmor: {entry}")
    for argument in ("--offline", ".github/workflows"):
        if argument not in entry[4:]:
            problems.append(f"entry has no {argument}")
    if hook.get("pass_filenames") is not False:
        problems.append("pass_filenames is not false, so zizmor gets single files")
    if "stages" in hook:
        problems.append("stages may leave the hook out of pre-commit run")
    for path in WORKFLOW_PATHS:
        if not _matches(hook.get("files", ""), path):
            problems.append(f"files does not match {path}")
        if _matches(hook.get("exclude"), path) or _matches(config.get("exclude"), path):
            problems.append(f"exclude drops {path}")
        if not _matches(config.get("files", ""), path):
            problems.append(f"the top-level files does not match {path}")
    return problems


def _lint_problems(workflow: dict[str, Any]) -> list[str]:
    lint = workflow["jobs"].get(LINT)
    if lint is None:
        return ["no lint job"]
    problems = []
    if "SKIP" in workflow.get("env", {}) or "SKIP" in lint.get("env", {}):
        problems.append("SKIP is set for the lint job")
    runs = [s for s in lint["steps"] if shlex.split(str(s.get("run", "")))[:6] == PRE_COMMIT]
    if len(runs) != 1:
        problems.append(f"lint runs pre-commit on all files {len(runs)} times, not once")
    for step in runs:
        if "SKIP" in step.get("env", {}):
            problems.append("SKIP is set for the pre-commit step")
        if "if" in step or step.get("continue-on-error"):
            problems.append("the pre-commit step is conditional or may fail quietly")
    return problems


def test_the_zizmor_hook_runs_offline_on_every_workflow() -> None:
    assert WORKFLOW_PATHS  # ci.yml and weekly.yml at least
    assert _hook_problems(_load(CONFIG)) == []


def test_lint_runs_every_hook_on_all_files() -> None:
    assert _lint_problems(_load(WORKFLOW)) == []


def _without_offline(config: dict[str, Any]) -> None:
    hook = config["repos"][-1]["hooks"][-1]
    hook["entry"] = hook["entry"].replace(" --offline", "")


def _set(key: str, value: object) -> Any:
    def change(config: dict[str, Any]) -> None:
        hook = config["repos"][-1]["hooks"][-1]
        hook[key] = value

    return change


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        pytest.param(_without_offline, "entry has no --offline", id="online"),
        pytest.param(
            _set("entry", "zizmor --offline .github/workflows"), "does not start", id="unlocked"
        ),
        pytest.param(
            _set("entry", "uv run --locked zizmor --offline"),
            "entry has no .github/workflows",
            id="no-path",
        ),
        pytest.param(_set("pass_filenames", True), "pass_filenames", id="filenames"),
        pytest.param(
            _set("files", r"^\.github/workflows/ci\.yml$"), "files does not match", id="files"
        ),
        pytest.param(_set("exclude", "weekly"), "exclude drops", id="exclude"),
        pytest.param(_set("stages", ["manual"]), "stages", id="manual"),
        pytest.param(_set("id", "zizmor-renamed"), "no zizmor hook", id="renamed"),
        pytest.param(
            lambda config: config.update(exclude=r"^\.github/"), "exclude drops", id="top-exclude"
        ),
        pytest.param(
            lambda config: config.update(files=r"\.py$"), "top-level files", id="top-files"
        ),
    ],
)
def test_a_weakened_zizmor_hook_is_found(change: Any, problem: str) -> None:
    config = _load(CONFIG)
    assert _hook(config) == {"repo": "local", **config["repos"][-1]["hooks"][-1]}
    change(config)
    assert any(problem in p for p in _hook_problems(config))


def _lint_step(workflow: dict[str, Any]) -> dict[str, Any]:
    steps: list[dict[str, Any]] = workflow["jobs"][LINT]["steps"]
    return next(s for s in steps if "pre-commit run" in str(s.get("run", "")))


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        pytest.param(
            lambda w: w["jobs"][LINT].update(env={"SKIP": "zizmor"}),
            "SKIP is set for the lint",
            id="job-skip",
        ),
        pytest.param(
            lambda w: w.update(env={"SKIP": "zizmor"}),
            "SKIP is set for the lint",
            id="workflow-skip",
        ),
        pytest.param(
            lambda w: _lint_step(w).update(env={"SKIP": "zizmor"}),
            "pre-commit step",
            id="step-skip",
        ),
        pytest.param(
            lambda w: _lint_step(w).update({"continue-on-error": True}),
            "fail quietly",
            id="continue",
        ),
        pytest.param(
            lambda w: _lint_step(w).update({"run": "uv run --locked pre-commit run"}),
            "0 times",
            id="changed-files-only",
        ),
        pytest.param(lambda w: w["jobs"].pop(LINT), "no lint job", id="no-lint"),
    ],
)
def test_a_weakened_lint_job_is_found(change: Any, problem: str) -> None:
    workflow = _load(WORKFLOW)
    change(workflow)
    assert any(problem in p for p in _lint_problems(workflow))
