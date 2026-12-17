"""The ci-ok gate fails unless every required job passed (plan Z1.1.8, P1, P5, P5a; Z1.1.15)."""

import importlib.util
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "ci_ok.py"
GREEN = {
    "changes": "success",
    "lint": "success",
    "lockgen": "success",
    "test": "success",
    "test-macos": "success",
    "image": "success",
}
EVERYTHING = {"lock": "true", "platform": "true"}  # workflow_dispatch, an OS-dependent PR
PORTABLE = {"lock": "false", "platform": "false"}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_ok", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["ci_ok"] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


ci_ok = _load()


def _needs(outputs: object = None, **changes: str) -> dict[str, object]:
    """``toJSON(needs)``: the given results over GREEN, and the outputs of changes."""
    results = {**GREEN, **{job.replace("_", "-"): result for job, result in changes.items()}}
    needs: dict[str, object] = {
        job: {"result": result, "outputs": {}} for job, result in results.items()
    }
    needs["changes"] = {
        "result": results["changes"],
        "outputs": dict(EVERYTHING) if outputs is None else outputs,
    }
    return needs


def _decide(needs: Mapping[str, object], event: str = "workflow_dispatch") -> dict[str, bool]:
    return {verdict.job: verdict.ok for verdict in ci_ok.decide(needs, event)}


def _passes(needs: Mapping[str, object], event: str = "workflow_dispatch") -> bool:
    return all(_decide(needs, event).values())


# --- decide -------------------------------------------------------------------------


def test_every_job_green_passes() -> None:
    assert _passes(_needs())


@pytest.mark.parametrize("job", ["changes", "lint", "lockgen", "test", "test-macos", "image"])
@pytest.mark.parametrize("result", ["failure", "cancelled", "abandoned"])
def test_a_red_or_cancelled_required_job_fails(job: str, result: str) -> None:
    for event in ("workflow_dispatch", "pull_request"):
        assert _decide(_needs(**{job: result}), event)[job] is False


@pytest.mark.parametrize("job", ["lint", "lockgen"])
def test_a_skipped_required_job_fails(job: str) -> None:
    # A skipped lockgen is red, a lockgen whose steps were all skipped is green.
    assert _decide(_needs(**{job: "skipped"}))[job] is False


# --- changes and macOS in pull requests (plan Z1.1.11, P4; plan Z1.1.15, P1) ------------


def test_macos_may_be_skipped_on_a_pull_request_that_keeps_the_tools() -> None:
    assert _passes(_needs(PORTABLE, test_macos="skipped"), "pull_request")


def test_os_dependent_code_passes_without_macos_and_the_gate_says_so() -> None:
    needs = _needs({"lock": "false", "platform": "true"}, test_macos="skipped")
    (verdict,) = [v for v in ci_ok.decide(needs, "pull_request") if v.job == "test-macos"]
    assert verdict.ok and "only the weekly run" in verdict.reason


@pytest.mark.parametrize("platform", ["true", "false"])
def test_a_tools_change_needs_macos(platform: str) -> None:
    outputs = {"lock": "true", "platform": platform}
    assert _decide(_needs(outputs, test_macos="skipped"), "pull_request")["test-macos"] is False
    assert _passes(_needs(outputs), "pull_request")


def test_the_old_code_output_does_not_count() -> None:
    # Plan Z1.1.15, P1: a changes job that still reports code would skip macOS unchecked.
    needs = _needs({"lock": "false", "code": "false"}, test_macos="skipped")
    decided = _decide(needs, "pull_request")
    assert decided["changes"] is False
    assert decided["test-macos"] is False


@pytest.mark.parametrize(
    "outputs",
    [
        {},
        {"lock": "false"},
        {"platform": "false"},
        {"lock": "", "platform": "false"},
        {"lock": "maybe", "platform": "false"},
        {"lock": "false", "platform": "False"},
        {"lock": False, "platform": False},
        None,
        "lock=false",
    ],
    ids=repr,
)
def test_unclear_outputs_fail_changes_and_a_skipped_macos(outputs: object) -> None:
    # Review r2, W1: an empty lock would skip every lockgen step and pass.
    needs = _needs(PORTABLE, test_macos="skipped")
    needs["changes"] = {"result": "success", "outputs": outputs}
    decided = _decide(needs, "pull_request")
    assert decided["changes"] is False
    assert decided["test-macos"] is False


def test_outputs_of_a_failed_changes_job_do_not_count() -> None:
    needs = _needs(PORTABLE, changes="failure", test_macos="skipped")
    decided = _decide(needs, "pull_request")
    assert decided["changes"] is False
    assert decided["test-macos"] is False


@pytest.mark.parametrize(
    "outputs",
    [PORTABLE, {"lock": "false", "platform": "true"}, {"lock": "true", "platform": "false"}],
)
def test_outside_pull_requests_changes_must_report_everything(outputs: dict[str, str]) -> None:
    assert _decide(_needs(outputs), "workflow_dispatch")["changes"] is False


def test_a_pull_request_may_change_only_os_dependent_code() -> None:
    assert _passes(_needs({"lock": "false", "platform": "true"}), "pull_request")


@pytest.mark.parametrize("event", ["workflow_dispatch", "push", "schedule"])
def test_macos_is_required_outside_pull_requests(event: str) -> None:
    assert _decide(_needs(test_macos="skipped"), event)["test-macos"] is False


@pytest.mark.parametrize("result", ["cancelled", "abandoned"])
def test_macos_without_a_runner_fails(result: str) -> None:
    # GitHub reports such a job as cancelled or abandoned (plan Z1.1.15, deviation 9). No
    # other job stands in for it, also when the pull request did not need it.
    assert not _passes(_needs(test_macos=result))
    assert not _passes(_needs(PORTABLE, test_macos=result), "pull_request")


def test_the_old_intel_job_does_not_stand_in_for_macos() -> None:
    needs = {**_needs(test_macos="cancelled"), "test-macos-intel": {"result": "success"}}
    assert not _passes(needs)


def test_an_unknown_job_must_succeed() -> None:
    needs = {**_needs(), "pip-audit": {"result": "skipped"}}
    assert _decide(needs)["pip-audit"] is False
    needs = {**_needs(), "pip-audit": {"result": "success"}}
    assert _decide(needs)["pip-audit"] is True


@pytest.mark.parametrize("value", ["neutral", "", "SUCCESS", None, 1, ["success"]])
def test_an_unknown_result_fails(value: object) -> None:
    needs = {**_needs(), "lint": {"result": value}}
    assert _decide(needs)["lint"] is False


@pytest.mark.parametrize("entry", [None, "success", [], {}])
def test_an_entry_without_a_result_fails(entry: object) -> None:
    needs = {**_needs(), "lint": entry}
    assert _decide(needs)["lint"] is False


@pytest.mark.parametrize("job", list(GREEN))
def test_a_job_missing_from_needs_fails(job: str) -> None:
    needs = _needs()
    del needs[job]
    assert _decide(needs)[job] is False


# --- main -----------------------------------------------------------------------------


def _env(needs: object = None, **changes: str) -> dict[str, str]:
    env = {
        "NEEDS": json.dumps(_needs() if needs is None else needs),
        "EVENT_NAME": "workflow_dispatch",
    }
    return {**env, **changes}


def test_main_passes_a_green_run(capsys: pytest.CaptureFixture[str]) -> None:
    assert ci_ok.main(_env()) == 0
    out = capsys.readouterr().out
    assert "ok   lint success" in out
    assert "FAIL" not in out


def test_main_fails_a_red_run_with_an_annotation(capsys: pytest.CaptureFixture[str]) -> None:
    assert ci_ok.main(_env(_needs(image="failure"))) == 1
    out = capsys.readouterr().out
    assert "FAIL image failure" in out
    assert "::error title=ci-ok::image failure" in out


@pytest.mark.parametrize(
    "changes",
    [
        {"NEEDS": ""},
        {"NEEDS": "[]"},
        {"NEEDS": "{}"},
        {"NEEDS": "{not json"},
        {"EVENT_NAME": ""},
        {"EVENT_NAME": "pull_request_target"},
        {"EVENT_NAME": "push"},  # ci.yml has no push (plan Z1.1.15, P2)
        {"EVENT_NAME": "pull_request\n::warning::x"},  # it would reach ::error (P9)
    ],
)
def test_main_fails_on_bad_input(changes: dict[str, str]) -> None:
    assert ci_ok.main(_env(**changes)) == 1


def test_main_fails_without_needs() -> None:
    env = _env()
    del env["NEEDS"]
    assert ci_ok.main(env) == 1


def test_main_prints_results_only_through_the_allow_list(
    capsys: pytest.CaptureFixture[str],
) -> None:
    needs = {**_needs(), "lint": {"result": "x\n::error::forged"}}
    assert ci_ok.main(_env(needs)) == 1
    out = capsys.readouterr().out
    assert "\n::error::forged" not in out
    assert "::error::" not in out.replace("::error title=ci-ok::", "")


def test_main_explains_a_skipped_macos(capsys: pytest.CaptureFixture[str]) -> None:
    needs = _needs({"lock": "false", "platform": "true"}, test_macos="skipped")
    assert ci_ok.main(_env(needs, EVENT_NAME="pull_request")) == 0
    assert "ok   test-macos skipped: OS-dependent code changed" in capsys.readouterr().out
