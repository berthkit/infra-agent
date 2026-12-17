"""actions_cost prices runs from recorded API answers, offline (plan Z1.1.15, P4)."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github" / "scripts" / "actions_cost.py"
FIXTURES = ROOT / "tests" / "fixtures" / "actions"
REPO = "owner/repo"
RUN = 43197068616  # the green pull request run of plan F5 (PR 17)


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("actions_cost", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["actions_cost"] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


cost = _load()


def _fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _run_dict(run_id: int, event: str, workflow: str = ".github/workflows/ci.yml") -> Any:
    return {
        "id": run_id,
        "path": workflow,
        "event": event,
        "head_sha": f"{run_id:040d}",
        "head_branch": f"branch-{run_id}",
        "pull_requests": [],
    }


class FakeApi:
    """GET paths to recorded answers; any other path fails the test."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def __call__(self, path: str) -> Any:
        self.calls.append(path)
        if path not in self.answers:
            pytest.fail(f"unexpected API call {path}")
        return self.answers[path]


def _jobs_path(run_id: int, page: int = 1) -> str:
    return f"repos/{REPO}/actions/runs/{run_id}/jobs?filter=all&per_page=100&page={page}"


def _reference() -> list[Any]:
    return list(cost.run_jobs(FakeApi({_jobs_path(RUN): _fixture(f"jobs-{RUN}.json")}), REPO, RUN))


# --- one run (plan F5) -----------------------------------------------------------------


def test_the_green_run_costs_what_plan_f5_says() -> None:
    jobs = _reference()
    assert len(jobs) == 12
    assert cost.minutes_by_kind(jobs) == {"linux": 11, "linux-arm64": 4, "macos": 2, "windows": 6}
    assert cost.usd(jobs) == pytest.approx(0.27, abs=0.005)


def test_skipping_the_weekly_jobs_and_macos_leaves_about_a_tenth_of_a_dollar() -> None:
    skip = ["test-macos", "test (windows-2025, 3.15)", "image (arm64)"]
    lines = cost.report_run(_reference(), skip)
    assert (
        lines[-1] == "total: linux 11 min, linux-arm64 0 min, macos 0 min, windows 4 min; 0.11 USD"
    )
    kept = [job for job in _reference() if job.name not in skip]
    assert cost.usd(kept) == pytest.approx(0.106, abs=0.0005)


def test_an_unknown_job_to_skip_is_an_error() -> None:
    with pytest.raises(cost.CostError, match="no job named test-linux"):
        cost.report_run(_reference(), ["test-linux"])


@pytest.mark.parametrize(
    ("labels", "kind"),
    [
        (["ubuntu-24.04"], "linux"),
        (["ubuntu-24.04-arm"], "linux-arm64"),
        (["windows-2025"], "windows"),
        (["macos-26"], "macos"),
        (["macos-26-intel"], "macos"),
    ],
)
def test_the_runner_kind_comes_from_the_labels(labels: list[str], kind: str) -> None:
    assert cost.runner_kind(labels) == kind


def test_a_job_without_labels_is_an_error() -> None:
    with pytest.raises(cost.CostError):
        cost.runner_kind([])


def _job(seconds: int, **changes: Any) -> Any:
    raw = {
        "name": "lint",
        "labels": ["ubuntu-24.04"],
        "conclusion": "success",
        "runner_id": 7,
        "started_at": "2026-11-12T10:00:00Z",
        "completed_at": f"2026-11-12T10:{seconds // 60:02d}:{seconds % 60:02d}Z",
    }
    raw.update(changes)
    return cost.parse_job(raw)


@pytest.mark.parametrize(("seconds", "minutes"), [(1, 1), (59, 1), (60, 1), (61, 2), (600, 10)])
def test_every_job_is_rounded_up_to_a_whole_minute(seconds: int, minutes: int) -> None:
    assert _job(seconds).minutes == minutes


@pytest.mark.parametrize(
    "changes",
    [
        {"conclusion": "skipped"},
        {"runner_id": None},  # cancelled before a runner took it
        {"runner_id": 0},
        {"started_at": None},
    ],
)
def test_a_skipped_or_never_started_job_costs_nothing(changes: dict[str, Any]) -> None:
    assert _job(120, **changes).minutes == 0


def test_a_malformed_job_is_an_error() -> None:
    with pytest.raises(cost.CostError):
        cost.parse_job({"name": "x"})
    with pytest.raises(cost.CostError):
        _job(60, started_at="yesterday")


# --- the API -------------------------------------------------------------------------


def test_a_full_page_asks_for_the_next_one() -> None:
    first = {"jobs": [{"name": f"j{n}", "labels": ["ubuntu-24.04"]} for n in range(100)]}
    second = {"jobs": [{"name": "last", "labels": ["windows-2025"]}]}
    api = FakeApi({_jobs_path(1): first, _jobs_path(1, 2): second})
    assert len(cost.run_jobs(api, REPO, 1)) == 101
    assert api.calls == [_jobs_path(1), _jobs_path(1, 2)]


def test_a_list_shorter_than_its_total_count_is_an_error() -> None:
    # The API cuts a search at 1000 runs; a cut list would lower the cost (review r1, D3).
    cut = {"total_count": 2, "jobs": [{"name": "lint", "labels": ["ubuntu-24.04"]}]}
    with pytest.raises(cost.CostError, match="listed 1 of 2"):
        cost.run_jobs(FakeApi({_jobs_path(1): cut}), REPO, 1)
    whole = {**cut, "total_count": 1}
    assert len(cost.run_jobs(FakeApi({_jobs_path(1): whole}), REPO, 1)) == 1


def test_an_answer_without_a_list_is_an_error() -> None:
    with pytest.raises(cost.CostError):
        cost.run_jobs(FakeApi({_jobs_path(1): {"message": "Not Found"}}), REPO, 1)


def test_a_closed_pull_request_is_found_by_its_head_commit() -> None:
    # GitHub empties pull_requests of a run once the pull request is closed.
    run = cost.parse_run(_run_dict(5, "pull_request"))
    other = {"number": 3, "head": {"ref": "another-branch"}}
    mine = {"number": 17, "head": {"ref": "branch-5"}}
    api = FakeApi({f"repos/{REPO}/commits/{run.head_sha}/pulls": [other, mine]})
    assert cost.pull_number(api, REPO, run) == 17


def test_a_pull_request_closed_without_a_merge_is_found_by_its_branch() -> None:
    # Its commit lost the link (the trial pull requests 13-15 of Z1.1.11).
    run = cost.parse_run(_run_dict(5, "pull_request"))
    api = FakeApi({f"repos/{REPO}/commits/{run.head_sha}/pulls": []})
    assert cost.pull_number(api, REPO, run) is None
    assert cost.pull_number(api, REPO, run, {"branch-5": [15]}) == 15
    assert cost.pull_number(api, REPO, run, {"branch-5": [15, 16]}) is None  # ambiguous


def test_a_run_lists_its_open_pull_request() -> None:
    raw = {**_run_dict(5, "pull_request"), "pull_requests": [{"number": 9}]}
    assert cost.pull_number(FakeApi({}), REPO, cost.parse_run(raw)) == 9


def test_gh_api_only_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen.append(argv)
        assert kwargs["timeout"] == cost.TIMEOUT
        assert "shell" not in kwargs
        return subprocess.CompletedProcess(argv, 0, b'{"ok": true}', b"")

    monkeypatch.setattr(cost.subprocess, "run", fake_run)
    assert cost.gh_api("repos/a/b") == {"ok": True}
    assert seen == [["gh", "api", "--method", "GET", "repos/a/b"]]


@pytest.mark.parametrize(("code", "stdout"), [(1, b""), (0, b"not json")])
def test_a_failing_gh_is_an_error(
    monkeypatch: pytest.MonkeyPatch, code: int, stdout: bytes
) -> None:
    def fake_run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, code, stdout, b"")

    monkeypatch.setattr(cost.subprocess, "run", fake_run)
    with pytest.raises(cost.CostError, match=r"repos/a/b\?x=1&y=2"):
        cost.gh_api("repos/a/b?x=1&y=2")


def test_gh_is_tried_once_more_after_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    # One transient error should not void a month of calls (review r1, D2).
    codes = [1, 0]

    def fake_run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, codes.pop(0), b"[]", b"")

    monkeypatch.setattr(cost.subprocess, "run", fake_run)
    assert cost.gh_api("repos/a/b") == []
    assert codes == []


def test_no_workflow_runs_the_script() -> None:
    # Only a person's gh reads the API (plan Z1.1.15, security): no CI token needs actions: read.
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        assert "actions_cost" not in path.read_text(encoding="utf-8"), path.name


# --- after: the Z1.1.15 rules on recorded runs (review r1 of the plan, U1) -------------


def _after_api() -> FakeApi:
    reference = _fixture(f"jobs-{RUN}.json")
    weekly = {"jobs": [{"name": "pip-audit", "labels": ["ubuntu-24.04"]}]}
    runs = [
        _run_dict(1, "pull_request"),  # PR 17: ci.yml and tests/cli/, platform=true
        _run_dict(2, "pull_request"),  # PR 15: docs/tools-lock.md only, platform=false
        _run_dict(3, "push"),
        _run_dict(4, "schedule", ".github/workflows/weekly.yml"),
    ]
    answers: dict[str, Any] = {
        f"repos/{REPO}/actions/runs?created=%3E%3D2026-11-01&per_page=100&page=1": {
            "workflow_runs": runs
        },
        f"repos/{REPO}/commits/{1:040d}/pulls": [{"number": 17, "head": {"ref": "branch-1"}}],
        f"repos/{REPO}/commits/{2:040d}/pulls": [],  # closed without a merge: found by branch
        f"repos/{REPO}/pulls?state=all&per_page=100&page=1": [
            {"number": 15, "head": {"ref": "branch-2"}},
            {"number": 17, "head": {"ref": "branch-1"}},
        ],
        f"repos/{REPO}/pulls/17/files?per_page=100&page=1": _fixture("pulls-files-17.json"),
        f"repos/{REPO}/pulls/15/files?per_page=100&page=1": _fixture("pulls-files-15.json"),
        _jobs_path(4): weekly,
        _jobs_path(RUN): reference,
    }
    for run_id in (1, 2, 3):
        answers[_jobs_path(run_id)] = reference
    return FakeApi(answers)


def test_after_drops_what_the_new_rules_do_not_run(capsys: pytest.CaptureFixture[str]) -> None:
    assert cost.main(["after", "--since", "2026-11-01", "--repo", REPO], api=_after_api()) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith(
        "runs: 4; pull request runs of ci.yml by platform: true 1, false 1, unknown 0"
    )
    # Before: three full runs (3 x 0.27) and a weekly run without billed minutes.
    assert lines[1] == "before: 0.81 USD"
    # After: PR 17 keeps macOS (0.23), PR 15 drops it (0.106), push is gone, and the one
    # weekly run gets test-macos, Windows 3.15 and arm64 (0.124 + 0.02 + 0.02).
    assert lines[2].startswith("after: 0.50 USD, of which 0.16 USD for the new weekly jobs in 1")
    assert lines[3] == "one pull request run (reference): 0.230 USD with macOS, 0.106 USD without"
    assert lines[5].startswith("pull request runs per month in 12.00 USD: ")


def test_the_recorded_pull_requests_classify_as_expected() -> None:
    classify = cost.load_changes().classify
    files_17 = [entry["filename"] for entry in _fixture("pulls-files-17.json")]
    files_15 = [entry["filename"] for entry in _fixture("pulls-files-15.json")]
    assert cost.platform_of(classify, files_17) is True
    assert cost.platform_of(classify, files_15) is False
    assert cost.platform_of(classify, []) is True


def test_an_unknown_pull_request_keeps_macos() -> None:
    run = cost.parse_run(_run_dict(1, "pull_request"))
    assert cost.kept_after(run, "test-macos", None)
    assert not cost.kept_after(run, "test-macos", False)
    assert not cost.kept_after(run, "image (arm64)", True)
    push = cost.parse_run(_run_dict(2, "push"))
    assert not cost.kept_after(push, "lint", True)
    weekly = cost.parse_run(_run_dict(3, "schedule", ".github/workflows/weekly.yml"))
    assert cost.kept_after(weekly, "image (arm64)", None)


# --- the command line ----------------------------------------------------------------


def test_run_prints_one_line_per_job_and_a_total(capsys: pytest.CaptureFixture[str]) -> None:
    api = FakeApi({_jobs_path(RUN): _fixture(f"jobs-{RUN}.json")})
    assert cost.main(["run", str(RUN), "--repo", REPO], api=api) == 0
    out = capsys.readouterr().out.splitlines()
    assert "  test-macos: macos 2 min, 0.124 USD" in out
    assert out[-1] == "total: linux 11 min, linux-arm64 4 min, macos 2 min, windows 6 min; 0.27 USD"


def test_month_adds_up_several_repositories(capsys: pytest.CaptureFixture[str]) -> None:
    answers: dict[str, Any] = {}
    for repo in ("a/one", "a/two"):
        answers[f"repos/{repo}/actions/runs?created=%3E%3D2026-11-01&per_page=100&page=1"] = {
            "workflow_runs": [_run_dict(RUN, "pull_request")]
        }
        answers[f"repos/{repo}/actions/runs/{RUN}/jobs?filter=all&per_page=100&page=1"] = _fixture(
            f"jobs-{RUN}.json"
        )
    argv = ["month", "--since", "2026-11-01", "--repo", "a/one", "--repo", "a/two"]
    assert cost.main(argv, api=FakeApi(answers)) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "runs: 2, billed jobs: 22"
    assert "  a/one ci.yml pull_request: 1 runs, 0.27 USD" in out
    assert "  test-macos: 4 min, 0.25 USD" in out
    assert out[-1] == "total: 0.54 USD of 12.00 USD included per month"


def test_an_api_error_exits_1(capsys: pytest.CaptureFixture[str]) -> None:
    def broken(path: str) -> Any:
        raise cost.CostError("gh api x failed with exit code 1")

    assert cost.main(["run", "1"], api=broken) == 1
    assert capsys.readouterr().out.startswith("FAIL actions_cost: gh api x failed")


@pytest.mark.parametrize(
    "argv",
    [
        ["month", "--since", "11/01/2026"],
        ["month", "--since", "2026-13-01"],
        ["run", "1", "--repo", "owner/repo/../x"],
        ["run", "x"],
    ],
)
def test_bad_arguments_stop_before_any_call(argv: list[str]) -> None:
    api = FakeApi({})
    with pytest.raises(SystemExit) as stopped:
        cost.main(argv, api=api)
    assert stopped.value.code == 2
    assert api.calls == []


def test_run_takes_one_repository() -> None:
    api = FakeApi({})
    assert cost.main(["run", "1", "--repo", "a/b", "--repo", "c/d"], api=api) == 1
    assert api.calls == []


def test_api_text_cannot_drive_the_terminal() -> None:
    assert cost.safe("\x1b[31mred\x1b[0m\n::error::x") == "??31mred??0m?::error::x"
