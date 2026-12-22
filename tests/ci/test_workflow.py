"""The ci workflow keeps its ci-ok gate complete and fail-closed (plan Z1.1.8, P2, P6).

weekly.yml runs what ci.yml leaves out of a pull request with the same steps (plan
Z1.1.15, P1, P3): since plan Z1.5.0 its test-weekly is the whole matrix of test.
macos-weekly.yml is the job test on macOS, weekly and by hand, outside ci-ok (ADR-025).
"""

import ast
import copy
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from uv_pins import _combinations, _resolve, current_texts, uv_problems

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
WEEKLY = ROOT / ".github" / "workflows" / "weekly.yml"
MACOS = ROOT / ".github" / "workflows" / "macos-weekly.yml"
SCRIPT = ROOT / ".github" / "scripts" / "ci_ok.py"
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
SCRIPTS = sorted((ROOT / ".github" / "scripts").glob("*.py"))
LOCK_STEP_IF = "needs.changes.outputs.lock != 'false'"
GATE = "ci-ok"
SCRIPT_ENV = {
    "NEEDS": "${{ toJSON(needs) }}",
    "EVENT_NAME": "${{ github.event_name }}",
}


def _workflow() -> dict[str, Any]:
    data = YAML(typ="safe").load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _jobs() -> dict[str, dict[str, Any]]:
    jobs = _workflow()["jobs"]
    assert isinstance(jobs, dict)
    return jobs


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job["steps"]
    assert isinstance(steps, list)
    return steps


def test_the_gate_needs_every_other_job() -> None:
    jobs = _jobs()
    assert set(jobs[GATE]["needs"]) == set(jobs) - {GATE}


def test_the_gate_runs_even_when_the_run_is_cancelled() -> None:
    # !cancelled() would skip it, and a skipped check counts as passed (research F7).
    assert _jobs()[GATE]["if"] == "always()"


def test_no_job_or_step_may_fail_quietly() -> None:
    for name, job in _jobs().items():
        assert "continue-on-error" not in job, name
        for step in _steps(job):
            assert "continue-on-error" not in step, (name, step)


def test_every_job_has_a_timeout() -> None:
    for name, job in _jobs().items():
        assert isinstance(job.get("timeout-minutes"), int), name


def test_a_label_does_not_start_a_run() -> None:
    # A labeled run would put a second ci-ok on the same commit (plan P3).
    pull_request = _workflow()["on"]["pull_request"]
    assert pull_request == {"types": ["opened", "synchronize", "reopened"]}  # no path filter
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "github.event.label" not in text
    assert "ci:macos" not in text  # the label is gone (plan Z1.1.11, P4)


def test_ci_runs_on_pull_requests_and_by_hand_only() -> None:
    # Plan Z1.1.15, P2: no push; ci-ok and changes reject it too.
    assert set(_workflow()["on"]) == {"pull_request", "workflow_dispatch"}
    header = WORKFLOW.read_text(encoding="utf-8").split("\nname:")[0]
    assert "No push trigger" in header
    assert "not behind main" in header


def _expected_jobs() -> object:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    (node,) = [n for n in tree.body if isinstance(n, ast.Assign) and "EXPECTED_JOBS" in ast.dump(n)]
    return ast.literal_eval(node.value)


def test_only_the_gate_is_conditional() -> None:
    # Plan Z1.5.0, WI-1: test runs whole in every pull request.
    jobs = _jobs()
    assert {name for name, job in jobs.items() if "if" in job} == {GATE}
    assert not {"if", "needs", "continue-on-error"} & set(jobs["test"])
    assert tuple(sorted(jobs[GATE]["needs"])) == _expected_jobs()


def _macos_runners(jobs: dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    """The macOS runners of every job that has one, over all its cells."""
    runners = {
        name: {str(_resolve(job["runs-on"], combo)) for combo in _combinations(job)}
        for name, job in jobs.items()
    }
    found = {name: {r for r in names if "macos" in r.lower()} for name, names in runners.items()}
    return {name: names for name, names in found.items() if names}


def test_macos_runs_on_arm64_only_and_never_in_ci() -> None:
    # ADR-025: a missing macOS runner must not block a merge, so ci.yml has no macOS at all.
    # Decision 2026-12-16: no Intel, it was most of the cost of a run. Every cell counts.
    assert _macos_runners(_jobs()) == {}
    assert "macos" not in str(_jobs()).lower()
    assert _macos_runners(_weekly_jobs()) == {"test-weekly": {"macos-26"}}
    assert _macos_runners(_macos_jobs()) == {"test-macos": {"macos-26"}}
    assert _workflow()["on"]["workflow_dispatch"] is None  # no input can skip it


def test_macos_back_in_ci_is_found() -> None:
    jobs = copy.deepcopy(_jobs())
    jobs["test"]["strategy"]["matrix"]["os"].append("macos-26")
    assert _macos_runners(jobs) == {"test": {"macos-26"}}


def test_the_gate_has_no_token_of_its_own() -> None:
    gate = _jobs()[GATE]
    assert "permissions" not in gate  # the default of the workflow: contents: read
    assert _workflow()["permissions"] == {"contents": "read"}
    assert gate["runs-on"] == "ubuntu-24.04"
    assert "env" not in gate


def test_the_gate_checks_out_only_its_script() -> None:
    checkout, script = _steps(_jobs()[GATE])
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {
        "persist-credentials": False,
        "sparse-checkout": ".github/scripts",
        "sparse-checkout-cone-mode": False,
    }
    assert script["run"] == "python3 -I .github/scripts/ci_ok.py"
    assert script["env"] == SCRIPT_ENV


def test_no_run_block_interpolates_an_expression() -> None:
    # Values reach scripts through env:, never through ${{ }} in run: (research R13).
    for name, job in _jobs().items():
        for step in _steps(job):
            assert "${{" not in step.get("run", ""), (name, step.get("name"))


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda path: path.name)
def test_the_scripts_parse_on_the_runner_python(script: Path) -> None:
    # ubuntu-24.04 has Python 3.12 as python3 (plan Z1.1.8, P6); changes.py runs there
    # too (plan Z1.1.11, review r1, D5).
    ast.parse(script.read_text(encoding="utf-8"), feature_version=(3, 12))


# --- changes and lockgen (plan Z1.1.11) ------------------------------------------------


def test_changes_sees_the_merge_commit_and_both_parents() -> None:
    changes = _jobs()["changes"]
    assert "if" not in changes
    assert "needs" not in changes
    checkout, script = _steps(changes)
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 2}
    assert script["run"] == "python3 -I .github/scripts/changes.py"
    assert script["env"] == {"EVENT_NAME": "${{ github.event_name }}"}


def test_changes_maps_exactly_its_two_outputs() -> None:
    # A typo here would leave lock empty (review r2, W1); ci-ok then fails.
    changes = _jobs()["changes"]
    (script,) = [step for step in _steps(changes) if "run" in step]
    assert changes["outputs"] == {
        "lock": f"${{{{ steps.{script['id']}.outputs.lock }}}}",
        "platform": f"${{{{ steps.{script['id']}.outputs.platform }}}}",
    }


def test_lockgen_always_runs_and_skips_its_steps_only_on_lock_false() -> None:
    lockgen = _jobs()["lockgen"]
    assert "if" not in lockgen  # a skipped job would fail ci-ok, a skipped step does not
    assert lockgen["needs"] == ["changes"]
    steps = _steps(lockgen)
    assert [step.get("if") for step in steps] == [LOCK_STEP_IF] * len(steps)
    assert steps[0]["with"] == {"persist-credentials": False}


def test_ci_and_weekly_run_the_same_generator_check() -> None:
    def generator(name: str) -> list[str]:
        data = YAML(typ="safe").load(
            (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        )
        return [step["run"] for step in data["jobs"]["lockgen"]["steps"] if "run" in step]

    assert (
        generator("ci.yml")
        == generator("weekly.yml")
        == [
            "uv run --locked python -m infra.adapters.tools._lockgen --check --fail-on-stale",
            "uv run --locked python -m infra.adapters.tools._lockgen.modules --check",
        ]
    )


# Every place a workflow hands out its token: (file, job, step, env key) (plan Z1.1.11, P10).
TOKEN_PLACES = {
    ("ci.yml", "lockgen", "the locks and image pins still match their sources", "GH_TOKEN"),
    ("weekly.yml", "lockgen", "the locks and image pins still match their sources", "GH_TOKEN"),
    ("ci.yml", "lockgen", "the lock of modules still matches its packages", "GH_TOKEN"),
    ("weekly.yml", "lockgen", "the lock of modules still matches its packages", "GH_TOKEN"),
    ("weekly.yml", "network-tests", "tests against the real releases and registries", "GH_TOKEN"),
}


def _hands_out_a_token(value: object) -> bool:
    # github.token and the secrets context, including secrets.GITHUB_TOKEN (review r1, D3).
    text = str(value).replace(" ", "")
    return "github.token" in text or "secrets." in text or "secrets[" in text


def test_the_token_reaches_only_the_steps_that_need_it() -> None:
    found = set()
    for path in WORKFLOWS:
        data = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
        assert not _hands_out_a_token(data.get("env", {})), path.name
        for job_name, job in data["jobs"].items():
            assert not _hands_out_a_token(job.get("env", {})), (path.name, job_name)
            for step in job["steps"]:
                for key, value in step.get("env", {}).items():
                    if _hands_out_a_token(value):
                        found.add((path.name, job_name, step.get("name"), key))
                assert not _hands_out_a_token(step.get("with", {})), (path.name, job_name)
                assert not _hands_out_a_token(step.get("run", "")), (path.name, job_name)
    assert found == TOKEN_PLACES


@pytest.mark.parametrize(
    "value",
    ["${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}", "${{secrets['X']}}", "${{ secrets.X }}"],
)
def test_every_way_to_name_a_token_counts(value: str) -> None:
    assert _hands_out_a_token({"GH_TOKEN": value})


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_every_workflow_reads_only_and_bounds_its_jobs(path: Path) -> None:
    # Also weekly.yml (plan Z1.1.9, P10): read-only token, values through env:, timeouts.
    data = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    assert data["permissions"] == {"contents": "read"}
    for name, job in data["jobs"].items():
        assert isinstance(job.get("timeout-minutes"), int), name
        assert set(job.get("permissions", {}).values()) <= {"read"}, name
        for step in job["steps"]:
            assert "${{" not in step.get("run", ""), (name, step.get("name"))
            if str(step.get("uses")).startswith("actions/checkout@"):  # plan Z1.5.0, WI-2
                assert step["with"]["persist-credentials"] is False, name


def test_weekly_runs_on_a_schedule_and_by_hand() -> None:
    data = YAML(typ="safe").load(WEEKLY.read_text(encoding="utf-8"))
    assert set(data["on"]) == {"schedule", "workflow_dispatch"}
    assert set(data["jobs"]) == {
        "audit",
        "lockgen",
        "network-tests",
        "catalog-dates",
        "image-scan",
        "test-weekly",
        "image-arm64",
    }
    runs = "\n".join(step.get("run", "") for job in data["jobs"].values() for step in job["steps"])
    assert "--check --fail-on-stale" in runs


def test_weekly_compares_the_catalogue_with_today() -> None:
    """Plan Z1.3.4, decision 3: the clock test runs here, gated, and nowhere in ci.yml."""
    weekly = YAML(typ="safe").load(WEEKLY.read_text(encoding="utf-8"))
    (step,) = [
        step
        for step in weekly["jobs"]["catalog-dates"]["steps"]
        if "tests/catalog/test_support_dates.py" in step.get("run", "")
    ]
    assert step["env"] == {"INFRA_CATALOG_DATES": "1"}
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "INFRA_CATALOG_DATES" not in ci


def test_ci_and_weekly_audit_the_same_files() -> None:
    def audit_runs(name: str) -> list[str]:
        data = YAML(typ="safe").load(
            (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        )
        return [
            step["run"]
            for job in data["jobs"].values()
            for step in job["steps"]
            if step.get("name") == "pip-audit on uv.lock and the Checkov lock"
        ]

    assert audit_runs("ci.yml") == audit_runs("weekly.yml") != []


# Plan Z1.5.0, WI-10: no cell may skip a check; only these steps have a condition.
STEP_IFS = Counter({"runner.os == 'Windows'": 1, "matrix.python == '3.14'": 4})
CHECKS = (
    "uv sync --locked",
    "uv run --locked ruff check",
    "uv run --locked ruff format --check",
    "uv run --locked mypy",
    "uv run --locked pytest -q -rs",
)


def _step_problems(job: dict[str, Any]) -> list[str]:
    steps = _steps(job)
    problems = [] if Counter(s["if"] for s in steps if "if" in s) == STEP_IFS else ["step if"]
    runs = [step.get("run") for step in steps if "if" not in step]
    return problems + [f"{check}: missing or conditional" for check in CHECKS if check not in runs]


def test_every_test_cell_runs_every_check() -> None:
    assert _step_problems(_jobs()["test"]) == []


def test_a_check_skipped_on_macos_is_found() -> None:
    job = copy.deepcopy(_jobs()["test"])
    (step,) = [step for step in _steps(job) if step.get("run") == CHECKS[-1]]
    step["if"] = "runner.os != 'macOS'"
    assert _step_problems(job) != []


# --- what ci.yml leaves to weekly.yml (plan Z1.1.15, P1, P3) ---------------------------


def _weekly_jobs() -> dict[str, dict[str, Any]]:
    jobs = YAML(typ="safe").load(WEEKLY.read_text(encoding="utf-8"))["jobs"]
    assert isinstance(jobs, dict)
    return jobs


def _pairs(job: dict[str, Any], *keys: str) -> set[tuple[str, ...]]:
    return {tuple(str(combo[key]) for key in keys) for combo in _combinations(job)}


def _cells(job: dict[str, Any]) -> list[tuple[str, str]]:
    """(os, python) of every cell, sorted; a cell without either fails (plan Z1.5.0, WI-5)."""
    combos = _combinations(job)
    assert all(isinstance(c.get("os"), str) and isinstance(c.get("python"), str) for c in combos)
    return sorted((combo["os"], combo["python"]) for combo in combos)


def _macos_workflow() -> dict[str, Any]:
    data = YAML(typ="safe").load(MACOS.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _macos_jobs() -> dict[str, dict[str, Any]]:
    jobs = _macos_workflow()["jobs"]
    assert isinstance(jobs, dict)
    return jobs


STATIONS = ("macos-26", "ubuntu-24.04", "ubuntu-24.04-arm", "windows-2025")  # ADR-025


def test_a_pull_request_tests_linux_and_windows_only_with_3_14() -> None:
    # Plan Z1.5.0, D2; macOS runs in macos-weekly.yml and weekly.yml (ADR-025).
    assert _cells(_jobs()["test"]) == [
        ("ubuntu-24.04", "3.14"),
        ("ubuntu-24.04", "3.15"),
        ("windows-2025", "3.14"),
    ]


def test_weekly_tests_every_station_with_every_python() -> None:
    # ADR-034: every pair at least weekly; each cell of a pull request is a weekly cell.
    weekly = _weekly_jobs()["test-weekly"]
    assert _cells(weekly) == [(o, p) for o in STATIONS for p in ("3.14", "3.15")]
    assert all(combo in _combinations(weekly) for combo in _combinations(_jobs()["test"]))
    assert "exclude" not in weekly["strategy"]["matrix"]


def test_macos_runs_weekly_and_by_hand_with_the_settings_of_ci() -> None:
    # The steps are compared in test_weekly_runs_its_ci_twin_unchanged.
    macos, ci = _macos_workflow(), _workflow()
    assert macos["on"] == {"schedule": [{"cron": "43 5 * * 1"}], "workflow_dispatch": None}
    assert set(macos) == set(ci)
    for key in ("permissions", "env", "defaults"):
        assert macos[key] == ci[key], key
    assert set(macos["jobs"]) == {"test-macos"}
    job = macos["jobs"]["test-macos"]
    assert _cells(job) == [("macos-26", "3.14")]
    # The same archive and sum of uv as the macOS cell of weekly.yml.
    assert _combinations(job)[0] in _combinations(_weekly_jobs()["test-weekly"])


def test_a_cell_without_python_is_found() -> None:
    # F17: an include entry for a runner outside os adds a cell of its own, without python.
    job = copy.deepcopy(_jobs()["test"])
    job["strategy"]["matrix"]["include"].append({"os": "ubuntu-24.04-arm", "uv_archive": "x"})
    with pytest.raises(AssertionError):
        _cells(job)


def test_a_pull_request_builds_only_the_amd64_image() -> None:
    assert _pairs(_jobs()["image"], "arch", "runner") == {("amd64", "ubuntu-24.04")}


@pytest.mark.parametrize(
    ("ci_job", "weekly_job"),
    [("test", "test-weekly"), ("test", "test-macos"), ("image", "image-arm64")],
)
def test_weekly_runs_its_ci_twin_unchanged(ci_job: str, weekly_job: str) -> None:
    ci, weekly = _jobs()[ci_job], {**_weekly_jobs(), **_macos_jobs()}[weekly_job]
    for key in ("name", "runs-on", "timeout-minutes", "env", "steps"):
        assert weekly.get(key) == ci.get(key), key
    assert set(weekly) <= set(ci) - {"needs", "if"}
    assert "permissions" not in weekly


def test_the_weekly_arm64_image_runs_on_an_arm_runner() -> None:
    assert _pairs(_weekly_jobs()["image-arm64"], "arch", "runner") == {
        ("arm64", "ubuntu-24.04-arm")
    }


def test_combinations_apply_exclude_before_include() -> None:
    job = {
        "strategy": {
            "matrix": {
                "os": ["a", "b"],
                "python": ["1", "2"],
                "exclude": [{"os": "b", "python": "2"}],
                "include": [{"python": "2", "extra": "x"}, {"os": "b", "python": "2", "back": "y"}],
            }
        }
    }
    assert _combinations(job) == [
        {"os": "a", "python": "1"},
        {"os": "a", "python": "2", "extra": "x"},
        {"os": "b", "python": "1"},
        {"os": "b", "python": "2", "back": "y"},  # include adds it back as a new combination
    ]


def test_an_exclude_entry_with_fewer_keys_drops_every_match() -> None:
    job = {
        "strategy": {"matrix": {"os": ["a", "b"], "python": ["1", "2"], "exclude": [{"os": "b"}]}}
    }
    assert _combinations(job) == [{"os": "a", "python": "1"}, {"os": "a", "python": "2"}]


# --- uv is checked against a sum everywhere (plan Z1.1.13, P8) -----------------------


def test_uv_is_pinned_by_sum_in_every_workflow_and_in_the_readme() -> None:
    assert uv_problems(*current_texts()) == []


WINDOWS_UV = "uv-x86_64-pc-windows-msvc.zip"
BROKEN_UV = {
    "a step without checksum": (
        "ci.yml",
        "          checksum: ${{ env.INFRA_UV_SHA256 }}\n",
        "",
        "checksum must be",
    ),
    "an archive for another runner": (
        "ci.yml",
        f"uv_archive: {WINDOWS_UV}",
        "uv_archive: uv-x86_64-unknown-linux-gnu.tar.gz",
        "windows-2025 downloads",
    ),
    "two sums for one archive": ("weekly.yml", '"c5221ff4', '"d5221ff4', "different sums"),
    "another sum in the readme": ("README.md", "| `0cdc5b38", "| `1cdc5b38", "differs"),
    "a readme without --source-ref": (
        "README.md",
        " --source-ref refs/heads/main",
        "",
        "source-ref",
    ),
    # Review r1 of the code, W2: a check that does not stop the install is no check.
    "a linux check on its own line": (
        "README.md",
        ' | sha256sum -c && mkdir -p ~/.local/bin && tar -xzf "$a"',
        ' | sha256sum -c\nmkdir -p ~/.local/bin && tar -xzf "$a"',
        "Linux install",
    ),
    # Plan Z1.1.14, P7: install into a missing ~/.local/bin fails (research F26).
    "a linux install without mkdir": (
        "README.md",
        " && mkdir -p ~/.local/bin && tar",
        " && tar",
        "Linux install",
    ),
    "the linux command with the macOS sum": (
        "README.md",
        'echo "c5221ff41b7892bfc223543883600125f6a47fe845093e0f5bdff4f359196d83  $a"',
        'echo "81b811b57e4624df7ed3aac148e0359100d9962f3d9dce00aec533dc2e086731  $a"',
        "Linux install",
    ),
    "a windows install without the check": (
        "README.md",
        "if ((Get-FileHash $a -Algorithm SHA256).Hash -eq $sum) { New-Item",
        "if ($true) { New-Item",
        "Expand-Archive runs",
    ),
    "the windows command with another sum": (
        "README.md",
        '$sum = "0cdc5b38',
        '$sum = "1cdc5b38',
        "Windows command",
    ),
}


@pytest.mark.parametrize("case", sorted(BROKEN_UV))
def test_a_broken_uv_pin_is_found(case: str) -> None:
    file, old, new, expected = BROKEN_UV[case]
    texts, readme = current_texts()
    if file == "README.md":
        assert old in readme
        readme = readme.replace(old, new, 1)
    else:
        assert old in texts[file]
        texts[file] = texts[file].replace(old, new, 1)
    problems = uv_problems(texts, readme)
    assert any(expected in problem for problem in problems), problems


# --- the weekly image scan (plan Z1.1.13, P7) -----------------------------------------


def _image_scan() -> dict[str, Any]:
    data = YAML(typ="safe").load(
        (ROOT / ".github" / "workflows" / "weekly.yml").read_text(encoding="utf-8")
    )
    job = data["jobs"]["image-scan"]
    assert isinstance(job, dict)
    return job


def test_the_image_scan_checks_grype_before_it_runs_it() -> None:
    [step] = [s for s in _steps(_image_scan()) if s.get("name") == "grype on the image"]
    assert re.fullmatch(r"[0-9a-f]{64}", step["env"]["INFRA_GRYPE_SHA256"])
    assert step["env"]["GRYPE_CHECK_FOR_APP_UPDATE"] == "false"
    run = step["run"]
    assert run.index("sha256sum -c -") < run.index("tar -xzf") < run.index('"$RUNNER_TEMP/grype"')


def test_the_gate_judges_the_scan() -> None:
    # Plan Z1.1.14, P1: Grype writes JSON only; the gate decides and builds the tables.
    steps = _steps(_image_scan())
    names = [s.get("name") for s in steps]
    [scan] = [s for s in steps if s.get("name") == "grype on the image"]
    [gate] = [s for s in steps if s.get("name") == "grype gate"]
    assert names.index("grype gate") == names.index("grype on the image") + 1
    assert '--output "json=$RUNNER_TEMP/grype.json"' in scan["run"]
    for flag in ("--only-fixed", "--fail-on", "table", "cat ", "GITHUB_STEP_SUMMARY"):
        assert flag not in scan["run"], flag  # review r2 of the plan, U5 and U10
    assert gate["run"] == (
        'python3 -I .github/scripts/grype_gate.py check "$RUNNER_TEMP/grype.json" '
        "--ignores .github/grype-ignores.toml"
    )


def test_no_grype_setting_can_hide_a_finding() -> None:
    # A .grype.yaml or GRYPE_* setting could add ignore rules outside the gate (U5).
    assert not (ROOT / ".grype.yaml").exists()
    assert not (ROOT / ".grype").exists()
    for step in _steps(_image_scan()):
        grype_env = {k for k in step.get("env", {}) if k.startswith("GRYPE_")}
        assert grype_env <= {"GRYPE_CHECK_FOR_APP_UPDATE"}  # Grype reads GRYPE_* itself
    assert "GRYPE_" not in str(_image_scan().get("env", {}))


def test_the_image_scan_reads_only() -> None:
    job = _image_scan()
    assert "permissions" not in job  # the workflow's contents: read
    assert all("upload-sarif" not in str(s.get("uses", "")) for s in _steps(job))


# --- gitleaks: the history scan and its proof (plan Z1.2.8d, W3, W4, N3, N4, R-1-R-3) ---

SCAN = "gitleaks"
PROBE = "gitleaks catches an AWS and a Scaleway key (proof)"
# Names and values: a changed version or sum (or a value with ../ steering the download)
# needs this test changed too, a second look at the binary (impl-rv r2, note 1). The sum
# is from gitleaks_8.30.1_checksums.txt of the v8.30.1 release (read 2026-11-06).
SCAN_ENV = {
    "GITLEAKS_VERSION": "8.30.1",
    "GITLEAKS_SHA256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
}
# The scan reads the whole history with no token left in the checkout (impl-rv r2, note 2).
LINT_CHECKOUT = {"persist-credentials": False, "fetch-depth": 0}
# Both scripts word for word, not only their gitleaks commands: one more flag, set +e, a
# line after the scan or a report copied into place would pass a test of the commands
# (review r1 of the plan, R1; impl-rv r1, note 1). The download and the sum come from env.
SCAN_RUN = """\
archive="$RUNNER_TEMP/gitleaks.tar.gz"
curl -sSfL -o "$archive" \\
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
echo "${GITLEAKS_SHA256}  ${archive}" | sha256sum -c -
tar -xzf "$archive" -C "$RUNNER_TEMP" gitleaks
"$RUNNER_TEMP/gitleaks" git --config .gitleaks.toml --redact --ignore-gitleaks-allow \\
  --exit-code 1 --no-banner .
"""
# Keys glued at run time, each line with an allow comment (W4, R-3), a fresh directory and
# report; the verdict wants exit code 1, a report that is a JSON list and both rules (R-2).
PROBE_RUN = """\
probe="$RUNNER_TEMP/secret-probe"
report="$RUNNER_TEMP/secret-probe-report.json"
rm -rf "$probe" "$report"
mkdir "$probe"
mark="gitleaks"":allow"
printf '%s # %s\\n' "AKIA""QB2CD3EF4GH5JL6M" "$mark" \\
  "SCW""R4T6Y8U2I9O3P5A7K" "$mark" > "$probe/values.txt"
code=0
"$RUNNER_TEMP/gitleaks" dir --config .gitleaks.toml --redact --ignore-gitleaks-allow \\
  --no-banner --exit-code 1 --report-format json --report-path "$report" "$probe" \\
  || code=$?
python3 -I -c '
import json, pathlib, sys
code, path = sys.argv[1], pathlib.Path(sys.argv[2])
expected = ["aws-access-token", "scaleway-access-key"]
found = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
rules = None
if isinstance(found, list):
    rules = sorted({str(f.get("RuleID")) if isinstance(f, dict) else "?" for f in found})
print(f"gitleaks exit code {code}, report {path.is_file()}, rules {rules}")
if code != "1" or rules != expected:
    sys.exit(f"expected exit code 1, a report and the rules {expected}")
' "$code" "$report"
"""
# label: (step name, its only keys, its script); no if, continue-on-error, shell or
# working-directory, so the step fails as GitHub's bash -eo pipefail makes it fail.
REVIEWED = {
    "history scan": (SCAN, {"name", "env", "run"}, SCAN_RUN),
    "probe": (PROBE, {"name", "run"}, PROBE_RUN),
}


def _gitleaks_problems(workflow: dict[str, Any]) -> list[str]:
    lint = workflow["jobs"].get("lint")
    if lint is None:
        return ["no lint job"]
    problems = []
    if workflow.get("defaults") != {"run": {"shell": "bash"}} or "defaults" in lint:
        problems.append("lint does not run its steps in the workflow's plain bash")
    for place in (workflow, lint):
        if any(str(key).startswith("GITLEAKS_") for key in place.get("env", {})):
            problems.append("a GITLEAKS_ variable is set for the workflow or the lint job")
    names = [step.get("name") for step in lint["steps"]]
    if names.count(SCAN) != 1 or names.count(PROBE) != 1:
        return [*problems, "lint has no single history scan and single probe"]
    if names.index(PROBE) != names.index(SCAN) + 1:
        problems.append("the probe does not run right after the history scan")
    for label, (name, keys, run) in REVIEWED.items():
        step = lint["steps"][names.index(name)]
        if set(step) != keys:
            problems.append(f"the {label} has keys other than {sorted(keys)}")
        if step.get("run") != run:
            problems.append(f"the {label} does not run the reviewed script")
    if lint["steps"][names.index(SCAN)].get("env") != SCAN_ENV:
        problems.append(f"the history scan env is not just {sorted(SCAN_ENV)} with pinned values")
    checkout = lint["steps"][0]
    if not str(checkout.get("uses", "")).startswith("actions/checkout@") or (
        checkout.get("with") != LINT_CHECKOUT
    ):
        problems.append(f"lint does not start with a checkout with exactly {LINT_CHECKOUT}")
    return problems


def test_gitleaks_scans_the_history_and_proves_its_rules() -> None:
    assert _gitleaks_problems(_workflow()) == []


def _lint_step(workflow: dict[str, Any], name: str) -> dict[str, Any]:
    step: dict[str, Any] = next(
        s for s in workflow["jobs"]["lint"]["steps"] if s.get("name") == name
    )
    return step


def _replace(name: str, old: str, new: str) -> Any:
    def change(workflow: dict[str, Any]) -> None:
        step = _lint_step(workflow, name)
        assert old in step["run"]
        step["run"] = step["run"].replace(old, new, 1)

    return change


def _append(name: str, text: str) -> Any:
    def change(workflow: dict[str, Any]) -> None:
        _lint_step(workflow, name)["run"] += text

    return change


def _update(name: str, **values: object) -> Any:
    return lambda workflow: _lint_step(workflow, name).update(values)


def _drop_probe(workflow: dict[str, Any]) -> None:
    workflow["jobs"]["lint"]["steps"].remove(_lint_step(workflow, PROBE))


def _probe_first(workflow: dict[str, Any]) -> None:
    steps = workflow["jobs"]["lint"]["steps"]
    probe = _lint_step(workflow, PROBE)
    steps.remove(probe)
    steps.insert(steps.index(_lint_step(workflow, SCAN)), probe)


CONFIG_ENV = {"GITLEAKS_CONFIG": "other.toml"}
OWN_CONFIG = "printf '[extend]\\nuseDefault = true\\n' > .gitleaks.toml\n"
SCAN_SCRIPT = "history scan does not run the reviewed script"
PROBE_SCRIPT = "probe does not run the reviewed script"
WEAKENED_GITLEAKS = {
    "scan-without-config": (_replace(SCAN, " --config .gitleaks.toml", ""), SCAN_SCRIPT),
    "scan-without-redact": (_replace(SCAN, " --redact", ""), SCAN_SCRIPT),
    "scan-honours-allow": (_replace(SCAN, " --ignore-gitleaks-allow", ""), SCAN_SCRIPT),
    "scan-exit-code-0": (_replace(SCAN, "--exit-code 1", "--exit-code 0"), SCAN_SCRIPT),
    "scan-one-rule": (_replace(SCAN, " --no-banner", " --enable-rule x --no-banner"), SCAN_SCRIPT),
    "scan-unchecked": (_replace(SCAN, "sha256sum -c -", "true"), SCAN_SCRIPT),
    "scan-twice": (_append(SCAN, '"$RUNNER_TEMP/gitleaks" git --no-banner .\n'), SCAN_SCRIPT),
    "scan-set-e-off": (_replace(SCAN, "archive=", "set +e\narchive="), SCAN_SCRIPT),
    "scan-true-after": (_append(SCAN, "true\n"), SCAN_SCRIPT),
    "scan-own-config": (_replace(SCAN, "tar -xzf", OWN_CONFIG + "tar -xzf"), SCAN_SCRIPT),
    "scan-config-env": (lambda w: _lint_step(w, SCAN)["env"].update(CONFIG_ENV), "scan env"),
    "scan-other-version": (
        lambda w: _lint_step(w, SCAN)["env"].update(GITLEAKS_VERSION="8.30.1/../../x"),
        "scan env",
    ),
    "scan-other-sum": (
        lambda w: _lint_step(w, SCAN)["env"].update(GITLEAKS_SHA256="0" * 64),
        "scan env",
    ),
    "shallow-checkout": (
        lambda w: w["jobs"]["lint"]["steps"][0]["with"].update({"fetch-depth": 1}),
        "checkout",
    ),
    "checkout-keeps-token": (
        lambda w: w["jobs"]["lint"]["steps"][0]["with"].update({"persist-credentials": True}),
        "checkout",
    ),
    "checkout-other-ref": (
        lambda w: w["jobs"]["lint"]["steps"][0]["with"].update(ref="main"),
        "checkout",
    ),
    "job-config-env": (lambda w: w["jobs"]["lint"]["env"].update(CONFIG_ENV), "GITLEAKS_"),
    "workflow-config-env": (lambda w: w["env"].update(CONFIG_ENV), "GITLEAKS_"),
    "scan-if": (_update(SCAN, **{"if": "false"}), "history scan has keys"),
    "scan-shell": (_update(SCAN, **{"shell": "bash {0}"}), "history scan has keys"),
    "scan-directory": (_update(SCAN, **{"working-directory": "tests"}), "history scan has keys"),
    "job-shell": (
        lambda w: w["jobs"]["lint"].update(defaults={"run": {"shell": "bash {0}"}}),
        "plain bash",
    ),
    "job-directory": (
        lambda w: w["jobs"]["lint"].update(defaults={"run": {"working-directory": "tests"}}),
        "plain bash",
    ),
    "workflow-shell": (lambda w: w["defaults"]["run"].update({"shell": "bash {0}"}), "plain bash"),
    "no-probe": (_drop_probe, "single probe"),
    "probe-first": (_probe_first, "right after"),
    "probe-if": (_update(PROBE, **{"if": "false"}), "probe has keys"),
    "probe-continues": (_update(PROBE, **{"continue-on-error": True}), "probe has keys"),
    "probe-env": (_update(PROBE, env=CONFIG_ENV), "probe has keys"),
    "probe-shell": (_update(PROBE, **{"shell": "bash {0}"}), "probe has keys"),
    "probe-directory": (_update(PROBE, **{"working-directory": "tests"}), "probe has keys"),
    "probe-honours-allow": (_replace(PROBE, " --ignore-gitleaks-allow", ""), PROBE_SCRIPT),
    "probe-baseline": (
        _replace(PROBE, " --no-banner", " --baseline-path b.json --no-banner"),
        PROBE_SCRIPT,
    ),
    "probe-without-config": (_replace(PROBE, " --config .gitleaks.toml", ""), PROBE_SCRIPT),
    "probe-whole-temp": (
        _replace(PROBE, 'probe="$RUNNER_TEMP/secret-probe"', 'probe="$RUNNER_TEMP"'),
        PROBE_SCRIPT,
    ),
    "probe-allowlisted-path": (_replace(PROBE, '/secret-probe"', '/gitleaks.toml"'), PROBE_SCRIPT),
    "report-in-probe": (
        _replace(PROBE, '/secret-probe-report.json"', '/secret-probe/report.json"'),
        PROBE_SCRIPT,
    ),
    "stale-report": (_replace(PROBE, 'rm -rf "$probe" "$report"', 'rm -rf "$probe"'), PROBE_SCRIPT),
    "no-allow-comment": (_replace(PROBE, "'%s # %s\\n'", "'%s\\n'"), PROBE_SCRIPT),
    "probe-own-config": (_replace(PROBE, "code=0\n", OWN_CONFIG + "code=0\n"), PROBE_SCRIPT),
    "forged-report": (
        _replace(PROBE, "|| code=$?\n", '|| code=$?\ncode=1\ncp tests/r.json "$report"\n'),
        PROBE_SCRIPT,
    ),
    "one-rule-expected": (_replace(PROBE, '"aws-access-token", ', ""), PROBE_SCRIPT),
    "subset-verdict": (
        _replace(PROBE, "rules != expected", "not set(expected) <= set(rules)"),
        PROBE_SCRIPT,
    ),
    "any-exit-code": (_replace(PROBE, 'code != "1" or ', ""), PROBE_SCRIPT),
    "probe-true-after": (_append(PROBE, "true\n"), PROBE_SCRIPT),
}


@pytest.mark.parametrize("case", sorted(WEAKENED_GITLEAKS))
def test_a_weakened_gitleaks_step_is_found(case: str) -> None:
    change, problem = WEAKENED_GITLEAKS[case]
    workflow = _workflow()
    change(workflow)
    assert any(problem in p for p in _gitleaks_problems(workflow)), _gitleaks_problems(workflow)


def test_link_tests_cannot_skip_in_any_test_job() -> None:
    # Plan Z1.2.2, D11 and N7: the path guard is proven on Linux, Windows and macOS; the
    # GPG tests on every Ubuntu, arm64 too (plan Z1.5.0, WI-4).
    for job in (_jobs()["test"], _weekly_jobs()["test-weekly"]):
        assert job["env"]["INFRA_REQUIRE_FS_LINKS"] == "1"
        gpgv = "${{ startsWith(matrix.os, 'ubuntu') && '1' || '' }}"
        assert job["env"]["INFRA_REQUIRE_GPGV"] == gpgv
