"""actions_cost: what the GitHub Actions minutes of the repository cost (plan Z1.1.15, P4).

Reads run and job times from the GitHub API through ``gh api`` (read only, the caller's
own gh login) and prices them per runner kind:

- ``month --since YYYY-MM-DD [--repo OWNER/NAME]...``: every run since the date, by
  runner kind, job, and workflow with event; several --repo add up, because the included
  usage belongs to the account, not to one repository (plan F12);
- ``run RUN_ID [--skip JOB]... [--repo OWNER/NAME]``: one run, without the named jobs;
- ``after --since YYYY-MM-DD [--reference RUN_ID] [--repo OWNER/NAME]``: the same runs
  under the rules of plan Z1.1.15 (no push run, Windows with 3.15 and the arm64 image
  only weekly, macOS in a pull request only with platform=true from changes.classify on
  the pull request's files), plus the new weekly jobs, and how many pull request runs fit
  in the included usage.

GitHub rounds every job up to a whole minute; a skipped job or one that never got a
runner costs nothing. The script never runs in a workflow, so no CI token needs
actions: read; the tests run on recorded responses. API values are data (invariant 9).
"""

import argparse
import datetime
import importlib.util
import json
import math
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

# USD per minute of a standard GitHub-hosted runner (Linux 2-core x64 and arm64, Windows
# 2-core x64, macOS M1 or Intel), from
# https://docs.github.com/en/billing/reference/actions-runner-pricing (read 2026-11-12;
# plan Z1.1.15, F2). Check them at the monthly review: GitHub may change them.
PRICES = {"linux": 0.006, "linux-arm64": 0.005, "windows": 0.010, "macos": 0.062}
# GitHub Free: included usage per month for private repositories, from
# https://docs.github.com/en/billing/concepts/product-billing/github-actions (read
# 2026-11-12; plan F1).
INCLUDED_USD = 12.0
WEEKS_PER_MONTH = 52 / 12
CI = ".github/workflows/ci.yml"
WEEKLY = ".github/workflows/weekly.yml"
# The green pull request run of plan F5 (Z1.1.13, PR 17): the price of one run.
REFERENCE_RUN = 43197068616
# What plan Z1.1.15 moves out of a pull request (P1, P3); ci.yml job names.
WEEKLY_ONLY = ("image (arm64)", "test (windows-2025, 3.15)")
MACOS_JOBS = ("test-macos", "test-macos-intel")
NEW_WEEKLY_JOBS = ("image (arm64)", "test (windows-2025, 3.15)", "test-macos")
PAGE = 100
TIMEOUT = 60.0
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|\{owner\}/\{repo\}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
# {owner}/{repo}: gh's current repository; ?=&%: an API path stays copyable (review r1, D2)
_UNSAFE = re.compile(r"[^A-Za-z0-9 ._:/(),+{}?=&%-]")

Api = Callable[[str], Any]


class CostError(Exception):
    """The API answer cannot be priced; the script stops with exit code 1."""


@dataclass(frozen=True)
class Job:
    name: str
    kind: str
    minutes: int  # billed: rounded up, 0 when skipped or never on a runner

    @property
    def usd(self) -> float:
        return self.minutes * PRICES[self.kind]


@dataclass(frozen=True)
class Run:
    run_id: int
    workflow: str
    event: str
    head_sha: str
    head_branch: str
    pulls: tuple[int, ...]


def safe(text: object) -> str:
    """API text for the terminal: no control characters or escape sequences."""
    return _UNSAFE.sub("?", str(text))


def runner_kind(labels: Sequence[str]) -> str:
    """The price class of a job from its runs-on labels."""
    for label in labels:
        if label.startswith("macos-"):
            return "macos"
        if label.startswith("windows-"):
            return "windows"
        if label.endswith("-arm"):
            return "linux-arm64"
    if not labels:
        msg = "a job has no runner labels"
        raise CostError(msg)
    return "linux"


def _time(value: object) -> datetime.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        msg = f"a job time is not ISO 8601: {safe(value)}"
        raise CostError(msg) from None


def parse_job(raw: object) -> Job:
    if not isinstance(raw, dict):
        msg = "a job is not a JSON object"
        raise CostError(msg)
    name, labels = raw.get("name"), raw.get("labels")
    if not isinstance(name, str) or not isinstance(labels, list):
        msg = "a job has no name or labels"
        raise CostError(msg)
    if not all(isinstance(label, str) for label in labels):
        msg = f"job {safe(name)} has a label that is not a string"
        raise CostError(msg)
    started, completed = _time(raw.get("started_at")), _time(raw.get("completed_at"))
    on_runner = bool(raw.get("runner_id")) and raw.get("conclusion") != "skipped"
    if not on_runner or started is None or completed is None:
        return Job(name, runner_kind(labels) if labels else "linux", 0)
    seconds = max(0.0, (completed - started).total_seconds())
    return Job(name, runner_kind(labels), math.ceil(seconds / 60))


def _pages(api: Api, path: str, key: str | None) -> list[Any]:
    """Every item of a paginated list; key names the list inside an object answer.

    An object answer with total_count must add up to it: a cut list (the API returns at
    most 1000 runs for a search) would lower the cost without a word (review r1, D3).
    """
    items: list[Any] = []
    separator = "&" if "?" in path else "?"
    for page in range(1, 1000):
        data = api(f"{path}{separator}per_page={PAGE}&page={page}")
        chunk = data.get(key) if key is not None and isinstance(data, dict) else data
        if not isinstance(chunk, list):
            msg = f"the answer for {safe(path)} has no list"
            raise CostError(msg)
        items += chunk
        if len(chunk) < PAGE:
            total = data.get("total_count") if isinstance(data, dict) else None
            if isinstance(total, int) and total != len(items):
                msg = f"{safe(path)} listed {len(items)} of {total} items"
                raise CostError(msg)
            return items
    msg = f"{safe(path)} has more than 1000 pages"
    raise CostError(msg)


def run_jobs(api: Api, repo: str, run_id: int) -> list[Job]:
    """Every job of every attempt of a run: a rerun is billed too."""
    raw = _pages(api, f"repos/{repo}/actions/runs/{run_id}/jobs?filter=all", "jobs")
    return [parse_job(job) for job in raw]


def parse_run(raw: object) -> Run:
    if not isinstance(raw, dict):
        msg = "a run is not a JSON object"
        raise CostError(msg)
    run_id = raw.get("id")
    fields = [raw.get(key) for key in ("path", "event", "head_sha", "head_branch")]
    texts = [field for field in fields if isinstance(field, str)]
    if not isinstance(run_id, int) or len(texts) != len(fields):
        msg = "a run has no id, path, event, head_sha or head_branch"
        raise CostError(msg)
    pulls = raw.get("pull_requests") or []
    numbers = [p.get("number") if isinstance(p, dict) else None for p in pulls]
    valid = tuple(number for number in numbers if isinstance(number, int))
    if len(valid) != len(numbers):
        msg = f"run {run_id} has a pull request without a number"
        raise CostError(msg)
    path, event, sha, branch = texts
    return Run(run_id, path.split("@")[0], event, sha, branch, valid)


def runs_since(api: Api, repo: str, since: str) -> list[Run]:
    raw = _pages(api, f"repos/{repo}/actions/runs?created=%3E%3D{since}", "workflow_runs")
    return sorted((parse_run(run) for run in raw), key=lambda run: run.run_id)


def _by_branch(pulls: object) -> dict[str, list[int]]:
    """Pull request numbers by head branch, from a list of pull requests."""
    if not isinstance(pulls, list):
        msg = "a list of pull requests is not a list"
        raise CostError(msg)
    found: dict[str, list[int]] = {}
    for pull in pulls:
        head = pull.get("head") if isinstance(pull, dict) else None
        ref = head.get("ref") if isinstance(head, dict) else None
        number = pull.get("number") if isinstance(pull, dict) else None
        if isinstance(ref, str) and isinstance(number, int):
            found.setdefault(ref, []).append(number)
    return found


def pulls_by_branch(api: Api, repo: str) -> dict[str, list[int]]:
    """Every pull request of the repository, open or closed, by head branch."""
    return _by_branch(_pages(api, f"repos/{repo}/pulls?state=all", None))


def pull_number(
    api: Api, repo: str, run: Run, branches: dict[str, list[int]] | None = None
) -> int | None:
    """The pull request of a run, or None when it cannot be told.

    GitHub empties pull_requests once a pull request is closed, and a commit of a pull
    request closed without a merge may lose its link too; then the head branch decides,
    but only when exactly one pull request came from it.
    """
    if run.pulls:
        return run.pulls[0]
    numbers = _by_branch(api(f"repos/{repo}/commits/{run.head_sha}/pulls")).get(run.head_branch, [])
    if not numbers and branches is not None:
        numbers = branches.get(run.head_branch, [])
    return numbers[0] if len(numbers) == 1 else None


def pull_files(api: Api, repo: str, number: int) -> list[str]:
    raw = _pages(api, f"repos/{repo}/pulls/{number}/files", None)
    names = [entry.get("filename") for entry in raw if isinstance(entry, dict)]
    if len(names) != len(raw) or not all(isinstance(name, str) for name in names):
        msg = f"pull request {number} has a file without a name"
        raise CostError(msg)
    return [str(name) for name in names]


def load_changes() -> ModuleType:
    """changes.py next to this script: the same classify as the changes job, no copy."""
    path = Path(__file__).resolve().with_name("changes.py")
    spec = importlib.util.spec_from_file_location("changes", path)
    if spec is None or spec.loader is None:
        msg = f"cannot load {path}"
        raise CostError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def platform_of(classify: Callable[[list[str]], tuple[bool, bool]], files: list[str]) -> bool:
    """platform of changes.classify; a pull request without files counts as true."""
    return classify(files)[1] if files else True


def kept_after(run: Run, job: str, platform: bool | None) -> bool:
    """Whether the rules of plan Z1.1.15 still run this job of this run."""
    if run.workflow != CI:
        return True
    if run.event == "push":  # P2
        return False
    if job in WEEKLY_ONLY:  # P3
        return False
    # P1: an unknown platform (None) keeps macOS, as an unclear changes output does.
    return not (run.event == "pull_request" and platform is False and job in MACOS_JOBS)


def usd(jobs: Iterable[Job]) -> float:
    return sum(job.usd for job in jobs)


def minutes_by_kind(jobs: Iterable[Job]) -> dict[str, int]:
    totals = dict.fromkeys(sorted(PRICES), 0)
    for job in jobs:
        totals[job.kind] += job.minutes
    return totals


def _kinds_line(jobs: Sequence[Job]) -> str:
    totals = minutes_by_kind(jobs)
    parts = [f"{kind} {totals[kind]} min" for kind in sorted(totals)]
    return ", ".join(parts) + f"; {usd(jobs):.2f} USD"


def report_month(runs: dict[str, list[tuple[Run, list[Job]]]]) -> list[str]:
    """month: totals by runner kind, job, and workflow with event."""
    every = [(repo, run, jobs) for repo, items in sorted(runs.items()) for run, jobs in items]
    all_jobs = [job for _repo, _run, jobs in every for job in jobs]
    lines = [f"runs: {len(every)}, billed jobs: {sum(1 for j in all_jobs if j.minutes)}"]
    lines.append(f"by runner: {_kinds_line(all_jobs)}")
    lines.append("by workflow and event:")
    groups: dict[tuple[str, str, str], list[Job]] = {}
    counts: dict[tuple[str, str, str], int] = {}
    for repo, run, jobs in every:
        key = (repo, Path(run.workflow).name, run.event)
        groups.setdefault(key, []).extend(jobs)
        counts[key] = counts.get(key, 0) + 1
    for key in sorted(groups):
        repo, workflow, event = (safe(part) for part in key)
        lines.append(f"  {repo} {workflow} {event}: {counts[key]} runs, {usd(groups[key]):.2f} USD")
    lines.append("by job:")
    by_job: dict[str, list[Job]] = {}
    for job in all_jobs:
        by_job.setdefault(job.name, []).append(job)
    for name in sorted(by_job, key=lambda n: (-usd(by_job[n]), n)):
        jobs = by_job[name]
        minutes = sum(job.minutes for job in jobs)
        lines.append(f"  {safe(name)}: {minutes} min, {usd(jobs):.2f} USD")
    lines.append(f"total: {usd(all_jobs):.2f} USD of {INCLUDED_USD:.2f} USD included per month")
    return lines


def report_run(jobs: Sequence[Job], skip: Sequence[str]) -> list[str]:
    kept = [job for job in jobs if job.name not in skip]
    lines = [f"  {safe(j.name)}: {j.kind} {j.minutes} min, {j.usd:.3f} USD" for j in kept]
    unknown = sorted(set(skip) - {job.name for job in jobs})
    if unknown:
        msg = f"no job named {', '.join(safe(name) for name in unknown)} in the run"
        raise CostError(msg)
    return [*lines, f"total: {_kinds_line(kept)}"]


@dataclass(frozen=True)
class After:
    before: float
    after: float
    lines: list[str]


def estimate_after(
    runs: Sequence[tuple[Run, list[Job]]],
    platforms: dict[int, bool | None],
    reference: Sequence[Job],
) -> After:
    """The runs priced under the old and the new rules, with the new weekly jobs."""
    before = usd(job for _run, jobs in runs for job in jobs)
    kept = [
        job
        for run, jobs in runs
        for job in jobs
        if kept_after(run, job.name, platforms.get(run.run_id))
    ]
    weekly_runs = [jobs for run, jobs in runs if run.workflow == WEEKLY]
    new_jobs = [job for job in reference if job.name in NEW_WEEKLY_JOBS]
    missing = sorted(set(NEW_WEEKLY_JOBS) - {job.name for job in new_jobs})
    if missing:
        msg = f"the reference run has no {', '.join(missing)}"
        raise CostError(msg)
    added = usd(new_jobs) * len(weekly_runs)
    after = usd(kept) + added
    pr_runs = [run for run, _jobs in runs if run.workflow == CI and run.event == "pull_request"]
    split = {
        label: sum(1 for run in pr_runs if platforms.get(run.run_id) is value)
        for label, value in (("true", True), ("false", False), ("unknown", None))
    }
    with_macos = usd(j for j in reference if kept_after(_PR, j.name, True))
    without = usd(j for j in reference if kept_after(_PR, j.name, False))
    old_weekly = (
        usd(j for jobs in weekly_runs for j in jobs) / len(weekly_runs) if weekly_runs else 0
    )
    weekly_month = (old_weekly + usd(new_jobs)) * WEEKS_PER_MONTH
    left = INCLUDED_USD - weekly_month
    lines = [
        f"runs: {len(runs)}; pull request runs of ci.yml by platform: "
        f"true {split['true']}, false {split['false']}, unknown {split['unknown']} "
        "(unknown counts as true; the files are the pull request's last state)",
        f"before: {before:.2f} USD",
        f"after: {after:.2f} USD, of which {added:.2f} USD for the new weekly jobs in "
        f"{len(weekly_runs)} weekly runs ({usd(new_jobs):.3f} USD each)",
        f"one pull request run (reference): {with_macos:.3f} USD with macOS, "
        f"{without:.3f} USD without",
        f"weekly per month: {weekly_month:.2f} USD ({WEEKS_PER_MONTH:.2f} runs of "
        f"{old_weekly + usd(new_jobs):.3f} USD)",
        f"pull request runs per month in {INCLUDED_USD:.2f} USD: "
        f"{_fit(left, with_macos)} with macOS, {_fit(left, without)} without",
    ]
    return After(before, after, lines)


_PR = Run(0, CI, "pull_request", "", "", ())


def _fit(budget: float, price: float) -> int:
    return max(0, math.floor(budget / price)) if price > 0 else 0


def gh_api(path: str) -> Any:
    """``gh api PATH`` with the caller's login; GET only, no shell, bounded in time.

    A failed call is tried once more: a month takes hundreds of calls, and one transient
    error should not void them (review r1, D2).
    """
    argv = ["gh", "api", "--method", "GET", path]
    for _attempt in range(2):
        try:
            result = subprocess.run(argv, capture_output=True, timeout=TIMEOUT, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            msg = f"gh could not run: {type(exc).__name__}"
            raise CostError(msg) from None
        if result.returncode == 0:
            break
    if result.returncode != 0:
        msg = f"gh api {safe(path)} failed with exit code {result.returncode}"
        raise CostError(msg)
    try:
        return json.loads(result.stdout)
    except ValueError:
        msg = f"gh api {safe(path)} did not print JSON"
        raise CostError(msg) from None


def _repo(value: str) -> str:
    if not _REPO.fullmatch(value):
        msg = f"--repo must be OWNER/NAME, not {value!r}"
        raise argparse.ArgumentTypeError(msg)
    return value


def _date(value: str) -> str:
    if not _DATE.fullmatch(value):
        msg = f"the date must be YYYY-MM-DD, not {value!r}"
        raise argparse.ArgumentTypeError(msg)
    datetime.date.fromisoformat(value)
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    sub = parser.add_subparsers(dest="command", required=True)
    month = sub.add_parser("month", help="the cost of every run since a date")
    month.add_argument("--since", type=_date, required=True)
    month.add_argument("--repo", type=_repo, action="append")
    run = sub.add_parser("run", help="the cost of one run")
    run.add_argument("run_id", type=int)
    run.add_argument("--skip", action="append", default=[])
    run.add_argument("--repo", type=_repo, action="append")
    after = sub.add_parser("after", help="the runs since a date under the Z1.1.15 rules")
    after.add_argument("--since", type=_date, required=True)
    after.add_argument("--reference", type=int, default=REFERENCE_RUN)
    after.add_argument("--repo", type=_repo, action="append")
    return parser


def _one_repo(repos: list[str] | None, command: str) -> str:
    if repos and len(repos) > 1:
        msg = f"{command} takes one --repo"
        raise CostError(msg)
    return repos[0] if repos else "{owner}/{repo}"


def main(argv: Sequence[str] | None = None, api: Api = gh_api) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "month":
            repos = args.repo or ["{owner}/{repo}"]
            runs = {
                repo: [
                    (run, run_jobs(api, repo, run.run_id))
                    for run in runs_since(api, repo, args.since)
                ]
                for repo in repos
            }
            lines = report_month(runs)
        elif args.command == "run":
            repo = _one_repo(args.repo, "run")
            lines = report_run(run_jobs(api, repo, args.run_id), args.skip)
        else:
            repo = _one_repo(args.repo, "after")
            classify = load_changes().classify
            items = [
                (run, run_jobs(api, repo, run.run_id)) for run in runs_since(api, repo, args.since)
            ]
            platforms: dict[int, bool | None] = {}
            files: dict[int, bool] = {}
            branches = pulls_by_branch(api, repo)
            for run, _jobs in items:
                if run.workflow != CI or run.event != "pull_request":
                    continue
                number = pull_number(api, repo, run, branches)
                if number is None:
                    platforms[run.run_id] = None
                    continue
                if number not in files:
                    files[number] = platform_of(classify, pull_files(api, repo, number))
                platforms[run.run_id] = files[number]
            reference = run_jobs(api, repo, args.reference)
            lines = estimate_after(items, platforms, reference).lines
    except CostError as exc:
        print(f"FAIL actions_cost: {exc}")
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
