"""ci-ok: the one required check for the ci workflow (plan Z1.1.8; plan Z1.1.15, P1, P2).

Reads the result of every job ci-ok needs and fails unless each one succeeded or a
listed exception applies:

- changes must also report its outputs lock and platform as true or false, and both as
  true outside pull requests: an unclear value would let lockgen or macOS skip their
  work (plan Z1.1.11, P4);
- test-macos (arm64) may be skipped only on a pull request that changes neither the
  tools nor their locks (changes reported lock=false); the weekly workflow runs it on
  main. A job that got no runner ends cancelled or abandoned, and that fails: run it
  again (no Intel job since 2026-12-16, most of the cost of a run).

Everything else, including an unknown job, result or input, fails. Standard library
only: it runs on the runner's system python3 (3.12).
"""

import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass

EXPECTED_JOBS = (
    "changes",
    "image",
    "lint",
    "lockgen",
    "test",
    "test-macos",
)
CHANGES = "changes"
_FLAGS = frozenset({"true", "false"})
EVENTS = frozenset({"pull_request", "workflow_dispatch"})  # the triggers of ci.yml (P2)
MACOS = "test-macos"
_RESULTS = frozenset({"success", "failure", "cancelled", "skipped", "abandoned"})
_UNSAFE = re.compile(r"[^a-z0-9_-]")


class CiOkError(Exception):
    """The gate cannot decide; ci-ok fails."""


@dataclass(frozen=True)
class Verdict:
    job: str
    result: str
    ok: bool
    reason: str


def _result(entry: object) -> str | None:
    if not isinstance(entry, Mapping):
        return None
    result = entry.get("result")
    return result if isinstance(result, str) and result in _RESULTS else None


def change_outputs(entry: object) -> dict[str, str] | None:
    """lock and platform of the changes job, each "true" or "false"; None for anything else."""
    outputs = entry.get("outputs") if isinstance(entry, Mapping) else None
    if not isinstance(outputs, Mapping):
        return None
    values = {key: outputs.get(key) for key in ("lock", "platform")}
    if not all(isinstance(value, str) and value in _FLAGS for value in values.values()):
        return None
    return {key: str(value) for key, value in values.items()}


def _changes(result: str, outputs: Mapping[str, str] | None, event_name: str) -> tuple[bool, str]:
    if result != "success":
        return False, "required"
    if outputs is None:
        return False, "its outputs lock and platform must each be true or false"
    if event_name != "pull_request" and set(outputs.values()) != {"true"}:
        return False, f"lock and platform must be true on {event_name}"
    return True, "passed"


def _macos(result: str, event_name: str, outputs: Mapping[str, str] | None) -> tuple[bool, str]:
    if result == "success":
        return True, "passed"
    if result != "skipped":
        return False, "failed, or got no runner: run it again"
    if event_name != "pull_request":
        return False, f"required on {event_name}"
    if outputs is None:
        return False, "skipped, and changes did not report lock"
    if outputs["lock"] != "false":
        return False, "skipped, although the pull request changes the tools or locks"
    if outputs["platform"] == "true":
        return True, "OS-dependent code changed; only the weekly run tests it on macOS"
    return True, "the pull request changes no OS-dependent code"


def decide(needs: Mapping[str, object], event_name: str) -> list[Verdict]:
    """One verdict per job in needs, plus one per expected job that is missing."""
    results = {job: _result(entry) for job, entry in needs.items()}
    outputs = change_outputs(needs.get(CHANGES))
    reported = outputs if outputs is not None and results.get(CHANGES) == "success" else None
    verdicts: list[Verdict] = []
    for job in sorted(results):
        result = results[job]
        if result is None:
            verdicts.append(Verdict(job, "unknown", False, "no known result"))
        elif job == CHANGES:
            ok, reason = _changes(result, outputs, event_name)
            verdicts.append(Verdict(job, result, ok, reason))
        elif job == MACOS:
            ok, reason = _macos(result, event_name, reported)
            verdicts.append(Verdict(job, result, ok, reason))
        else:
            ok = result == "success"
            verdicts.append(Verdict(job, result, ok, "passed" if ok else "required"))
    for job in EXPECTED_JOBS:
        if job not in results:
            verdicts.append(Verdict(job, "absent", False, "missing from needs"))
    return verdicts


def _safe(text: str) -> str:
    return _UNSAFE.sub("?", text)


def main(env: Mapping[str, str] = os.environ) -> int:
    try:
        needs = json.loads(env.get("NEEDS", ""))
        if not isinstance(needs, dict) or not needs:
            msg = "NEEDS is not a non-empty JSON object"
            raise CiOkError(msg)
        event_name = env.get("EVENT_NAME", "")
        if event_name not in EVENTS:  # it reaches ::error messages (plan Z1.1.11, P9)
            msg = f"EVENT_NAME must be one of {', '.join(sorted(EVENTS))}"
            raise CiOkError(msg)
        verdicts = decide(needs, event_name)
    except (CiOkError, ValueError) as exc:
        message = str(exc) if isinstance(exc, CiOkError) else "NEEDS is not JSON"
        print(f"FAIL ci-ok: {message}")
        print(f"::error title=ci-ok::{message}")
        return 1
    for verdict in verdicts:
        job, result = _safe(verdict.job), _safe(verdict.result)
        if verdict.ok:
            print(f"ok   {job} {result}" + (f": {verdict.reason}" if result == "skipped" else ""))
        else:
            print(f"FAIL {job} {result}: {verdict.reason}")
            print(f"::error title=ci-ok::{job} {result}: {verdict.reason}")
    return 0 if all(verdict.ok for verdict in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
