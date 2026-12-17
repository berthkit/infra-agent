"""Judge a Grype JSON report of the infra image against dated exceptions.

Plan Z1.1.14, P1-P3. ``check <report.json> [--ignores FILE]`` fails (exit 1) on:

- a finding of severity High or Critical whose fix state is ``fixed`` (what Grype's
  ``--only-fixed --fail-on high`` counts) and that no valid exception covers;
- an exception that has expired, lasts more than 30 days after its review, was reviewed
  in the future or is malformed; every such entry is listed, and the report is still
  judged and summarized (one that covers no counted finding only warns). An expired
  exception never covers a finding; the summary only shows its date (plan Z1.1.15, P5);
- a report that is missing, malformed, not of a Debian 13 image, has ignored matches
  (a Grype ignore rule from outside this gate) or a severity or fix state this script
  does not know.

An exception covers a finding when its id (the finding's id or one of its related ids),
package and path (one of the finding's locations) are all equal to the raw report values.
Every line on stdout starts with this script's own text, and report values pass a
character allow-list before they reach stdout or the job summary. Standard library only;
runs on the runner's system python3.
"""

import argparse
import datetime
import json
import os
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_IGNORES = Path(".github/grype-ignores.toml")
MAX_EXCEPTION_DAYS = 30
SEVERITIES = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
GATED = frozenset({"Critical", "High"})
# Grype reports an empty state for some NVD CPE matches and reads it as unknown: its own
# --only-fixed leaves them out (research Z1.1.14; tests/fixtures/grype).
FIX_STATES = frozenset({"fixed", "not-fixed", "wont-fix", "unknown", ""})
IMAGE_DISTRO = ("debian", "13")
_UNSAFE = re.compile(r"[^A-Za-z0-9._:/+~-]")
_IGNORE_KEYS = frozenset({"id", "package", "path", "reason", "reviewed", "expires"})
PREFIX = "grype-gate:"


class GateError(Exception):
    """The report or the exceptions cannot be judged; the job fails."""


@dataclass(frozen=True)
class Ignore:
    vuln_id: str
    package: str
    path: str
    reason: str
    reviewed: datetime.date
    expires: datetime.date


@dataclass(frozen=True)
class Match:
    package: str
    version: str
    kind: str
    vuln_id: str
    aliases: tuple[str, ...]
    severity: str
    fix_state: str
    fixed_in: tuple[str, ...]
    paths: tuple[str, ...]


def safe(text: object) -> str:
    """Report text for stdout and the summary: no Markdown, no workflow commands."""
    return _UNSAFE.sub("?", str(text)) or "-"


def safe_all(texts: Sequence[str]) -> str:
    """Several report values, each through the allow-list, joined by this script."""
    return ", ".join(safe(text) for text in texts) or "-"


def _entry_problem(entry: object, today: datetime.date) -> str | None:
    """Why an exception is not valid today, apart from its expiry, or None."""
    if not isinstance(entry, dict) or set(entry) != _IGNORE_KEYS:
        return f"needs exactly {', '.join(sorted(_IGNORE_KEYS))}"
    texts = (entry["id"], entry["package"], entry["path"], entry["reason"])
    if not all(isinstance(value, str) and value.strip() for value in texts):
        return "id, package, path and reason must be non-empty strings"
    reviewed, expires = entry["reviewed"], entry["expires"]
    if not all(type(value) is datetime.date for value in (reviewed, expires)):
        return "reviewed and expires must be dates (YYYY-MM-DD)"
    if reviewed > today:
        return f"reviewed {reviewed} is in the future"
    if (expires - reviewed).days > MAX_EXCEPTION_DAYS:
        return f"expires more than {MAX_EXCEPTION_DAYS} days after its review"
    return None


def _ignore(entry: dict[str, Any]) -> Ignore:
    keys = ("id", "package", "path", "reason", "reviewed", "expires")
    return Ignore(*(entry[key] for key in keys))


def load_ignores(path: Path, today: datetime.date) -> tuple[list[Ignore], list[Ignore], list[str]]:
    """(valid exceptions, expired ones, one problem per invalid or expired one).

    Every entry is judged, so a review sees all of them at once (review r1 of the code, W).
    An expired exception is otherwise valid; it goes to its own list, which only the
    summary reads, so it never covers a finding (plan Z1.1.15, P5; plan review r1, U4).
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        msg = f"cannot read {path}: {type(exc).__name__}"
        raise GateError(msg) from None
    entries = data.get("ignore", [])
    if set(data) - {"ignore"} or not isinstance(entries, list):
        msg = f"{path}: expected only [[ignore]] entries"
        raise GateError(msg)
    ignores: list[Ignore] = []
    expired: list[Ignore] = []
    problems: list[str] = []
    for number, entry in enumerate(entries, start=1):
        problem = _entry_problem(entry, today)
        if problem is None and entry["expires"] < today:
            problem = f"expired on {entry['expires']}; review it and set new dates"
            expired.append(_ignore(entry))
        elif problem is None:
            ignores.append(_ignore(entry))
        if problem is not None:
            name = entry.get("id") if isinstance(entry, dict) else None
            problems.append(f"{path}, exception {number} ({safe(name)}): {problem}")
    return ignores, expired, problems


def read_report(path: Path) -> dict[str, Any]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"cannot read the report {path}: {type(exc).__name__}"
        raise GateError(msg) from None
    if not isinstance(report, dict) or not isinstance(report.get("matches"), list):
        msg = f"{path}: not a Grype JSON report (no list of matches)"
        raise GateError(msg)
    return report


def _strings(values: object, field: str) -> tuple[str, ...]:
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        msg = f"a match has no list of strings in {field}"
        raise GateError(msg)
    return tuple(values)


def parse_matches(report: dict[str, Any]) -> list[Match]:
    matches = []
    for raw in report["matches"]:
        try:
            vuln, artifact = raw["vulnerability"], raw["artifact"]
            fields = (
                artifact["name"],
                artifact["version"],
                artifact["type"],
                vuln["id"],
                vuln["severity"],
                vuln["fix"]["state"],
            )
            related = raw.get("relatedVulnerabilities", [])
            aliases = tuple(item["id"] for item in related)
            paths = tuple(location["path"] for location in artifact["locations"])
            fixed_in = _strings(vuln["fix"]["versions"], "fix.versions")
        except (KeyError, TypeError):
            msg = "a match lacks a field the gate reads (Grype JSON format changed?)"
            raise GateError(msg) from None
        if not all(isinstance(value, str) for value in (*fields, *aliases, *paths)):
            msg = "a match has a non-string name, version, type, id, severity, state or path"
            raise GateError(msg)
        name, version, kind, vuln_id, severity, state = fields
        matches.append(
            Match(name, version, kind, vuln_id, aliases, severity, state, fixed_in, paths)
        )
    return matches


def scan_problems(report: dict[str, Any], matches: Sequence[Match]) -> list[str]:
    """What makes the report itself untrustworthy, before any finding counts."""
    problems = []
    source = report.get("source")
    source_type = source.get("type") if isinstance(source, dict) else None
    if source_type != "image":
        problems.append(f"the scan is of a {safe(source_type)}, not of an image")
    distro = report.get("distro")
    name = distro.get("name") if isinstance(distro, dict) else None
    version = distro.get("version") if isinstance(distro, dict) else None
    major = version.split(".")[0] if isinstance(version, str) else None
    if (name, major) != IMAGE_DISTRO:
        problems.append(f"the image is {safe(name)} {safe(version)}, not {' '.join(IMAGE_DISTRO)}")
    ignored = report.get("ignoredMatches", [])  # omitted when empty
    if not isinstance(ignored, list) or ignored:
        count = len(ignored) if isinstance(ignored, list) else "?"
        problems.append(
            f"Grype ignored {count} match(es) by a rule outside this gate "
            "(.grype.yaml or GRYPE_* settings?); remove the rule"
        )
    for match in matches:
        if match.severity not in SEVERITIES:
            problems.append(f"unknown severity {safe(match.severity)} for {safe(match.vuln_id)}")
        if match.fix_state not in FIX_STATES:
            problems.append(f"unknown fix state {safe(match.fix_state)} for {safe(match.vuln_id)}")
    return problems


def findings(matches: Sequence[Match]) -> list[Match]:
    """What Grype's --only-fixed --fail-on high would count."""
    return [m for m in matches if m.severity in GATED and m.fix_state == "fixed"]


def covers(ignore: Ignore, match: Match) -> bool:
    return (
        ignore.vuln_id in (match.vuln_id, *match.aliases)
        and ignore.package == match.package
        and ignore.path in match.paths
    )


class Own(str):
    """Text this script writes itself (not from the report): passes unchanged."""

    __slots__ = ()


def _cell(cell: object) -> str:
    if isinstance(cell, Own):
        return str(cell)
    return safe_all(cell) if isinstance(cell, tuple) else safe(cell)


def _row(cells: Sequence[object]) -> str:
    return "| " + " | ".join(_cell(cell) for cell in cells) + " |"


def _exception(match: Match, ignores: Sequence[Ignore], expired: Sequence[Ignore]) -> Own:
    """The exception column: a valid exception, else an expired one, else none."""
    for found, state in ((ignores, "until"), (expired, "expired")):
        dates = sorted(i.expires for i in found if covers(i, match))
        if dates:
            return Own(f"{state} {dates[-1]}")
    return Own("none")


def summary(
    report: dict[str, Any],
    matches: Sequence[Match],
    ignores: Sequence[Ignore],
    expired: Sequence[Ignore] = (),
) -> str:
    source = report.get("source")
    distro = report.get("distro")
    source_type = source.get("type") if isinstance(source, dict) else None
    name = distro.get("name") if isinstance(distro, dict) else None
    version = distro.get("version") if isinstance(distro, dict) else None
    lines = [
        "## grype gate: high and critical findings with a fix",
        "",
        f"Scan: {safe(source_type)}, {safe(name)} {safe(version)}.",
        "",
        "| path | package | version | id | severity | fixed in | exception |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for match in sorted(findings(matches), key=lambda m: (m.paths, m.package, m.vuln_id)):
        exception = _exception(match, ignores, expired)
        lines.append(
            _row(
                [
                    match.paths,
                    match.package,
                    match.version,
                    match.vuln_id,
                    match.severity,
                    match.fixed_in,
                    exception,
                ]
            )
        )
    lines += [
        "",
        "## grype: every match",
        "",
        "| path | package | version | type | id | severity | fix state | fixed in |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    order = {severity: n for n, severity in enumerate(SEVERITIES)}
    for match in sorted(
        matches, key=lambda m: (order.get(m.severity, len(order)), m.package, m.vuln_id)
    ):
        lines.append(
            _row(
                [
                    match.paths,
                    match.package,
                    match.version,
                    match.kind,
                    match.vuln_id,
                    match.severity,
                    match.fix_state or "unknown",
                    match.fixed_in,
                ]
            )
        )
    return "\n".join(lines) + "\n"


def check(report_path: Path, ignores_path: Path, today: datetime.date) -> tuple[int, list[str]]:
    """(exit code, stdout lines).

    Invalid or expired exceptions fail the run, but the report is still judged and the
    summary still written, so a review of expired exceptions sees the whole table.
    """
    expired: list[Ignore] = []
    try:
        ignores, expired, out = load_ignores(ignores_path, today)
    except GateError as exc:
        ignores, out = [], [str(exc)]
    out = [f"{PREFIX} error: {problem}" for problem in out]
    try:
        report = read_report(report_path)
        matches = parse_matches(report)
    except GateError as exc:
        return 1, [*out, f"{PREFIX} error: {exc}"]
    out += [f"{PREFIX} {problem}" for problem in scan_problems(report, matches)]
    failed = bool(out)
    for match in findings(matches):
        if not any(covers(ignore, match) for ignore in ignores):
            failed = True
            out.append(
                f"{PREFIX} {safe(match.severity)} {safe(match.vuln_id)} in {safe(match.package)} "
                f"{safe(match.version)} at {safe_all(match.paths)}: fixed in "
                f"{safe_all(match.fixed_in)}; bump the tool or the base image, or add "
                f"a reviewed exception to {ignores_path}"
            )
    counted = findings(matches)
    for ignore in ignores:
        # Compared with the findings the gate counts: an exception for a finding that fell
        # below High or lost its fix state is no longer needed (review r1 of the code).
        if not any(covers(ignore, match) for match in counted):
            out.append(
                f"{PREFIX} warning: the exception for {safe(ignore.vuln_id)} in "
                f"{safe(ignore.package)} at {safe(ignore.path)} matches nothing; remove it"
            )
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with Path(summary_file).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(summary(report, matches, ignores, expired))
    gated = len(findings(matches))
    out.append(
        f"{PREFIX} {gated} high or critical finding(s) with a fix, {len(ignores)} exception(s)"
    )
    return (1 if failed else 0), out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("check", help="judge a Grype JSON report")
    run.add_argument("report", type=Path)
    run.add_argument("--ignores", type=Path, default=DEFAULT_IGNORES)
    args = parser.parse_args(argv)
    code, lines = check(args.report, args.ignores, datetime.datetime.now(datetime.UTC).date())
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main())
