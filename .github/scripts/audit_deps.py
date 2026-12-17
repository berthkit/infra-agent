"""Run pip-audit on a hash-pinned requirements file and judge its JSON report.

Plan Z1.1.9, P7, P7a, P8. Two commands:

- ``check <requirements> [--ignores FILE]``: fails on every vulnerability that no valid
  exception covers, on a dependency pip-audit skipped and on a missing or unreadable
  report. An exception needs a reason and expires at most 180 days after its review;
  one that matches nothing only warns.
- ``expect-vulnerable <requirements> --package NAME --id ID``: passes only when the
  report lists that vulnerability (by id or alias) for that package. The lint job uses
  it to prove that a known vulnerability is caught.

Environment markers are removed first, because pip-audit skips a requirement whose
marker does not match the running system, and a name pinned at two versions (e.g. per
Python version) is audited in a file of its own. The report must then name exactly the
pins of its file: pip-audit drops some requirements without a skipped entry, so a
missing name fails instead of passing as "0 reported" (plan Z1.1.11, P8). Pins must be
in canonical form (PEP 503 names, str(Version)), as uv and the Checkov generator write
them. A vulnerability reported twice is counted once, with the aliases of both.
Untrusted report text is printed only through a character allow-list. Standard library
only.
"""

import argparse
import datetime
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_IGNORES = Path(".github/pip-audit-ignores.toml")
MAX_EXCEPTION_DAYS = 180
TIMEOUT = 900.0
_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)(?: ; .+?)? \\")
_HASH = re.compile(r" {4}--hash=sha256:[0-9a-f]{64}(?: \\)?")
_UNSAFE = re.compile(r"[^A-Za-z0-9._:-]")
_IGNORE_KEYS = frozenset({"id", "package", "reason", "reviewed", "expires"})

Run = Callable[..., "subprocess.CompletedProcess[str]"]


class AuditError(Exception):
    """The audit cannot give a result; the job fails."""


@dataclass(frozen=True)
class Ignore:
    vuln_id: str
    package: str
    reason: str
    reviewed: datetime.date
    expires: datetime.date


@dataclass(frozen=True)
class Finding:
    package: str
    version: str
    vuln_id: str
    aliases: tuple[str, ...]


def normalize(name: str) -> str:
    """The PEP 503 form of a project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _safe(text: object) -> str:
    return _UNSAFE.sub("?", str(text))


def load_ignores(path: Path, today: datetime.date) -> list[Ignore]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        msg = f"cannot read {path}: {type(exc).__name__}"
        raise AuditError(msg) from None
    entries = data.get("ignore", [])
    if set(data) - {"ignore"} or not isinstance(entries, list):
        msg = f"{path}: expected only [[ignore]] entries"
        raise AuditError(msg)
    ignores = []
    for number, entry in enumerate(entries, start=1):
        where = f"{path}, exception {number}"
        if not isinstance(entry, dict) or set(entry) != _IGNORE_KEYS:
            msg = f"{where}: needs exactly {', '.join(sorted(_IGNORE_KEYS))}"
            raise AuditError(msg)
        vuln_id, package, reason = entry["id"], entry["package"], entry["reason"]
        reviewed, expires = entry["reviewed"], entry["expires"]
        if not all(
            isinstance(value, str) and value.strip() for value in (vuln_id, package, reason)
        ):
            msg = f"{where}: id, package and reason must be non-empty strings"
            raise AuditError(msg)
        dates = (reviewed, expires)
        if not all(type(value) is datetime.date for value in dates):
            msg = f"{where}: reviewed and expires must be dates (YYYY-MM-DD)"
            raise AuditError(msg)
        if reviewed > today:
            msg = f"{where}: reviewed {reviewed} is in the future"
            raise AuditError(msg)
        if (expires - reviewed).days > MAX_EXCEPTION_DAYS:
            msg = f"{where}: expires more than {MAX_EXCEPTION_DAYS} days after its review"
            raise AuditError(msg)
        if expires < today:
            msg = f"{where}: expired on {expires}; review it and set new dates"
            raise AuditError(msg)
        ignores.append(Ignore(vuln_id, normalize(package), reason, reviewed, expires))
    return ignores


def read_pins(text: str) -> dict[str, dict[str, list[str]]]:
    """normalized name -> version -> the hash lines, from a hash-pinned requirements file."""
    pins: dict[str, dict[str, list[str]]] = {}
    hashes: list[str] | None = None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#") or line.strip().startswith("#"):
            continue
        if match := _PIN.fullmatch(line):
            versions = pins.setdefault(normalize(match[1]), {})
            hashes = versions.setdefault(match[2], [])
        elif hashes is not None and _HASH.fullmatch(line):
            hashes.append(line.strip().removesuffix(" \\"))
        else:
            msg = f"not a hash-pinned requirement: {_safe(line[:80])}"
            raise AuditError(msg)
    for name, versions in pins.items():
        for version, lines in versions.items():
            if not lines:
                msg = f"{_safe(name)}=={_safe(version)} has no --hash"
                raise AuditError(msg)
    if not pins:
        msg = "no pinned requirements"
        raise AuditError(msg)
    return pins


def split_files(pins: dict[str, dict[str, list[str]]]) -> list[str]:
    """Requirement files without markers, each with one version per name (P7a)."""
    rounds = max(len(versions) for versions in pins.values())
    files = []
    for index in range(rounds):
        lines = []
        for name in sorted(pins):
            versions = list(pins[name].items())
            if index < len(versions):
                version, hashes = versions[index]
                lines.append(f"{name}=={version} \\")
                lines += [f"    {line} \\" for line in hashes[:-1]]
                lines.append(f"    {hashes[-1]}")
        files.append("\n".join(lines) + "\n")
    return files


def _report(path: Path, run: Run) -> list[dict[str, Any]]:
    argv = [sys.executable, "-m", "pip_audit", "-r", str(path), "--require-hashes"]
    argv += ["--disable-pip", "-f", "json", "--progress-spinner", "off"]
    try:
        result = run(argv, capture_output=True, text=True, timeout=TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"pip-audit did not finish: {type(exc).__name__}"
        raise AuditError(msg) from None
    if result.returncode not in {0, 1}:
        msg = f"pip-audit exited with {result.returncode}"
        raise AuditError(msg)
    try:
        report = json.loads(result.stdout)
    except ValueError:
        report = None
    if not isinstance(report, dict) or not isinstance(report.get("dependencies"), list):
        stderr = (result.stderr or "").strip().splitlines()
        msg = f"pip-audit gave no report: {_safe(stderr[-1][:120]) if stderr else 'no output'}"
        raise AuditError(msg)
    dependencies: list[dict[str, Any]] = report["dependencies"]
    return dependencies


def _coverage(expected: set[tuple[str, str]], reported: set[tuple[str, str]]) -> None:
    """AuditError unless the report names exactly the pins of its file (P8)."""
    problems = []
    for name, version in sorted(expected - reported):
        got = ", ".join(_safe(v) for v in sorted(v for n, v in reported if n == name)) or "none"
        problems.append(
            f"pip-audit did not report {_safe(name)} (pinned {_safe(version)}, reported {got})"
        )
    for name, version in sorted(reported - expected):
        # Also another version of a pinned name next to the pinned one (review r1, D2).
        pinned = ", ".join(_safe(v) for v in sorted(v for n, v in expected if n == name))
        text = f"{_safe(name)} {_safe(version)}"
        if pinned:
            problems.append(f"pip-audit reported {text}, but the file pins {pinned}")
        else:
            problems.append(f"pip-audit reported {text}, which is not pinned")
    if problems:
        raise AuditError("; ".join(problems))


def _deduplicated(findings: list[Finding]) -> list[Finding]:
    """One finding per (package, version, id), with the aliases of every copy (P8)."""
    merged: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.package, finding.version, finding.vuln_id)
        if key in merged:
            aliases = tuple(sorted({*merged[key].aliases, *finding.aliases}))
            merged[key] = Finding(*key, aliases)
        else:
            merged[key] = finding
    return list(merged.values())


def audit(requirements: Path, run: Run) -> tuple[set[str], list[Finding]]:
    """The normalized names pinned in the file, and what pip-audit reports for them."""
    try:
        pins = read_pins(requirements.read_text(encoding="utf-8"))
    except OSError as exc:
        msg = f"cannot read {requirements}: {type(exc).__name__}"
        raise AuditError(msg) from None
    findings = []
    with tempfile.TemporaryDirectory(prefix="audit-deps-") as tmp:
        for number, text in enumerate(split_files(pins)):
            path = Path(tmp) / f"pins-{number}.txt"
            path.write_text(text, encoding="utf-8", newline="\n")
            expected = {(n, v) for n, versions in read_pins(text).items() for v in versions}
            reported: set[tuple[str, str]] = set()
            for dependency in _report(path, run):
                if not isinstance(dependency, dict) or "skip_reason" in dependency:
                    name = dependency.get("name") if isinstance(dependency, dict) else "?"
                    msg = f"pip-audit skipped {_safe(name)}: it was not audited"
                    raise AuditError(msg)
                name, version = dependency.get("name"), dependency.get("version")
                if not isinstance(name, str) or not isinstance(version, str):
                    msg = "pip-audit reported a dependency without a name or version"
                    raise AuditError(msg)
                reported.add((normalize(name), version))
                for vuln in dependency.get("vulns", []):
                    aliases = tuple(str(alias) for alias in vuln.get("aliases", []))
                    findings.append(Finding(normalize(name), version, str(vuln["id"]), aliases))
            _coverage(expected, reported)
    return set(pins), _deduplicated(findings)


def _covers(ignore: Ignore, finding: Finding) -> bool:
    ids = {finding.vuln_id, *finding.aliases}
    return ignore.package == finding.package and ignore.vuln_id in ids


def check(requirements: Path, ignores_path: Path, today: datetime.date, run: Run) -> int:
    ignores = load_ignores(ignores_path, today)
    pinned, findings = audit(requirements, run)
    failed = 0
    for finding in findings:
        covering = [ignore for ignore in ignores if _covers(ignore, finding)]
        label = f"{_safe(finding.package)} {_safe(finding.version)} {_safe(finding.vuln_id)}"
        if covering:
            print(f"ignored {label} (exception until {covering[0].expires})")
        else:
            failed += 1
            print(f"FAIL {label}")
            print(f"::error title=pip-audit::{label}")
    # An exception for a package this file pins that matched nothing is no longer needed;
    # one for a package pinned only in another file is not this file's business.
    for ignore in ignores:
        if ignore.package in pinned and not any(_covers(ignore, f) for f in findings):
            text = f"exception {_safe(ignore.vuln_id)} ({_safe(ignore.package)}) matched nothing"
            print(f"::warning title=pip-audit::{text}")
    print(f"{requirements}: {len(findings)} reported, {failed} not covered by an exception")
    return 1 if failed else 0


def expect_vulnerable(requirements: Path, package: str, vuln_id: str, run: Run) -> int:
    for finding in audit(requirements, run)[1]:
        if finding.package == normalize(package) and vuln_id in {finding.vuln_id, *finding.aliases}:
            print(f"ok   pip-audit reports {_safe(vuln_id)} for {_safe(package)}")
            return 0
    message = f"pip-audit did not report {_safe(vuln_id)} for {_safe(package)}"
    print(f"FAIL {message}")
    print(f"::error title=pip-audit::{message}")
    return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="audit_deps.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check_command = commands.add_parser("check")
    check_command.add_argument("requirements", type=Path)
    check_command.add_argument("--ignores", type=Path, default=DEFAULT_IGNORES)
    expect = commands.add_parser("expect-vulnerable")
    expect.add_argument("requirements", type=Path)
    expect.add_argument("--package", required=True)
    expect.add_argument("--id", required=True, dest="vuln_id")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    today: datetime.date | None = None,
    run: Run = subprocess.run,
) -> int:
    args = _parser().parse_args(argv)
    day = today or datetime.datetime.now(datetime.UTC).date()
    try:
        if args.command == "check":
            return check(args.requirements, args.ignores, day, run)
        return expect_vulnerable(args.requirements, args.package, args.vuln_id, run)
    except AuditError as exc:
        print(f"FAIL {exc}")
        print(f"::error title=pip-audit::{exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
