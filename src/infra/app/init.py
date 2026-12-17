"""``infra init``: lay out a client repository (plan Z1.2.2).

All reads and checks first, then the writes (D7): a block or an error leaves the
directory as it was. Existing files are never changed; an existing ``.gitignore``
without the state and plan patterns blocks (D3, exit code 2), because a file such as
``terraform.tfstate.backup`` holds the full state (ADR-006).
"""

from dataclasses import dataclass, field
from pathlib import PurePosixPath

from pydantic import JsonValue

from infra.domain.client_repo import (
    FILES,
    GITATTRIBUTES,
    GITIGNORE,
    LF_ATTRIBUTES,
    MAX_NEGATION_FINDINGS,
    IgnoreScan,
    has_lf_attributes,
    missing_ignore_patterns,
    negation_lines,
)
from infra.domain.results import Blocked, Failed, Finding, Location, Severity
from infra.ports.repo_files import RepoFiles

SOURCE = "init"
GITIGNORE_MISSING = "INIT-GITIGNORE-001"
GITIGNORE_NEGATION = "INIT-GITIGNORE-002"
GITIGNORE_INCOMPLETE = "INIT-GITIGNORE-003"
GITATTRIBUTES_LF = "INIT-GITATTRIBUTES-001"
EXISTS = "INIT-EXISTS-001"
NO_CLIENT = "INIT-CLIENT-001"
NESTED = "INIT-NESTED-001"
CLEANUP = "INIT-CLEANUP-001"
PARTIAL = "INIT-PARTIAL-001"

CHECKED = (GITIGNORE, GITATTRIBUTES)
_CHECK_IGNORED = (
    "check with 'git check-ignore -v terraform.tfstate.backup' in the stage directories"
)


def _finding(
    severity: Severity,
    code: str,
    message: str,
    path: PurePosixPath | None = None,
    line: int | None = None,
) -> Finding:
    location = None if path is None else Location(path=path.as_posix(), line=line)
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


@dataclass
class InitResult:
    """What ``init`` did: files created, kept and removed, and the findings."""

    created: list[PurePosixPath] = field(default_factory=list)
    skipped: list[PurePosixPath] = field(default_factory=list)
    removed: list[PurePosixPath] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def data(self) -> dict[str, JsonValue]:
        return {
            "created": [rel.as_posix() for rel in sorted(self.created)],
            "skipped": [rel.as_posix() for rel in sorted(self.skipped)],
            "removed": [rel.as_posix() for rel in sorted(self.removed)],
        }

    def text(self) -> str:
        lines = [f"created {rel.as_posix()}" for rel in self.created]
        lines += [f"kept {rel.as_posix()} (exists)" for rel in self.skipped]
        lines += [f"removed {rel.as_posix()} (left by an interrupted run)" for rel in self.removed]
        return "".join(line + "\n" for line in lines)


def _negation_findings(root_ignore: str | None, scan: IgnoreScan) -> list[Finding]:
    """Warnings for lines that can re-include state files; never quotes the files (N1)."""
    found: list[Finding] = []
    hidden = 0
    if root_ignore is not None:
        found += [
            _finding(
                "warning",
                GITIGNORE_NEGATION,
                f"A '!' line can re-include state or plan files; {_CHECK_IGNORED}.",
                GITIGNORE,
                line,
            )
            for line in negation_lines(root_ignore)
        ]
    for nested in scan.files:
        if nested.text is None:
            if nested.path is None:
                hidden += 1
            else:
                found.append(
                    _finding(
                        "warning",
                        GITIGNORE_NEGATION,
                        f"A .gitignore below the root cannot be read; {_CHECK_IGNORED}.",
                        nested.path,
                    )
                )
            continue
        lines = negation_lines(nested.text)
        if not lines:
            continue
        if nested.path is None:
            hidden += 1
            continue
        found += [
            _finding(
                "warning",
                GITIGNORE_NEGATION,
                f"A '!' line in a .gitignore below the root can re-include state or plan"
                f" files; {_CHECK_IGNORED}.",
                nested.path,
                line,
            )
            for line in lines
        ]
    if hidden:
        found.append(
            _finding(
                "warning",
                GITIGNORE_NEGATION,
                f"{hidden} .gitignore file(s) with a name that cannot be shown have '!' lines"
                f" or cannot be read; {_CHECK_IGNORED}.",
            )
        )
    if len(found) > MAX_NEGATION_FINDINGS:
        more = len(found) - MAX_NEGATION_FINDINGS
        found = [
            *found[:MAX_NEGATION_FINDINGS],
            _finding(
                "warning",
                GITIGNORE_NEGATION,
                f"And {more} more finding(s) about '!' lines; {_CHECK_IGNORED}.",
            ),
        ]
    return found


def _partial(result: InitResult) -> list[Finding]:
    """After a write error: what was already created (review r2, P1); removals are in the
    findings gathered before the writes."""
    return [
        _finding(
            "info",
            PARTIAL,
            "Created before the error; a new run of infra init keeps it.",
            rel,
        )
        for rel in result.created
    ]


def run_init(files: RepoFiles) -> InitResult:
    """Check, then write; raises ``Failed`` (exit code 1) or ``Blocked`` (exit code 2)."""
    level = files.parent_client_level()
    if level is not None:
        raise Failed(
            _finding(
                "error",
                NESTED,
                f"The directory {level} level(s) above PATH has client.yaml: a client"
                " repository cannot contain another one. Run infra init in the root of the"
                " client repository, or remove the stray client.yaml.",
            )
        )
    result = InitResult()
    # Only .gitignore and .gitattributes are checked; README.md just has to exist, so an
    # unreadable one cannot fail the command (implementation review Z1.2.2, W1).
    existing: dict[PurePosixPath, str | None] = {rel: files.read_existing(rel) for rel in CHECKED}
    present = {rel: existing.get(rel) is not None or files.exists(rel) for rel, _ in FILES}
    root_ignore = existing[GITIGNORE]
    scan = files.scan_nested_gitignores()
    warnings = _negation_findings(root_ignore, scan)
    if not scan.complete:
        warnings.append(
            _finding(
                "warning",
                GITIGNORE_INCOMPLETE,
                f"The search for .gitignore files below the root stopped at its limit;"
                f" {_CHECK_IGNORED}.",
            )
        )
    attributes = existing[GITATTRIBUTES]
    if attributes is not None and not has_lf_attributes(attributes):
        warnings.append(
            _finding(
                "warning",
                GITATTRIBUTES_LF,
                f"The existing .gitattributes has no line '{LF_ATTRIBUTES}' (ADR-020). Add it"
                " and run 'git add --renormalize .', then commit.",
                GITATTRIBUTES,
            )
        )
    missing = [] if root_ignore is None else missing_ignore_patterns(root_ignore)
    if missing:
        block = _finding(
            "blocked",
            GITIGNORE_MISSING,
            "The existing .gitignore lacks lines that keep state and plans out of git: "
            + ", ".join(missing)
            + ". Add each of them on a line of its own and run infra init again;"
            " nothing was written.",
            GITIGNORE,
        )
        raise Blocked(block, *warnings, data=result.data())
    result.findings += warnings
    if not files.has_client_file():
        result.findings.append(
            _finding(
                "info",
                NO_CLIENT,
                "There is no client.yaml yet. Write it as described in docs/formats/client.md"
                " of the infra documentation.",
            )
        )
    result.removed = files.remove_stale_temp_files()
    result.findings += [
        _finding(
            "info", CLEANUP, "Removed a temporary file left by an interrupted infra init.", rel
        )
        for rel in result.removed
    ]
    for rel, content in FILES:
        try:
            created = not present[rel] and files.create_new(rel, content.encode("utf-8"))
        except Failed as exc:
            raise Failed(*exc.findings, *result.findings, *_partial(result)) from None
        if created:
            result.created.append(rel)
        else:
            result.skipped.append(rel)
            result.findings.append(
                _finding("info", EXISTS, "The file exists; infra init left it unchanged.", rel)
            )
    return result
