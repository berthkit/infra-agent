"""``run_init`` with a test double of ``RepoFiles`` (plan Z1.2.2, D3, D7, D8, N1-N3)."""

from dataclasses import dataclass, field
from pathlib import PurePosixPath

import pytest

from infra.app.init import run_init
from infra.domain.client_repo import (
    FILES,
    GITATTRIBUTES,
    GITIGNORE,
    GITIGNORE_TEXT,
    MAX_NEGATION_FINDINGS,
    README,
    IgnoreScan,
    NestedIgnore,
)
from infra.domain.results import Blocked, Failed, Finding

COMPLETE = GITIGNORE_TEXT


@dataclass
class FakeFiles:
    """In-memory repository; records writes and removals."""

    files: dict[PurePosixPath, str] = field(default_factory=dict)
    nested: tuple[NestedIgnore, ...] = ()
    complete: bool = True
    client: bool = True
    parent_level: int | None = None
    reads: list[PurePosixPath] = field(default_factory=list)
    stale: list[PurePosixPath] = field(default_factory=list)
    race: set[PurePosixPath] = field(default_factory=set)
    writes: list[PurePosixPath] = field(default_factory=list)
    cleaned: bool = False

    def read_existing(self, rel: PurePosixPath) -> str | None:
        self.reads.append(rel)
        return self.files.get(rel)

    def exists(self, rel: PurePosixPath) -> bool:
        return rel in self.files

    def create_new(self, rel: PurePosixPath, data: bytes) -> bool:
        if rel in self.files or rel in self.race:
            return False
        self.files[rel] = data.decode("utf-8")
        self.writes.append(rel)
        return True

    def scan_nested_gitignores(self) -> IgnoreScan:
        return IgnoreScan(files=self.nested, complete=self.complete)

    def has_client_file(self) -> bool:
        return self.client

    def parent_client_level(self) -> int | None:
        return self.parent_level

    def remove_stale_temp_files(self) -> list[PurePosixPath]:
        self.cleaned = True
        return list(self.stale)


def _codes(findings: list[Finding] | tuple[Finding, ...]) -> list[str]:
    return [f.code for f in findings]


def test_an_empty_directory_gets_three_files() -> None:
    files = FakeFiles(client=False)
    result = run_init(files)
    assert result.created == [GITIGNORE, GITATTRIBUTES, README]
    assert files.files == {rel: text for rel, text in FILES}
    assert _codes(result.findings) == ["INIT-CLIENT-001"]
    assert result.data() == {
        "created": [".gitattributes", ".gitignore", "README.md"],
        "skipped": [],
        "removed": [],
    }


def test_a_second_run_changes_nothing() -> None:
    files = FakeFiles()
    run_init(files)
    files.writes.clear()
    result = run_init(files)
    assert files.writes == []
    assert result.created == []
    assert result.skipped == [GITIGNORE, GITATTRIBUTES, README]
    assert _codes(result.findings) == ["INIT-EXISTS-001"] * 3


def test_a_gitignore_without_state_patterns_blocks_and_writes_nothing() -> None:
    files = FakeFiles(files={GITIGNORE: "node_modules/\n*.tfstate\n"}, stale=[PurePosixPath("x")])
    with pytest.raises(Blocked) as caught:
        run_init(files)
    block = caught.value.findings[0]
    assert block.code == "INIT-GITIGNORE-001"
    assert block.severity == "blocked"
    assert "*.tfstate*" in block.message
    assert ".terraform/" in block.message
    assert files.writes == []
    assert files.cleaned is False  # N3: no removal before the checks pass


def test_warnings_travel_with_the_block() -> None:
    files = FakeFiles(files={GITIGNORE: "!keep\n", GITATTRIBUTES: "* text\n"})
    with pytest.raises(Blocked) as caught:
        run_init(files)
    assert _codes(caught.value.findings) == [
        "INIT-GITIGNORE-001",
        "INIT-GITIGNORE-002",
        "INIT-GITATTRIBUTES-001",
    ]


def test_a_negation_warns_with_the_line_and_without_the_content() -> None:
    files = FakeFiles(files={GITIGNORE: COMPLETE + "!\x1b[31mred‮\n"})
    result = run_init(files)
    (warning,) = [f for f in result.findings if f.severity == "warning"]
    assert warning.code == "INIT-GITIGNORE-002"
    assert warning.location is not None
    assert (warning.location.path, warning.location.line) == (".gitignore", 10)
    assert "red" not in warning.message


def test_nested_files() -> None:
    nested = (
        NestedIgnore(PurePosixPath("projects/a/bootstrap/.gitignore"), "x\n!*.tfstate*\n"),
        NestedIgnore(PurePosixPath("projects/b/.gitignore"), "*.log\n"),
        NestedIgnore(PurePosixPath("projects/c/.gitignore"), None),
        NestedIgnore(None, "!x\n"),
        NestedIgnore(None, "*.log\n"),
        NestedIgnore(None, None),
    )
    result = run_init(FakeFiles(nested=nested))
    warnings = [f for f in result.findings if f.severity == "warning"]
    assert [(w.location.path, w.location.line) if w.location else None for w in warnings] == [
        ("projects/a/bootstrap/.gitignore", 2),
        ("projects/c/.gitignore", None),
        None,
    ]
    assert warnings[-1].message.startswith("2 .gitignore file(s)")


def test_negation_findings_are_capped() -> None:
    text = COMPLETE + "!a\n" * (MAX_NEGATION_FINDINGS + 5)
    result = run_init(FakeFiles(files={GITIGNORE: text}))
    warnings = [f for f in result.findings if f.code == "INIT-GITIGNORE-002"]
    assert len(warnings) == MAX_NEGATION_FINDINGS + 1
    assert warnings[-1].location is None
    assert warnings[-1].message.startswith("And 5 more")


def test_an_incomplete_scan_warns() -> None:
    result = run_init(FakeFiles(complete=False))
    assert "INIT-GITIGNORE-003" in _codes(result.findings)


def test_gitattributes_without_lf_warns() -> None:
    result = run_init(FakeFiles(files={GITATTRIBUTES: "*.png binary\n"}))
    assert "INIT-GITATTRIBUTES-001" in _codes(result.findings)
    assert result.created == [GITIGNORE, README]


def test_a_parent_client_repository_fails_before_anything() -> None:
    files = FakeFiles(parent_level=2)
    with pytest.raises(Failed) as caught:
        run_init(files)
    assert _codes(caught.value.findings) == ["INIT-NESTED-001"]
    assert "2 level(s) above PATH" in caught.value.findings[0].message  # review D4
    assert files.writes == []
    assert files.cleaned is False


def test_cleanup_is_reported() -> None:
    stale = PurePosixPath("..gitignore.infra-tmp-0123456789abcdef")
    result = run_init(FakeFiles(stale=[stale]))
    assert result.removed == [stale]
    assert result.data()["removed"] == [stale.as_posix()]
    cleanup = [f for f in result.findings if f.code == "INIT-CLEANUP-001"]
    assert len(cleanup) == 1
    assert "removed" in result.text()


def test_a_file_created_meanwhile_is_skipped() -> None:
    files = FakeFiles(race={README})
    result = run_init(files)
    assert result.skipped == [README]
    assert README not in files.files
    assert "INIT-EXISTS-001" in _codes(result.findings)


def test_readme_is_only_checked_for_existence() -> None:
    # Implementation review W1: README.md is never read, so its encoding cannot fail init.
    files = FakeFiles(files={README: "not UTF-8 on disk"})
    result = run_init(files)
    assert README not in files.reads
    assert result.skipped == [README]
    assert "INIT-EXISTS-001" in _codes(result.findings)


def test_a_write_error_reports_what_was_done_before_it() -> None:
    # Implementation review r2, P1.
    stale = PurePosixPath("..gitignore.infra-tmp-0123456789abcdef")

    class Failing(FakeFiles):
        def create_new(self, rel: PurePosixPath, data: bytes) -> bool:
            if rel == README:
                raise Failed(
                    Finding(source="init", severity="error", code="INIT-WRITE-001", message="x")
                )
            return super().create_new(rel, data)

    with pytest.raises(Failed) as caught:
        run_init(Failing(stale=[stale]))
    found = [(f.code, f.location.path if f.location else None) for f in caught.value.findings]
    assert ("INIT-WRITE-001", None) in found
    assert ("INIT-CLEANUP-001", stale.as_posix()) in found
    assert ("INIT-PARTIAL-001", ".gitignore") in found
    assert ("INIT-PARTIAL-001", ".gitattributes") in found
