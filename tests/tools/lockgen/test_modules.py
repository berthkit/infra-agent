"""The generator of the lock of modules (plan Z1.5.1a, T4, T5; Architect 1, 2, 9; Security
W1, W3, W4, W6, W8, W9).

No test reaches the network: ``ModuleSources`` is replaced in the tests of the generator, and
``verify.run`` (the runner of gh) and ``Online.manifest`` in the tests of the real sources.
The recorded answers of the GitHub API are trimmed to the fields the code reads."""

import hashlib
import json
import re
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from infra.adapters import modules_lock
from infra.adapters.modules_lock import parse_modules_lock
from infra.adapters.tools._lockgen import modules, net, verify
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.modules import (
    OnlineModules,
    main,
    modules_lock_bytes,
    oci_tag,
)
from infra.adapters.tools._lockgen.net import Manifest
from infra.adapters.tools._lockgen.verify import Tools
from infra.adapters.tools.runner import ToolRun
from infra.domain.render import ModulePackage
from infra.domain.render.stack import MODULE_TAG

TAG = "aws/s3-bucket/v0.1.0"
COMMIT = "875304b166e8e44c74d2e0f42b3e803a362c7dbe"
DIGEST = "sha256:" + "ab" * 32
PACKAGE = ModulePackage(modules.REPOSITORY, DIGEST, TAG, COMMIT)
VERIFIED = "aws/s3-bucket aws/s3-bucket/v0.1.0 verified: commit, digest, attestation, ancestor"
BROKEN_LOCK = "the lock of modules of infra does not match its format"


# --- the generator, with sources of the tests -------------------------------------------------


class Sources:
    """A registry and a repository of the tests: every tag of ``commits`` is published."""

    def __init__(self) -> None:
        self.commits = {TAG: COMMIT, "aws/s3-bucket/v0.2.0": "2e" * 20, "aws/vpc/v1.0.0": "3d" * 20}
        self.digests = {TAG: DIGEST, "aws/s3-bucket/v0.2.0": "sha256:" + "cd" * 32}
        self.digests["aws/vpc/v1.0.0"] = "sha256:" + "ef" * 32
        self.attested = {(self.digests[t], c, t) for t, c in self.commits.items()}
        self.main = set(self.commits.values())
        self.calls: list[str] = []
        self.down = False

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if self.down:
            raise LockgenError("cannot read https://ghcr.io/v2/...: no network")

    def tag_commit(self, tag: str) -> str:
        self._call("tag_commit")
        return self.commits[tag]

    def manifest_digest(self, tag: str) -> str:
        self._call("manifest_digest")
        return self.digests[tag]

    def attestation(self, digest: str, *, commit: str, tag: str) -> None:
        self._call("attestation")
        if (digest, commit, tag) not in self.attested:
            raise VerificationError(f"SLSA attestation {digest}: rejected (exit 1): no match")

    def ancestor(self, commit: str) -> None:
        self._call("ancestor")
        if commit not in self.main:
            raise VerificationError(f"{commit}: not an ancestor of refs/heads/main")


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A root of infra-agent with the lock of one entry, ``PACKAGE``."""
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "berthkit"\n', encoding="utf-8")
    (tmp_path / modules.LOCK).parent.mkdir(parents=True)
    (tmp_path / modules.LOCK).write_bytes(modules_lock_bytes({"aws/s3-bucket": PACKAGE}))
    monkeypatch.chdir(tmp_path)
    return tmp_path / modules.LOCK


def generate(argv: Sequence[str], sources: Sources | None = None) -> int:
    used = sources or Sources()
    return main(list(argv), setup=lambda _work: used)


def no_setup(_work: Path) -> Any:
    raise AssertionError("the generator must not prepare gh or the network")


def test_check_of_the_shipped_lock_needs_no_network(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The shipped lock is the generator's own bytes; while it is empty, nothing is queried.
    # Read from the installed package: the image's test stage has no src/.
    shipped = resources.files("infra").joinpath(modules_lock.LOCK_FILE).read_bytes()
    repo.write_bytes(shipped)
    if parse_modules_lock(shipped):
        pytest.skip("the lock has entries: lockgen checks them in CI")
    assert main(["--check"], setup=no_setup) == 0
    assert capsys.readouterr().out == "identical\n"


def test_check_verifies_every_entry_again(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sources = Sources()
    assert generate(["--check"], sources) == 0
    assert sources.calls == ["tag_commit", "manifest_digest", "attestation", "ancestor"]
    assert capsys.readouterr().out == f"{VERIFIED}\nidentical\n"


def test_write_set_adds_a_verified_entry(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert generate(["--write", "--set", "aws/vpc/v1.0.0"]) == 0
    vpc = ModulePackage(modules.REPOSITORY, "sha256:" + "ef" * 32, "aws/vpc/v1.0.0", "3d" * 20)
    assert parse_modules_lock(repo.read_bytes()) == {"aws/s3-bucket": PACKAGE, "aws/vpc": vpc}
    assert capsys.readouterr().out.splitlines()[-1] == "written"


def test_write_set_of_the_same_release_changes_nothing(repo: Path) -> None:
    before = repo.read_bytes()
    assert generate(["--write", "--set", TAG]) == 0
    assert repo.read_bytes() == before


def test_a_difference_of_bytes_fails_the_check(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.write_bytes(repo.read_bytes().replace(b"modules:\n", b"modules:  \n"))
    assert generate(["--check"]) == 2
    captured = capsys.readouterr()
    assert captured.out.splitlines()[-1] == "differs"
    assert "differs at line" in captured.err


def test_write_alone_verifies_and_writes_the_canonical_bytes(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Deviation 4 (DevOps 1): --write without --set verifies every entry, adds nothing.
    canonical = repo.read_bytes()
    repo.write_bytes(canonical.replace(b"\n", b"\r\n"))
    sources = Sources()
    assert generate(["--write"], sources) == 0
    assert repo.read_bytes() == canonical
    assert sources.calls == ["tag_commit", "manifest_digest", "attestation", "ancestor"]
    assert capsys.readouterr().out == f"{VERIFIED}\nwritten\n"


# Architect 2, Security W9: every fault, in --check on the unchanged file and in --write.
def _moved(s: Sources) -> None:
    s.commits[TAG] = "4c" * 20
    s.main.add("4c" * 20)
    s.attested.add((DIGEST, "4c" * 20, TAG))


def _republished(s: Sources) -> None:
    s.digests[TAG] = "sha256:" + "99" * 32
    s.attested.add(("sha256:" + "99" * 32, COMMIT, TAG))


FAULTS = {
    "tag-moved": (_moved, 2, "now names commit"),
    "digest-changed": (_republished, 2, "now names commit"),
    "attestation": (lambda s: s.attested.clear(), 2, "SLSA attestation"),
    "not-on-main": (lambda s: s.main.clear(), 2, "not an ancestor"),
    "network": (lambda s: setattr(s, "down", True), 1, "no network"),
}


# --set of the module's own tag: the same tag with another commit or digest (Architect 2);
# --set of another module: a moved tag of this one still stops it (Security W8).
@pytest.mark.parametrize(
    "argv",
    [["--check"], ["--write"], ["--write", "--set", "aws/vpc/v1.0.0"], ["--write", "--set", TAG]],
)
@pytest.mark.parametrize(("fault", "code", "message"), FAULTS.values(), ids=FAULTS.keys())
def test_every_fault_stops_the_generator(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    fault: Any,
    code: int,
    message: str,
) -> None:
    before = repo.read_bytes()
    sources = Sources()
    fault(sources)
    assert generate(argv, sources) == code
    assert repo.read_bytes() == before
    err = capsys.readouterr().err
    assert err.startswith("rejected: " if code == 2 else "error: ")
    assert message in err


def test_write_set_changes_the_version_of_a_module(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # One entry for a module; both ways, by numbers: v0.10.0 is newer than v0.2.0.
    sources, before = Sources(), repo.read_bytes()
    newest = "aws/s3-bucket/v0.10.0"
    sources.commits[newest], sources.digests[newest] = "5a" * 20, "sha256:" + "5a" * 32
    sources.attested.add((sources.digests[newest], "5a" * 20, newest))
    sources.main.add("5a" * 20)
    old = TAG
    for tag, lower in (("aws/s3-bucket/v0.2.0", ""), (newest, ""), (TAG, " (downgrade)")):
        assert generate(["--write", "--set", tag], sources) == 0
        assert {m: p.tag for m, p in parse_modules_lock(repo.read_bytes()).items()} == {
            "aws/s3-bucket": tag
        }
        lines = capsys.readouterr().out.splitlines()
        assert lines[1:] == [f"aws/s3-bucket: {old} -> {tag}{lower}", "written"]
        old = tag
    assert repo.read_bytes() == before


@pytest.mark.parametrize("fault", ["attestation", "not-on-main"])
def test_another_version_that_does_not_verify_is_refused(repo: Path, fault: str) -> None:
    before, sources = repo.read_bytes(), Sources()
    FAULTS[fault][0](sources)
    assert generate(["--write", "--set", "aws/s3-bucket/v0.2.0"], sources) == 2
    assert repo.read_bytes() == before


def test_a_lock_of_another_repository_is_refused(repo: Path) -> None:
    # Security W1: the repository is a constant of the generator, never a value of the file.
    repo.write_bytes(repo.read_bytes().replace(b"ghcr.io/berthkit/", b"ghcr.io/someone/"))
    assert generate(["--check"]) == 2
    assert generate(["--write", "--set", TAG]) == 2


HEAD = f'apiVersion: "infra/v0"\nkind: "ModulesLock"\nrepository: "{modules.REPOSITORY}"\n'


@pytest.mark.parametrize(
    "text",
    [
        'modules: !!bool "planted-text"\n',
        'modules: !!int "planted-text"\n',
        "modules: 2001-13-45\n",
        "modules: " + "[" * 4000 + "]" * 4000 + "\n",
    ],
    ids=["bool-tag", "int-tag", "date-out-of-range", "deep"],
)
@pytest.mark.parametrize("argv", [["--check"], ["--write"], ["--write", "--set", TAG]])
def test_a_hostile_lock_is_a_rejection_without_its_text(
    repo: Path, capsys: pytest.CaptureFixture[str], text: str, argv: list[str]
) -> None:
    # Security S1, W5: every error of the parser ends with code 2 and a message of its own.
    repo.write_text(HEAD + text, encoding="utf-8", newline="\n")
    before = repo.read_bytes()
    assert main(argv, setup=no_setup) == 2
    assert repo.read_bytes() == before
    captured = capsys.readouterr()
    assert captured.err == f"rejected: {modules.LOCK.as_posix()}: {BROKEN_LOCK}\n"
    assert captured.out == ""


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--set", TAG], "needs --write"),
        (["--write", "--set", TAG + "\n"], "expected the tag of a release"),
        (["--write", "--set", "aws/s3-bucket"], "expected the tag of a release"),
        (["--write", "--set", "../aws/s3-bucket/v0.1.0"], "expected the tag of a release"),
    ],
)
def test_wrong_arguments_are_an_error(
    repo: Path, capsys: pytest.CaptureFixture[str], argv: list[str], message: str
) -> None:
    assert main(argv, setup=no_setup) == 1
    assert message in capsys.readouterr().err


def test_the_generator_runs_only_at_the_root(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A directory with the lock, but without the pyproject.toml of infra-agent (DevOps 2).
    (repo.parents[2] / "pyproject.toml").unlink()
    assert main(["--check"], setup=no_setup) == 1
    assert capsys.readouterr().err == (
        "error: run the generator from the root of the infra-agent repository\n"
    )


def test_an_unexpected_error_is_an_error_without_its_text(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Security S5: a bug of the generator fails closed, with the type alone.
    def broken(_work: Path) -> Any:
        raise RuntimeError("planted-text")

    before = repo.read_bytes()
    assert main(["--check"], setup=broken) == 1
    assert repo.read_bytes() == before
    assert capsys.readouterr().err == "error: unexpected RuntimeError\n"


def test_an_interruption_passes_the_generator(repo: Path) -> None:
    # Security S7: Ctrl+C is no error of the generator, and the lock stays as it was.
    class Interrupted(Sources):
        def ancestor(self, commit: str) -> None:
            raise KeyboardInterrupt

    before = repo.read_bytes()
    for argv in (["--check"], ["--write"], ["--write", "--set", "aws/vpc/v1.0.0"]):
        with pytest.raises(KeyboardInterrupt):
            generate(argv, Interrupted())
        assert repo.read_bytes() == before


def test_gh_must_be_new_enough_before_any_check(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Security W6, Architect 9: the real setup needs gh only, at GH_MINIMUM or newer.
    asked: list[str] = []

    def require(name: str) -> Path:
        asked.append(name)
        return Path("gh")

    calls = Recorder({("--version",): (0, b"gh version 2.101.9 (2026-11-01)\n", b"")})
    monkeypatch.setattr(modules, "require", require)
    monkeypatch.setattr(verify, "run", calls)
    before = repo.read_bytes()
    for argv in (["--check"], ["--write", "--set", "aws/vpc/v1.0.0"]):
        assert main(argv) == 1
    assert repo.read_bytes() == before
    assert asked == ["gh", "gh"]
    assert [call[0] for call in calls.calls] == [["--version"], ["--version"]]
    assert "too old" in capsys.readouterr().err


# --- the bytes of the lock ---------------------------------------------------------------------


def test_the_bytes_of_the_lock_read_back_to_the_same_bytes() -> None:
    other = ModulePackage(modules.REPOSITORY, "sha256:" + "cd" * 32, "aws/a-vpc/v1.0.0", "2e" * 20)
    data = modules_lock_bytes({"aws/s3-bucket": PACKAGE, "aws/a-vpc": other})
    assert data == modules_lock_bytes({"aws/a-vpc": other, "aws/s3-bucket": PACKAGE})
    assert modules_lock_bytes(parse_modules_lock(data)) == data
    assert b"\r" not in data and data.endswith(b"\n")
    assert data.index(b'"aws/a-vpc":') < data.index(b'"aws/s3-bucket":')


def test_the_bytes_hold_only_packages_of_infra_modules() -> None:
    package = ModulePackage("ghcr.io/someone/infra-modules", DIGEST, TAG, COMMIT)
    with pytest.raises(ValueError, match="infra-modules"):
        modules_lock_bytes({"aws/s3-bucket": package})
    with pytest.raises(ValueError, match="its module"):
        modules_lock_bytes({"aws/vpc": PACKAGE})


def test_the_anchors_of_the_generator_are_those_of_infra() -> None:
    # Architect 1, 5: loosening MODULE_TAG or the reader alone fails here.
    assert modules.TAG == MODULE_TAG
    assert modules.REPOSITORY == modules_lock.REPOSITORY == "ghcr.io/berthkit/infra-modules"
    assert Path("src", "infra", modules_lock.LOCK_FILE) == modules.LOCK
    assert modules.SIGNER_WORKFLOW == "berthkit/infra-modules/.github/workflows/release.yml"
    assert oci_tag(TAG) == "aws_s3-bucket_v0.1.0"
    assert "--lock" not in modules._parser().format_help()  # Security W11


# --- the real sources, on recorded answers -----------------------------------------------------


class Recorder:
    """The runner of gh: the answer by its arguments, every call recorded."""

    def __init__(self, answers: dict[tuple[str, ...], tuple[int, bytes, bytes]]) -> None:
        self.answers = answers
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, executable: Path, args: Sequence[str | Path], **kwargs: Any) -> ToolRun:
        found = [str(a) for a in args]
        self.calls.append((found, kwargs))
        code, out, err = self.answers.get(tuple(found), (0, b"", b""))
        return ToolRun(executable, tuple(found), code, out, err, False, None)


API = "repos/berthkit/infra-modules"
REF = f"{API}/git/ref/tags/{TAG}"
OBJECT = "8f9577e18afcbe35a67a479be4904833090831a8"
COMPARE = f"{API}/compare/{COMMIT}...refs/heads/main"
# Recorded 2026-12-22 from api.github.com, opentofu/opentofu: git/ref/tags/v1.13.8, the
# annotated tag behind it and compare/<commit>...refs/heads/main for two commits; trimmed to
# the fields read, with the names of the tag and the commits of this test.
ANNOTATED = {"ref": f"refs/tags/{TAG}", "object": {"sha": OBJECT, "type": "tag"}}
TAG_OBJECT = {"tag": TAG, "object": {"sha": COMMIT, "type": "commit"}}
LIGHT = {"ref": f"refs/tags/{TAG}", "object": {"sha": COMMIT, "type": "commit"}}
AHEAD = {"status": "ahead", "merge_base_commit": {"sha": COMMIT}}
DIVERGED = {
    "status": "diverged",
    "merge_base_commit": {"sha": "866e139d015ec2ea029ce357a1899814a850c9bf"},
}
NOT_FOUND = (1, b'{"message":"Not Found","status":"404"}', b"gh: Not Found (HTTP 404)\n")


def _json(body: object) -> tuple[int, bytes, bytes]:
    return 0, json.dumps(body).encode(), b""


def _online(
    monkeypatch: pytest.MonkeyPatch, answers: dict[str, tuple[int, bytes, bytes]]
) -> tuple[OnlineModules, Recorder]:
    recorder = Recorder({("api", path): answer for path, answer in answers.items()})
    monkeypatch.setattr(verify, "run", recorder)
    return OnlineModules(Tools(gh=Path("gh"), work=Path()), None), recorder  # type: ignore[arg-type]


def test_an_annotated_tag_is_followed_to_its_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    sources, recorder = _online(
        monkeypatch, {REF: _json(ANNOTATED), f"{API}/git/tags/{OBJECT}": _json(TAG_OBJECT)}
    )
    assert sources.tag_commit(TAG) == COMMIT
    assert [args for args, _ in recorder.calls] == [
        ["api", REF],
        ["api", f"{API}/git/tags/{OBJECT}"],
    ]
    assert recorder.calls[0][1]["inherit"] == ("GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR")


def test_a_lightweight_tag_names_its_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    sources, recorder = _online(monkeypatch, {REF: _json(LIGHT)})
    assert sources.tag_commit(TAG) == COMMIT
    assert len(recorder.calls) == 1


REFS = {
    "nested-tag": (ANNOTATED, {"tag": TAG, "object": {"sha": COMMIT, "type": "tag"}}, 2),
    "tree": ({"ref": f"refs/tags/{TAG}", "object": {"sha": COMMIT, "type": "tree"}}, None, 2),
    "another-ref": ({**LIGHT, "ref": "refs/tags/aws/s3-bucket/v0.1.1"}, None, 2),
    "another-tag-object": (ANNOTATED, {**TAG_OBJECT, "tag": "aws/s3-bucket/v9.0.0"}, 2),
    "short-sha": (
        {"ref": f"refs/tags/{TAG}", "object": {"sha": COMMIT[:7], "type": "commit"}},
        None,
        2,
    ),
    "sha-number": ({"ref": f"refs/tags/{TAG}", "object": {"sha": 7, "type": "commit"}}, None, 2),
    "no-object": ({"ref": f"refs/tags/{TAG}"}, None, 2),
    "list": ([LIGHT], None, 2),
}


@pytest.mark.parametrize(("ref", "tag_object", "code"), REFS.values(), ids=REFS.keys())
def test_a_ref_that_names_no_commit_of_the_tag_is_refused(
    monkeypatch: pytest.MonkeyPatch, ref: object, tag_object: object, code: int
) -> None:
    answers = {REF: _json(ref)}
    if tag_object is not None:
        answers[f"{API}/git/tags/{OBJECT}"] = _json(tag_object)
    sources, _ = _online(monkeypatch, answers)
    with pytest.raises(VerificationError):
        sources.tag_commit(TAG)


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (NOT_FOUND, VerificationError),
        ((0, b"<html>", b""), VerificationError),
        ((1, b"", b"error connecting to api.github.com\n"), LockgenError),
        # The message of the server comes before the code: only the end is the code (DevOps 4).
        ((1, b"", b"gh: Down (HTTP 404) (HTTP 502)\n"), LockgenError),
    ],
    ids=["404", "not-json", "network", "404-in-the-message"],
)
def test_the_api_fails_closed(
    monkeypatch: pytest.MonkeyPatch, answer: tuple[int, bytes, bytes], error: type
) -> None:
    sources, _ = _online(monkeypatch, {REF: answer, COMPARE: answer})
    for call in (lambda: sources.tag_commit(TAG), lambda: sources.ancestor(COMMIT)):
        with pytest.raises(error) as raised:
            call()
        assert (type(raised.value) is VerificationError) == (error is VerificationError)


def test_a_response_over_the_limit_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # DevOps 3: the size is checked before the JSON is read.
    answer = _json(LIGHT)
    sources, _ = _online(monkeypatch, {REF: answer})
    monkeypatch.setattr(modules, "_JSON_LIMIT", len(answer[1]))
    assert sources.tag_commit(TAG) == COMMIT
    monkeypatch.setattr(modules, "_JSON_LIMIT", len(answer[1]) - 1)
    with pytest.raises(LockgenError, match="response too large"):
        sources.tag_commit(TAG)


@pytest.mark.parametrize(
    "path",
    [
        f"{API}/git/ref/tags/aws/s3-bucket",
        f"{API}/git/ref/heads/main",
        "repos/someone/infra-modules/git/ref/tags/" + TAG,
        f"{API}/compare/{COMMIT}...main",
        f"{API}/compare/{COMMIT}...refs/heads/main?x=1",
        f"{API}/git/tags/{COMMIT[:39]}",
        f"{API}/releases",
    ],
)
def test_only_three_paths_of_the_api_are_queried(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    # Security W4: the allow-list, and `gh api` with the path alone (no method or fields).
    sources, recorder = _online(monkeypatch, {})
    with pytest.raises(LockgenError, match="refusing to query"):
        sources._api(path)
    assert recorder.calls == []


@pytest.mark.parametrize(
    "body",
    [AHEAD, {**AHEAD, "status": "identical"}],
    ids=["ahead", "identical"],
)
def test_a_commit_of_main_is_an_ancestor(monkeypatch: pytest.MonkeyPatch, body: object) -> None:
    sources, recorder = _online(monkeypatch, {COMPARE: _json(body)})
    sources.ancestor(COMMIT)
    assert [args for args, _ in recorder.calls] == [["api", COMPARE]]


@pytest.mark.parametrize(
    "body",
    [
        DIVERGED,
        {**AHEAD, "status": "behind"},
        {**AHEAD, "status": "diverged"},
        {**AHEAD, "merge_base_commit": {"sha": "866e139d015ec2ea029ce357a1899814a850c9bf"}},
        {"merge_base_commit": {"sha": COMMIT}},
        {"status": "ahead"},
        {"status": "ahead", "merge_base_commit": None},
        {"status": "ahead", "merge_base_commit": {"sha": [COMMIT]}},
        {"status": ["ahead"], "merge_base_commit": {"sha": COMMIT}},
        [AHEAD],
    ],
    ids=[
        "diverged",
        "behind",
        "diverged-same-base",
        "other-base",
        "no-status",
        "no-base",
        "null-base",
        "sha-list",
        "status-list",
        "list",
    ],
)
def test_a_commit_outside_main_is_refused(monkeypatch: pytest.MonkeyPatch, body: object) -> None:
    # Security W3: even when its attestation passed (the order of the checks is in run).
    sources, _ = _online(monkeypatch, {COMPARE: _json(body)})
    with pytest.raises(VerificationError, match="not an ancestor"):
        sources.ancestor(COMMIT)


def test_the_attestation_is_checked_with_every_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    # Security W8: the real Tools.module_attestation, the whole argument list.
    sources, recorder = _online(monkeypatch, {})
    sources.attestation(DIGEST, commit=COMMIT, tag=TAG)
    assert [args for args, _ in recorder.calls] == [
        [
            "attestation",
            "verify",
            f"oci://ghcr.io/berthkit/infra-modules@{DIGEST}",
            "--repo",
            "berthkit/infra-modules",
            "--signer-workflow",
            "berthkit/infra-modules/.github/workflows/release.yml",
            "--source-digest",
            COMMIT,
            "--source-ref",
            f"refs/tags/{TAG}",
            "--predicate-type",
            "https://slsa.dev/provenance/v1",
            "--deny-self-hosted-runners",
        ]
    ]


def test_a_rejected_attestation_is_a_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    # gh prints to stdout too; only the exit code decides, and stdout is never read.
    out, err = b'[{"verificationResult": "accepted"}]', b"Error: expected SourceRepositoryDigest\n"
    monkeypatch.setattr(
        verify, "run", lambda *_, **__: ToolRun(Path("gh"), (), 1, out, err, False, None)
    )
    sources = OnlineModules(Tools(gh=Path("gh"), work=Path()), None)  # type: ignore[arg-type]
    with pytest.raises(VerificationError, match="expected SourceRepositoryDigest"):
        sources.attestation(DIGEST, commit=COMMIT, tag=TAG)


class Registry:
    def __init__(self, manifest: Manifest) -> None:
        self.manifest_of = manifest
        self.calls: list[tuple[Any, ...]] = []

    def manifest(self, registry: str, repository: str, reference: str, *, accept: str) -> Manifest:
        self.calls.append((registry, repository, reference, accept))
        return self.manifest_of


BODY = b'{"schemaVersion": 2, "artifactType": "application/vnd.opentofu.modulepkg"}'


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("header", [_sha(BODY), ""], ids=["header", "no-header"])
def test_the_digest_is_the_sha256_of_the_manifest(header: str) -> None:
    registry = Registry(Manifest(modules.OCI_MANIFEST, BODY, header))
    sources = OnlineModules(None, registry)  # type: ignore[arg-type]
    assert sources.manifest_digest(TAG) == f"sha256:{_sha(BODY)}"
    assert registry.calls == [
        ("ghcr.io", "berthkit/infra-modules", "aws_s3-bucket_v0.1.0", modules.OCI_MANIFEST)
    ]


@pytest.mark.parametrize(
    "manifest",
    [
        Manifest(modules.OCI_MANIFEST, BODY, "00" * 32),
        Manifest("application/vnd.oci.image.index.v1+json", BODY, _sha(BODY)),
    ],
    ids=["header-differs", "index"],
)
def test_a_manifest_that_is_not_the_package_is_refused(manifest: Manifest) -> None:
    sources = OnlineModules(None, Registry(manifest))  # type: ignore[arg-type]
    with pytest.raises(VerificationError):
        sources.manifest_digest(TAG)


def test_the_registry_is_asked_for_the_type_given(monkeypatch: pytest.MonkeyPatch) -> None:
    # Architect 9: the index types stay the default of Online.manifest.
    asked: list[str] = []

    def read(url: str, headers: dict[str, str]) -> tuple[bytes, dict[str, str]]:
        asked.append(headers.get("Accept", ""))
        return (b'{"token": "t"}', {}) if "token" in url else (BODY, {})

    monkeypatch.setattr(net, "_registry_read", read)
    online = net.Online(None, Path())  # type: ignore[arg-type]
    online.manifest("ghcr.io", "berthkit/infra-modules", "aws_s3-bucket_v0.1.0")
    online.manifest("ghcr.io", "berthkit/infra-modules", "x", accept=modules.OCI_MANIFEST)
    assert asked[1] == ", ".join(sorted(net.INDEX_TYPES))
    assert asked[3] == modules.OCI_MANIFEST
    assert re.fullmatch(net._REFERENCE, oci_tag(TAG))
