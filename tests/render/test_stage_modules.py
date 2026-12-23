"""``generated/modules.yaml``: its bytes, the reader of an earlier one and the comparison (plan
Z1.5.1b, T1-T3; Architect W2, W3, W6; Security W4-W6)."""

from pathlib import Path

import pytest

from infra.domain.render import ModulePackage
from infra.domain.render.modules import (
    StageModules,
    module_changes,
    module_findings,
    read_stage_modules,
    stage_modules,
    stage_modules_bytes,
)
from infra.domain.results import Finding
from render.stack_data import COMMIT, DIGEST, LOCK

GOLDEN = Path(__file__).parents[1] / "golden" / "render" / "stack" / "modules.yaml"
PATH = "projects/shop/envs/dev/stages/files/generated/modules.yaml"
BUCKET, EU = "aws/s3-bucket", "scaleway/bucket"
TWO = LOCK | {
    EU: ModulePackage("ghcr.io/x/y", "sha256:" + "cd" * 32, "scaleway/bucket/v2.0.1", "2e" * 20)
}
GOOD = stage_modules_bytes(stage_modules(TWO))


def manifest(**change: str) -> StageModules:
    """The manifest of ``LOCK`` with the bucket changed."""
    entry = {"tag": f"{BUCKET}/v0.1.0", "commit": COMMIT, "digest": DIGEST} | change
    return stage_modules({BUCKET: ModulePackage("ghcr.io/x/y", **entry)})


# --- T1: the bytes ---------------------------------------------------------------------------


def test_the_bytes_do_not_depend_on_the_order_of_the_modules() -> None:
    assert stage_modules_bytes(stage_modules(dict(reversed(TWO.items())))) == GOOD
    assert list(TWO) != list(reversed(TWO))
    assert b"\r" not in GOOD and not GOOD.startswith(b"\xef\xbb\xbf")
    assert GOOD.endswith(b'"\n') and GOOD.isascii()
    assert GOOD.index(b'"aws/s3-bucket":') < GOOD.index(b'"scaleway/bucket":')


def test_golden_and_back_to_the_same_bytes() -> None:
    assert stage_modules_bytes(stage_modules(LOCK)) == GOLDEN.read_bytes()
    for data in (GOOD, GOLDEN.read_bytes()):
        read = read_stage_modules(data, PATH)
        assert isinstance(read, StageModules) and stage_modules_bytes(read) == data


# --- T2: the reader --------------------------------------------------------------------------

HEAD = b'apiVersion: "infra/v0"\nkind: "StageModules"\n'
COMMENTS = GOOD[: GOOD.index(b"apiVersion")]
ENTRY = GOOD[GOOD.index(b'  "scaleway/bucket"') :]
BAD = {
    "empty": b"",
    "blank": b" \n\n",
    "header-only": COMMENTS,
    "null": COMMENTS + HEAD + b"modules: null\n",
    "no-modules": COMMENTS + HEAD + b"modules: {}\n",
    "second-document": GOOD + b"---\n" + GOOD,
    "crlf": GOOD.replace(b"\n", b"\r\n"),
    "bom": b"\xef\xbb\xbf" + GOOD,
    "comment": GOOD + b"# zz-planted\n",
    "no-header": GOOD[len(COMMENTS) :],
    "order": GOOD.replace(ENTRY, b"").replace(b"modules:\n", b"modules:\n" + ENTRY),
    "quotes": GOOD.replace(b'kind: "StageModules"', b"kind: StageModules"),
    "no-yaml": b"modules: [zz-planted\n",
    "not-utf-8": GOOD + b"# \xff\n",
    "duplicate": GOOD + ENTRY,
    "unknown-field": GOOD + b'zz-planted: "1"\n',
    "unknown-in-entry": GOOD + b'    zz-planted: "1"\n',
    "alias": GOOD.replace(b'"infra/v0"', b"&zz-planted infra/v0"),
    "deep": HEAD + b"modules: " + b"[" * 4000 + b"]" * 4000 + b"\n",
    "date": HEAD + b"modules: 2001-13-45\n",
    "kind": GOOD.replace(b"StageModules", b"ModulesLock"),
    "tag": GOOD.replace(b"/v2.0.1", b"/v2.0.1-zz-planted"),
    "tag-line-feed": GOOD.replace(b"/v2.0.1", b"/v2.0.1\\n"),
    "tag-of-another-module": GOOD.replace(b'"scaleway/bucket/v', b'"scaleway/zz-planted/v'),
    "tag-too-long": GOOD.replace(b"/v2.0.1", b"/v2.0." + b"1" * 100_000),
    "tag-over-the-limit": GOOD.replace(b"/v2.0.1", b"/v2.0." + b"1" * 108),
    "commit": GOOD.replace(b"2e2e", b"2E2E", 1),
    "digest": GOOD.replace(b"sha256:cd", b"sha512:cd"),
    "not-text": GOOD.replace(b'"' + b"2e" * 20 + b'"', b"7"),
}


@pytest.mark.parametrize("data", BAD.values(), ids=BAD.keys())
def test_a_file_that_infra_does_not_write_is_a_block_without_its_values(data: bytes) -> None:
    assert data != GOOD
    found = read_stage_modules(data, PATH)
    assert isinstance(found, Finding)
    assert (found.source, found.severity, found.code) == ("render", "blocked", "RENDER-MODULES-002")
    assert found == read_stage_modules(b"", PATH)  # one fixed text, whatever the file
    assert found.location is not None
    assert found.location.model_dump(exclude_none=True) == {"path": PATH}
    for advice in ("history of the repository", ".gitattributes", "remove it", "MODULES-003"):
        assert advice in found.message


def test_the_longest_tag_and_a_module_no_release_knows_are_read() -> None:
    # W6: neither the catalogue nor the lock of this release decides what an old file holds.
    longest = GOOD.replace(b"/v2.0.1", b"/v2.0." + b"1" * 107)
    assert isinstance(read_stage_modules(longest, PATH), StageModules)
    other = {"aws/of-later": ModulePackage("ghcr.io/x/y", DIGEST, "aws/of-later/v9.0.0", COMMIT)}
    before = read_stage_modules(stage_modules_bytes(stage_modules(LOCK | other)), PATH)
    assert isinstance(before, StageModules)
    assert module_findings(before, manifest(), PATH, rendered_before=True) == ()


def test_an_interruption_passes_the_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(*args: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("infra.domain.render.modules.parse", interrupted)
    with pytest.raises(KeyboardInterrupt):
        read_stage_modules(GOOD, PATH)


# --- T3: the comparison ----------------------------------------------------------------------

NEW = {
    "tag": {"tag": f"{BUCKET}/v0.2.0"},
    "commit": {"commit": "2e" * 20},
    "digest": {"digest": "sha256:" + "cd" * 32},
}


@pytest.mark.parametrize("field", NEW)
def test_a_change_of_each_value_is_reported(field: str) -> None:
    before, after = manifest(), manifest(**NEW[field])
    (change,) = module_changes(before, after)
    assert (change.module, change.before, change.after) == (
        BUCKET,
        before.modules[BUCKET],
        after.modules[BUCKET],
    )
    (found,) = module_findings(before, after, PATH, rendered_before=True)
    assert (found.source, found.severity, found.code) == ("render", "warning", "RENDER-MODULES-001")
    assert found.location is not None
    assert (found.location.path, found.location.field) == (PATH, f"modules.{BUCKET}")
    for version in (change.before, change.after):
        assert f"{version.tag} (commit {version.commit}, {version.digest})" in found.message
    assert ("The tag was moved" in found.message) == (field != "tag")


def test_no_change_and_a_module_added_or_removed_are_no_warning() -> None:
    one, two = manifest(), stage_modules(TWO)
    for before, after in ((one, one), (one, two), (two, one)):
        assert module_changes(before, after) == ()
        assert module_findings(before, after, PATH, rendered_before=True) == ()


def test_the_changes_are_sorted_by_module() -> None:
    other = {m: ModulePackage("ghcr.io/x/y", DIGEST, p.tag, "9f" * 20) for m, p in TWO.items()}
    changes = module_changes(
        stage_modules(dict(reversed(TWO.items()))), stage_modules(dict(reversed(other.items())))
    )
    assert [change.module for change in changes] == [BUCKET, EU]


def test_without_a_manifest_only_a_stage_rendered_before_is_warned() -> None:
    assert module_findings(None, manifest(), PATH, rendered_before=False) == ()
    (found,) = module_findings(None, manifest(), PATH, rendered_before=True)
    assert (found.severity, found.code) == ("warning", "RENDER-MODULES-003")
    assert found.location is not None and found.location.path == PATH
