"""The reader of plan.json on the output of the tofu of the lock (plan Z1.8.1, D8, D9; review r1,
C5, C10-C13, WA-2), and the boundary of its helper, in every pull request and without tofu.

The real test runs with ``INFRA_REAL_TOOLS=1``: in the step with the tools of the jobs on
Linux, Windows and macOS (macOS in a pull request only when the lock changes, weekly on
main) through ``test_real_tools.py``, which imports it, and in the image. Its
output, trimmed, is ``tests/fixtures/plan/tofu-1.13.12-actions.json``: the reading of both
must be the same, so the fixture of the unit tests is the real output.
"""

import hashlib
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import isolated_tofu
import pytest

from fs_links import junction, symlink
from infra.adapters.tools.doctor import Launch
from infra.adapters.tools.lock import load_lock
from infra.domain.plan import PlanChanges, read_plan

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "plan" / "tofu-1.13.12-actions.json"
MARK = "s3cr3t-value"
COUNTS = {
    "no_op": 5,
    "create": 2,
    "read": 1,
    "update": 1,
    "delete": 6,
    "delete_create": 2,
    "create_delete": 1,
    "forget": 1,
    "forget_create": 1,
    "imports": 1,
}
NEVER = {"apply", "destroy", "import", "state", "refresh", "force-unlock", "-auto-approve"}


def _read(raw: bytes) -> PlanChanges:
    found = read_plan(raw, tofu_version="1.13.12")
    assert isinstance(found, PlanChanges), found
    assert MARK.encode() in raw and MARK not in found.model_dump_json() + repr(found)
    return found


def _checked(found: PlanChanges) -> None:
    """What the contract shows besides the counts: every list of the table once at least, a
    deposed object next to its current one and alone (C5), no entry for an orphaned data
    source and for one read at plan (WA-2, C12)."""
    assert found.counts.model_dump() == COUNTS
    keys = {change.key() for change in found.changes}
    assert {
        ("terraform_data.with_deposed", ""),
        ("terraform_data.with_deposed", "00000001"),
    } <= keys
    assert ("terraform_data.only_deposed", "0000000a") in keys
    addresses = {change.address for change in found.changes}
    assert (
        not {"data.terraform_remote_state.orphan", "data.terraform_remote_state.known"} & addresses
    )
    assert "module.old.module.inner.terraform_data.this" in addresses


def test_the_fixture_is_read_with_every_list() -> None:
    _checked(_read(FIXTURE.read_bytes()))


@pytest.mark.skipif(
    os.environ.get("INFRA_REAL_TOOLS") != "1", reason="set INFRA_REAL_TOOLS=1 after installing"
)
def test_the_reader_takes_the_plan_of_the_tofu_of_the_lock(tmp_path: Path) -> None:
    raw = isolated_tofu.plan_json(tmp_path / "home")
    version = load_lock().tools["tofu"].version
    found = read_plan(raw, tofu_version=version)
    assert isinstance(found, PlanChanges), found
    assert found.terraform_version == version == "1.13.12"
    _checked(_read(raw))
    fixture = _read(FIXTURE.read_bytes())
    assert found.model_dump(exclude={"source_sha256"}) == fixture.model_dump(
        exclude={"source_sha256"}
    )
    assert not list((tmp_path / "home").rglob("plan.json"))


def test_the_step_with_the_tools_collects_the_real_test() -> None:
    """Review W1: the CI step with the tools runs test_real_tools.py alone."""
    import test_real_tools

    real = vars(test_real_tools).get("test_the_reader_takes_the_plan_of_the_tofu_of_the_lock")
    assert real is test_the_reader_takes_the_plan_of_the_tofu_of_the_lock


# --- the boundary of the helper, without tofu (C10, C11) -----------------------------------


def _recorder(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    launch = Launch(Path("tofu"), Path("tofu"))
    monkeypatch.setattr(
        isolated_tofu, "check_tools", lambda names: [SimpleNamespace(launch=launch)]
    )

    def run_tool(executable: Path, args: list[str], **kwargs: Any) -> SimpleNamespace:
        cwd = kwargs["cwd"]
        files = {path.name: path.read_bytes() for path in cwd.iterdir()}
        calls.append({"args": args, "files": files, **kwargs})
        stdout = b"{}" if args[0] == "show" else b""
        return SimpleNamespace(returncode=0, stdout=stdout, stdout_text=str, stderr_text=str)

    monkeypatch.setattr(isolated_tofu, "run_tool", run_tool)
    return calls


def test_the_commands_change_nothing() -> None:
    assert [args[0] for args in isolated_tofu.PLAN_COMMANDS] == ["init", "plan", "show"]
    assert not NEVER & {arg for args in isolated_tofu.PLAN_COMMANDS for arg in args}
    assert {"-refresh=false", "-lock=false"} <= set(isolated_tofu.PLAN_COMMANDS[1])
    assert isolated_tofu.PLAN_COMMANDS[2][:2] == ("show", "-json")


def test_the_run_gets_its_isolation_and_the_pinned_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _recorder(monkeypatch)
    home = tmp_path / "home"
    assert isolated_tofu.plan_json(home) == b"{}"
    assert [call["args"] for call in calls] == [list(a) for a in isolated_tofu.PLAN_COMMANDS]
    pinned = {
        "main.tf": (isolated_tofu.CONTRACT / "main.tf").read_bytes(),
        "terraform.tfstate": (isolated_tofu.CONTRACT / "state.json").read_bytes(),
    }
    for call in calls:
        assert call["set_env"] == isolated_tofu.isolated_env(home) and call["inherit"] == ()
        assert call["cwd"] == home / "contract" and call["files"] == pinned
    assert (home / "tofurc").read_text(encoding="utf-8") == ""
    for name, (_, pin) in isolated_tofu.CONTRACT_FILES.items():
        assert hashlib.sha256((isolated_tofu.CONTRACT / name).read_bytes()).hexdigest() == pin


def test_the_bytes_written_are_the_bytes_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C10 a, mutation 25: a file changed right after it was read never reaches tofu."""
    calls = _recorder(monkeypatch)
    directory = tmp_path / "contract"
    shutil.copytree(isolated_tofu.CONTRACT, directory)
    read_bytes = Path.read_bytes

    def read_then_change(path: Path) -> bytes:
        data = read_bytes(path)
        if path.parent == directory:
            path.write_bytes(b'resource "terraform_data" "other" {}\n')
        return data

    monkeypatch.setattr(Path, "read_bytes", read_then_change)
    isolated_tofu.plan_json(tmp_path / "home", directory)
    monkeypatch.undo()
    assert b"other" not in calls[0]["files"]["main.tf"]


def _changed(directory: Path) -> None:
    (directory / "main.tf").write_bytes((directory / "main.tf").read_bytes() + b"\n")


def _state_changed(directory: Path) -> None:
    (directory / "state.json").write_bytes((directory / "state.json").read_bytes()[:-1])


def _extra(directory: Path) -> None:
    (directory / "secrets.auto.tfvars").write_text('secret = "x"\n', encoding="utf-8")


def _missing(directory: Path) -> None:
    (directory / "state.json").unlink()


def _linked(directory: Path) -> None:
    (directory / "state.json").rename(directory.parent / "state.json")
    symlink(directory / "state.json", directory.parent / "state.json")


@pytest.mark.parametrize("edit", [_changed, _state_changed, _extra, _missing, _linked])
def test_a_contract_other_than_the_pinned_one_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edit: Any
) -> None:
    calls = _recorder(monkeypatch)
    directory = tmp_path / "contract"
    shutil.copytree(isolated_tofu.CONTRACT, directory)
    edit(directory)
    with pytest.raises(ValueError, match="contract"):
        isolated_tofu.plan_json(tmp_path / "home", directory)
    assert calls == [] and not (tmp_path / "home").exists()


def test_a_linked_contract_and_a_used_home_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _recorder(monkeypatch)
    symlink(tmp_path / "link", isolated_tofu.CONTRACT, directory=True)
    with pytest.raises(ValueError, match="no links"):
        isolated_tofu.plan_json(tmp_path / "home", tmp_path / "link")
    (tmp_path / "used").mkdir()
    (tmp_path / "used" / ".aws").mkdir()
    with pytest.raises(ValueError, match="empty home"):
        isolated_tofu.plan_json(tmp_path / "used")
    assert calls == []


def test_a_junctioned_contract_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """C10 b, review D1: a junction is a link too (Windows only)."""
    calls = _recorder(monkeypatch)
    shutil.copytree(isolated_tofu.CONTRACT, tmp_path / "copy")
    junction(tmp_path / "link", tmp_path / "copy")
    with pytest.raises(ValueError, match="no links"):
        isolated_tofu.plan_json(tmp_path / "home", tmp_path / "link")
    assert calls == []


def test_a_pinned_contract_that_reads_outside_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C11, review D1: the net holds when the pin follows a changed main.tf."""
    calls = _recorder(monkeypatch)
    directory = tmp_path / "contract"
    shutil.copytree(isolated_tofu.CONTRACT, directory)
    data = (directory / "main.tf").read_bytes() + b'output "x" { value = file ("../a") }\n'
    (directory / "main.tf").write_bytes(data)
    pin = ("main.tf", hashlib.sha256(data).hexdigest())
    monkeypatch.setitem(isolated_tofu.CONTRACT_FILES, "main.tf", pin)
    with pytest.raises(ValueError, match="may read outside"):
        isolated_tofu.plan_json(tmp_path / "home", directory)
    assert calls == []


@pytest.mark.parametrize(
    "text",
    [
        "terraform {\n}",
        'provider "aws" {}',
        "encryption {}",
        'key_provider "external" "x" {}',
        'module "a" { source = "./a" }',
        'provisioner "local-exec" {}',
        'x = file("~/.aws/credentials")',
        'x = file ("a")',
        'x = file\t("a")',
        'x = file /* a */ ("a")',
        'x = filesha256("a")',
        'x = fileexists("a")',
        'x = templatefile ("a", {})',
        'x = filebase64("a")',
        'x = fileset(".", "*")',
        'x = templatefile("a", {})',
        'x = pathexpand("~")',
        'x = abspath(".")',
        'backend = "s3"',
        'config = { path = "/home/user/terraform.tfstate" }',
        'config = { path = "../other.tfstate" }',
        'config = { "path": "C:/x.tfstate" }',
        "config = { path = var.path }",
    ],
)
def test_the_net_on_the_text_refuses_what_reads_outside(text: str) -> None:
    """C11: independent of the pins, so a pin changed with the file still meets it."""
    assert isolated_tofu.contract_problems(text)


def test_the_net_on_the_text_takes_the_contract() -> None:
    text = (isolated_tofu.CONTRACT / "main.tf").read_text(encoding="utf-8")
    assert isolated_tofu.contract_problems(text) == []
    assert (
        isolated_tofu.contract_problems('backend = "local"\nconfig = { path = "a.tfstate" }') == []
    )
