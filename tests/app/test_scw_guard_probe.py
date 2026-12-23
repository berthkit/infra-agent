"""A smoke test of the manual probe tests/sandbox/scw_guard_probe.py on a stand-in API: which
stage it checks (``--env`` or the bootstrap stage), its exit code, and no value of a key, a person
or an IAM object in its output. The reads themselves are covered in test_scw_guard.py."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

from scw_guard_fixtures import (
    ACCESS_KEY,
    ADMIN,
    APPLICATION,
    IAM_MARK,
    PERSON_MARK,
    SCALEWAY,
    SECRET_KEY,
    ScwApiStub,
    ScwFiles,
    first_bootstrap,
)

PROBE = Path(__file__).resolve().parents[1] / "sandbox" / "scw_guard_probe.py"
SPEC = importlib.util.spec_from_file_location("scw_guard_probe", PROBE)
assert SPEC is not None and SPEC.loader is not None
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

EU, BOOTSTRAP = ["--env", "eu"], list[str]()
PROOF = "  proof of no application: "


@pytest.mark.parametrize(
    ("admin", "stage", "exit_code", "code", "proof"),
    [
        (True, BOOTSTRAP, 3, "GUARD-BOOTSTRAP-001", "True"),
        (True, EU, 2, "GUARD-IDENTITY-001", None),
        (False, BOOTSTRAP, 0, None, "False"),
        (False, EU, 0, None, "False"),
    ],
    ids=["administrator", "administrator-on-eu", "plan-key", "plan-key-on-eu"],
)
def test_the_probe_checks_the_stage_of_its_arguments(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    admin: bool,
    stage: list[str],
    exit_code: int,
    code: str | None,
    proof: str | None,
) -> None:
    api = first_bootstrap() if admin else ScwApiStub()
    monkeypatch.setattr(probe, "ScwHttpApi", lambda: api)
    monkeypatch.setattr(probe, "ScwConfigReader", lambda _: ScwFiles())
    home = "C:\\Users\\user" if sys.platform == "win32" else "/home/user"
    monkeypatch.setattr(os, "environ", {"HOME": home, "USERPROFILE": home})
    arguments = ["--repo", str(SCALEWAY), "--project", "shop", "--scw-profile", "plan"]
    assert probe.main([*arguments, *stage]) == exit_code
    monkeypatch.undo()
    out, err = capsys.readouterr()
    found = [line.split()[1] for line in out.split("findings:\n")[1].splitlines() if "-" in line]
    assert (found, err) == ([] if code is None else [code], "")
    proofs = [line for line in out.splitlines() if line.startswith(PROOF)]
    assert proofs == ([] if proof is None else [PROOF + proof])
    assert set(api.secrets) == {SECRET_KEY}
    for value in (SECRET_KEY, ACCESS_KEY, ADMIN, APPLICATION, IAM_MARK, PERSON_MARK, home):
        assert value not in out
