"""T11: the environment ``isolated_tofu.init`` gives ``tofu``, in every pull request and
without ``tofu`` (plan Z1.5.3c, D8, S1; plan-rv-security, R1 and R2).

The expected values are written out here, not taken from the helper, and the shell of the
tests is hostile first: so dropping or weakening any layer of the helper, or a change in
``init`` behind ``isolated_env``, fails this test.
"""

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import isolated_tofu
import pytest

from infra.adapters.tools.doctor import Launch
from infra.adapters.tools.runner import ALWAYS_SET, BASE_ENV, build_env

_HOSTILE = {
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_ACCESS_KEY": "invented",
    "AWS_SESSION_TOKEN": "invented",
    "AWS_PROFILE": "default",
    "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/invented",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.2/invented",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
    "TF_ENCRYPTION": "invented",
    **{name: "invented" for name in BASE_ENV if name.upper() != "SYSTEMROOT"},
    **{name.lower(): "invented" for name in BASE_ENV if name.upper() != "SYSTEMROOT"},
}


def _expected(home: Path) -> dict[str, str]:
    missing, closed = str(home / "missing"), "http://127.0.0.1:1"
    env = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TF_CLI_CONFIG_FILE": str(home / "tofurc"),
        "AWS_CONFIG_FILE": missing,
        "AWS_SHARED_CONFIG_FILE": missing,
        "AWS_SHARED_CREDENTIALS_FILE": missing,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT": closed,
        "AWS_ENDPOINT_URL": closed,
        "AWS_ENDPOINT_URL_STS": closed,
        "AWS_ENDPOINT_URL_KMS": closed,
        "AWS_ENDPOINT_URL_S3": closed,
        "AWS_ENDPOINT_URL_IAM": closed,
        "AWS_ENDPOINT_URL_DYNAMODB": closed,
        "HTTPS_PROXY": closed,
        "HTTP_PROXY": closed,
        "NO_PROXY": "",
    }
    if sys.platform == "win32":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return env | ALWAYS_SET


def _calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace ``tofu`` by a recorder of what ``init`` hands the runner."""
    calls: list[dict[str, Any]] = []
    launch = Launch(Path("tofu"), Path("tofu"))
    monkeypatch.setattr(
        isolated_tofu, "check_tools", lambda names: [SimpleNamespace(launch=launch)]
    )

    def run_tool(executable: Path, args: list[str], **kwargs: Any) -> SimpleNamespace:
        calls.append({"args": args, **kwargs})
        return SimpleNamespace(returncode=1, stdout_text=lambda: "", stderr_text=lambda: "")

    monkeypatch.setattr(isolated_tofu, "run_tool", run_tool)
    return calls


def test_the_child_gets_exactly_the_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in _HOSTILE.items():
        monkeypatch.setenv(name, value)
    calls = _calls(monkeypatch)
    home = tmp_path / "home"
    (tmp_path / "backend.tf").write_text("", encoding="utf-8")
    isolated_tofu.init(tmp_path, home)
    (call,) = calls
    assert call.keys() <= {"args", "cwd", "timeout", "inherit", "set_env", "base_env"}
    assert call["args"] == ["init", "-input=false", "-no-color"]
    env = build_env(call.get("inherit", ()), call.get("set_env"), call.get("base_env", BASE_ENV))
    assert env == _expected(home)


@pytest.mark.parametrize(
    "name", ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_PROFILE", "HOME", "aws_access_key_id"]
)
def test_a_leak_outside_the_invented_keys_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    calls = _calls(monkeypatch)
    with pytest.raises(ValueError, match="leak"):
        isolated_tofu.init(tmp_path, tmp_path / "home", {name: "x"})
    assert calls == []


def test_a_used_home_the_home_of_the_tests_or_other_files_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _calls(monkeypatch)
    used = tmp_path / "used"
    (used / ".aws").mkdir(parents=True)
    with pytest.raises(ValueError, match="empty home"):
        isolated_tofu.init(tmp_path, used)
    assert [path.name for path in used.iterdir()] == [".aws"]  # no tofurc (D3)
    # Any other file may hold key_provider "external"; here it is the directory used (D2).
    with pytest.raises(ValueError, match="files infra wrote"):
        isolated_tofu.init(tmp_path, tmp_path / "home")
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "backend.tf").write_text('key_provider external "x" {}', encoding="utf-8")
    with pytest.raises(ValueError, match="files infra wrote"):
        isolated_tofu.init(stage, tmp_path / "home")
    mine = tmp_path / "mine"
    mine.mkdir()
    monkeypatch.setenv("HOME", str(mine))
    monkeypatch.setenv("USERPROFILE", str(mine))
    with pytest.raises(ValueError, match="home of the tests"):
        isolated_tofu.init(tmp_path, mine)
    assert calls == [] and list(mine.iterdir()) == [] and not (tmp_path / "home").exists()


def test_the_backend_shows_its_sts_call_refused() -> None:
    # Without tofu (impl-rv DevOps, 2): the refused call is the proof that the backend ran.
    keys = "Error: No valid credential sources found\n"
    sts = 'Error: Retrieving AWS account details: Post "http://127.0.0.1:1/": refused\n'
    check = isolated_tofu.without_credentials
    assert check(keys + sts) and check(keys, backend=False) and not check(keys)
    assert not check(keys + sts.replace("127.0.0.1:1", "sts.amazonaws.com"), backend=False)
