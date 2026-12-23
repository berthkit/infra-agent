"""The environment of the guard's subprocess and of tofu (plan Z1.2.4, D3, D25, S9; B28)."""

from pathlib import Path

from infra.adapters.aws.env import AWS_STAGE_ENV, DROPPED, aws_set_env, aws_tool_env
from infra.adapters.aws.files import TempConfigStore
from infra.adapters.tools.runner import BASE_ENV
from infra.ports.aws_identity import IsolatedPaths

# D3: the list after dropping the CA and proxy variables (eight names, S9).
EXPECTED = {
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
}


def test_the_stage_list_is_base_env_without_eight_names() -> None:
    assert len(DROPPED) == 8
    assert set(AWS_STAGE_ENV) == set(BASE_ENV) - DROPPED
    assert set(BASE_ENV) >= DROPPED
    assert set(AWS_STAGE_ENV) == EXPECTED
    assert list(AWS_STAGE_ENV) == [name for name in BASE_ENV if name in EXPECTED]


def test_the_set_variables_point_at_the_generated_files() -> None:
    paths = IsolatedPaths(Path("d"), Path("d") / "config", Path("d") / "credentials")
    assert aws_set_env(paths) == {
        "AWS_CONFIG_FILE": str(Path("d") / "config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(Path("d") / "credentials"),
        "AWS_PROFILE": "infra",
        "AWS_EC2_METADATA_DISABLED": "true",
    }


def test_tofu_gets_the_same_list_and_files() -> None:
    # B28 (H8): the store's tool_env is aws_tool_env; the subprocess test compares values.
    paths = IsolatedPaths(Path("d"), Path("d") / "config", Path("d") / "credentials")
    env = TempConfigStore().tool_env(paths)
    assert env == aws_tool_env(paths)
    assert env.base_env == AWS_STAGE_ENV
    assert dict(env.set_env) == aws_set_env(paths)
