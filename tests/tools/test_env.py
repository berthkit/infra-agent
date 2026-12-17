"""The child environment: an allow-list with forbidden names (plan Z1.1.4, P1)."""

import sys

import pytest

from infra.adapters.tools.runner import ALWAYS_SET, BASE_ENV, build_env

WINDOWS = sys.platform == "win32"

RISKY = {
    "TF_LOG": "TRACE",
    "TF_CLI_ARGS_plan": "-refresh=false",
    "TF_VAR_x": "1",
    "CKV_SKIP_CHECK": "CKV_AWS_18",
    "BC_API_KEY": "fake-key-for-tests",
    "TF_WORKSPACE": "other",
    "AWS_PROFILE": "client-a",
}


@pytest.fixture
def risky_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in RISKY.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PATH", "/usr/bin")


def _upper(env: dict[str, str]) -> set[str]:
    return {name.upper() for name in env}


@pytest.mark.usefixtures("risky_env")
def test_only_the_base_and_always_set_reach_the_child() -> None:
    env = build_env()
    assert _upper(env).isdisjoint({name.upper() for name in RISKY})
    assert "PATH" in _upper(env)
    for name, value in ALWAYS_SET.items():
        assert env[name] == value


@pytest.mark.usefixtures("risky_env")
def test_inherit_passes_named_variables() -> None:
    assert build_env(inherit=["AWS_PROFILE"])["AWS_PROFILE"] == "client-a"


@pytest.mark.usefixtures("risky_env")
@pytest.mark.skipif(not WINDOWS, reason="names are case-insensitive only on Windows")
def test_inherit_is_case_insensitive_on_windows() -> None:
    env = build_env(inherit=["aws_profile"])
    assert {k.upper(): v for k, v in env.items()}["AWS_PROFILE"] == "client-a"


def test_set_env_passes_explicit_values() -> None:
    env = build_env(set_env={"TF_ENCRYPTION": "fake-config", "TF_CLI_CONFIG_FILE": "/x/tofurc"})
    assert env["TF_ENCRYPTION"] == "fake-config"
    assert env["TF_CLI_CONFIG_FILE"] == "/x/tofurc"


@pytest.mark.parametrize(
    "name",
    [
        "TF_LOG",
        "TF_LOG_PROVIDER",
        "TF_CLI_ARGS_plan",
        "TF_VAR_x",
        "TF_WORKSPACE",
        "CKV_SKIP_CHECK",
        "BC_API_KEY",
        "TF_REATTACH_PROVIDERS",
        "TF_ENCRYPTION",
        "TF_CLI_CONFIG_FILE",
        "GODEBUG",
    ],
)
def test_forbidden_names_cannot_be_inherited(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        build_env(inherit=[name])


@pytest.mark.parametrize(
    "name", ["TF_LOG", "TF_VAR_x", "TF_WORKSPACE", "CKV_CHECK", "TF_INPUT", "TF_IN_AUTOMATION"]
)
def test_forbidden_and_always_set_names_cannot_be_set(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        build_env(set_env={name: "1"})


@pytest.mark.skipif(not WINDOWS, reason="names are case-insensitive only on Windows")
def test_forbidden_names_in_lower_case_are_caught_on_windows() -> None:
    with pytest.raises(ValueError, match="tf_log"):
        build_env(set_env={"tf_log": "trace"})
    with pytest.raises(ValueError, match="tf_var_x"):
        build_env(inherit=["tf_var_x"])


def test_values_with_nul_are_rejected() -> None:
    with pytest.raises(ValueError, match="NUL"):
        build_env(set_env={"TF_ENCRYPTION": "a\0b"})


def test_base_env_defaults_to_base_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # Plan Z1.2.4, D3: the default keeps every caller's environment as it was.
    for name in BASE_ENV:
        monkeypatch.setenv(name, "x")
    assert build_env() == build_env(base_env=BASE_ENV)
    assert _upper(build_env()) >= {name.upper() for name in BASE_ENV}


def test_base_env_narrows_what_is_inherited(monkeypatch: pytest.MonkeyPatch) -> None:
    # Plan Z1.2.4, D3: a narrower list (AWS_STAGE_ENV) drops the CA and proxy variables.
    monkeypatch.setenv("SSL_CERT_FILE", "/x/ca.pem")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("PATH", "/usr/bin")
    env = build_env(base_env=("PATH",), set_env={"AWS_PROFILE": "infra"})
    assert _upper(env) == {"PATH", "AWS_PROFILE", *(name.upper() for name in ALWAYS_SET)}


@pytest.mark.parametrize("name", ["TF_LOG", "AWS_PROFILE", "TF_TOKEN_app_example_com", "SHELL"])
def test_base_env_only_narrows_base_env(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # impl-rv Z1.2.4b r1, note 4: base_env cannot let through what BASE_ENV does not,
    # forbidden names included.
    monkeypatch.setenv(name, "fake-value-for-tests")
    with pytest.raises(ValueError, match="BASE_ENV"):
        build_env(base_env=("PATH", name))


def test_base_env_follows_the_letter_case_rule_of_the_system() -> None:
    lower = ("path",)
    if WINDOWS:
        assert "PATH" in _upper(build_env(base_env=lower))
    else:
        with pytest.raises(ValueError, match="BASE_ENV"):
            build_env(base_env=lower)
