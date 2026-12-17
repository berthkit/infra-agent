"""The environment of tofu in a Scaleway stage (plan Z1.2.5i, D1, D7; W-I7, W-I8; ADR-029 A2b).

The process test takes ``ToolEnv`` from ``ScalewayAccountGuard`` itself (N1 lifted as part f
will lift it, both stores real) and gives it to ``run_tool`` as the runner of Z1.7.4 will. The
process is a stand-in for tofu; the real provider comes first thing in Z1.4.8.
"""

import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from aws_guard_fixtures import Source
from infra.adapters.aws.env import AWS_STAGE_ENV
from infra.adapters.aws.files import TempConfigStore
from infra.adapters.scaleway.env import scw_tool_env
from infra.adapters.scaleway.store import TempScwConfigStore
from infra.adapters.tools.runner import ALWAYS_SET, run_tool
from infra.app.guard import AwsGuardPorts
from infra.app.scw_guard import ScalewayAccountGuard
from infra.domain.context import ScwProfile
from infra.domain.guard.scw_profile import check_profile
from infra.ports.aws_identity import ToolEnv
from infra.ports.scaleway import ScwToolPaths
from scw_guard_fixtures import (
    ACCESS_KEY,
    SECRET_KEY,
    TOOL_PROFILE_OF_PLAN,
    ScwApiStub,
    ScwFiles,
    backend_facts,
    backend_files,
    eu_context,
    lift_n1,
    scw_tenancy,
)

WINDOWS = sys.platform == "win32"
CHILD = Path(__file__).with_name("scw_tool_env_child.py")
# macOS: CoreFoundation sets this in every process at start-up.
SET_BY_THE_OS = frozenset({"__CF_USER_TEXT_ENCODING"}) if sys.platform == "darwin" else frozenset()
BACKEND_NAMES = frozenset(
    {"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_PROFILE", "AWS_EC2_METADATA_DISABLED"}
)
STAGE_NAMES = frozenset({"SCW_CONFIG_PATH", "SCW_PROFILE"})
MARK = "hostile-value-for-tests"

# rsch.md F40 (Z1.2.5) and F62 (Z1.2.7): what the Scaleway SDK reads, with the old aliases.
SCALEWAY = (
    *("SCW_ACCESS_KEY", "SCW_SECRET_KEY", "SCW_DEFAULT_ORGANIZATION_ID", "SCW_DEFAULT_PROJECT_ID"),
    *("SCW_DEFAULT_REGION", "SCW_DEFAULT_ZONE", "SCW_API_URL", "SCW_S3_ENDPOINT"),
    *("SCW_S3_USE_PATH_STYLE", "SCW_INSECURE", "SCW_USER_AGENT", "SCW_PROFILE", "SCW_CONFIG_PATH"),
    *("SCW_CACHE_DIR", "SCW_ENABLE_BETA", "SCW_DEBUG", "SCW_TOKEN", "SCW_TLSVERIFY"),
    *("SCW_ORGANIZATION", "SCW_REGION", "SCALEWAY_ACCESS_KEY", "SCALEWAY_TOKEN"),
    *("SCALEWAY_ORGANIZATION", "SCALEWAY_REGION"),
)
# ADR-029, A2b: proxies and own CAs (the corporate exception, no approval yet).
NETWORK = (
    *("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"),
    *("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE"),
)
# The S3 clients of the provider and of the backend, the key pair of another identity, and
# what OpenSSL, OpenTofu and its plugins read.
OTHERS = (
    *("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
    *("AWS_SESSION_TOKEN", "AWS_REGION", *sorted(BACKEND_NAMES)),
    *("OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES", "OPENSSL_ENGINES"),
    *("TF_APPEND_USER_AGENT", "TF_LOG", "TF_VAR_region"),
)
HOSTILE = (*SCALEWAY, *NETWORK, *OTHERS)


def test_the_two_variables_come_on_top_of_the_backends() -> None:
    backend = ToolEnv(("PATH", "HOME"), {"AWS_PROFILE": "infra", "AWS_CONFIG_FILE": "c"})
    paths = ScwToolPaths(Path("d"), Path("d") / "config.yaml")
    env = scw_tool_env(backend, paths, "infra")
    assert env == TempScwConfigStore().tool_env(backend, paths, "infra")
    assert env.base_env == backend.base_env
    assert env.set_env == {
        "AWS_PROFILE": "infra",
        "AWS_CONFIG_FILE": "c",
        "SCW_CONFIG_PATH": str(Path("d") / "config.yaml"),
        "SCW_PROFILE": "infra",
    }


@pytest.mark.parametrize(
    "backend",
    [
        ToolEnv(("PATH",), {"SCW_SECRET_KEY": MARK}),
        ToolEnv(("PATH",), {"Scaleway_Token": MARK}),
        ToolEnv(("PATH", "SCW_PROFILE"), {}),
    ],
    ids=["set", "alias", "base"],
)
def test_a_backend_with_a_scaleway_variable_is_an_assembly_error(backend: ToolEnv) -> None:
    with pytest.raises(ValueError, match="already has Scaleway variables") as caught:
        scw_tool_env(backend, ScwToolPaths(Path("d"), Path("f")), "infra")
    assert MARK not in str(caught.value)


@pytest.fixture
def issued(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ToolEnv]:
    """What the guard hands out on the clean environment stage with every check done."""
    lift_n1(monkeypatch)
    ports = AwsGuardPorts(backend_files(), TempConfigStore(tmp_path), Source(backend_facts()))
    store = TempScwConfigStore(tmp_path)
    guard = ScalewayAccountGuard(ports, ScwFiles(), ScwApiStub(), store)
    home = {"HOME": "/home/user"}
    with guard.run(eu_context(), scw_tenancy(), home, windows=False) as outcome:
        assert (outcome.findings, outcome.worker is None) == ((), False)
        assert outcome.tool_env is not None
        assert SECRET_KEY not in repr(outcome) and ACCESS_KEY not in repr(outcome)  # W-I7
        yield outcome.tool_env
    assert not list(tmp_path.glob("infra-*"))


def in_the_process(env: ToolEnv, cwd: Path) -> tuple[list[tuple[str, str]], str]:
    run = run_tool(
        sys.executable,
        ["-I", str(CHILD)],
        cwd=cwd,
        timeout=60,
        base_env=env.base_env,
        set_env=env.set_env,
    )
    assert run.returncode == 0, run.stderr_text()
    report = json.loads(run.stdout)
    pairs = [(name, value) for name, value in report["env"] if name not in SET_BY_THE_OS]
    return pairs, report["file"]


def check_process(issued: ToolEnv, cwd: Path) -> dict[str, str]:
    """The names and values of the criterion, whatever ``os.environ`` holds."""
    pairs, text = in_the_process(issued, cwd)
    names = [name.upper() for name, _ in pairs]
    allowed = {*AWS_STAGE_ENV, *BACKEND_NAMES, *STAGE_NAMES, *ALWAYS_SET}
    assert sorted(names) == sorted(allowed)  # a list: each exactly once, whatever its case
    values = {name.upper(): value for name, value in pairs}
    assert {name: values[name] for name in issued.set_env} == dict(issued.set_env)
    assert set(issued.set_env) == BACKEND_NAMES | STAGE_NAMES
    assert MARK not in "".join(values.values())
    # The process finds the guard's profile itself: the file, then the name (W-I8).
    chosen = ScwProfile(values["SCW_PROFILE"], "SCW_PROFILE")
    check = check_profile(text.encode("ascii"), chosen, scw_tenancy(), "eu")
    assert (check.findings, check.profile) == ((), TOOL_PROFILE_OF_PLAN)
    # W-I7: the secret is in the file only.
    for key in (SECRET_KEY, ACCESS_KEY):
        assert key in text and key not in repr(pairs) and key not in repr(issued)
    return values


@pytest.fixture
def stage_variables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every name of ``AWS_STAGE_ENV`` is set, so the process can show all of them."""
    for name in AWS_STAGE_ENV:
        if name not in os.environ:
            monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("TZ", "UTC-3")


@pytest.mark.usefixtures("stage_variables")
def test_a_hostile_environment_does_not_reach_the_process(
    issued: ToolEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in HOSTILE:
        monkeypatch.setenv(name, MARK)
        if name in NETWORK:
            monkeypatch.setenv(name.lower(), MARK)
    values = check_process(issued, tmp_path)
    # The positive control: an allowed variable of the same os.environ does come through.
    assert values["TZ"] == "UTC-3"


@pytest.mark.skipif(not WINDOWS, reason="names that differ only in case are one variable")
@pytest.mark.usefixtures("stage_variables")
def test_the_case_of_a_hostile_name_changes_nothing(
    issued: ToolEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # W-I8: os.environ upper-cases names on Windows, so a plain mapping holds these.
    mixed = {"scw_access_key": MARK, "Scw_Profile": MARK, "scw_config_path": MARK}
    mixed |= {"Aws_Profile": MARK, "aws_config_file": MARK, "Scaleway_Token": MARK}
    environ = {**os.environ, **mixed}
    monkeypatch.setattr("infra.adapters.tools.runner.os.environ", environ)
    check_process(issued, tmp_path)
