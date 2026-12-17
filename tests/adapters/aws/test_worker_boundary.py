"""The guard's real subprocess and its boundary (plan Z1.2.4, D15, D18, D30; B26, B28, B29,
B30, B33, B36b, B42).

Every test with the real ``python -I -m infra.adapters.aws.worker`` ends before the first
network request (D18): the network guard of pytest does not cover a subprocess, so each
test asserts a result that can only come before a request (``sso-token-missing``,
``process-failed``, ``process-timeout``, ``credentials-expired``, ``config-mismatch``).
Since Z1.2.4c the subprocess goes on to GetCallerIdentity after the credentials, so B32
(a helper with fake credentials) runs in the pytest process with moto (B32c,
test_worker_moto.py). Every probe here goes through ``real_worker.probe``, which fails the
test on its own when the subprocess got past the credentials step (decision 2026-11-18);
``test_real_worker.py`` keeps every other test file from starting the subprocess directly.
"""

import json
import os
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import real_worker
from aws_isolated import (
    FAKE_WORKER,
    PYTHON,
    process_config,
    request_for,
    sso_config,
)

from infra.adapters.aws import identity
from infra.adapters.aws.env import AWS_STAGE_ENV, aws_tool_env
from infra.adapters.aws.files import TempConfigStore
from infra.adapters.tools.runner import ALWAYS_SET, ToolRun, build_env, run_tool
from infra.domain.guard.aws_errors import worker_error_finding, worker_failure_finding
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import IdentityFacts
from infra.domain.results import Failed, Finding

WINDOWS = sys.platform == "win32"
# macOS: CoreFoundation sets this in every process at start-up, so the child reports it
# although the parent never passed it (build_env does not hold it, see the B28 check).
SET_BY_THE_OS = frozenset({"__CF_USER_TEXT_ENCODING"}) if sys.platform == "darwin" else frozenset()
SET_NAMES = {
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_PROFILE",
    "AWS_EC2_METADATA_DISABLED",
}

# Every variable F57 lists for botocore, and others that would change a session (B26).
HOSTILE = {
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_ACCESS_KEY": "fake-secret-for-tests",
    "AWS_SESSION_TOKEN": "fake",
    "AWS_SECURITY_TOKEN": "fake",
    "AWS_PROFILE": "client-a",
    "AWS_DEFAULT_PROFILE": "client-a",
    "AWS_CONFIG_FILE": "/elsewhere/config",
    "AWS_SHARED_CREDENTIALS_FILE": "/elsewhere/credentials",
    "AWS_SHARED_CONFIG_FILE": "/elsewhere/config",
    "AWS_REGION": "us-east-1",
    "AWS_DEFAULT_REGION": "us-east-1",
    "AWS_ENDPOINT_URL": "https://proxy.invalid",
    "AWS_ENDPOINT_URL_STS": "https://proxy.invalid",
    "AWS_CA_BUNDLE": "/x/ca.pem",
    "AWS_DATA_PATH": "/x/models",
    "AWS_ROLE_ARN": "arn:aws:iam::444455556666:role/x",
    "AWS_WEB_IDENTITY_TOKEN_FILE": "/x/token",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1/creds",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN": "fake",
    "AWS_STS_REGIONAL_ENDPOINTS": "legacy",
    "AWS_USE_FIPS_ENDPOINT": "true",
    "AWS_MAX_ATTEMPTS": "99",
    "TF_AWS_CONFIG_FILE": "/x",
    "SSL_CERT_FILE": "/x/ca.pem",
    "SSL_CERT_DIR": "/x",
    "REQUESTS_CA_BUNDLE": "/x/ca.pem",
    "CURL_CA_BUNDLE": "/x/ca.pem",
    "HTTP_PROXY": "http://proxy.invalid:3128",
    "HTTPS_PROXY": "http://proxy.invalid:3128",
    "NO_PROXY": "*",
    "SSLKEYLOGFILE": "/x/keys",
    "BOTOCORE_EXPERIMENTAL__PLUGINS": "evil=evil",
    "BOTO_CONFIG": "/x/boto",
    "PYTHONPATH": "/x",
}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home directory without an SSO token cache, for the subprocess too."""
    directory = tmp_path / "home"
    directory.mkdir()
    monkeypatch.setenv("HOME", str(directory))
    monkeypatch.setenv("USERPROFILE", str(directory))
    return directory


@pytest.fixture
def store(tmp_path: Path) -> TempConfigStore:
    parent = tmp_path / "tmp"
    parent.mkdir()
    return TempConfigStore(parent)


def _probe(
    store: TempConfigStore,
    config: IsolatedAwsConfig,
    helper_timeout: float = 30,
    worker_timeout: float = identity.TIMEOUT,
) -> IdentityFacts | Finding:
    with store.materialize(config) as materialized:
        result = real_worker.probe(
            materialized.paths, request_for(config, helper_timeout), timeout=worker_timeout
        )
    assert materialized.cleanup_findings == []
    assert not materialized.paths.directory.exists()
    return result


def _error(result: IdentityFacts | Finding) -> tuple[str | None, str | None]:
    assert isinstance(result, IdentityFacts), result
    return result.error_step, result.error


# --- a fake subprocess: environment, working directory, stdin (B26, B28) -------------------------


@pytest.fixture
def fake_worker(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """``probe`` runs fake_worker.py with the scenario instead of the real module, with the
    same cwd, timeout, environment list and limits."""
    scenario: list[str] = []

    @real_worker.stand_in
    def run(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
        return run_tool(PYTHON, ["-I", FAKE_WORKER, *scenario], **kwargs)

    monkeypatch.setattr(identity, "run_tool", run)
    yield scenario


def test_the_subprocess_sees_only_the_allow_list(
    store: TempConfigStore,
    fake_worker: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in HOSTILE.items():
        monkeypatch.setenv(name, value)
    for name in AWS_STAGE_ENV:
        if name not in os.environ and name.upper() not in {n.upper() for n in os.environ}:
            monkeypatch.setenv(name, "x")
    report = tmp_path / "report.json"
    fake_worker[:] = ["env", str(report)]
    config = process_config("ok", "3600")
    with store.materialize(config) as materialized:
        real_worker.probe(materialized.paths, request_for(config))
        paths = materialized.paths
        seen = json.loads(report.read_text(encoding="utf-8"))
        tool_env = aws_tool_env(paths)
        for_tofu = build_env(set_env=tool_env.set_env, base_env=tool_env.base_env)
    env: dict[str, str] = {k: v for k, v in seen["env"].items() if k not in SET_BY_THE_OS}
    names = {name.upper() for name in env}
    expected = {name.upper() for name in (*AWS_STAGE_ENV, *SET_NAMES, *ALWAYS_SET)}
    assert names == expected
    upper = {name.upper(): value for name, value in env.items()}
    assert upper["AWS_CONFIG_FILE"] == str(paths.config_file)
    assert upper["AWS_SHARED_CREDENTIALS_FILE"] == str(paths.credentials_file)
    assert upper["AWS_PROFILE"] == "infra"
    assert upper["AWS_EC2_METADATA_DISABLED"] == "true"
    assert Path(seen["cwd"]).resolve() == paths.directory.resolve()
    assert seen["stdin"] == 0
    # B28: tofu gets exactly the same names and values (H8).
    assert {k.upper(): v for k, v in for_tofu.items()} == upper
    assert not {"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY"} & set(upper)


@pytest.mark.parametrize(
    ("scenario", "reason"),
    [
        (["bad-utf8"], "bad-encoding"),
        (["unknown-pair"], "unknown-pair"),
        (["stderr-exit"], "exit-code"),
        (["big"], "output-limit"),
    ],
)
def test_a_bad_subprocess_is_guard_worker_001(
    store: TempConfigStore, fake_worker: list[str], scenario: list[str], reason: str
) -> None:
    fake_worker[:] = scenario
    result = _probe(store, process_config("ok", "3600"))
    assert result == worker_failure_finding(reason)  # type: ignore[arg-type]
    assert isinstance(result, Finding)
    assert "jan.kowalski" not in result.message


def test_a_subprocess_over_its_time_is_guard_worker_001(
    store: TempConfigStore, fake_worker: list[str]
) -> None:
    fake_worker[:] = ["sleep", "30"]
    started = time.monotonic()
    result = _probe(store, process_config("ok", "3600"), worker_timeout=1.0)
    assert result == worker_failure_finding("timeout")
    assert time.monotonic() - started < 20


def test_a_valid_answer_passes(store: TempConfigStore, fake_worker: list[str]) -> None:
    fake_worker[:] = ["ok"]
    result = _probe(store, process_config("ok", "3600"))
    assert isinstance(result, IdentityFacts)
    assert result.credentials is not None


# --- the real subprocess, before the first request (B30, B32, B33, B42) ------------------------


@pytest.mark.usefixtures("home")
def test_no_sso_token_in_the_home_directory(store: TempConfigStore) -> None:
    assert _error(_probe(store, sso_config())) == ("credentials", "sso-token-missing")
    finding = worker_error_finding("credentials", "sso-token-missing")
    assert finding is not None
    assert "aws sso login" in finding.message


@pytest.mark.usefixtures("home")
@pytest.mark.parametrize(
    ("args", "kind"),
    [
        (["fail"], "process-failed"),
        (["bad-json"], "process-failed"),
        (["no-tz"], "process-failed"),
        (["no-version"], "process-failed"),
        (["expired"], "credentials-expired"),
    ],
)
def test_a_helper_that_fails(store: TempConfigStore, args: list[str], kind: str) -> None:
    assert _error(_probe(store, process_config(*args))) == ("credentials", kind)


@pytest.mark.usefixtures("home")
def test_a_helper_over_its_limit(store: TempConfigStore) -> None:
    started = time.monotonic()
    result = _probe(store, process_config("sleep", "20"), helper_timeout=1)
    assert _error(result) == ("credentials", "process-timeout")
    assert time.monotonic() - started < 15


@pytest.mark.usefixtures("home")
def test_a_helper_that_sleeps_past_the_total_limit(store: TempConfigStore) -> None:
    result = _probe(store, process_config("sleep", "20"), worker_timeout=2.0)
    assert result == worker_failure_finding("timeout")


@pytest.mark.usefixtures("home")
@pytest.mark.parametrize(
    "change",
    [
        pytest.param("endpoint_url = https://proxy.invalid\n", id="added-key"),
        pytest.param("[profile other]\nregion = eu-west-1\n", id="added-section"),
        pytest.param("CHANGE", id="changed-value"),
    ],
)
def test_a_config_changed_after_writing_is_refused_before_any_provider(
    store: TempConfigStore, tmp_path: Path, change: str
) -> None:
    marker = tmp_path / "sentinel"
    config = process_config("sentinel", marker)
    with store.materialize(config) as materialized:
        path = materialized.paths.config_file
        text = path.read_text(encoding="ascii")
        if change == "CHANGE":
            text = text.replace("region = eu-west-1", "region = eu-central-1")
        else:
            text += ("\n" if change.startswith("[") else "") + change
        path.write_text(text, encoding="ascii", newline="\n")
        result = real_worker.probe(materialized.paths, request_for(config))
    assert _error(result) == ("credentials", "config-mismatch")
    assert not marker.exists()


@pytest.mark.usefixtures("home")
def test_the_helper_limit_kills_its_whole_tree(store: TempConfigStore, tmp_path: Path) -> None:
    # B42 (V3, R17): the helper starts copies of itself; each would leave a marker after 3 s.
    markers = tmp_path / "markers"
    markers.mkdir()
    started = time.monotonic()
    result = _probe(store, process_config("tree", markers, "3"), helper_timeout=1)
    assert _error(result) == ("credentials", "process-timeout")
    assert time.monotonic() - started < 15
    time.sleep(4)
    assert sorted(markers.iterdir()) == []


# --- the generated directory (B29) -------------------------------------------------------------


def test_the_directory_is_owner_only(store: TempConfigStore) -> None:
    with store.materialize(process_config("ok", "3600")) as materialized:
        directory = materialized.paths.directory
        assert directory.name.startswith("infra-aws-")
        if WINDOWS:
            assert _sddl(directory) == "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
        else:
            assert directory.stat().st_mode & 0o777 == 0o700
            for name in ("config", "credentials"):
                assert (directory / name).stat().st_mode & 0o777 == 0o600
        assert materialized.paths.credentials_file.read_bytes() == b""
    assert not directory.exists()


def _sddl(directory: Path) -> str:
    import subprocess

    saved = directory.parent / (directory.name + ".acl")
    subprocess.run(
        ["icacls", str(directory), "/save", str(saved)], check=True, capture_output=True, timeout=30
    )
    try:
        lines = saved.read_bytes().decode("utf-16-le").lstrip("\N{ZERO WIDTH NO-BREAK SPACE}")
    finally:
        saved.unlink()
    return lines.splitlines()[1].strip()


def test_the_directory_goes_also_after_an_error(store: TempConfigStore) -> None:
    with pytest.raises(RuntimeError), store.materialize(process_config("ok", "1")) as materialized:
        raise RuntimeError
    assert not materialized.paths.directory.exists()
    assert materialized.cleanup_findings == []


def test_a_directory_that_cannot_be_removed_gives_a_warning(
    store: TempConfigStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    real = shutil.rmtree

    def refuse(path: object, *args: Any, **kwargs: Any) -> None:
        raise PermissionError(13, "denied")

    monkeypatch.setattr("infra.adapters.aws.files.shutil.rmtree", refuse)
    with store.materialize(process_config("ok", "1")) as materialized:
        pass
    (finding,) = materialized.cleanup_findings
    assert (finding.code, finding.severity) == ("GUARD-CLEANUP-001", "warning")
    assert finding.location is not None
    assert finding.location.field == str(materialized.paths.directory)
    real(materialized.paths.directory)


@pytest.mark.usefixtures("home")
def test_a_subprocess_that_cannot_start_is_guard_worker_001(
    store: TempConfigStore, tmp_path: Path
) -> None:
    # B36b: the runner's own failure (here TOOL-MISSING-001) is "start-failed", no exception.
    config = process_config("ok", "3600")
    missing = tmp_path / ("missing.exe" if WINDOWS else "missing")
    with store.materialize(config) as materialized:
        result = real_worker.probe(materialized.paths, request_for(config), python=missing)
    assert result == worker_failure_finding("start-failed")


@pytest.mark.usefixtures("home")
def test_a_request_that_cannot_be_written_is_a_finding(store: TempConfigStore) -> None:
    # impl-rv Z1.2.4b r1, note 8: a second probe in the same directory meets the request
    # file of the first (O_EXCL); the answer is a finding, not an OSError.
    config = process_config("ok", "3600")
    with store.materialize(config) as materialized:
        (materialized.paths.directory / identity.REQUEST_FILE).write_bytes(b"{}")
        result = real_worker.probe(materialized.paths, request_for(config))
    assert result == worker_failure_finding("request-write")
    assert isinstance(result, Finding)
    assert str(materialized.paths.directory) not in result.message


def test_output_held_by_an_escaped_process_has_its_own_reason(
    store: TempConfigStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # impl-rv Z1.2.4b r1, note 8: TOOL-OUTPUT-002 is no longer "ended with an error".
    @real_worker.stand_in
    def held(*args: Any, **kwargs: Any) -> ToolRun:
        raise Failed(
            Finding(source="tools", severity="error", code="TOOL-OUTPUT-002", message="held")
        )

    monkeypatch.setattr(identity, "run_tool", held)
    result = _probe(store, process_config("ok", "3600"))
    assert result == worker_failure_finding("held-output")
    assert result != worker_failure_finding("exit-code")
