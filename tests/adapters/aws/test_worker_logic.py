"""The logic of the guard's subprocess in the pytest process (plan Z1.2.4, D15, D-F6; B35,
B36, W4).

These tests run ``infra.adapters.aws.worker.logic`` in this process, so the network guard
of pytest (tests/network_guard.py) covers it: every test that loads credentials ends with
zero attempts to create a socket. The environment is the subprocess's: no AWS variables
from the station, the generated files and a home directory without an SSO token. The
``credential_process`` helpers are real processes (helper_process.py), started through
``GuardedPopen``. Since Z1.2.4c the subprocess goes on to GetCallerIdentity, so a test whose
credentials load runs under moto (``mock_aws``); B32 measured is B32c in test_worker_moto.py.
"""

import datetime
import io
import json
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import botocore.exceptions
import pytest
from aws_isolated import (
    BOTOCORE_READS_IN_LOCALE,
    HELPER,
    PYTHON,
    REGION,
    build,
    chain_config,
    process_config,
    request_for,
    sso_config,
)
from botocore.credentials import AssumeRoleProvider, ProcessProvider
from botocore.httpsession import get_cert_path
from botocore.loaders import Loader
from moto import mock_aws

import network_guard
from infra.adapters.aws.worker import logic
from infra.adapters.aws.worker.logic import (
    ALLOWED_METHODS,
    CLIENT_CONFIG,
    HELPER_OUTPUT_LIMIT,
    GuardedPopen,
    GuardedProviderBuilder,
    WorkerError,
    build_session,
    check_config,
    check_helper_output,
    guard_chain,
    replace_private,
)
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import ExpectedSections, IdentityFacts, IdentityRequest

pytestmark = BOTOCORE_READS_IN_LOCALE

NOW = datetime.datetime(2026, 11, 17, 12, 0, tzinfo=datetime.UTC)
Use = Callable[[IsolatedAwsConfig], Path]


@pytest.fixture
def use(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Use]:
    """The subprocess's environment in this process: no AWS_* or BOTO_* of the station,
    no AWS_EC2_METADATA_DISABLED (B35), a home directory without an SSO token, and the
    generated files written for the given configuration."""
    import os

    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "BOTO")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    # botocore computes the SSO token cache from the home directory at import time, so
    # without this the station's own ~/.aws/sso/cache would be read (Z1.2.4c).
    cache = str(home / ".aws" / "sso" / "cache")
    monkeypatch.setattr("botocore.credentials.SSOProvider._SSO_TOKEN_CACHE_DIR", cache)
    monkeypatch.setattr("botocore.tokens.SSOTokenProvider._SSO_TOKEN_CACHE_DIR", cache)
    directory = tmp_path / "generated"
    directory.mkdir()

    def write(config: IsolatedAwsConfig) -> Path:
        (directory / "config").write_text(config.config_text, encoding="ascii", newline="\n")
        (directory / "credentials").write_text("", encoding="ascii")
        monkeypatch.setenv("AWS_CONFIG_FILE", str(directory / "config"))
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(directory / "credentials"))
        monkeypatch.setenv("AWS_PROFILE", "infra")
        return directory

    yield write
    assert network_guard.ATTEMPTS == []


def _counting(calls: list[list[str]]) -> Callable[..., subprocess.Popen[bytes]]:
    def popen(args: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        calls.append(list(args))
        return subprocess.Popen(args, **kwargs)

    return popen


def test_main_refuses_wrong_arguments() -> None:
    assert logic.main([], io.BytesIO()) == 2


# --- the session (B35, N2, N5, Q5, D4) ---------------------------------------------------------


def test_the_chain_keeps_the_three_methods_in_order(use: Use) -> None:
    use(process_config("ok", "3600"))
    session = build_session(request_for(process_config("ok", "3600")))
    guarded = GuardedPopen(30)
    assert guard_chain(session, guarded, REGION) == list(ALLOWED_METHODS)
    providers = session.get_component("credential_provider").providers
    assert [provider.METHOD for provider in providers] == list(ALLOWED_METHODS)
    assert "env" not in [provider.METHOD for provider in providers]
    (process,) = [p for p in providers if isinstance(p, ProcessProvider)]
    assert process._popen is guarded  # type: ignore[attr-defined]
    (assume,) = [p for p in providers if isinstance(p, AssumeRoleProvider)]
    assert isinstance(assume._profile_provider_builder, GuardedProviderBuilder)  # type: ignore[attr-defined]


def test_a_renamed_private_attribute_stops_the_subprocess() -> None:
    # D-F6: setting an attribute botocore no longer reads would leave the helper unguarded.
    provider = ProcessProvider("infra", dict)
    replace_private(provider, "_popen", "guarded")
    assert provider._popen == "guarded"  # type: ignore[attr-defined]
    with pytest.raises(RuntimeError, match="botocore changed: ProcessProvider has no _popen_v2"):
        replace_private(provider, "_popen_v2", "guarded")


def test_an_unexpected_chain_stops_the_subprocess(use: Use) -> None:
    use(process_config("ok", "3600"))
    session = build_session(request_for(process_config("ok", "3600")))
    resolver = session.get_component("credential_provider")
    resolver.providers = [p for p in resolver.providers if p.METHOD != "sso"]
    with pytest.raises(RuntimeError, match="unexpected credential chain"):
        guard_chain(session, GuardedPopen(30), REGION)


def test_without_a_source_the_session_does_not_reach_imds(use: Use) -> None:
    # N7, T2, Q4, S3: AWS_EC2_METADATA_DISABLED is not set here, so an unfiltered chain
    # would try the instance metadata service; the filtered one finds nothing, offline.
    config = build({"infra": {}})
    use(config)
    assert logic.run(request_for(config)) == IdentityFacts(
        error_step="credentials", error="no-credentials"
    )
    assert network_guard.ATTEMPTS == []


def test_no_sso_token_ends_before_any_request(use: Use) -> None:
    config = sso_config()
    use(config)
    assert logic.run(request_for(config)) == IdentityFacts(
        error_step="credentials", error="sso-token-missing"
    )


def test_the_data_loader_reads_only_botocore_models(use: Use) -> None:
    # N2: ~/.aws/models in the home directory would still be read by default (F61).
    use(process_config("ok", "3600"))
    session = build_session(request_for(process_config("ok", "3600")))
    assert session.get_component("data_loader").search_paths == [Loader.BUILTIN_DATA_PATH]


def test_clients_get_no_proxy_fixed_timeouts_and_the_package_ca_bundle(use: Use) -> None:
    # N5, Q5, D4: proxies={} (the system proxy), timeouts, retries; verify is the bundle in
    # the packages of the environment (certifi or botocore's cacert.pem).
    use(process_config("ok", "3600"))
    session = build_session(request_for(process_config("ok", "3600")))
    assert session.get_default_client_config() is CLIENT_CONFIG
    client = session.create_client(
        "sts",
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
        aws_secret_access_key="fake",  # noqa: S106 (a fake value)
    )
    config = client.meta.config
    assert (config.proxies, config.connect_timeout, config.read_timeout) == ({}, 10, 30)
    assert config.retries == {"mode": "standard", "total_max_attempts": 3}
    assert client.meta.region_name == REGION
    http = client._endpoint.http_session
    assert http._verify is True
    assert http._proxy_config._proxies == {}
    bundle = Path(str(get_cert_path(True))).resolve()
    packages = Path(botocore.__file__).resolve().parents[1]
    assert bundle.is_relative_to(packages), bundle


# --- full_config against the generator (S1, V5) ------------------------------------------------


class _Session:
    def __init__(self, full: dict[str, Any] | Exception) -> None:
        self._full = full

    @property
    def full_config(self) -> dict[str, Any]:
        if isinstance(self._full, Exception):
            raise self._full
        return self._full


PROFILES = {"infra": {"credential_process": "/x/y", "region": REGION}}
EXPECTED: ExpectedSections = {"profiles": PROFILES, "sso_sessions": {}}
FULL: dict[str, Any] = {"profiles": PROFILES, "sso_sessions": {}}


@pytest.mark.parametrize(
    "full",
    [
        pytest.param({**FULL, "services": {"s": {}}}, id="services"),
        pytest.param({**FULL, "services": {}, "extra": {}}, id="top-level-key"),
        pytest.param(
            {"profiles": {"infra": {"credential_process": "/x/z", "region": REGION}}},
            id="changed-value",
        ),
        pytest.param(
            {
                "profiles": {
                    "infra": {"credential_process": "/x/y", "region": REGION},
                    "other": {},
                },
                "sso_sessions": {},
                "services": {},
            },
            id="added-section",
        ),
        pytest.param(
            {
                "profiles": {
                    "infra": {"credential_process": "/x/y", "region": REGION, "x": "1"},
                },
                "sso_sessions": {},
                "services": {},
            },
            id="added-key",
        ),
        pytest.param(botocore.exceptions.ConfigParseError(path="config"), id="parse-error"),
    ],
)
def test_a_config_other_than_the_generated_one_is_a_mismatch(
    full: dict[str, Any] | Exception,
) -> None:
    with pytest.raises(WorkerError) as error:
        check_config(_Session(full), EXPECTED)
    assert error.value.kind == "config-mismatch"


def test_the_generated_config_passes() -> None:
    check_config(_Session({**FULL, "services": {}}), EXPECTED)


def test_a_changed_value_in_the_file_is_a_mismatch_before_the_helper(
    use: Use, tmp_path: Path
) -> None:
    marker = tmp_path / "sentinel"
    config = process_config("sentinel", marker)
    directory = use(config)
    path = directory / "config"
    path.write_text(path.read_text(encoding="ascii").replace(REGION, "eu-central-1"), "ascii")
    assert logic.run(request_for(config)) == IdentityFacts(
        error_step="credentials", error="config-mismatch"
    )
    assert not marker.exists()


# --- the helper's result before botocore (B36, V9) -----------------------------------------


def _helper(data: dict[str, Any]) -> bytes:
    return json.dumps(data).encode()


GOOD = {"Version": 1, "AccessKeyId": "ASIAEXAMPLE", "SecretAccessKey": "fake"}


@pytest.mark.parametrize(
    ("stdout", "kind"),
    [
        pytest.param(b"not json", "process-failed", id="not-json"),
        pytest.param(b"\xff", "process-failed", id="not-utf8"),
        pytest.param(b"[1]", "process-failed", id="not-an-object"),
        # impl-rv Z1.2.4b r2, note 2: nesting deep enough for RecursionError, within 1 MiB.
        pytest.param(b"[" * 200_000, "process-failed", id="deeply-nested"),
        pytest.param(b'{"a":' * 100_000, "process-failed", id="deeply-nested-objects"),
        pytest.param(_helper({**GOOD, "Version": None}), "process-failed", id="no-version"),
        pytest.param(_helper({**GOOD, "Version": "1"}), "process-failed", id="version-text"),
        pytest.param(_helper({**GOOD, "Version": True}), "process-failed", id="version-bool"),
        pytest.param(_helper({**GOOD, "Version": 2}), "process-failed", id="version-2"),
        pytest.param(_helper({**GOOD, "AccessKeyId": ""}), "process-failed", id="no-key"),
        # impl-rv Z1.2.4b r1, note 7 (a): the shape of the key before CredentialInfo.
        pytest.param(_helper({**GOOD, "AccessKeyId": "ASI"}), "process-failed", id="key-short"),
        pytest.param(
            _helper({**GOOD, "AccessKeyId": "asiaexample"}), "process-failed", id="key-lower"
        ),
        pytest.param(
            _helper({**GOOD, "AccessKeyId": "AS-AEXAMPLE"}), "process-failed", id="key-dash"
        ),
        pytest.param(
            _helper({**GOOD, "AccessKeyId": "ASIA EXAMPLE"}), "process-failed", id="key-space"
        ),
        pytest.param(
            _helper({**GOOD, "AccessKeyId": "ASIA\u00c9XAMPLE"}), "process-failed", id="key-utf8"
        ),
        pytest.param(_helper({**GOOD, "SecretAccessKey": 1}), "process-failed", id="bad-secret"),
        pytest.param(_helper({**GOOD, "SessionToken": 1}), "process-failed", id="bad-token"),
        pytest.param(_helper({**GOOD, "Expiration": 1}), "process-failed", id="expiry-number"),
        pytest.param(
            _helper({**GOOD, "Expiration": "tomorrow"}), "process-failed", id="expiry-text"
        ),
        pytest.param(
            _helper({**GOOD, "Expiration": "2026-11-17T13:00:00"}),
            "process-failed",
            id="expiry-without-zone",
        ),
        pytest.param(
            _helper({**GOOD, "Expiration": "2026-11-17T11:59:00Z"}),
            "credentials-expired",
            id="expiry-in-the-past",
        ),
        pytest.param(
            _helper({**GOOD, "Expiration": "2026-11-17T12:00:00+00:00"}),
            "credentials-expired",
            id="expiry-now",
        ),
    ],
)
def test_a_bad_helper_result(stdout: bytes, kind: str) -> None:
    with pytest.raises(WorkerError) as error:
        check_helper_output(stdout, NOW)
    assert error.value.kind == kind


@pytest.mark.parametrize(
    "expiration",
    [None, "2026-11-17T13:00:00Z", "2026-11-17T14:00:00+01:00", "2026-11-17T12:05:00+00:00"],
)
def test_a_good_helper_result(expiration: str | None) -> None:
    data = dict(GOOD) if expiration is None else {**GOOD, "Expiration": expiration}
    check_helper_output(_helper(data), NOW)


@pytest.mark.parametrize("key", ["ASIA", "AKIAIOSFODNN7EXAMPLE", "ASIA_example_0"])
def test_a_good_key_shape(key: str) -> None:
    check_helper_output(_helper({**GOOD, "AccessKeyId": key}), NOW)


class _FakeProcess:
    stderr = None

    def __init__(self, stdout: bytes = b"", returncode: int = 0, hang: bool = False) -> None:
        self._stdout = stdout
        self.stdout = io.BytesIO(stdout)
        self.returncode = returncode
        self._hang = hang
        self.killed = False
        self.reaped = False

    def wait(self, timeout: float | None = None) -> int:
        if self._hang and not self.killed:
            time.sleep(timeout or 0)
            raise subprocess.TimeoutExpired("helper", timeout or 0)
        self.reaped = self.killed
        return self.returncode

    def kill(self) -> None:
        self.killed = True


def test_the_helper_runs_with_closed_stdin_and_its_limit() -> None:
    seen: dict[str, Any] = {}
    process = _FakeProcess(_helper({**GOOD, "Expiration": "2026-11-17T13:00:00Z"}))

    def popen(args: list[str], **kwargs: Any) -> _FakeProcess:
        seen.update(kwargs, args=args)
        return process

    guarded = GuardedPopen(7.5, lambda: NOW, popen)  # type: ignore[arg-type]
    finished = guarded(["/x/helper", "--a"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert finished.communicate()[0] == process._stdout
    assert finished.returncode == 0
    assert seen["args"] == ["/x/helper", "--a"]
    assert seen["stdin"] == subprocess.DEVNULL
    assert seen["stdout"] == subprocess.PIPE
    assert seen["stderr"] == subprocess.DEVNULL
    assert guarded.calls == 1


@pytest.mark.parametrize(
    ("process", "kind"),
    [
        pytest.param(_FakeProcess(returncode=1), "process-failed", id="exit-code"),
        pytest.param(_FakeProcess(hang=True), "process-timeout", id="timeout"),
        pytest.param(_FakeProcess(_helper({**GOOD, "Version": 9})), "process-failed", id="bad"),
        pytest.param(
            _FakeProcess(b"x" * (HELPER_OUTPUT_LIMIT + 1)), "process-failed", id="too-much-output"
        ),
        pytest.param(
            _FakeProcess(b"x" * (HELPER_OUTPUT_LIMIT + 1), hang=True),
            "process-failed",
            id="too-much-output-and-still-running",
        ),
    ],
)
def test_a_failing_helper(process: _FakeProcess, kind: str) -> None:
    guarded = GuardedPopen(1, lambda: NOW, lambda *a, **k: process)  # type: ignore[arg-type]
    with pytest.raises(WorkerError) as error:
        guarded(["/x/helper"])
    assert error.value.kind == kind
    # A helper still running is killed and reaped; one that ended is not killed.
    assert process.killed == process.reaped == process._hang
    assert process.stdout.closed


def test_a_helper_with_too_much_output_is_stopped_before_its_limit() -> None:
    # impl-rv Z1.2.4b r1, note 7 (b): a real helper writes 2 MiB and then sleeps; the
    # output limit ends it long before the 30-second limit, without reading the rest.
    guarded = GuardedPopen(30, lambda: NOW)
    started = time.monotonic()
    with pytest.raises(WorkerError) as error:
        guarded([str(PYTHON), "-I", str(HELPER), "flood"])
    assert error.value.kind == "process-failed"
    assert time.monotonic() - started < 15


def test_a_helper_that_cannot_start() -> None:
    def popen(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError(2, "missing")

    with pytest.raises(WorkerError) as error:
        GuardedPopen(1, lambda: NOW, popen)(["/x/missing"])
    assert error.value.kind == "process-failed"


@pytest.mark.parametrize(
    ("args", "kind"),
    [
        (["fail"], "process-failed"),
        (["no-tz"], "process-failed"),
        (["expired"], "credentials-expired"),
    ],
)
def test_run_maps_the_helper_kinds(use: Use, args: list[str], kind: str) -> None:
    config = process_config(*args)
    use(config)
    assert logic.run(request_for(config)) == IdentityFacts(error_step="credentials", error=kind)


# --- the helper in the refresh window and in a source_profile chain (W4, Q3, D-F6) ---------


def test_a_helper_in_the_refresh_window_is_guarded_on_both_calls(use: Use, tmp_path: Path) -> None:
    # W4 (R16): an Expiration 5 minutes ahead makes botocore call the helper twice.
    # Z1.2.4c: two calls in the credentials step and a third when GetCallerIdentity is
    # signed (botocore 1.43.127 refreshes in the mandatory window); every call is guarded.
    count = tmp_path / "count"
    calls: list[list[str]] = []
    config = process_config("ok", "300", count)
    use(config)
    with mock_aws():
        facts = logic.run(request_for(config), popen=_counting(calls))
    assert facts.error is None, facts
    assert len(calls) == 3
    assert count.read_text(encoding="utf-8").splitlines() == ["call"] * len(calls)


def test_the_source_profile_helper_is_guarded_on_both_calls(use: Use, tmp_path: Path) -> None:
    # W4, D-F6: the providers of a source_profile come from GuardedProviderBuilder, so both
    # calls of a refreshing helper go through the limit and the result check.
    count = tmp_path / "count"
    config = chain_config("ok", "300", count)
    use(config)
    session = build_session(request_for(config))
    calls: list[list[str]] = []
    guarded = GuardedPopen(30, popen=_counting(calls))
    providers = GuardedProviderBuilder(session, guarded, REGION).providers("infra-1", True)
    assert [p.METHOD for p in providers] == ["sso", "custom-process"]
    (process,) = [p for p in providers if isinstance(p, ProcessProvider)]
    assert process._popen is guarded  # type: ignore[attr-defined]
    credentials = process.load()
    assert credentials is not None
    assert str(credentials.get_frozen_credentials().access_key).startswith("ASIA")
    assert guarded.calls == 2
    assert len(calls) == 2


@pytest.mark.parametrize(
    ("args", "kind"),
    [
        (["expired"], "credentials-expired"),
        (["bad-json"], "process-failed"),
        (["sleep", "20"], "process-timeout"),
    ],
)
def test_the_source_profile_helper_fails_before_assume_role(
    use: Use, args: list[str], kind: str
) -> None:
    # Q3: the helper of infra-1 runs before AssumeRole, so its failure ends the step offline.
    config = chain_config(*args)
    use(config)
    facts = logic.run(request_for(config, timeout=1))
    assert facts == IdentityFacts(error_step="credentials", error=kind)


def test_the_source_profile_helper_gets_a_closed_stdin(use: Use, tmp_path: Path) -> None:
    report = tmp_path / "stdin"
    config = chain_config("stdin", report)
    use(config)
    facts = logic.run(request_for(config))
    assert facts == IdentityFacts(error_step="credentials", error="process-failed")
    assert report.read_text(encoding="utf-8") == "0"


def test_the_request_limit_reaches_the_helper(use: Use) -> None:
    config = process_config("sleep", "20")
    use(config)
    request: IdentityRequest = request_for(config, timeout=1)
    assert request.process_timeout_s == 1
    assert logic.run(request) == IdentityFacts(error_step="credentials", error="process-timeout")


def test_the_test_helper_runs_from_a_path_with_a_space(use: Use, tmp_path: Path) -> None:
    # W5: the subprocess tests build credential_process with quoted parts (D30), so they
    # do not depend on spaces in the interpreter's or tmp_path's location.
    spaced = tmp_path / "dir with space"
    spaced.mkdir()
    helper = spaced / "helper process.py"
    helper.write_bytes(HELPER.read_bytes())
    command = " ".join(f'"{part}"' for part in (PYTHON, "-I", helper, "ok", "3600"))
    config = build({"infra": {"credential_process": command}})
    use(config)
    with mock_aws():
        facts = logic.run(request_for(config))
    assert facts.error is None, facts
    assert facts.credentials is not None
