"""The Scaleway HTTP client takes no trust, route or key log from the environment (plan
Z1.2.5m; W-H4, W-H5, W-V10, W-V11, W-X3, W-X4, W-N3, W-N4, WM3, WM4; ADR-029 A2b).

scw_http_hostile_child.py runs with an environment built here (W-V11): the system minimum
and the hostile variables, nothing inherited from the runner and no ``PYTHON*``. It runs
without ``-I`` and ``-E`` (W-N3: they would hide ``SSLKEYLOGFILE`` from the ``ssl`` module),
with ``-P -s`` for the path (U12). Every hostile variable has its positive control in the
same process, so a variable that did nothing cannot make the client's assertion pass.
Certificates come from tls_certs.py into the test's temporary directory (W5, WM3).
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scw_guard_fixtures import ACCESS_KEY, SECRET_KEY
from tls_certs import hashed_directory, make_tls_files

CHILD = Path(__file__).with_name("scw_http_hostile_child.py")
WINDOWS = sys.platform == "win32"
# W-X4: whether the interpreter's OpenSSL loads OPENSSL_CONF, pinned per system from the
# measurements in plan.md; a change on any system fails here instead of passing both ways.
OPENSSL_CONF_LOADED = {"win32": True, "linux": True, "darwin": True}
CONF = """openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_section
[ssl_section]
system_default = system_default_section
[system_default_section]
MaxProtocol = TLSv1.2
"""
PROXY = "http://127.0.0.1:9"  # the child puts its proxy's port in its place


def hostile_environment(tmp: Path) -> dict[str, str]:
    file_ca = make_tls_files(tmp / "a", "infra-test-ca-file")
    dir_ca = make_tls_files(tmp / "b", "infra-test-ca-dir")
    (tmp / "openssl.cnf").write_text(CONF, encoding="utf-8", newline="\n")
    environ = {name: os.environ[name] for name in ("SYSTEMROOT",) if WINDOWS}
    environ.update(
        SSL_CERT_FILE=str(file_ca.ca),
        SSL_CERT_DIR=str(hashed_directory(dir_ca, tmp / "certs")),
        OPENSSL_CONF=str(tmp / "openssl.cnf"),
        SSLKEYLOGFILE=str(tmp / "keys.log"),
    )
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        environ[name] = PROXY
        if not WINDOWS:  # one variable on Windows, whatever the case
            environ[name.lower()] = PROXY
    return environ


@pytest.fixture(scope="module")
def child(tmp_path_factory: pytest.TempPathFactory, pytestconfig: pytest.Config) -> dict[str, Any]:
    tmp = tmp_path_factory.mktemp("hostile")
    environ = hostile_environment(tmp)
    assert not [name for name in environ if name.upper().startswith("PYTHON")]  # W-N3
    a, b = tmp / "a", tmp / "b"
    arguments = [str(a / "ca.pem"), str(a / "server.pem"), str(a / "server-key.pem")]
    arguments += [str(b / "server.pem"), str(b / "server-key.pem"), ACCESS_KEY, SECRET_KEY]
    try:
        run = subprocess.run(  # noqa: S603 (constant arguments, synthetic values)
            [sys.executable, "-P", "-s", str(CHILD), *arguments],
            env=environ,
            capture_output=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        pytest.fail(f"child past 120 s\nstdout: {error.stdout!r}\nstderr: {error.stderr!r}")
    if run.returncode:
        pytest.fail(f"child ended with {run.returncode}\nstdout: {run.stdout}\n{run.stderr}")
    report: dict[str, Any] = json.loads(run.stdout)
    report["keylog_text"] = (tmp / "keys.log").read_text(encoding="utf-8", errors="replace")
    # W-V10, W-X4: the per-system result goes to the job's log, past the capture, for plan.md.
    terminal = pytestconfig.pluginmanager.get_plugin("terminalreporter")
    if terminal is not None:
        summary = {k: v for k, v in report.items() if k != "keylog_text"}
        terminal.write_line(f"\nhostile-env {json.dumps(summary, sort_keys=True)}")
    return report


def test_the_child_reads_the_environment(child: dict[str, Any]) -> None:
    assert child["ignore_environment"] == 0  # W-N3


def test_the_default_store_does_not_take_the_hostile_cas(child: dict[str, Any]) -> None:
    legs = child["legs"]
    assert legs["default_store"] == "GUARD-API-001"
    assert legs["dir_server"] == "GUARD-API-001"
    # W-N4: the same server answers once its CA is given through the seam; the first leg
    # reached it over TCP and the client refused the handshake, so no request came.
    assert legs["explicit_cafile"] == 200
    first, second = legs["server_a"]
    assert (first["tcp"], first["handshake"], first["request"]) == (True, False, False)
    assert (second["handshake"], second["request"]) == (True, True)
    assert legs["server_b"] == [{"tcp": True, "handshake": False, "request": False}]


def test_the_hostile_cas_are_trusted_by_the_default_context(child: dict[str, Any]) -> None:
    # W-H4: SSL_CERT_FILE and SSL_CERT_DIR (<hash>.0, FM14) work in this process.
    assert child["controls"]["file_trusted"] is True
    assert child["controls"]["dir_trusted"] is True


def test_the_client_goes_past_the_proxy(child: dict[str, Any]) -> None:
    assert child["proxy_after_client"] == 0
    # The positive control: urllib.request takes the same variables to the "proxy".
    assert (child["controls"]["urllib_status"], child["controls"]["proxy"]) == (200, 1)


def test_the_client_writes_no_key_log(child: dict[str, Any]) -> None:
    # W-X3, D16: a file here would put SSLKEYLOGFILE under GUARD-ENV-006 on every system.
    assert child["keylog_after_client"] is False
    assert child["client_context"]["keylog_filename"] is None
    # W-N3: the default context writes it in the same process, so the variable is live.
    assert child["controls"]["keylog_bytes"] > 0
    assert "CLIENT_" in child["keylog_text"]


def test_openssl_conf_is_pinned_per_system(child: dict[str, Any]) -> None:
    # W-V10, W-X4: the ceiling of the file reaches the bare context where OpenSSL loads it;
    # GUARD-ENV-006 blocks the variable before any request either way (D18).
    loaded = child["bare_maximum_version"] == "TLSv1_2"
    assert loaded is OPENSSL_CONF_LOADED[sys.platform], child["bare_maximum_version"]
    assert child["client_context"]["maximum_version"] == child["bare_maximum_version"]


def test_the_client_context_keeps_its_trust(child: dict[str, Any]) -> None:
    context = child["client_context"]
    assert (context["verify_mode"], context["check_hostname"]) == ("CERT_REQUIRED", True)
    assert context["minimum_version"] == "TLSv1_2"
    assert context["hostile_ca_in_store"] is False
    assert context["x509_ca"] > 100  # certifi's store
    assert context["ciphers"] > 0
