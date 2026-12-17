"""The rules on infra's environment for a Scaleway stage (plan Z1.2.5j, J10; W1, W-R5, W-P5,
W-P6, W-J4).

Every variable of the SDK and the provider from F40 (Z1.2.7, F62) blocks; ``SCW_PROFILE``
and ``SCW_CONFIG_PATH`` do not. The configuration file is where the SDK reads it
(``scaleway-sdk-go`` ``7c38d6fc4f3c``, ``scw/path.go:48-82``, ``scw/config.go:212-232``), or
the variable that gives the path is ``GUARD-ENV-005``. No value reaches a message.
"""

import pytest

from infra.domain.guard.aws_env import AWS_TLS
from infra.domain.guard.scw_env import SCW_TLS, ConfigPaths, config_paths, scw_env_findings
from infra.domain.results import Finding

# F40/F62: the variables of the SDK's profile, their deprecated names and the others it reads.
SDK_VARIABLES = (
    *("SCW_ACCESS_KEY", "SCW_SECRET_KEY", "SCW_DEFAULT_ORGANIZATION_ID"),
    *("SCW_DEFAULT_PROJECT_ID", "SCW_DEFAULT_REGION", "SCW_DEFAULT_ZONE", "SCW_API_URL"),
    *("SCW_S3_ENDPOINT", "SCW_S3_USE_PATH_STYLE", "SCW_INSECURE", "SCW_USER_AGENT"),
    *("SCALEWAY_ACCESS_KEY", "SCALEWAY_SECRET_KEY", "SCW_TOKEN", "SCALEWAY_TOKEN"),
    *("SCW_ORGANIZATION", "SCALEWAY_ORGANIZATION", "SCW_REGION", "SCALEWAY_REGION"),
    *("SCW_TLSVERIFY", "SCW_CACHE_DIR", "SCW_ENABLE_BETA", "SCW_DEBUG"),
)
VALUE = "do-not-print-this-value"
HOME = {"HOME": "/home/u"}
WHOME = {"USERPROFILE": "C:\\Users\\u"}


def codes(environ: dict[str, str], windows: bool = False) -> list[str]:
    return [finding.code for finding in scw_env_findings(environ, windows)]


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("name", SDK_VARIABLES)
def test_every_variable_of_the_sdk_blocks(name: str, windows: bool) -> None:
    (finding,) = scw_env_findings({**(WHOME if windows else HOME), name: VALUE}, windows)
    assert (finding.code, finding.severity, finding.location) == ("GUARD-ENV-004", "blocked", None)
    assert name in finding.message
    assert VALUE not in finding.message


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("name", ["SCW_PROFILE", "SCW_CONFIG_PATH", "SCWX", "MY_SCW_KEY"])
def test_the_allowed_variables_and_other_names_pass(name: str, windows: bool) -> None:
    path = "C:\\scw\\config.yaml" if windows else "/abs/config.yaml"
    assert codes({**(WHOME if windows else HOME), name: path}, windows) == []


def test_names_compare_without_case_on_windows_only() -> None:
    assert codes({**WHOME, "scw_api_url": VALUE}, windows=True) == ["GUARD-ENV-004"]
    assert codes({**HOME, "scw_api_url": VALUE}, windows=False) == []
    allowed = {**WHOME, "Scw_Profile": "plan", "scw_config_path": "C:\\scw\\config.yaml"}
    assert codes(allowed, windows=True) == []


def test_all_names_in_one_finding_escaped() -> None:
    environ = {**HOME, "SCW_DEBUG": "1", "SCW_ACCESS_KEY": VALUE, "SCW_\x1b[31mX": VALUE}
    (finding,) = scw_env_findings(environ, False)
    assert "SCW_\\u001b[31mX, SCW_ACCESS_KEY, SCW_DEBUG." in finding.message
    assert "\x1b" not in finding.message


def test_the_tls_lists_of_a_scaleway_stage_are_the_sum() -> None:
    # J2: A2b's ALL_PROXY on top of the AWS lists; the findings come from the AWS phase.
    assert SCW_TLS.trust == AWS_TLS.trust
    assert SCW_TLS.proxy == (*AWS_TLS.proxy, "ALL_PROXY", "all_proxy")
    assert codes({**HOME, "ALL_PROXY": "socks5://p.invalid", "SSL_CERT_FILE": "/ca"}) == []


# --- the configuration file as the SDK finds it (FJ1, FJ2; W-R5, W-P5) ------------------------

POSIX_DEFAULT = ConfigPaths(
    "/home/u/.config/scw/config.yaml", "/home/u/.config/scw/config.yml", "HOME"
)
FOUND = [
    pytest.param(HOME, False, POSIX_DEFAULT, id="home"),
    pytest.param(
        {**HOME, "SCW_CONFIG_PATH": "", "XDG_CONFIG_HOME": ""}, False, POSIX_DEFAULT, id="empty"
    ),
    pytest.param(
        {**HOME, "XDG_CONFIG_HOME": "/xdg"},
        False,
        ConfigPaths("/xdg/scw/config.yaml", "/xdg/scw/config.yml", "XDG_CONFIG_HOME"),
        id="xdg",
    ),
    pytest.param(
        {**HOME, "XDG_CONFIG_HOME": "/xdg", "SCW_CONFIG_PATH": "/etc/scw.yaml"},
        False,
        ConfigPaths("/etc/scw.yaml", None, "SCW_CONFIG_PATH"),
        id="explicit-without-yml",
    ),
    pytest.param(
        {"HOME": "/"},
        False,
        ConfigPaths("/.config/scw/config.yaml", "/.config/scw/config.yml", "HOME"),
        id="root-home",
    ),
    pytest.param(
        {**WHOME, "HOME": "/ignored"},
        True,
        ConfigPaths(
            "C:\\Users\\u\\.config\\scw\\config.yaml",
            "C:\\Users\\u\\.config\\scw\\config.yml",
            "USERPROFILE",
        ),
        id="windows-home",
    ),
    pytest.param(
        {**WHOME, "xdg_config_home": "D:\\"},
        True,
        ConfigPaths("D:\\scw\\config.yaml", "D:\\scw\\config.yml", "XDG_CONFIG_HOME"),
        id="windows-xdg-root",
    ),
]
# (environment, windows, the variable of GUARD-ENV-005): never a path the SDK would not read.
BLOCKED = [
    ({**HOME, "SCW_CONFIG_PATH": "~/scw.yaml"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "SCW_CONFIG_PATH": "$HOME/x"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "SCW_CONFIG_PATH": "relative/config.yaml"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "SCW_CONFIG_PATH": "/a/./config.yaml"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "SCW_CONFIG_PATH": "/a//config.yaml"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "SCW_CONFIG_PATH": "//a/config.yaml"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "SCW_CONFIG_PATH": "/a/\x00/config.yaml"}, False, "SCW_CONFIG_PATH"),
    ({**HOME, "XDG_CONFIG_HOME": "cfg"}, False, "XDG_CONFIG_HOME"),
    ({**HOME, "XDG_CONFIG_HOME": "/a/../b"}, False, "XDG_CONFIG_HOME"),
    ({**HOME, "XDG_CONFIG_HOME": "/xdg/"}, False, "XDG_CONFIG_HOME"),
    ({}, False, "HOME"),
    ({"HOME": ""}, False, "HOME"),
    ({"HOME": "home/u"}, False, "HOME"),
    ({"HOME": "/home/u/.."}, False, "HOME"),
    ({**WHOME, "SCW_CONFIG_PATH": "C:scw.yaml"}, True, "SCW_CONFIG_PATH"),
    ({**WHOME, "SCW_CONFIG_PATH": "\\scw\\config.yaml"}, True, "SCW_CONFIG_PATH"),
    ({**WHOME, "SCW_CONFIG_PATH": "C:/scw/config.yaml"}, True, "SCW_CONFIG_PATH"),
    ({**WHOME, "SCW_CONFIG_PATH": "C:\\scw\\\\config.yaml"}, True, "SCW_CONFIG_PATH"),
    ({**WHOME, "XDG_CONFIG_HOME": "\\\\server\\share"}, True, "XDG_CONFIG_HOME"),
    ({"USERPROFILE": "C:\\Users\\u\\"}, True, "USERPROFILE"),
    ({"HOME": "/home/u"}, True, "USERPROFILE"),
]


@pytest.mark.parametrize(("environ", "windows", "expected"), FOUND)
def test_the_path_is_the_sdks(
    environ: dict[str, str], windows: bool, expected: ConfigPaths
) -> None:
    assert config_paths(environ, windows) == expected
    assert codes(environ, windows) == []


@pytest.mark.parametrize(("environ", "windows", "name"), BLOCKED)
def test_a_path_the_sdk_could_read_elsewhere_blocks(
    environ: dict[str, str], windows: bool, name: str
) -> None:
    found = config_paths(environ, windows)
    assert not isinstance(found, ConfigPaths)
    assert (found.code, found.severity) == ("GUARD-ENV-005", "blocked")
    assert found.location is not None
    assert found.location.field == name
    assert scw_env_findings(environ, windows) == [found]
    for value in environ.values():
        assert not value or value not in found.message.replace(name, "")


def test_xdg_does_not_block_when_scw_config_path_gives_the_path() -> None:
    # W-P6: XDG_CONFIG_HOME is allowed (A2b) and gives no path next to SCW_CONFIG_PATH.
    explicit = {**HOME, "SCW_CONFIG_PATH": "/etc/scw.yaml", "XDG_CONFIG_HOME": "relative"}
    assert codes(explicit) == []
    del explicit["SCW_CONFIG_PATH"]
    assert codes(explicit) == ["GUARD-ENV-005"]


def test_on_windows_the_path_finding_asks_for_a_drive_letter() -> None:
    # impl-rv Z1.2.5j r1, note 3: a home directory on a network share is a UNC path.
    unc = config_paths({"USERPROFILE": "\\\\server\\share\\user"}, windows=True)
    posix = config_paths({"HOME": "home/user"}, windows=False)
    assert isinstance(unc, Finding) and isinstance(posix, Finding)
    assert "drive letter" in unc.message
    assert "drive letter" not in posix.message


# --- OpenSSL configuration variables (plan Z1.2.5h, D18; plan Z1.2.5m, W-X7) -----------------

OPENSSL = ("OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES", "OPENSSL_ENGINES")


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("content", [VALUE, ""], ids=["set", "empty"])
@pytest.mark.parametrize("name", OPENSSL)
def test_every_openssl_variable_blocks_even_empty(name: str, content: str, windows: bool) -> None:
    (finding,) = scw_env_findings({**(WHOME if windows else HOME), name: content}, windows)
    assert (finding.code, finding.severity, finding.location) == ("GUARD-ENV-006", "blocked", None)
    assert f"stage: {name}. Unset" in finding.message
    assert VALUE not in finding.message


def test_all_openssl_variables_in_one_finding_with_the_fix_for_one_command() -> None:
    environ = {**HOME, **dict.fromkeys(OPENSSL, VALUE)}
    (finding,) = scw_env_findings(environ, False)
    assert f"stage: {', '.join(sorted(OPENSSL))}. Unset" in finding.message
    assert "env -u OPENSSL_CONF -u OPENSSL_CONF_INCLUDE -u OPENSSL_MODULES" in finding.message
    assert "Remove-Item Env:OPENSSL_CONF, Env:OPENSSL_CONF_INCLUDE," in finding.message
    assert VALUE not in finding.message


def test_openssl_names_compare_without_case_on_windows_only() -> None:
    assert codes({**WHOME, "openssl_conf": VALUE}, windows=True) == ["GUARD-ENV-006"]
    assert codes({**WHOME, "OpenSSL_Modules": ""}, windows=True) == ["GUARD-ENV-006"]
    assert codes({**HOME, "openssl_conf": VALUE}, windows=False) == []


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize(
    "name", ["OPENSSL_CONFX", "MY_OPENSSL_CONF", "OPENSSL", "SSLKEYLOGFILE", "OPENSSL_DIR"]
)
def test_similar_names_do_not_block(name: str, windows: bool) -> None:
    assert codes({**(WHOME if windows else HOME), name: VALUE}, windows) == []


def test_the_openssl_finding_names_the_variable_as_spelled() -> None:
    # W-X7: the name found goes through listed; a name with control characters never matches.
    assert codes({**WHOME, "OPENSSL_CONF\x1b": VALUE}, True) == []
    (finding,) = scw_env_findings({**WHOME, "OpenSSL_Conf": VALUE}, True)
    assert "stage: OpenSSL_Conf. Unset" in finding.message


def test_the_openssl_finding_comes_with_the_other_findings() -> None:
    environ = {"OPENSSL_CONF": VALUE, "SCW_API_URL": VALUE}
    assert codes(environ) == ["GUARD-ENV-004", "GUARD-ENV-006", "GUARD-ENV-005"]
