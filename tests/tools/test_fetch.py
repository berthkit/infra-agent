"""Installing the archive tools of tools.lock.yaml for the image (plan Z1.1.6a, P1).

No network: archives are built in memory and ``download`` is replaced.
"""

import ssl
import stat
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest
from fake_releases import Releases, archive, sha

from infra.adapters.tools import _fetch
from infra.adapters.tools._fetch import FetchError, archive_url, fetch, install, platform_for
from infra.adapters.tools.lock import Platform, ToolsLock, load_lock

PLATFORM: Platform = "linux_amd64"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(url: str) -> bytes:
        msg = f"unit tests must not download {url}"
        raise AssertionError(msg)

    monkeypatch.setattr(_fetch, "_download", refuse)


_sha = sha
_archive = archive


@pytest.fixture
def releases() -> Releases:
    return Releases(PLATFORM)


def test_installs_every_archive_tool(releases: Releases, tmp_path: Path) -> None:
    bin_dir, plugins = tmp_path / "bin", tmp_path / "plugins"
    installed = install(releases.lock, PLATFORM, bin_dir, plugins, download=releases.download)
    ruleset = plugins / "github.com/terraform-linters/tflint-ruleset-aws/0.50.0/tflint-ruleset-aws"
    assert sorted(installed) == sorted(
        [bin_dir / "conftest", bin_dir / "infracost", bin_dir / "tflint", bin_dir / "tofu", ruleset]
    )
    assert (bin_dir / "infracost").read_bytes() == b"fake infracost"  # renamed from its member
    assert ruleset.read_bytes() == b"fake tflint-ruleset-aws"
    assert not (bin_dir / "checkov").exists()  # PyPI: installed from its own lock
    assert not any("checkov" in url for url in releases.urls)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_installed_tools_are_executable(releases: Releases, tmp_path: Path) -> None:
    for path in install(
        releases.lock, PLATFORM, tmp_path / "bin", tmp_path / "plugins", download=releases.download
    ):
        assert path.stat().st_mode & stat.S_IXUSR


def test_wrong_archive_checksum_is_refused(releases: Releases) -> None:
    entry = releases.lock.tools["tofu"]
    assert entry.platforms is not None
    name = entry.platforms[PLATFORM].archive.name
    releases.assets[name] = releases.assets[name] + b"tampered"
    with pytest.raises(FetchError, match=r"tofu: .*has sha256 .*tools\.lock\.yaml pins"):
        fetch("tofu", entry, PLATFORM, download=releases.download)


def test_wrong_binary_checksum_is_refused(releases: Releases) -> None:
    base: dict[str, Any] = releases.lock.model_dump(by_alias=True)
    pinned = base["tools"]["conftest"]["platforms"][PLATFORM]
    other = _archive(pinned["archive"]["name"], pinned["binary"]["member"], b"other binary")
    releases.assets[pinned["archive"]["name"]] = other
    pinned["archive"]["sha256"] = _sha(other)  # the archive matches, the binary does not
    entry = ToolsLock.model_validate(base).tools["conftest"]
    with pytest.raises(FetchError, match=r"conftest: conftest has sha256"):
        fetch("conftest", entry, PLATFORM, download=releases.download)


def test_missing_member_is_refused(releases: Releases) -> None:
    base: dict[str, Any] = releases.lock.model_dump(by_alias=True)
    pinned = base["tools"]["tflint"]["platforms"][PLATFORM]
    data = _archive(pinned["archive"]["name"], "something-else", b"x")
    releases.assets[pinned["archive"]["name"]] = data
    pinned["archive"]["sha256"] = _sha(data)
    entry = ToolsLock.model_validate(base).tools["tflint"]
    with pytest.raises(FetchError, match="cannot read tflint"):
        fetch("tflint", entry, PLATFORM, download=releases.download)


@pytest.mark.parametrize(("arch", "platform"), [("amd64", "linux_amd64"), ("arm64", "linux_arm64")])
def test_platform_for_docker_arches(arch: str, platform: str) -> None:
    assert platform_for(arch) == platform


@pytest.mark.parametrize("arch", ["x86_64", "386", "", "windows"])
def test_unknown_arch_is_refused(arch: str) -> None:
    with pytest.raises(FetchError, match="unsupported architecture"):
        platform_for(arch)


@pytest.mark.parametrize("platform", ["linux_amd64", "linux_arm64"])
def test_archive_urls_of_the_shipped_lock(platform: Platform) -> None:
    lock = load_lock()
    for name, entry in lock.tools.items():
        if entry.platforms is None:
            with pytest.raises(FetchError, match="no platform archives"):
                archive_url(entry, platform)
            continue
        url = archive_url(entry, platform)
        assert url.startswith("https://github.com/"), name
        assert "/releases/download/" in url
        assert url.endswith("/" + entry.platforms[platform].archive.name)


def test_non_release_url_is_refused() -> None:
    base: dict[str, Any] = load_lock().model_dump(by_alias=True)
    base["tools"]["tofu"]["release"] = "https://github.com/opentofu/opentofu/archive/main"
    entry = ToolsLock.model_validate(base).tools["tofu"]
    with pytest.raises(FetchError, match="not a GitHub release download URL"):
        archive_url(entry, PLATFORM)


def test_main_reports_a_fetch_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def refuse(url: str) -> bytes:
        raise FetchError(f"{url}: offline")

    monkeypatch.setattr(_fetch, "_download", refuse)
    code = _fetch.main(
        ["--arch", "amd64", "--bin", str(tmp_path / "b"), "--plugins", str(tmp_path / "p")]
    )
    assert code == 1
    assert "error: " in capsys.readouterr().err


# --- Z1.1.10b: kinds of errors, limits, names and all or nothing ----------------------


def test_a_changed_archive_is_a_checksum_error(releases: Releases) -> None:
    releases.tamper("tofu")
    entry = releases.lock.tools["tofu"]
    with pytest.raises(FetchError) as error:
        fetch("tofu", entry, PLATFORM, download=releases.download)
    assert error.value.kind == "checksum"


def test_install_is_all_or_nothing(releases: Releases, tmp_path: Path) -> None:
    # tflint comes third in name order: conftest and infracost are already checked.
    releases.tamper("tflint")
    bin_dir, plugins = tmp_path / "bin", tmp_path / "plugins"
    with pytest.raises(FetchError, match="tflint"):
        install(releases.lock, PLATFORM, bin_dir, plugins, download=releases.download)
    assert sorted(p.name for p in bin_dir.iterdir()) == []  # no tool and no temporary file


class _Response:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self, size: int) -> bytes:
        return self.body[:size]

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def _opener_returning(result: object) -> object:
    class Opener:
        def open(self, url: str, timeout: float) -> object:
            if isinstance(result, BaseException):
                raise result
            return result

    return Opener()


def _real_download(monkeypatch: pytest.MonkeyPatch, result: object) -> Any:
    monkeypatch.undo()  # the autouse fixture replaced _download
    monkeypatch.setattr(_fetch, "_opener", lambda: _opener_returning(result))
    return _fetch._download


def test_download_limits_the_size(monkeypatch: pytest.MonkeyPatch) -> None:
    download = _real_download(monkeypatch, _Response(b"x" * 16))
    monkeypatch.setattr(_fetch, "DOWNLOAD_LIMIT", 8)
    with pytest.raises(FetchError, match="larger than 8 bytes") as error:
        download("https://github.com/o/r/releases/download/v1/a.zip")
    assert error.value.kind == "download"


def test_network_errors_are_download_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    download = _real_download(monkeypatch, ConnectionResetError("reset"))
    with pytest.raises(FetchError, match="download failed") as error:
        download("https://github.com/o/r/releases/download/v1/a.zip")
    assert error.value.kind == "download"


def test_a_certificate_error_points_to_ssl_cert_file(monkeypatch: pytest.MonkeyPatch) -> None:
    # urllib wraps the TLS error in URLError (AbstractHTTPHandler.do_open), so the test
    # raises it the same way; the bare exception passed before while real runs did not
    # (implementation review r1, U1).
    wrapped = urllib.error.URLError(ssl.SSLCertVerificationError(1, "unable to get local issuer"))
    download = _real_download(monkeypatch, wrapped)
    with pytest.raises(FetchError, match="SSL_CERT_FILE") as error:
        download("https://github.com/o/r/releases/download/v1/a.zip")
    assert error.value.kind == "download"


@pytest.mark.parametrize(
    ("raised", "expected"),
    [
        (urllib.error.URLError(OSError(11001, "getaddrinfo failed")), "getaddrinfo failed"),
        (
            urllib.error.URLError("Tunnel connection failed: 407 Proxy Authentication Required"),
            "407",
        ),
        (urllib.error.HTTPError("https://x", 404, "Not Found", None, None), "HTTP 404"),  # type: ignore[arg-type]
    ],
)
def test_network_errors_say_what_happened(
    monkeypatch: pytest.MonkeyPatch, raised: OSError, expected: str
) -> None:
    download = _real_download(monkeypatch, raised)
    with pytest.raises(FetchError, match=expected):
        download("https://github.com/o/r/releases/download/v1/a.zip")


@pytest.mark.parametrize(
    "url",
    ["http://github.com/x", "https://evil.example/x", "https://github.com.evil.example/x"],
)
def test_redirects_leave_github_never(url: str) -> None:
    with pytest.raises(FetchError, match="refused a redirect") as error:
        _fetch.check_redirect(url)
    assert error.value.kind == "download"


def test_redirects_to_the_asset_host_are_followed() -> None:
    _fetch.check_redirect("https://release-assets.githubusercontent.com/github-production/x")


def test_windows_tools_keep_their_exe(tmp_path: Path) -> None:
    windows = Releases("windows_amd64")
    entry = windows.lock.tools["tofu"]
    assert _fetch.target_path("tofu", entry, "windows_amd64", tmp_path, tmp_path) == (
        tmp_path / "tofu.exe"
    )
    infracost = windows.lock.tools["infracost"]
    assert _fetch.target_path("infracost", infracost, "windows_amd64", tmp_path, tmp_path) == (
        tmp_path / "infracost.exe"
    )


def test_a_temporary_file_is_new_and_next_to_its_target(tmp_path: Path) -> None:
    target = tmp_path / "tofu"
    target.write_bytes(b"old")
    temp = _fetch.write_temp(target, b"new")
    assert temp.parent == tmp_path
    assert temp.name.startswith(".tofu.infra-tmp-")
    assert temp.read_bytes() == b"new"
    assert target.read_bytes() == b"old"  # replaced only later, by os.replace
