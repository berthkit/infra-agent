"""The skip for hosts without a tools.lock.yaml platform, and its guard (plan Z1.1.7, P2, P3)."""

import platform
import sys

import pytest
from platform_skip import REASON, skip_without_lock_platform

from infra.adapters.tools import lock


def test_skips_on_a_host_without_a_lock_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lock, "_HOSTS", {})
    with pytest.raises(pytest.skip.Exception, match=REASON):
        skip_without_lock_platform()


def test_does_not_skip_on_a_host_with_a_lock_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    host = (sys.platform, "amd64")
    monkeypatch.setattr(lock, "_HOSTS", {host: "linux_amd64"})
    monkeypatch.setattr(platform, "machine", lambda: "amd64")
    skip_without_lock_platform()


_SUPPORTED_HOST = sys.platform in {"linux", "win32"} or (
    sys.platform == "darwin" and platform.machine().lower() == "arm64"
)


@pytest.mark.skipif(
    not _SUPPORTED_HOST, reason="macOS on Intel is not in tools.lock.yaml (ADR-025)"
)
def test_supported_hosts_are_in_the_lock() -> None:
    # Unconditional on Linux, Windows and macOS arm64 (Z1.1.10a), so the skip above can
    # never hide a regression there; an unlisted architecture (e.g. Windows ARM64) fails
    # on purpose (plan Z1.1.7, P3).
    assert lock.current_platform() in lock.PLATFORMS
