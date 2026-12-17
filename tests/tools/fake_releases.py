"""Fake tool releases for tests that install from tools.lock.yaml (plans Z1.1.6a, Z1.1.10b).

The shipped lockfile with the sums of small archives built in memory, and a download that
serves them. Nothing touches the network.
"""

import hashlib
import io
import tarfile
import zipfile
from typing import Any

from infra.adapters.tools.lock import Platform, ToolsLock, load_lock


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def archive(name: str, member: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    if name.endswith(".zip"):
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr(member, content)
    else:
        with tarfile.open(fileobj=buffer, mode="w:gz") as tf:
            info = tarfile.TarInfo(member)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class Releases:
    """The shipped lockfile with sums of small fake archives, and a fake download."""

    def __init__(self, platform: Platform) -> None:
        self.platform = platform
        self.assets: dict[str, bytes] = {}
        self.urls: list[str] = []
        self.contents: dict[str, bytes] = {}
        base: dict[str, Any] = load_lock().model_dump(by_alias=True)
        for name, entry in base["tools"].items():
            if entry["platforms"] is None:
                continue
            pinned = entry["platforms"][platform]
            content = f"fake {name}".encode()
            data = archive(pinned["archive"]["name"], pinned["binary"]["member"], content)
            self.assets[pinned["archive"]["name"]] = data
            self.contents[name] = content
            pinned["archive"]["sha256"] = sha(data)
            pinned["binary"]["sha256"] = sha(content)
        self.lock = ToolsLock.model_validate(base)

    def archive_name(self, tool: str) -> str:
        entry = self.lock.tools[tool]  # type: ignore[index]
        assert entry.platforms is not None
        return entry.platforms[self.platform].archive.name

    def tamper(self, tool: str) -> None:
        """Change one byte of a tool's archive: its sha256 no longer matches the lock."""
        name = self.archive_name(tool)
        data = bytearray(self.assets[name])
        data[len(data) // 2] ^= 0x01
        self.assets[name] = bytes(data)

    def download(self, url: str) -> bytes:
        self.urls.append(url)
        return self.assets[url.rsplit("/", 1)[1]]
