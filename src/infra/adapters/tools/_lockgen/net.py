"""Release data and downloads for the generator (plan Z1.1.6b, P7, P8).

Release metadata comes from ``gh api`` (with the user's gh login, so the API
limit is not 60 requests an hour); files come over HTTPS from four URL shapes
only. Downloads are cached by the sha256 the API announced, and a cached file is
used only while it still has that sha256.

Container registries (plan Z1.1.6c, P4) have their own allow-list: manifests and
anonymous pull tokens on Docker Hub and ghcr.io, no redirects, at most 1 MB.
"""

import hashlib
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.verify import Tools
from infra.domain.results import first_line

_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_ALLOWED = (
    re.compile(rf"https://github\.com/{_NAME}/{_NAME}/releases/download/{_NAME}/{_NAME}"),
    re.compile(rf"https://files\.pythonhosted\.org/packages/[0-9a-f/]+/{_NAME}\.whl"),
    re.compile(rf"https://pypi\.org/pypi/{_NAME}/{_NAME}/json"),
    re.compile(rf"https://pypi\.org/integrity/{_NAME}/{_NAME}/{_NAME}\.whl/provenance"),
)
_API_PATH = re.compile(rf"repos/{_NAME}/{_NAME}/releases/tags/{_NAME}")
_TIMEOUT = 300.0
_DOWNLOAD_LIMIT = 512 * 2**20  # cosign for Windows is the largest file, about 190 MB
_JSON_LIMIT = 16 * 2**20

_REPO = r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+"
_REFERENCE = r"(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}|sha256:[0-9a-f]{64})"
_REGISTRY_ALLOWED = (
    re.compile(rf"https://registry-1\.docker\.io/v2/{_REPO}/manifests/{_REFERENCE}"),
    re.compile(rf"https://ghcr\.io/v2/{_REPO}/manifests/{_REFERENCE}"),
    re.compile(
        rf"https://auth\.docker\.io/token\?service=registry\.docker\.io&scope=repository:{_REPO}:pull"
    ),
    re.compile(rf"https://ghcr\.io/token\?scope=repository:{_REPO}:pull"),
)
_REGISTRY_LIMIT = 2**20
INDEX_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
_MANIFEST_HOSTS = {"docker.io": "registry-1.docker.io", "ghcr.io": "ghcr.io"}
_TOKEN_URLS = {
    "docker.io": "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull",
    "ghcr.io": "https://ghcr.io/token?scope=repository:{repo}:pull",
}


@dataclass(frozen=True)
class Manifest:
    """A registry response: the declared type, the body and the docker-content-digest."""

    content_type: str
    body: bytes
    digest: str  # the header without "sha256:"; may be empty


class Net(Protocol):
    """What the generator reads from the network; tests pass recorded data instead."""

    def release(self, repo: str, tag: str) -> Any: ...

    def get(self, url: str, *, sha256: str | None = None, accept: str | None = None) -> bytes: ...

    def manifest(self, registry: str, repository: str, reference: str) -> Manifest: ...


def checked_registry_url(url: str) -> str:
    """``url`` if it is a manifest or pull-token URL of Docker Hub or ghcr.io."""
    if not any(pattern.fullmatch(url) for pattern in _REGISTRY_ALLOWED):
        msg = f"refusing to query {url}: not a Docker Hub or ghcr.io manifest or pull token"
        raise LockgenError(msg)
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:  # an HTTPError instead
        return None


def _registry_read(url: str, headers: dict[str, str]) -> tuple[bytes, dict[str, str]]:
    opener = urllib.request.build_opener(_NoRedirect)
    # checked_registry_url allows https only, on the two registries and their token services.
    request = urllib.request.Request(checked_registry_url(url), headers=headers)  # noqa: S310
    try:
        with opener.open(request, timeout=_TIMEOUT) as response:
            data: bytes = response.read(_REGISTRY_LIMIT + 1)
            found = {k.lower(): v for k, v in response.headers.items()}
    except urllib.error.HTTPError as exc:
        exc.close()  # the error holds the response; close it like a normal one
        if 300 <= exc.code < 400:  # _NoRedirect refused to follow it
            msg = f"{url}: the registry redirected ({exc.code}); redirects are not followed"
            raise VerificationError(msg) from None
        msg = f"cannot read {url}: HTTP {exc.code}"
        raise LockgenError(msg) from None
    except OSError as exc:  # URLError and timeouts
        msg = f"cannot read {url}: {first_line(str(exc), 'no details')}"
        raise LockgenError(msg) from exc
    if len(data) > _REGISTRY_LIMIT:
        msg = f"{url}: larger than {_REGISTRY_LIMIT} bytes"
        raise VerificationError(msg)
    return data, found


def checked_url(url: str) -> str:
    """``url`` if it has one of the allowed shapes; LockgenError otherwise."""
    if not any(pattern.fullmatch(url) for pattern in _ALLOWED):
        msg = f"refusing to download {url}: not a GitHub release asset or a PyPI file"
        raise LockgenError(msg)
    return url


def _read(url: str, accept: str | None) -> bytes:
    # checked_url allows https only, on github.com, files.pythonhosted.org and pypi.org.
    headers = {"Accept": accept} if accept else {}
    request = urllib.request.Request(checked_url(url), headers=headers)  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310
            data: bytes = response.read(_DOWNLOAD_LIMIT + 1)
    except OSError as exc:  # URLError, HTTPError and timeouts are OSError
        msg = f"cannot download {url}: {exc}"
        raise LockgenError(msg) from exc
    if len(data) > _DOWNLOAD_LIMIT:
        msg = f"{url}: larger than {_DOWNLOAD_LIMIT} bytes"
        raise LockgenError(msg)
    return data


class Online:
    """The real network: gh api for releases, urllib with a cache for files."""

    def __init__(self, tools: Tools, cache: Path) -> None:
        self._tools = tools
        self._cache = cache

    def release(self, repo: str, tag: str) -> Any:
        path = f"repos/{repo}/releases/tags/{tag}"
        if not _API_PATH.fullmatch(path):
            msg = f"refusing to query {path}"
            raise LockgenError(msg)
        result = self._tools.gh(["api", path])
        if result.returncode != 0:
            reason = first_line(result.stderr_text(), "no output")  # gh output is untrusted
            msg = f"gh api {path} failed: {reason}"
            raise LockgenError(msg)
        if len(result.stdout) > _JSON_LIMIT:
            msg = f"gh api {path}: response too large"
            raise LockgenError(msg)
        try:
            return json.loads(result.stdout)
        except ValueError:
            msg = f"gh api {path}: not JSON"
            raise LockgenError(msg) from None

    def manifest(
        self, registry: str, repository: str, reference: str, *, accept: str | None = None
    ) -> Manifest:
        """The index behind a tag or digest, read with an anonymous pull token; ``accept``
        asks for another type, e.g. the manifest of a package of modules."""
        if registry not in _MANIFEST_HOSTS:
            msg = f"unsupported registry {registry}"
            raise LockgenError(msg)
        body, _ = _registry_read(_TOKEN_URLS[registry].format(repo=repository), {})
        try:
            token = json.loads(body)["token"]
            if not isinstance(token, str):
                raise TypeError
        except ValueError, KeyError, TypeError:
            msg = f"{registry}: no pull token for {repository}"
            raise LockgenError(msg) from None
        url = f"https://{_MANIFEST_HOSTS[registry]}/v2/{repository}/manifests/{reference}"
        accept = accept or ", ".join(sorted(INDEX_TYPES))
        data, headers = _registry_read(url, {"Accept": accept, "Authorization": f"Bearer {token}"})
        digest = headers.get("docker-content-digest", "").removeprefix("sha256:")
        return Manifest(headers.get("content-type", ""), data, digest)

    def get(self, url: str, *, sha256: str | None = None, accept: str | None = None) -> bytes:
        if sha256 is None:
            return _read(url, accept)
        cached = self._cache / f"{sha256}-{url.rsplit('/', 1)[-1]}"
        if cached.is_file():
            data = cached.read_bytes()
            if hashlib.sha256(data).hexdigest() == sha256:
                return data
        data = _read(url, accept)
        if hashlib.sha256(data).hexdigest() == sha256:  # never cache what does not match
            self._cache.mkdir(parents=True, exist_ok=True)
            partial = cached.with_name(cached.name + ".partial")
            partial.write_bytes(data)
            partial.replace(cached)
        return data
