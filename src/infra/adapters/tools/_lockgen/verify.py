"""Signature and attestation checks behind one interface (plan Z1.1.6b, P4, P11, P12).

Every check runs a tool through the runner (argument list, timeout, filtered
environment) and turns a rejection into VerificationError. Tests replace the
``Verifiers`` implementation; the parsers below are tested on recorded output.
"""

import re
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools.runner import ToolRun, resolve_executable, run_tool
from infra.domain.results import Failed, first_line

GH_MINIMUM = (2, 102, 0)  # 2.97.0 and 2.102.0 fixed bypasses of attestation verify (F18)
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
# gh reads its login from here; GH_HOST stays out, so nothing can point gh at another host.
_GH_INHERIT = ("GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR")
_GH_SET = {"GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "NO_COLOR": "1"}
_GPGV_TIMEOUT = 60.0
_NETWORK_TIMEOUT = 300.0
_STATUS = re.compile(r"\[GNUPG:\] (\S+)(?: (.*))?")
_FINGERPRINT = re.compile(r"[0-9A-F]{40}")
_GH_VERSION = re.compile(r"gh version (\d+)\.(\d+)\.(\d+)\b")
# Statuses that describe the signature itself; every one but the accepted pair rejects.
_SIG_STATUSES = frozenset({"GOODSIG", "EXPKEYSIG", "BADSIG", "ERRSIG", "EXPSIG", "REVKEYSIG"})
_HINTS = {
    "gpgv": "Install GnuPG; on Windows add C:\\Program Files\\Git\\usr\\bin to PATH.",
    "gh": "Install GitHub CLI 2.102.0 or newer and run gh auth login.",
    "uv": "Install uv 0.13.x (see README.md).",
}


@dataclass(frozen=True)
class GpgPin:
    """The key a signature must come from: signing (sub)key and primary key fingerprints."""

    signing: str
    primary: str
    allow_expired: bool = False  # EXPKEYSIG for this pair only; never REVKEYSIG or EXPSIG

    def __post_init__(self) -> None:
        if not (_FINGERPRINT.fullmatch(self.signing) and _FINGERPRINT.fullmatch(self.primary)):
            msg = "GpgPin needs two 40-digit upper-case fingerprints"
            raise ValueError(msg)


class Verifiers(Protocol):
    """The signature and attestation checks; each raises VerificationError on rejection."""

    def gpgv(self, key: bytes, signature: Path, data: Path, *, pin: GpgPin) -> None: ...

    def cosign(self, blob: Path, signature: Path, certificate: Path, *, identity: str) -> None: ...

    def slsa(self, artifact: Path, *, repo: str, workflow: str, ref: str) -> None: ...

    def release_asset(self, artifact: Path, *, repo: str, tag: str) -> None: ...

    def oci_attestation(self, image: str, *, repo: str, workflow: str, ref: str) -> None: ...

    def pep740(
        self, wheel: Path, provenance: bytes, *, repository: str, workflow: str, environment: str
    ) -> None: ...


def parse_gpg_status(status: str, pin: GpgPin, source: str) -> None:
    """Accept exactly one signature from ``pin``, read from gpgv --status-fd (P12)."""
    lines: list[tuple[str, list[str]]] = []
    for line in status.splitlines():
        match = _STATUS.fullmatch(line)
        if match:
            lines.append((match[1], (match[2] or "").split(" ")))
    keywords = [keyword for keyword, _ in lines]
    if keywords.count("NEWSIG") != 1 or keywords.count("VALIDSIG") != 1:
        msg = f"{source}: expected exactly one signature"
        raise VerificationError(msg)
    validsig = next(fields for keyword, fields in lines if keyword == "VALIDSIG")
    if len(validsig) < 10 or (validsig[0], validsig[-1]) != (pin.signing, pin.primary):
        msg = f"{source}: not signed by the pinned key {pin.signing}"
        raise VerificationError(msg)
    accepted = {"GOODSIG", "EXPKEYSIG"} if pin.allow_expired else {"GOODSIG"}
    sigs = [(keyword, fields) for keyword, fields in lines if keyword in _SIG_STATUSES]
    if len(sigs) != 1 or sigs[0][0] not in accepted:
        found = ", ".join(keyword for keyword, _ in sigs) or "no signature status"
        msg = f"{source}: signature not accepted ({found})"
        raise VerificationError(msg)
    if sigs[0][1][0] != pin.signing[-16:]:
        msg = f"{source}: the signature status names another key"
        raise VerificationError(msg)


def parse_gh_version(text: str) -> tuple[int, int, int]:
    match = _GH_VERSION.search(text)
    if match is None:
        msg = "gh --version printed no version"
        raise LockgenError(msg)
    return int(match[1]), int(match[2]), int(match[3])


def require(name: str) -> Path:
    """The absolute path of ``name`` from PATH, or LockgenError with an install hint."""
    found = resolve_executable(name)
    if found is None:
        msg = f"{name} is not on PATH. {_HINTS.get(name, '')}".rstrip()
        raise LockgenError(msg)
    return found


def run(
    executable: Path,
    args: Sequence[str | Path],
    *,
    cwd: Path,
    timeout: float,
    inherit: Iterable[str] = (),
    set_env: Mapping[str, str] | None = None,
    stdin_data: bytes | None = None,
) -> ToolRun:
    """run_tool, with the runner's own failures (timeout, missing file) as LockgenError."""
    try:
        return run_tool(
            executable,
            args,
            cwd=cwd,
            timeout=timeout,
            inherit=inherit,
            set_env=set_env,
            stdin_data=stdin_data,
        )
    except Failed as exc:
        raise LockgenError(exc.findings[0].message) from exc


def _rejected(what: str, result: ToolRun) -> VerificationError:
    reason = first_line(result.stderr_text() or result.stdout_text(), "no output")
    return VerificationError(f"{what}: rejected (exit {result.returncode}): {reason}")


class Tools:
    """The real verifiers: gpgv, cosign and gh, each run in a scratch directory."""

    def __init__(
        self, *, gh: Path, work: Path, gpgv: Path | None = None, cosign: Path | None = None
    ) -> None:
        self._gh = gh
        self._gpgv = gpgv
        self._cosign = cosign
        self._work = work

    def gh(self, args: Sequence[str | Path], *, timeout: float = _NETWORK_TIMEOUT) -> ToolRun:
        return run(
            self._gh, args, cwd=self._work, timeout=timeout, inherit=_GH_INHERIT, set_env=_GH_SET
        )

    def check_gh(self) -> None:
        """LockgenError unless gh is at least GH_MINIMUM (R1)."""
        result = self.gh(["--version"], timeout=30.0)
        version = parse_gh_version(result.stdout_text())
        if version < GH_MINIMUM:
            found = ".".join(map(str, version))
            need = ".".join(map(str, GH_MINIMUM))
            msg = f"gh {found} is too old: attestation checks need {need} or newer"
            raise LockgenError(msg)

    def gpgv(self, key: bytes, signature: Path, data: Path, *, pin: GpgPin) -> None:
        if self._gpgv is None:  # the generator of the lock of modules needs gh only
            msg = "gpgv is not prepared"
            raise LockgenError(msg)
        with tempfile.TemporaryDirectory(dir=self._work) as scratch:
            # Only paths relative to the scratch directory reach gpgv: some Git for Windows
            # builds read C:\... (in GNUPGHOME or an argument) as relative and prepend the cwd.
            work = Path(scratch)
            (work / "gnupg").mkdir()
            (work / "gnupg" / "pinned.gpg").write_bytes(key)  # a bare name is in GNUPGHOME
            (work / "data").write_bytes(data.read_bytes())
            (work / "data.sig").write_bytes(signature.read_bytes())
            result = run(
                self._gpgv,
                ["--status-fd", "1", "--keyring", "pinned.gpg", "data.sig", "data"],
                cwd=work,
                timeout=_GPGV_TIMEOUT,
                set_env={"GNUPGHOME": "gnupg"},
            )
        if result.returncode != 0:
            raise _rejected(f"gpgv {data.name}", result)
        parse_gpg_status(result.stdout_text(), pin, data.name)

    def cosign(self, blob: Path, signature: Path, certificate: Path, *, identity: str) -> None:
        if self._cosign is None:
            msg = "cosign is not prepared yet"
            raise LockgenError(msg)
        result = run(
            self._cosign,
            [
                "verify-blob",
                "--certificate-identity",
                identity,
                "--certificate-oidc-issuer",
                OIDC_ISSUER,
                "--signature",
                signature,
                "--certificate",
                certificate,
                blob,
            ],
            cwd=self._work,
            timeout=_NETWORK_TIMEOUT,
        )
        if result.returncode != 0:
            raise _rejected(f"cosign {blob.name}", result)

    def slsa(self, artifact: Path, *, repo: str, workflow: str, ref: str) -> None:
        result = self.gh(
            [
                "attestation",
                "verify",
                artifact,
                "--repo",
                repo,
                "--signer-workflow",
                workflow,
                "--source-ref",
                ref,
                "--predicate-type",
                "https://slsa.dev/provenance/v1",
            ]
        )
        if result.returncode != 0:
            raise _rejected(f"SLSA attestation {artifact.name}", result)

    def release_asset(self, artifact: Path, *, repo: str, tag: str) -> None:
        result = self.gh(["release", "verify-asset", tag, artifact, "-R", repo])
        if result.returncode != 0:
            raise _rejected(f"release attestation {artifact.name}", result)

    def oci_attestation(self, image: str, *, repo: str, workflow: str, ref: str) -> None:
        """SLSA provenance of an image digest, e.g. ghcr.io/astral-sh/uv@sha256:... (6c P4)."""
        result = self.gh(
            [
                "attestation",
                "verify",
                f"oci://{image}",
                "--repo",
                repo,
                "--signer-workflow",
                workflow,
                "--source-ref",
                ref,
                "--predicate-type",
                "https://slsa.dev/provenance/v1",
            ]
        )
        if result.returncode != 0:
            raise _rejected(f"SLSA attestation {image}", result)

    def module_attestation(
        self, image: str, *, repo: str, workflow: str, commit: str, ref: str
    ) -> None:
        """SLSA provenance of a package of modules from exactly ``commit`` and ``ref``, built
        on a runner hosted by GitHub (plan Z1.5.1a, D2). Only the exit code decides."""
        result = self.gh(
            [
                "attestation",
                "verify",
                f"oci://{image}",
                "--repo",
                repo,
                "--signer-workflow",
                workflow,
                "--source-digest",
                commit,
                "--source-ref",
                ref,
                "--predicate-type",
                "https://slsa.dev/provenance/v1",
                "--deny-self-hosted-runners",
            ]
        )
        if result.returncode != 0:
            raise _rejected(f"SLSA attestation {image}", result)

    def pep740(
        self, wheel: Path, provenance: bytes, *, repository: str, workflow: str, environment: str
    ) -> None:
        from infra.adapters.tools._lockgen.pep740 import verify  # imports pypi-attestations lazily

        verify(wheel, provenance, repository=repository, workflow=workflow, environment=environment)
