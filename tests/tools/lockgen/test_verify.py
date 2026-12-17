"""cosign and gh checks: exact arguments and fail-closed results (plan Z1.1.6b, P4, proof 3).

``verify.run`` is replaced, so no tool runs and nothing reaches the network; the
real tools run in test_network.py.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.tools._lockgen import verify
from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.verify import Tools, parse_gh_version
from infra.adapters.tools.runner import ToolRun
from infra.domain.results import Failed, Finding


class Recorder:
    def __init__(self, returncode: int = 0, stdout: bytes = b"", stderr: bytes = b"") -> None:
        self.calls: list[dict[str, Any]] = []
        self.result = (returncode, stdout, stderr)

    def __call__(self, executable: Path, args: Sequence[str | Path], **kwargs: Any) -> ToolRun:
        self.calls.append({"executable": executable, "args": [str(a) for a in args], **kwargs})
        code, out, err = self.result
        return ToolRun(executable, tuple(map(str, args)), code, out, err, False, None)


@pytest.fixture
def tools(tmp_path: Path) -> Tools:
    return Tools(
        gh=tmp_path / "gh", gpgv=tmp_path / "gpgv", cosign=tmp_path / "cosign", work=tmp_path
    )


def _use(monkeypatch: pytest.MonkeyPatch, recorder: Recorder) -> Recorder:
    monkeypatch.setattr(verify, "run", recorder)
    return recorder


def test_cosign_pins_identity_and_issuer(
    tools: Tools, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = _use(monkeypatch, Recorder())
    identity = "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1.0.0"
    tools.cosign(tmp_path / "SUMS", tmp_path / "SUMS.sig", tmp_path / "SUMS.pem", identity=identity)
    args = rec.calls[0]["args"]
    assert args[:5] == [
        "verify-blob",
        "--certificate-identity",
        identity,
        "--certificate-oidc-issuer",
        "https://token.actions.githubusercontent.com",
    ]
    assert "--certificate-identity-regexp" not in args
    assert args[-1] == str(tmp_path / "SUMS")


def test_slsa_pins_repo_workflow_ref_and_predicate(
    tools: Tools, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = _use(monkeypatch, Recorder())
    tools.slsa(
        tmp_path / "a.tar.gz",
        repo="o/r",
        workflow="o/r/.github/workflows/x.yaml",
        ref="refs/tags/v1",
    )
    call = rec.calls[0]
    assert call["args"] == [
        "attestation",
        "verify",
        str(tmp_path / "a.tar.gz"),
        "--repo",
        "o/r",
        "--signer-workflow",
        "o/r/.github/workflows/x.yaml",
        "--source-ref",
        "refs/tags/v1",
        "--predicate-type",
        "https://slsa.dev/provenance/v1",
    ]
    assert set(call["inherit"]) == {"GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"}
    assert call["set_env"]["GH_PROMPT_DISABLED"] == "1"


def test_release_asset_names_tag_and_repo(
    tools: Tools, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = _use(monkeypatch, Recorder())
    tools.release_asset(tmp_path / "a.zip", repo="o/r", tag="v1.0.0")
    assert rec.calls[0]["args"] == [
        "release",
        "verify-asset",
        "v1.0.0",
        str(tmp_path / "a.zip"),
        "-R",
        "o/r",
    ]


@pytest.mark.parametrize("check", ["cosign", "slsa", "release_asset"])
def test_a_nonzero_exit_is_a_rejection(
    check: str, tools: Tools, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use(monkeypatch, Recorder(1, stderr=b"Error: none of the attestations matched\x1b[31m\n"))
    f = tmp_path / "f"
    calls = {
        "cosign": lambda: tools.cosign(f, f, f, identity="x"),
        "slsa": lambda: tools.slsa(f, repo="o/r", workflow="w", ref="r"),
        "release_asset": lambda: tools.release_asset(f, repo="o/r", tag="v1"),
    }
    with pytest.raises(VerificationError, match="rejected \\(exit 1\\): Error: none") as raised:
        calls[check]()
    assert "\x1b" not in str(raised.value)  # tool output is untrusted and sanitized


def test_a_runner_failure_is_an_error_not_a_rejection(
    tools: Tools, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object, **__: object) -> ToolRun:
        raise Failed(
            Finding(
                source="tools.runner",
                severity="error",
                code="TOOL-TIMEOUT-001",
                message="gh: timeout",
            )
        )

    monkeypatch.setattr(verify, "run_tool", fail)
    with pytest.raises(LockgenError, match="gh: timeout") as raised:
        tools.release_asset(tmp_path / "a.zip", repo="o/r", tag="v1")
    assert not isinstance(raised.value, VerificationError)


@pytest.mark.parametrize(
    ("stdout", "ok"),
    [
        (
            b"gh version 2.92.0 (2026-04-28)\nhttps://github.com/cli/cli/releases/tag/v2.92.0\n",
            False,
        ),
        (b"gh version 2.101.9 (2026-09-01)\n", False),
        (b"gh version 2.102.0 (2026-09-30)\n", True),
        (b"gh version 2.103.3 (2026-10-26)\n", True),
        (b"gh version 3.0.0\n", True),
    ],
)
def test_gh_must_be_new_enough(
    stdout: bytes, ok: bool, tools: Tools, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use(monkeypatch, Recorder(stdout=stdout))
    if ok:
        tools.check_gh()
    else:
        with pytest.raises(LockgenError, match="too old"):
            tools.check_gh()


def test_gh_version_must_be_printed() -> None:
    with pytest.raises(LockgenError, match="no version"):
        parse_gh_version("unknown\n")


def test_a_missing_tool_names_the_install_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verify, "resolve_executable", lambda name: None)
    with pytest.raises(LockgenError, match=r"gpgv is not on PATH. Install GnuPG"):
        verify.require("gpgv")
