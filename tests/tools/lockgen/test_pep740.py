"""PEP 740 for the Checkov wheel: publisher policy and environment (plan Z1.1.6b, P5).

pypi_attestations is replaced by a fake module, so nothing here reaches Sigstore;
the real library runs in test_network.py. The environment check reads a real
certificate recorded from Checkov 3.4.3's provenance.
"""

import datetime
import json
import sys
import types
from pathlib import Path
from typing import Any, ClassVar

import pytest

pytest.importorskip("cryptography")  # the lockgen group; the image's test stage lacks it

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.adapters.tools._lockgen.pep740 import ENVIRONMENT_OID, certificate_environment, verify

RECORDED = Path(__file__).with_name("fixtures") / "checkov" / "attestation-cert.der"
REPO = "bridgecrewio/checkov"


def _certificate(*extensions: x509.ExtensionType) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(minutes=5))
    )
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)


def _environment(value: bytes) -> x509.UnrecognizedExtension:
    return x509.UnrecognizedExtension(ENVIRONMENT_OID, value)


def test_recorded_checkov_certificate_names_the_release_environment() -> None:
    assert certificate_environment(RECORDED.read_bytes()) == "release"


@pytest.mark.parametrize(
    ("der", "match"),
    [
        (lambda: _certificate(), "no deployment environment"),
        (lambda: _certificate(_environment(b"\x0c\x07staging")), None),
        (lambda: _certificate(_environment(b"\x13\x07release")), "not a UTF8String"),
        (lambda: _certificate(_environment(b"\x0c\x09release")), "wrong length"),
        (lambda: b"not a certificate", "cannot be read"),
    ],
    ids=["absent", "staging", "printable-string", "bad-length", "not-a-certificate"],
)
def test_environment_is_read_strictly(der: Any, match: str | None) -> None:
    if match is None:
        assert certificate_environment(der()) == "staging"
        return
    with pytest.raises(VerificationError, match=match):
        certificate_environment(der())


# --- verify() with a fake pypi_attestations --------------------------------


class _AttestationError(ValueError):
    pass


class _GitHubPublisher:
    def __init__(self, repository: str, workflow: str = "", **_: object) -> None:
        self.repository = repository
        self.workflow = workflow


class _Attestation:
    seen: ClassVar[list[tuple[str, str, Path]]] = []

    def __init__(self, ok: bool, certificate: bytes) -> None:
        self.ok = ok
        self.verification_material = types.SimpleNamespace(certificate=certificate)

    def verify(self, policy: _GitHubPublisher, dist: Path) -> None:
        _Attestation.seen.append((policy.repository, policy.workflow, dist))
        if not self.ok:
            msg = "signature does not verify"
            raise _AttestationError(msg)


def _provenance(text: bytes) -> types.SimpleNamespace:
    data = json.loads(text)
    if "bundles" not in data:
        msg = "invalid"
        raise ValueError(msg)
    bundles = []
    for bundle in data["bundles"]:
        publisher: object = (
            _GitHubPublisher(bundle["repository"]) if bundle["kind"] == "GitHub" else object()
        )
        attestations = [
            _Attestation(item["ok"], bytes.fromhex(item["cert"])) for item in bundle["attestations"]
        ]
        bundles.append(types.SimpleNamespace(publisher=publisher, attestations=attestations))
    return types.SimpleNamespace(attestation_bundles=bundles)


@pytest.fixture
def fake_library(monkeypatch: pytest.MonkeyPatch) -> None:
    module = types.ModuleType("pypi_attestations")
    module.Provenance = types.SimpleNamespace(model_validate_json=_provenance)  # type: ignore[attr-defined]
    module.GitHubPublisher = _GitHubPublisher  # type: ignore[attr-defined]
    module.Distribution = types.SimpleNamespace(from_file=lambda path: path)  # type: ignore[attr-defined]
    module.AttestationError = _AttestationError  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pypi_attestations", module)
    _Attestation.seen = []


def _doc(*bundles: dict[str, Any]) -> bytes:
    return json.dumps({"bundles": list(bundles)}).encode()


def _bundle(
    *attestations: tuple[bool, bytes], kind: str = "GitHub", repository: str = REPO
) -> dict[str, Any]:
    return {
        "kind": kind,
        "repository": repository,
        "attestations": [{"ok": ok, "cert": cert.hex()} for ok, cert in attestations],
    }


def _verify(provenance: bytes, tmp_path: Path) -> None:
    wheel = tmp_path / "checkov-3.4.3-py3-none-any.whl"
    verify(wheel, provenance, repository=REPO, workflow="build.yml", environment="release")


@pytest.mark.usefixtures("fake_library")
def test_verify_passes_the_pinned_policy_for_every_attestation(tmp_path: Path) -> None:
    cert = RECORDED.read_bytes()
    _verify(_doc(_bundle((True, cert), (True, cert))), tmp_path)
    wheel = tmp_path / "checkov-3.4.3-py3-none-any.whl"
    assert _Attestation.seen == [(REPO, "build.yml", wheel)] * 2


@pytest.mark.usefixtures("fake_library")
@pytest.mark.parametrize(
    ("provenance", "match"),
    [
        (lambda c: _doc(), "exactly one attestation bundle"),
        (lambda c: _doc(_bundle((True, c)), _bundle((True, c))), "exactly one attestation bundle"),
        (lambda c: _doc(_bundle((True, c), kind="GitLab")), "do not come from GitHub"),
        (lambda c: _doc(_bundle((True, c), repository="other/checkov")), "do not come from GitHub"),
        (lambda c: _doc(_bundle()), "no attestations"),
        (lambda c: _doc(_bundle((True, c), (False, c))), "attestation rejected"),
        (lambda c: _doc(_bundle((True, _certificate()))), "no deployment environment"),
        (lambda c: b"{}", "not valid PEP 740 provenance"),
    ],
    ids=[
        "no-bundle",
        "two-bundles",
        "not-github",
        "other-repository",
        "no-attestations",
        "one-rejected",
        "no-environment",
        "invalid",
    ],
)
def test_verify_rejects(provenance: Any, match: str, tmp_path: Path) -> None:
    with pytest.raises(VerificationError, match=match):
        _verify(provenance(RECORDED.read_bytes()), tmp_path)


@pytest.mark.usefixtures("fake_library")
def test_verify_rejects_another_environment(tmp_path: Path) -> None:
    staging = _certificate(_environment(b"\x0c\x07staging"))
    with pytest.raises(VerificationError, match="environment 'staging'"):
        _verify(_doc(_bundle((True, staging))), tmp_path)


def test_missing_library_is_an_error_not_a_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "pypi_attestations", None)  # import raises ImportError
    with pytest.raises(LockgenError, match="not installed") as raised:
        _verify(b"{}", tmp_path)
    assert not isinstance(raised.value, VerificationError)


@pytest.mark.usefixtures("fake_library")
def test_library_messages_are_sanitized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def hostile(self: _Attestation, policy: _GitHubPublisher, dist: Path) -> None:
        msg = "subject \x1b[2J does not match\nforged second line"
        raise _AttestationError(msg)

    monkeypatch.setattr(_Attestation, "verify", hostile)
    with pytest.raises(VerificationError, match="attestation rejected") as raised:
        _verify(_doc(_bundle((True, RECORDED.read_bytes()))), tmp_path)
    assert "\x1b" not in str(raised.value)
    assert "forged second line" not in str(raised.value)
