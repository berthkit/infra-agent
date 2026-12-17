"""PEP 740 provenance of the Checkov wheel (plan Z1.1.6b, P5).

``pypi_attestations`` is imported only inside ``verify``: the container image and
its test stage do not install the lockgen group, and infra.adapters.tools._lockgen must
import without it. The library checks the signature, the transparency log, the
repository and the workflow on the certificate; it ignores the environment, so
the certificate's Deployment Environment extension is read here.
"""

from pathlib import Path

from cryptography import x509

from infra.adapters.tools._lockgen.errors import LockgenError, VerificationError
from infra.domain.results import first_line

# Fulcio: GitHub Actions deployment environment, DER UTF8String (OID 1.3.6.1.4.1.57264.1.23).
ENVIRONMENT_OID = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.23")


def _der_utf8(data: bytes) -> str:
    """The text of one DER UTF8String; anything else is rejected."""
    if len(data) < 2 or data[0] != 0x0C:
        msg = "the deployment environment is not a UTF8String"
        raise VerificationError(msg)
    if data[1] < 0x80:
        length, start = data[1], 2
    else:
        size = data[1] & 0x7F
        length, start = int.from_bytes(data[2 : 2 + size]), 2 + size
    if len(data) != start + length:
        msg = "the deployment environment has a wrong length"
        raise VerificationError(msg)
    try:
        return data[start:].decode("utf-8")
    except UnicodeDecodeError:
        msg = "the deployment environment is not UTF-8"
        raise VerificationError(msg) from None


def certificate_environment(der: bytes) -> str:
    """The GitHub Actions environment the signing certificate was issued for."""
    try:
        certificate = x509.load_der_x509_certificate(der)
        extension = certificate.extensions.get_extension_for_oid(ENVIRONMENT_OID)
    except x509.ExtensionNotFound:
        msg = "the signing certificate names no deployment environment"
        raise VerificationError(msg) from None
    except (ValueError, x509.DuplicateExtension) as exc:  # malformed or repeated extensions
        msg = f"the signing certificate cannot be read ({type(exc).__name__})"
        raise VerificationError(msg) from None
    value = extension.value
    if not isinstance(value, x509.UnrecognizedExtension):
        msg = "the deployment environment extension has an unexpected type"
        raise VerificationError(msg)
    return _der_utf8(value.value)


def verify(
    wheel: Path, provenance: bytes, *, repository: str, workflow: str, environment: str
) -> None:
    """VerificationError unless every attestation binds ``wheel`` to the pinned publisher."""
    try:
        import pypi_attestations as pa
    except ImportError as exc:
        msg = "pypi-attestations is not installed; run uv sync --locked"
        raise LockgenError(msg) from exc
    try:
        parsed = pa.Provenance.model_validate_json(provenance)
    except ValueError:
        msg = f"{wheel.name}: the provenance file is not valid PEP 740 provenance"
        raise VerificationError(msg) from None
    if len(parsed.attestation_bundles) != 1:
        msg = f"{wheel.name}: expected exactly one attestation bundle"
        raise VerificationError(msg)
    bundle = parsed.attestation_bundles[0]
    publisher = bundle.publisher
    if not isinstance(publisher, pa.GitHubPublisher) or publisher.repository != repository:
        msg = f"{wheel.name}: the attestations do not come from GitHub repository {repository}"
        raise VerificationError(msg)
    if not bundle.attestations:
        msg = f"{wheel.name}: the bundle has no attestations"
        raise VerificationError(msg)
    dist = pa.Distribution.from_file(wheel)
    policy = pa.GitHubPublisher(repository=repository, workflow=workflow)
    for attestation in bundle.attestations:
        try:
            attestation.verify(policy, dist)
        except pa.AttestationError as exc:
            reason = first_line(str(exc), "no details")  # the library quotes signed data
            msg = f"{wheel.name}: PEP 740 attestation rejected: {reason}"
            raise VerificationError(msg) from None
        found = certificate_environment(attestation.verification_material.certificate)
        if found != environment:
            msg = f"{wheel.name}: signed from environment {found!r}, expected {environment!r}"
            raise VerificationError(msg)
