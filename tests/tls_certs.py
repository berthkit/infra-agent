"""Throwaway TLS certificates for the tests of the Scaleway HTTP client (plan Z1.2.5m, DM3,
FM14; W5, WM3).

A self-signed CA with a name of one lowercase ASCII common name, and a server certificate it
signs for ``127.0.0.1`` and ``localhost``. Files go only to the directory the test gives
(``tmp_path``/``tmp_path_factory``); no key is kept in the repository. The processes under
test do not import this module: they get the paths as arguments.

``subject_hash`` is OpenSSL's ``X509_NAME_hash`` (``openssl x509 -hash``), the file name
``<hash>.0`` that ``SSL_CERT_DIR`` looks up: the first 4 bytes of SHA-1 over the canonical
form of the name, little-endian. For one ``CN`` in lowercase ASCII without spaces, in the
``UTF8String`` that ``cryptography`` writes, the canonical form is the DER of the name
without its outer ``SEQUENCE`` header, so the hash refuses any other name.
"""

import datetime
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_LOWER = re.compile(r"[a-z0-9-]{1,40}")
_UTF8_STRING = 0x0C


@dataclass(frozen=True)
class TlsFiles:
    """The CA certificate, the server's certificate and its private key, as PEM files."""

    ca: Path
    cert: Path
    key: Path


def subject_hash(name: x509.Name) -> str:
    """OpenSSL's subject hash of a one-``CN`` lowercase ASCII name (FM14)."""
    (attribute,) = name
    assert attribute.oid == NameOID.COMMON_NAME
    assert isinstance(attribute.value, str) and _LOWER.fullmatch(attribute.value)
    der = name.public_bytes()
    # SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String } } }, all short lengths.
    assert (
        der[0] == 0x30
        and der[1] == len(der) - 2
        and der[-len(attribute.value) - 2] == (_UTF8_STRING)
    )
    return f"{int.from_bytes(hashlib.sha1(der[2:]).digest()[:4], 'little'):08x}"  # noqa: S324


def _usage(
    *, digital_signature: bool = False, key_cert_sign: bool = False, crl_sign: bool = False
) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=crl_sign,
        encipher_only=False,
        decipher_only=False,
    )


def _pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def make_tls_files(directory: Path, ca_name: str) -> TlsFiles:
    """A CA named ``ca_name`` and a server certificate for 127.0.0.1 and localhost."""
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_name)])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    authority = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    names = [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]
    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(authority, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    directory.mkdir(parents=True, exist_ok=True)
    files = TlsFiles(directory / "ca.pem", directory / "server.pem", directory / "server-key.pem")
    files.ca.write_bytes(_pem(ca))
    files.cert.write_bytes(_pem(server))
    files.key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return files


def hashed_directory(files: TlsFiles, directory: Path) -> Path:
    """A directory for ``SSL_CERT_DIR`` holding the CA of ``files`` as ``<hash>.0``."""
    ca = x509.load_pem_x509_certificate(files.ca.read_bytes())
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{subject_hash(ca.subject)}.0").write_bytes(_pem(ca))
    return directory
