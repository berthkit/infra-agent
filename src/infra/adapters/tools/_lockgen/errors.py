"""The two ways the generator stops (plan Z1.1.6b, P9)."""


class LockgenError(Exception):
    """The generator could not run: network, a missing or too old tool, bad arguments (exit 1)."""


class VerificationError(LockgenError):
    """Something did not verify: a signature, an attestation, a checksum (exit 2)."""
