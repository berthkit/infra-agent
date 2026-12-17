"""Confirmation of a hash by typing its prefix, without IO (ADR-043; plan Z1.8.3a, D9, D10).

The human sees the document and its hash and types the first eight characters. The answer
counts after stripping whitespace on both sides, without regard to case, and only with
exactly eight ASCII characters: a longer answer (the whole hash too) or a shorter one is a
wrong attempt (condition 6). The prefix is no secret and no authentication: it shows that a
human read the hash in a terminal.

The proof of the method ``tty`` is the SHA-256 of the canonical JSON of the confirmed hash,
the method and the SHA-256 of the exact text shown, in UTF-8 before it reaches a stream
(condition 10). Neither the text nor the answer goes to the log.
"""

import hashlib
from typing import Final

from pydantic import JsonValue

from infra.domain.approval.document import PREFIX_LENGTH, DocumentBase, prefix
from infra.domain.results import sanitize_text
from infra.domain.serialization import dumps_json

METHOD: Final = "tty"
PROMPT: Final = f"Type the first {PREFIX_LENGTH} characters of the hash to approve: "


def shown_text(document: DocumentBase, digest: str) -> str:
    """What the terminal shows before the question: every field of the document, sorted."""
    data = document.model_dump(mode="json", by_alias=True)
    lines = [f"Approval required: {sanitize_text(str(data['kind']))}"]
    for name in sorted(data):
        value = "null" if data[name] is None else str(data[name])
        lines.append(f"  {sanitize_text(name)}: {sanitize_text(value)}")
    lines.append(f"Document hash: {digest}")
    return "\n".join(lines) + "\n"


def matches(answer: str, digest: str) -> bool:
    """Whether ``answer`` confirms ``digest``: exactly its prefix after stripping whitespace,
    in any case."""
    typed = answer.strip()
    return typed.isascii() and len(typed) == PREFIX_LENGTH and typed.lower() == prefix(digest)


def proof_hash(shown: str, digest: str) -> str:
    """The hash of the proof of ``tty``: what was shown and which hash was confirmed."""
    proof: JsonValue = {
        "confirmed": digest,
        "method": METHOD,
        "shown": hashlib.sha256(shown.encode("utf-8")).hexdigest(),
    }
    return hashlib.sha256(dumps_json(proof, compact=True).encode("utf-8")).hexdigest()
