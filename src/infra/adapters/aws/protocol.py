"""Serialization of the subprocess's requests and answers (plan Z1.2.4, D15, S4; Z1.11.7b).

All travel as UTF-8 JSON: the request in request.json next to the generated config, the
answer as bytes on the subprocess's stdout. The parent decodes the answer strictly (no
replacement characters) and validates it as untrusted data; a failure is a reason for
``worker_failure_finding``, never an exception with the answer's text.

The subprocess has two modes: the guard's identity check and the decision log (Z1.11.7b).
Only the top-level field ``kind`` of the request picks the mode (D15, condition 19): the
guard's request has no such field and stays byte for byte what it was, and a log request
that does not validate is an error, never read again as the guard's request.
"""

import json

from pydantic import ValidationError

from infra.domain.guard.aws_errors import WorkerFailure
from infra.domain.guard.aws_log_protocol import LogAnswer, LogRequest
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest


def encode_request(request: IdentityRequest) -> bytes:
    return request.model_dump_json().encode("utf-8")


def decode_request(data: bytes) -> IdentityRequest:
    """For the subprocess: its own parent wrote the file; raises on a broken one."""
    return IdentityRequest.model_validate_json(data.decode("utf-8"))


def encode_log_request(request: LogRequest) -> bytes:
    return request.model_dump_json().encode("utf-8")


def decode_worker_request(data: bytes) -> IdentityRequest | LogRequest:
    """For the subprocess: the request of either mode; raises on a broken one."""
    text = data.decode("utf-8")
    parsed = json.loads(text)
    if isinstance(parsed, dict) and parsed.get("kind") == "log":
        return LogRequest.model_validate_json(text)
    return IdentityRequest.model_validate_json(text)


def encode_facts(facts: IdentityFacts) -> bytes:
    return facts.model_dump_json().encode("utf-8")


def decode_facts(data: bytes) -> IdentityFacts | WorkerFailure:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "bad-encoding"
    try:
        return IdentityFacts.model_validate_json(text)
    except ValidationError:
        return "bad-response"


def encode_log_answer(answer: LogAnswer) -> bytes:
    return answer.model_dump_json().encode("utf-8")


def decode_log_answer(data: bytes) -> LogAnswer | WorkerFailure:
    """The log mode's answer, as strictly as ``decode_facts``."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "bad-encoding"
    try:
        return LogAnswer.model_validate_json(text)
    except ValidationError:
        return "bad-response"
