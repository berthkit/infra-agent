"""Secrets in client.yaml, project.yaml and spec.yaml (plan Z1.2.1, P7; plan Z1.3.1, D8).

Two layers:
- key names: a key such as ``aws_secret_access_key`` or ``client_secret`` at any depth
  (``TENANCY-SECRET-001``), except the keys of identifier maps (``environments``), which
  are directory names (review r1 of the plan, U10);
- value patterns with a known prefix (``TENANCY-SECRET-002``), run twice: on the raw text,
  comments and keys included, and on every scalar as the parser resolved it, which finds a
  prefix hidden by an escape (``"\\x41KIA…"``) or a line continuation (review r2, V3).

Patterns only match credentials with a known prefix. Older Cloudflare tokens and Global
API Keys have none and cannot be told from ordinary text (research F38).

Nothing here ever returns or prints a matched value.
"""

import re
from collections.abc import Iterable

from infra.domain.tenancy.ids import is_id
from infra.domain.tenancy.models import FIELD_NAMES
from infra.domain.yaml_input import DataPath, Position, Scalar

# gitleaks v8.30.1 rules (config/gitleaks.toml, commit 09242ce9c8a6; research F40), AWS
# identifier prefixes (F41) and Cloudflare token prefixes (F38), written with ASCII classes.
_PEM = "-----BEGIN" + "[ A-Z0-9_-]{0,100}" + "PRIVATE" + " KEY"
# A Scaleway access key (ADR-029 A5): SCW and 17 characters. The core of the gitleaks rule
# scaleway-access-key in .gitleaks.toml; tests/ci/test_gitleaks_config.py checks that the
# rule equals this constant (plan Z1.2.8d). The Scaleway secret key is a UUID, which no
# pattern tells from an identifier: its field name finds it (plan Z1.2.8b, D15).
SCALEWAY_ACCESS_KEY = "SCW[A-Z0-9]{17}"
VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # AWS access key IDs: long-term, temporary (STS), bearer token, context credential.
    re.compile(r"(?<![A-Za-z0-9_])(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Za-z0-9_])"),
    # Cloudflare Global API Key, user and account API tokens, Wrangler OAuth token.
    re.compile(r"(?<![A-Za-z0-9_])(?:cfk|cfut|cfat|cfoat)_[A-Za-z0-9_-]{20,}"),
    # Microsoft Entra client secret.
    re.compile(
        r"(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])"
    ),
    # Google API key.
    re.compile(r"(?<![A-Za-z0-9_])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    # PEM private key.
    re.compile(_PEM),
    # Scaleway access key, also as <key>@<UUID>.
    re.compile(r"(?<![A-Za-z0-9_])" + SCALEWAY_ACCESS_KEY + r"(?![A-Za-z0-9_])"),
)

# Normalised key names (lowercase, '-' as '_') that only ever hold a credential.
SECRET_KEYS = frozenset(
    {
        "access_key",
        "access_key_id",
        "access_token",
        "account_key",
        "api_key",
        "api_token",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "client_secret",
        "connection_string",
        "credential",
        "credentials",
        "key_file",
        "passwd",
        "password",
        "private_key",
        "refresh_token",
        "sas_token",
        "secret",
        "secret_access_key",
        "secret_key",
        "service_account_key",
        "session_token",
        "token",
    }
)
SECRET_SUFFIXES = (
    "_secret",
    "_password",
    "_token",
    "_private_key",
    "_api_key",
    "_secret_key",
    "_access_key",  # scw_access_key (plan Z1.2.8b, D15)
)

# Maps whose keys are identifiers, not field names.
IDENTIFIER_MAPS: frozenset[DataPath] = frozenset({("environments",)})


def looks_secret(text: str) -> bool:
    return any(pattern.search(text) for pattern in VALUE_PATTERNS)


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")  # clientSecret, AWSKey


def is_secret_key(name: str) -> bool:
    """Credential key names in snake_case, kebab-case or camelCase (``clientSecret``)."""
    normal = _CAMEL.sub("_", name.strip()).lower().replace("-", "_")
    return normal in SECRET_KEYS or normal.endswith(SECRET_SUFFIXES)


def _position(text: str, offset: int) -> Position:
    line = text.count("\n", 0, offset) + 1
    column = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return (line, column)


def scan_text(text: str) -> list[Position]:
    """Where a value pattern matches in the raw text (comments and keys included)."""
    hits = {_position(text, m.start()) for p in VALUE_PATTERNS for m in p.finditer(text)}
    return sorted(hits)


def scan_scalars(scalars: Iterable[Scalar], text_hits: Iterable[Position]) -> list[Scalar]:
    """Resolved scalars that hold a secret the text scan did not already report there.

    The text scan points at the secret's prefix and a scalar starts at its quote, so a
    scalar counts as reported when a text hit lies within its extent (review r3, W4).
    """
    hits = list(text_hits)
    found = []
    for scalar in scalars:
        if not looks_secret(scalar.value):
            continue
        if any(scalar.start <= hit < scalar.end for hit in hits):
            continue
        found.append(scalar)
    return found


def secret_key_paths(
    data: object, here: DataPath = (), *, identifier_maps: frozenset[DataPath] = IDENTIFIER_MAPS
) -> list[DataPath]:
    """Paths of keys named like a credential, at any depth.

    Keys of ``identifier_maps`` are identifiers, not field names (default: client.yaml and
    project.yaml; plan Z1.3.1, D8).
    """
    found: list[DataPath] = []
    if isinstance(data, dict):
        for key, value in data.items():
            step = key if isinstance(key, (str, int)) else str(key)
            child = (*here, step)
            if here not in identifier_maps and isinstance(key, str) and is_secret_key(key):
                found.append(child)
            found.extend(secret_key_paths(value, child, identifier_maps=identifier_maps))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            found.extend(secret_key_paths(value, (*here, index), identifier_maps=identifier_maps))
    return found


def safe_segment(step: object, names: frozenset[str] = FIELD_NAMES) -> str:
    """A path segment that can go into a finding (plan P7, review r1, U1).

    A field name of the format (``names``; default: client.yaml and project.yaml, plan
    Z1.3.1, D8), or a key that is a valid identifier and neither looks like a secret nor is
    named like one. Anything else, which may itself be a secret, becomes ``<key>``.
    """
    if isinstance(step, str):
        if step in names:
            return step
        if is_id(step) and not looks_secret(step) and not is_secret_key(step):
            return step
    return "<key>"


def render_path(path: Iterable[str | int], names: frozenset[str] = FIELD_NAMES) -> str | None:
    """``environments.prod.aws.account`` or ``identities.aws.apply[0]``; None for the root."""
    text = ""
    for step in path:
        if isinstance(step, int) and not isinstance(step, bool):
            text += f"[{step}]"
        else:
            text += ("." if text else "") + safe_segment(step, names)
    return text or None
