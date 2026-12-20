"""The grammar of the lines of every ``.tf`` file infra writes into a stage and of the lock of
its providers (plan Z1.5.3a, D7; Security W1; conditions D4 and D5 of impl-rv-security
Z1.5.3c; plan Z1.5.7, T5).

Every line, without the spaces at its ends, matches the whole of one closed pattern of its
file: empty, a comment ``#`` of the whole line, a header of a block, a closing, or
``<name> <padding>= <value>`` with the pattern of the value bound to the name. So a block on
one line, a header with a comment, ``/*``, a heredoc, a call of a function, ``${…}`` and a
value of another shape fail by construction, not by a list of what is forbidden.

No pattern comes from the text of a file or a template: the names of inputs come from the
contracts of ``MAPPINGS``, the source of a module from ``infra.domain.render.hcl`` and the
version of the provider from ``AWS_PROVIDER_VERSION``, so a file cannot widen its own
grammar. One function for the tests of the templates and, from Z1.5.3d, for
``isolated_tofu``, which runs ``tofu`` only on files of this shape. Z1.5.3b adds the files
and the values of the provider of the EU.
"""

import re
from typing import Final

from infra.domain.render.hcl import LITERAL, MODULE_SOURCE
from infra.domain.render.mapping.stage import MAPPINGS
from infra.domain.render.providers import AWS_PROVIDER, PROVIDER_LOCK_FILE
from infra.domain.render.stack import AWS_PROVIDER_VERSION, TOOL_VARIABLES
from infra.domain.tenancy.ids import ID_PATTERN

__all__ = ["GRAMMAR", "shape_problems"]

_ID: Final = ID_PATTERN.pattern
_NAME: Final = r"[a-z][a-z0-9_]*"
_INPUT: Final = "(?:" + "|".join(sorted({n for m in MAPPINGS.values() for n in m.contract})) + ")"
_TEXT: Final = f'"{LITERAL.pattern}"'
_ACCOUNTS: Final = r'\["[0-9]{12}"\]'
_TYPE: Final = r"(?:string|bool|number|list\(string\))"
_TOOL_TYPE: Final = r"(?:string|map\(string\)|tuple\(\[string\]\))"


def _set(name: str, value: str) -> str:
    """``<name> <padding>= <value>``: ``tofu fmt`` pads the names of one group."""
    return rf"{name} += {value}"


_LINES: Final = {
    "backend.tf": (
        r"terraform \{",
        r'backend "s3" \{',
        _set("bucket", _TEXT),
        _set("key", _TEXT),
        _set("region", _TEXT),
        _set("use_lockfile", "true"),
        _set("allowed_account_ids", _ACCOUNTS),
    ),
    "encryption.tf": (
        r"terraform \{",
        r"encryption \{",
        r'key_provider "aws_kms" "state_environment" \{',
        r'method "aes_gcm" "state_environment" \{',
        r"state \{",
        r"plan \{",
        _set("kms_key_id", _TEXT),
        _set("key_spec", '"AES_256"'),
        _set("region", _TEXT),
        _set("allowed_account_ids", _ACCOUNTS),
        _set("encrypted_metadata_alias", '"infra-state-environment"'),
        _set("keys", r"key_provider\.aws_kms\.state_environment"),
        _set("method", r"method\.aes_gcm\.state_environment"),
        _set("enforced", "true"),
    ),
    "versions.tf": (
        r"terraform \{",
        r"required_providers \{",
        r"aws = \{",
        _set("source", '"hashicorp/aws"'),
        _set("version", f'"{re.escape(AWS_PROVIDER_VERSION)}"'),
    ),
    "providers.tf": (
        r'provider "aws" \{',
        r"default_tags \{",
        _set("region", r"var\.region"),
        _set("allowed_account_ids", r"var\.allowed_account_ids"),
        _set("tags", r"var\.default_tags"),
    ),
    "variables.tf": (
        rf'variable "(?:{"|".join(TOOL_VARIABLES)})" \{{',
        rf'variable "component_{_ID}" \{{',
        _set("type", _TOOL_TYPE),
        _set("type", r"object\(\{"),
        _set(_INPUT, _TYPE),
        _set("nullable", "false"),
        r"\}\)",
    ),
    "main.tf": (
        rf'module "{_ID}" \{{',
        _set("source", f'"{MODULE_SOURCE.pattern}"'),
        _set(f"(?P<input>{_INPUT})", rf"var\.component_{_ID}\.(?P=input)"),
    ),
    "outputs.tf": (
        rf'output "{_ID}_{_NAME}" \{{',
        _set("value", rf"module\.{_ID}\.{_NAME}"),
    ),
    # Not a .tf file: the lock of the providers, as tofu writes it (plan Z1.5.7, T5).
    PROVIDER_LOCK_FILE: (
        rf'provider "{re.escape(AWS_PROVIDER)}" \{{',
        _set("version", f'"{re.escape(AWS_PROVIDER_VERSION)}"'),
        _set("constraints", f'"{re.escape(AWS_PROVIDER_VERSION)}"'),
        _set("hashes", r"\["),
        r'"h1:[A-Za-z0-9+/]{43}=",',
        r'"zh:[0-9a-f]{64}",',
        r"\]",
    ),
}
_EVERY_FILE: Final = (r"", r"#.*", r"\}")
GRAMMAR: Final = {
    name: tuple(re.compile(line) for line in (*_EVERY_FILE, *lines))
    for name, lines in _LINES.items()
}
# Printable ASCII and LF only: no tab, CR or other space that HCL could read otherwise.
_CHARACTERS: Final = re.compile(r"[\x20-\x7e\n]*")


def shape_problems(name: str, text: str) -> list[str]:
    """Where ``text`` leaves the grammar of the file ``name`` of infra; empty when it does
    not. The problems name the file and the line, never its text."""
    if name not in GRAMMAR:
        return [f"{name}: not a .tf file of infra"]
    if type(text) is not str or not _CHARACTERS.fullmatch(text) or not text.endswith("\n"):
        return [f"{name}: a character outside printable ASCII and LF, or no LF at the end"]
    return [
        f"{name}:{number}: outside the grammar of the file"
        for number, line in enumerate(text.split("\n")[:-1], start=1)
        if not any(pattern.fullmatch(line.strip(" ")) for pattern in GRAMMAR[name])
    ]
