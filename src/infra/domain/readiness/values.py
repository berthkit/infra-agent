"""Words, texts, numbers and sources of a readiness report (plan Z2.7b.2a).

Every message is fixed text and never holds a value of the file: it reaches a finding
(condition 15). Patterns use explicit ASCII classes and a full match.

``PARAMETERS`` and the other words that the catalogue also has keep its spelling; a test
compares them, because this package does not import the catalogue (D2, W3).
"""

import datetime as dt
import re
import unicodedata
from typing import Annotated, Final, Literal, TypeVar, get_args

from pydantic import AfterValidator, BeforeValidator, Field, Strict

from infra.domain.digests import matching
from infra.domain.results import sanitize_text

# --- words -------------------------------------------------------------------------------

Mode = Literal["manual", "tool", "mixed"]
Priority = Literal["fewest-changes", "most-managed", "undeclared"]
Origin = Literal["tool", "catalog", "customer", "manual"]
Claim = Literal["fact", "assumption", "assessment"]
Reason = Literal[
    "not_in_scope", "no_access", "no_tool_support", "no_source", "no_equivalent", "pending_decision"
]
Via = Literal["page", "api", "search_snippet"]
Access = Literal["customer_export", "customer_identity", "cross_account_role", "tool_discover"]
Component = Literal["network", "postgres", "bucket", "service"]
AuroraMode = Literal["provisioned", "serverless-v2"]
SizeClass = Literal["small", "medium", "large", "no_neutral_class"]
Rating = Literal["full", "partial", "none"]
OptionReason = Literal["priority", "default", "author"]
DifferenceKind = Literal["fact", "boundary"]
# The one place with the seven parameters (W12). The report has one state more than the
# catalogue, not-applicable: the catalogue leaves such a parameter out.
Parameter = Literal[
    "size", "high-availability", "backups", "encryption", "private-network", "versions", "limits"
]
PARAMETERS: Final[tuple[Parameter, ...]] = get_args(Parameter)
# The parameters that protect data: one that is absent always has its gap, and one that is
# not applicable excludes the rating full (M11, condition 29).
PROTECTIVE: Final[tuple[Parameter, ...]] = (
    "encryption",
    "private-network",
    "backups",
    "high-availability",
)
ParameterState = Literal["same", "differs", "absent", "not-assessed", "not-applicable"]
Aspect = Literal["availability", "durability", "outside-infra", "security"]
Covered = Literal[Parameter, Aspect]
# The words of the settings of a service. Those of the catalogue keep its spelling (a test).
SwitchState = Literal["same", "differs", "absent", "not-assessed"]
SwitchBasis = Literal["explicit", "list"]
SwitchAspect = Literal[
    "availability", "compatibility", "cost", "durability", "operations", "scaling", "security"
]
Used = Literal["yes", "no", "unknown"]
Impact = Literal["none", "changes", "work", "blocks", "unknown"]
Met = Literal["yes", "no", "unknown"]
ProfileAspect = Literal[
    "availability", "compatibility", "durability", "migration", "operations", "scaling", "security"
]
Effect = Literal["gain", "neutral", "loss"]
ProtectionEffect = Literal["loss", "neutral", "unknown"]  # a protection is never a gain
GapKind = Literal[
    "no_equivalent",
    "capability_difference",
    "field_unsupported",
    "tool_not_supported_yet",
    "data_residency",
    "operational",
    "contractual",
    "not_compared",
]
Severity = Literal["blocker", "redesign", "accept"]
CopyMethod = Literal["object_copy", "dump_restore", "other"]
Verification = Literal["manifest", "row_counts_checksums"]
CostMethod = Literal["billing", "list_price"]
Period = Literal["month", "year"]
OneOffKind = Literal["transfer_out", "parallel_run", "labor", "commitment_exit", "other"]
StepKind = Literal[
    "preflight",
    "build_target",
    "snapshot",
    "lower_ttl",
    "freeze_writes",
    "copy",
    "dump_restore",
    "post_data",
    "verify",
    "cutover",
    "monitor",
    "decommission",
]
TestResult = Literal["verified", "not_verified"]

# --- texts -------------------------------------------------------------------------------

TEXT_MAX: Final = 1000
# Marks above and below one letter; more of them in a row would cover the lines around.
MARKS_MAX: Final = 4
# Letters and signs that show nothing, so a text of them looks empty.
_BLANK = frozenset("\u115f\u1160\u2800\u3164\uffa0\U0001d159")


def _is_hidden(char: str) -> bool:
    """A blank letter, a space of another width, a private or an unassigned character."""
    return char in _BLANK or (char != " " and unicodedata.category(char) in {"Co", "Cn", "Zs"})


def _check_text(value: str) -> str:
    """One line of any language. A character that could forge or hide text is refused, not
    replaced: the author sees what the report will show (condition 1)."""
    if not value.strip():
        raise ValueError("must not be blank")
    if len(value) > TEXT_MAX:
        raise ValueError(f"must have at most {TEXT_MAX} characters")
    if sanitize_text(value) != value or any(map(_is_hidden, value)):
        raise ValueError(
            "must be one line with plain spaces, without control, invisible or direction characters"
        )
    run = 0
    for char in value:
        run = run + 1 if unicodedata.category(char) in {"Mn", "Me"} else 0
        if run > MARKS_MAX:
            raise ValueError(f"must not have more than {MARKS_MAX} combining marks in a row")
    return value


def _pattern(pattern: str, what: str) -> AfterValidator:
    return matching(re.compile(pattern), what)


Text = Annotated[str, AfterValidator(_check_text)]
# Identifiers and the keys of the maps sources and differences (condition 2).
Id = Annotated[
    str,
    _pattern(r"[a-z0-9][a-z0-9-]{0,62}", "1 to 63 lowercase letters, digits and '-', no '-' first"),
]
Version = Annotated[
    str,
    _pattern(r"[A-Za-z0-9][A-Za-z0-9._/@+-]{0,79}", "a version without spaces, e.g. 0.1.0"),
]
Region = Annotated[str, _pattern(r"[a-z]{2}(?:-[a-z0-9]{1,20}){1,4}", "a region, e.g. pl-waw")]
Milestone = Annotated[
    str, _pattern(r"M[0-9]{1,2}\.[0-9]{1,2}[a-z]?|MD\.[0-9]{1,2}", "a milestone, e.g. MD.6")
]
Module = Annotated[
    str, _pattern(r"[a-z0-9]{1,20}/[a-z0-9][a-z0-9-]{1,62}", "a module, e.g. scaleway/bucket")
]
Provider = Annotated[
    str,
    _pattern(
        r"[A-Za-z0-9](?:[A-Za-z0-9 .-]{0,38}[A-Za-z0-9.])?",
        "a name of 1 to 40 ASCII letters, digits, spaces, '.' and '-', e.g. provider-b",
    ),
]
EvidenceRef = Annotated[
    str,
    _pattern(
        r"section:(?:scope|inventory|mapping|gaps|dataAndState|cost|exitPlan|testPlan|evidence)"
        r"|[a-z0-9][a-z0-9-]{0,62}",
        "the identifier of a test or section:<section>, e.g. section:exitPlan",
    ),
]

# A run of 8 digits may be the number of an account, so no label has one.
_LABEL = re.compile(
    r"(?![a-z0-9-]*[0-9]{8})[a-z][a-z0-9-]{0,39}-([1-9][0-9]{0,6})(?:\.\.([1-9][0-9]{0,6}))?"
)


def label_problem(value: str, count: int) -> str | None:
    """Why ``value`` does not label ``count`` resources, or None: ``bucket-3`` for one and
    ``service-1..3`` for three (rule 7 of the model). The reason never repeats the value."""
    found = _LABEL.fullmatch(value)
    if found is None:
        return "must be a label such as bucket-3 or, for a count above 1, service-1..3"
    first, last = found.groups()
    if last is None:
        return None if count == 1 else "a count above 1 needs a range, e.g. service-1..3"
    if count == 1:
        return "a count of 1 takes one number, e.g. bucket-3"
    if int(last) - int(first) + 1 != count:
        return "the range must have as many numbers as count"
    return None


AccountLabel = Annotated[
    str,
    _pattern(
        r"(?![a-z0-9-]*[0-9]{8})[a-z][a-z0-9-]{0,39}-[1-9][0-9]{0,6}",
        "a label such as account-1, never the number of the account",
    ),
]

# --- numbers and dates ---------------------------------------------------------------------

# Text, so that nothing rounds it. The pattern goes before any use of Decimal, which also
# reads NaN, 1e999999, 1_000 and digits of other scripts (condition 7).
Amount = Annotated[
    str,
    _pattern(
        r"[0-9]{1,12}(?:\.[0-9]{1,4})?",
        "an amount of digits with at most 4 after the point, e.g. 100.00",
    ),
]
Currency = Annotated[str, _pattern(r"[A-Z]{3}", "a currency code, e.g. EUR")]
Count = Annotated[int, Field(ge=1, le=1_000_000)]
Gigabytes = Annotated[int, Field(ge=0, le=1_000_000_000)]
Objects = Annotated[int, Field(ge=0, le=1_000_000_000_000_000)]
Days = Annotated[int, Field(ge=1, le=36_500)]
Seq = Annotated[int, Field(ge=1, le=1000)]


def _check_day(value: object) -> object:
    # datetime is a subclass of date, and a YAML timestamp becomes one (condition 12).
    if type(value) is not dt.date:
        raise ValueError("must be a date without a time and without quotes, e.g. 2026-12-22")
    return value


Day = Annotated[dt.date, BeforeValidator(_check_day)]

# --- sources -----------------------------------------------------------------------------

REF_MAX: Final = 300
# The repositories a source may name, and the only place that lists them (condition 10): the
# same name under another owner looks trustworthy. The list never grows by the repositories
# of other providers; their pages are sources of the form https://… (D7).
REPOSITORIES: Final = frozenset(
    {
        "berthkit/infra-agent",
        "boto/botocore",
        "hashicorp/terraform-provider-aws",
        "infracost/infracost",
        "scaleway/docs-content",
        "scaleway/scaleway-sdk-go",
        "scaleway/terraform-provider-scaleway",
    }
)
# No user, port, query, address by number or punycode: a reader copies the address, and each
# of them can lead to another host than the one it seems to name (condition 9).
_HOST_LABEL = r"(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_PAGE = re.compile(
    rf"https://(?:{_HOST_LABEL}\.)+(?!xn--)[a-z]{{2,63}}(?:/[A-Za-z0-9/._~!$&()*+,;=:%#-]*)?"
)
_FILE = re.compile(
    r"([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)@(?:[0-9a-f]{12,64}|v?[0-9]+(?:\.[0-9]+){1,2})"
    r":([A-Za-z0-9._/+-]+)"
)
_CUSTOMER = re.compile(r"customer:(?=[^ ])[A-Za-z0-9 ._-]{1,120}(?<! )")


def _check_ref(value: str) -> str:
    if len(value) > REF_MAX:
        raise ValueError(f"must have at most {REF_MAX} characters")
    if value.startswith("customer:"):
        if not _CUSTOMER.fullmatch(value):
            raise ValueError(
                "after customer: must be 1 to 120 ASCII letters, digits, spaces, '.', '-' and '_'"
            )
        return value
    if value.startswith("https://"):
        if not _PAGE.fullmatch(value):
            raise ValueError(
                "must be a plain https address: a lowercase host name, then a path, without a "
                "user, a port, an IP address, 'xn--', '?' or a space"
            )
        return value
    found = _FILE.fullmatch(value)
    if found is None or any(part in {"", ".", ".."} for part in found[2].split("/")):
        raise ValueError(
            "must be https://…, <owner>/<repository>@<commit or version>:<path> or customer:…"
        )
    if found[1] not in REPOSITORIES:
        raise ValueError(
            "the repository is not on the list in docs/formats/readiness.md; give the page as "
            "https://…"
        )
    return value


Ref = Annotated[str, AfterValidator(_check_ref)]

# --- lists -------------------------------------------------------------------------------

LIST_MAX: Final = 2000
T = TypeVar("T")


def _check_distinct[V](value: tuple[V, ...]) -> tuple[V, ...]:
    if len(set(value)) != len(value):
        raise ValueError("must not repeat an entry")
    return value


# Every list and map has a limit (condition 8).
Many = Annotated[tuple[T, ...], Strict(False), Field(max_length=LIST_MAX)]
Distinct = Annotated[
    tuple[T, ...], Strict(False), Field(max_length=LIST_MAX), AfterValidator(_check_distinct)
]
