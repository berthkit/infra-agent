"""What a readiness report says, and what it never says (plan Z2.7b.2a, part c)."""

import inspect
import re
from collections.abc import Callable
from dataclasses import replace
from decimal import Decimal
from functools import partial
from typing import Any, Literal, get_args, get_origin

import pytest
from pydantic import BaseModel
from test_readiness_check import data, unused
from test_readiness_html import ASSETS, Page, full, places, render, replaced, report

from infra.domain.readiness import analysis as a
from infra.domain.readiness import analysis_view, html, summary, switches, view
from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.readiness.html import LANGUAGES, render_html
from infra.domain.readiness.view import FIXED, FIXED_DATA
from test_public_docs import private

TEXTS = ASSETS.texts["en"]
STATEMENTS = ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9", "L10", "L12", "F1", "F2", "F3"]
SECTIONS = {
    *("summary", "scope", "inventory", "mapping", "gaps", "dataAndState", "cost", "exitPlan"),
    *("testPlan", "evidence", "limitations", "sources", "attestation"),
}
MANUAL = "This status was entered by the author and not compared with the released modules."
Change = Callable[[Any], object]


def sections(html: str) -> dict[str, str]:
    """The text of each section on one line."""
    parts = re.split(r'<section id="sec-(\w+)">', html)[1:]
    texts = [" ".join(Page(part).text.split()) for part in parts[1::2]]
    return dict(zip(parts[::2], texts, strict=True))


def shown(change: Change | None = None) -> dict[str, str]:
    changed = data()
    if change is not None:
        change(changed)
    for language in reversed(LANGUAGES):  # English last
        changed["meta"]["language"] = language
        found = sections(render(report(changed)))
        for key in STATEMENTS:  # condition 35: in every report
            place = found["dataAndState" if key[0] == "F" else "limitations"]
            assert ASSETS.texts[language].fixed[key] in place, (language, key)
    return found


def mapped(found: dict[str, str], item: str) -> str:
    """The part of the section mapping about one resource."""
    return found["mapping"].split(f" {item} (", 1)[1].split(" Resource inv-", 2)[1]


def test_every_section_says_that_it_is_confidential() -> None:
    found = shown()
    assert set(found) == SECTIONS
    real = shown(lambda file: file["meta"].update(synthetic=False))
    for name in SECTIONS:
        title = TEXTS.section[name]
        assert found[name].startswith(
            f"{title} Confidential: data of a customer account. Synthetic data:"
        )
        assert real[name].startswith(f"{title} Confidential:") and "Synthetic" not in real[name]


def test_the_first_page() -> None:
    first = shown()["summary"]
    for text in (
        "Feasible with changes, for 5 rated rows of the inventory; rows without a rating: 1; "
        "rows outside infra: 1; resources listed but not assessed: 10 of 19.",
        "Ratings of the chosen options: full 1, partial 3, none 1.",
        "Partial does not say how large the difference is.",
        "Way out gap-001 redesign difference in capability inv-003 (database-1) encryption "
        "high availability Made-up: the disk",
        "Made-up: encrypt the sensitive columns in the application. (text of the author)",
        "State of 2026-11-02 Target scaleway, pl-waw",
        "inv-003 (database-1) backups",
        "marked as not applicable: 0 rows of the inventory whose parameters were not assessed: 3",
        "Critical or important functions 2; without a row in the test plan: 0",
        "In AWS 100.00 EUR each month Not every amount is in this sum. unknown amounts: 1; "
        "resources without a row: 4",
        "in the scope of a verified test on synthetic data: 1.",
        "Made-up: about two weeks (assessment, from the author)",
        "The authors receive no payment from the provider of the target.",
    ):
        assert text in first, text


def test_the_statements_about_request_logs() -> None:
    assert [*FIXED, *FIXED_DATA] == STATEMENTS == list(TEXTS.fixed)
    found = shown()
    pages = {"L10": ("limitations", 4), "F1": ("dataAndState", 2)}
    for key, (section, count) in pages.items():
        after = found[section].split(TEXTS.fixed[key])[1][:800]
        ref = r"scaleway/docs-content@11781ff3f1df:pages/[a-z/-]+\.mdx \(read 2026-12-22\)"
        assert re.match(rf"(?: {ref}){{{count}}}(?! scaleway)", after), key
        text = TEXTS.fixed[key]
        assert text.startswith("According to the provider's documentation, ")
        for part in ("to a key or an identity", "source address", "from 1 to 1825 days"):
            assert part in text
        assert "names of objects" in text and "7 days by default" in text
    assert "no identity and no access key" in TEXTS.fixed["L10"]
    assert "not the result of a test" in TEXTS.fixed["L10"]


# --- a report without the options or the parameters of the catalogue ------------------------


def undeclared(file: Any) -> None:
    file["meta"]["priority"] = "undeclared"
    for row in file["mapping"]:
        if row["optionReason"]["value"] == "priority":
            row["optionReason"] = {"value": "default", "text": None}


def no_ratings(file: Any) -> None:
    for row in file["mapping"]:
        row["equivalent"] = {"status": "not_assessed", "reason": "no_source"}
    file["gaps"][2]["severity"] = "blocker"
    file["gaps"][2]["treatment"] = None
    file["gaps"][4]["items"].append("inv-006")


def protection_not_applicable(file: Any) -> None:
    file["mapping"][2]["parameters"]["rows"][0].update(
        state="not-applicable", reason="Made-up reason"
    )


CASES: list[tuple[Change, str, str]] = [
    (undeclared, "inv-001", "The first option was taken; no priority was declared."),
    (undeclared, "", "Priority not declared"),
    (lambda file: None, "inv-004", "The first option was taken: Made-up: no option fits"),
    (
        lambda file: None,
        "inv-002",
        "The choice of the author: Made-up: nobody asked about these "
        "buckets yet (assessment of the author)",
    ),
    (lambda file: None, "inv-004", "The parameters were not assessed. not assessed: no source"),
    (lambda file: None, "inv-003", "backups: to be confirmed, not assessed No source found (text"),
    (lambda file: None, "inv-003", "encryption: absent made-up-page (read 2026-11-02)"),
    (lambda file: None, "inv-003", "Alternative serverless-postgres Serverless SQL Database"),
    (lambda file: None, "inv-002", "Rating not assessed: no access"),
    (lambda file: None, "inv-006", "no equivalent service"),
    (
        lambda file: None,
        "inv-006",
        "Outside infra: the catalogue has no component and no "
        "milestone for this target. This is not a status of support.",
    ),
    (no_ratings, "", "Feasibility was not assessed, for 0 rated rows of the inventory"),
    (no_ratings, "", "Way out gap-003 blocker"),  # before gap-001, although not assessed
    (no_ratings, "", "no known solution"),
    (protection_not_applicable, "", "marked as not applicable: 1"),
    (protection_not_applicable, "inv-003", "backups: not applicable Made-up reason (text of the"),
]


@pytest.mark.parametrize(("change", "item", "text"), CASES)
def test_what_stands_in_place_of_a_missing_part(change: Change, item: str, text: str) -> None:
    found = shown(change)
    assert text in (mapped(found, item) if item else found["summary"])


def test_nothing_compared_is_not_nothing_found() -> None:
    found = shown()
    assert "Weaker aspects none recorded" in mapped(found, "inv-001")
    for item in ("inv-002", "inv-005"):  # without an option, without parameters
        assert "Weaker aspects not compared" in mapped(found, item)
        assert "none recorded" not in mapped(found, item)

    def no_gaps(file: Any) -> None:
        rated = file["mapping"][0]
        file["mapping"][1:] = []
        rated["switches"]["rows"] = unused()
        file["inventory"]["items"][1:] = []
        file["inventory"]["dependencies"]["rows"] = file["cost"]["target"]["rows"] = []
        file["cost"]["source"]["rows"] = file["gaps"] = file["dataAndState"]["stores"]["rows"] = []
        file["testPlan"]["rows"][1:] = file["exitPlan"]["steps"] = []

    def accepted(file: Any) -> None:
        gap = {**file["gaps"][2], "items": ["inv-001"], "severity": "accept"}
        no_gaps(file)
        file["gaps"] = [gap]

    first = shown(accepted)["summary"]
    assert "Feasible, for 1 rated rows" in first and "none recorded" not in first
    assert "Gaps with the weight to be accepted: 1. gap-003" in first
    changed = data()
    no_gaps(changed)
    compared = report(changed)
    # The reader asks for a gap here, so the second page is made past it.
    nothing = m.NotAssessed(status="not_assessed", reason="no_source")
    row = compared.mapping[0].model_copy(update={"equivalent": nothing, "parameters": nothing})
    left_out = compared.model_copy(update={"mapping": (row,)})
    for made, text in ((compared, "none recorded"), (left_out, "not compared")):
        found = sections(render(made))
        assert found["gaps"].endswith(text)
        assert f"Blockers and decisions to make {text}" in found["summary"]


def test_every_missing_value_has_a_text() -> None:
    """A null or a value that was not assessed, at every place where the format allows one."""
    clean = full()
    nothing = m.NotAssessed(status="not_assessed", reason="pending_decision")
    unknown = m.UnknownAmount(status="unknown", reason="pending_decision")
    until = m.UntilNotAssessed(kind="not_assessed", reason="pending_decision")
    count = 0
    for wanted, value in (
        (m.NotAssessed, nothing),
        (m.UnknownAmount, unknown),
        (m.UntilNotAssessed, until),
        (type(None), None),
    ):

        def fits(info: Any, old: Any, wanted: type = wanted) -> bool:
            return wanted in get_args(info.annotation) and not isinstance(old, wanted)

        for path in places(clean, fits):
            if ".attributes." in path or path.endswith(
                (".target_region", ".via", ".item", ".aws_service")
            ):
                continue  # may be left out; one of item and awsService always stands
            count += 1
            spoiled = replaced(clean, path, value)
            page = Page(render(spoiled, spoiled if value is nothing else clean))
            assert not re.search(r"\bNone\b(?!:)", page.text), path
            assert all(cell.strip() for cell in page.cells), path
            if value is not None:
                assert "a decision is pending" in " ".join(page.text.split()), path
    assert count > 60


# --- costs, sources and tests ---------------------------------------------------------------


def test_a_difference_only_for_two_amounts_of_one_resource() -> None:
    def both(file: Any, period: str, currency: str = "EUR") -> None:
        known = file["cost"]["source"]["rows"].pop(0)
        file["cost"]["source"]["rows"].append({**known, "item": "inv-003", "awsService": None})
        known["monthly"].update(period=period, currency=currency)

    costs = {period: shown(partial(both, period=period))["cost"] for period in ("month", "year")}
    end = "(read 2026-11-02) {} inv-006"
    assert end.format("100.00 EUR each month") in costs["month"]
    assert end.format("not compared") in costs["year"]
    assert (
        end.format("not compared") in shown(partial(both, period="month", currency="USD"))["cost"]
    )
    whole = shown()["cost"]
    assert "the whole service rds-postgresql" in whole and end.format("not compared") in whole
    assert "gives no difference between them" in whole


def test_the_notes_of_sources() -> None:
    def snippet(file: Any) -> None:
        for name in ("made-up-page", "made-up-interview"):
            file["sources"][name]["via"] = "search_snippet"
        file["differences"]["made-up-one-zone"]["sources"].append("made-up-policy")

    note = "(to be confirmed: only a search result was read)"
    found = shown(snippet)
    assert note in found["gaps"] and note in mapped(found, "inv-003")
    assert note not in str(shown())
    assert f"made-up-policy (read 2026-11-02) {note}" not in str(found)  # a page was read too
    # Also a compared parameter and a declared fact; the rating itself is an assessment.
    assert f"encryption: same made-up-page (read 2026-11-02) {note}" in mapped(found, "inv-001")
    assert f"made-up-page (read 2026-11-02) {note} infra a module" not in found["mapping"]
    assert f"(fact, from the customer) made-up-interview (read 2026-11-02) {note}" in str(found)
    assert "customer:made-up-export document of the customer, not public" in found["sources"]


def test_a_plan_without_a_verified_test_was_not_tested() -> None:
    def failed(file: Any) -> None:
        file["evidence"]["tested"] = False
        file["evidence"]["tests"][0]["result"] = "not_verified"

    found = shown(failed)
    for section in ("summary", "evidence"):
        assert "The plan was not tested." in found[section]
        assert "Tested:" not in found[section]


def test_a_verified_test_of_nothing_is_not_called_tested() -> None:
    first = shown(lambda file: file["evidence"]["tests"][0].update(scope=[]))["summary"]
    assert "A test was verified, but no row of the inventory was in its scope." in first
    assert "Tested:" not in first


def test_what_a_sum_says_about_itself() -> None:
    """From its numbers: a partial state has three causes (condition 40)."""
    many = "Amounts in different currencies or periods are not added together."

    def shown_total(unknown: int, missing: int, *sums: summary.Sum) -> str:
        total = summary.Total("partial", sums, unknown, missing, None)
        made = replace(summary.summarize(report()), target=total)
        first = sections(render_html(report(), made, ASSETS))["summary"]
        return first.split(" At the target ")[1].split(" Costs that come once")[0]

    euro = summary.Sum(Decimal(5), "EUR", "month")
    year = summary.Sum(Decimal(6), "EUR", "year")
    gaps = "Not every amount is in this sum. unknown amounts: 1; resources without a row: 2"
    assert shown_total(0, 0) == "no costs named"
    assert shown_total(0, 0, euro) == "5 EUR each month every amount known"
    assert shown_total(1, 2, euro) == f"5 EUR each month {gaps}"
    assert shown_total(1, 2) == gaps
    assert shown_total(0, 0, euro, year) == f"5 EUR each month 6 EUR each year {many}"


def test_who_entered_the_status_of_infra() -> None:
    assert shown()["mapping"].count(MANUAL) == 6
    assert "declares that the identifiers" in shown()["scope"]

    def tool(file: Any) -> None:
        file["meta"].update(mode="tool", toolVersion="0.1.0")

    assert MANUAL not in shown(tool)["mapping"]


# --- the texts of the package -----------------------------------------------------------------

GROUPS: dict[str, Any] = {
    "Verdict": switches.Verdict,
    "Support": m.ModuleSupport | m.PlannedSupport | m.OutsideSupport,
    "DataReadCheck": m.DataReadCheck,
    "Identity": m.IdentityCheck,
    "DataClass": m.DataClass | m.Undeclared,
    "Critical": m.CriticalFunction | m.Undeclared,
    "ManagedBy": m.ManagedBy | m.Unknown,
    **{"ClaimKind": a.ClaimKind, "NoteSeverity": a.NoteSeverity, "AcceptedBy": a.AcceptedBy},
}
FIELD = {"Support": "status", "DataReadCheck": "status", "Identity": "result"}


def test_every_word_of_the_format_has_a_label() -> None:
    for group, labels in TEXTS.words.items():
        source = GROUPS.get(group)
        if group == "Attribute":
            expected = set(m.Attributes.model_fields)
        elif group == "Flag":
            expected = {"yes", "no"}
        elif group == "Digest":
            expected = set(a.Digests.model_fields)
        elif source is None or get_origin(source) is Literal:
            expected = set(get_args(source or getattr(v, group)))
        else:
            models = get_args(source) or (source,)
            fields = [one.model_fields[FIELD.get(group, "value")] for one in models]
            expected = {word for field in fields for word in get_args(field.annotation)}
        assert set(labels) == expected, group
    words = {name for name in dir(v) if get_args(getattr(v, name)) and name[0].isupper()}
    literals = {name for name in words if "Literal" in repr(getattr(v, name))[:20]}
    unused = {"Covered", "OptionReason"}  # two other groups together; three sentences
    assert literals - unused <= set(TEXTS.words)


def test_the_fixed_texts_promise_nothing_and_name_nothing_private() -> None:
    def leaves(node: Any) -> list[str]:
        if isinstance(node, BaseModel):
            return leaves(node.model_dump())
        return [x for part in node.values() for x in leaves(part)] if type(node) is dict else [node]

    texts = leaves(TEXTS)
    assert len(texts) > 250 and all(text.strip() for text in texts)
    whole = " ".join([*texts, ASSETS.template, ASSETS.style]).replace("Audit Trail", "")
    assert (
        re.findall(r"audit|immutable|complete|detect|DORA|NIS2|regulated|pilot", whole, re.I) == []
    )
    assert private(whole) == [] and "docs/" not in whole


def test_every_fixed_text_is_used() -> None:
    sources = "".join(map(inspect.getsource, (view, analysis_view, html)))
    named = set(re.findall(r"\w+", sources))
    assert {*TEXTS.text, *TEXTS.label, *TEXTS.section} - named == set()
