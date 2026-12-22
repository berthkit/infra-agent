"""The report in Polish: the same report as in English, with other fixed texts (Z2.7b.2e)."""

import re
from pathlib import Path
from string import Formatter
from typing import Any

from test_readiness_check import data
from test_readiness_html import ASSETS, full, render, report
from test_readiness_view import STATEMENTS, sections

from infra.domain.readiness import view
from infra.domain.readiness.html import LANGUAGES
from infra.domain.readiness.summary import summarize
from infra.domain.readiness.view import build_view
from test_public_docs import private

GOLDEN = Path(__file__).parents[1] / "golden" / "readiness" / "synthetic.pl.html"
POLISH = ASSETS.texts["pl"]
# Names, units and marks that are the same in both languages.
SAME = {
    *("infra", "PostgreSQL", "bucket", "API", "Serverless v2", "manifest", "Aurora", "Test"),
    *("{size} GB", "({claim}, {origin})", "({origin})"),
}


def leaves(node: Any, path: str = "") -> dict[str, str]:
    if isinstance(node, str):
        return {path: node}
    parts = node.items() if isinstance(node, dict) else enumerate(node)
    return {key: text for name, one in parts for key, text in leaves(one, f"{path}.{name}").items()}


def test_the_languages_have_the_same_keys_and_values_to_fill() -> None:
    assert LANGUAGES == ("en", "pl") == tuple(ASSETS.texts)
    english, polish = (leaves(ASSETS.texts[one].model_dump()) for one in LANGUAGES)
    assert list(polish) == list(english)

    def names(text: str) -> list[str]:
        return sorted(name for _, name, _, _ in Formatter().parse(text) if name is not None)

    assert {key for key, text in polish.items() if names(text) != names(english[key])} == set()
    assert all(text.strip() == text != "" for text in polish.values())
    assert {text for key, text in polish.items() if text == english[key]} == SAME
    foreign = r"\b(?:the|of|and|is|not|has|was|with|for|by|from)\b"
    assert {text for text in polish.values() if re.search(foreign, text, re.IGNORECASE)} == set()


def test_the_polish_page_is_the_same_bytes() -> None:
    changed = data()
    changed["meta"]["language"] = "pl"
    assert render(report(changed)).encode() == GOLDEN.read_bytes()


def test_no_english_text_is_left_in_a_polish_report() -> None:
    """Span by span: what does not change with the language is data of the file or a source."""
    shown = []
    for language in LANGUAGES:
        made = full(language)
        shown.append(leaves(build_view(made, summarize(made), ASSETS.texts[language])))
    english, polish = shown
    assert list(polish) == list(english)  # the same places, links and rows
    known = " ".join([str(full().model_dump(mode="json", by_alias=True)), *SAME, *STATEMENTS])
    known += str([*view.FIXED.values(), *view.FIXED_DATA.values()])
    same = {text for key, text in polish.items() if key.endswith(".text") and english[key] == text}
    words = {word for text in same for word in re.findall(r"[A-Za-z][\w-]+", text)}
    assert len(words) > 50 and {word for word in words if word not in known} == set()


def test_the_statements_about_request_logs_in_polish() -> None:
    logs, data = POLISH.fixed["L10"], POLISH.fixed["F1"]
    assert logs == (
        "Według dokumentacji dostawcy logi żądań do Object Storage u celu nie zawierają "
        "tożsamości ani klucza dostępu, a Object Storage nie jest objęty Audit Trail; na podstawie "
        "tych logów żądania do danych nie da się przypisać do klucza ani tożsamości. Logi żądań "
        "zawierają ścieżkę żądania, czyli nazwy obiektów, i adres źródłowy. Są trzymane domyślnie "
        "7 dni (ustawienie od 1 do 1825 dni), a skrócenie retencji nieodwracalnie usuwa starsze "
        "logi. To stan dokumentacji z dnia podanego przy źródle, a nie wynik testu."
    )
    assert data == (
        "Według dokumentacji dostawcy na podstawie logów żądań u celu żądań do danych nie da się "
        "przypisać do klucza ani tożsamości; logi te zawierają nazwy obiektów i adres źródłowy "
        "i trwają domyślnie 7 dni (ustawienie od 1 do 1825 dni)."
    )
    found = sections(render(full("pl")))
    for text, section in ((logs, "limitations"), (data, "dataAndState")):
        after = found[section].split(text)[1]
        assert re.match(r" scaleway/docs-content@\w{12}:\S+ \(odczyt 2026-12-22\)", after)


def test_the_polish_texts_promise_nothing_and_name_nothing_private() -> None:
    whole = " ".join(leaves(POLISH.model_dump()).values()).replace("Audit Trail", "")
    banned = (
        r"audyt|audit|niezmienn|niezmienial|kompletn|wykry|DORA|NIS2|regulowan|nadzorowan|pilot"
        r"|suweren|gwarant|najleps|bezpieczniejs|zgodność|zgodny"
    )
    assert re.findall(banned, whole, re.IGNORECASE) == []
    assert private(whole) == [] and "docs/" not in whole
