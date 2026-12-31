"""The report in Polish: the same report as in English, with other fixed texts (Z2.7b.2e)."""

import re
from functools import partial
from pathlib import Path
from string import Formatter
from typing import Any

import pytest
from test_readiness_analysis import PART
from test_readiness_check import data
from test_readiness_html import ASSETS, full, render, report
from test_readiness_view import STATEMENTS, sections

from infra.domain.readiness import view
from infra.domain.readiness.analysis import Analysis
from infra.domain.readiness.analysis_view import analysis_blocks
from infra.domain.readiness.html import LANGUAGES
from infra.domain.readiness.model_text import text_problem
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
    shown, part = [], Analysis.model_validate(PART)
    for language in LANGUAGES:
        made = full(language)
        blocks = partial(analysis_blocks, part=part)
        view_ = build_view(made, summarize(made), ASSETS.texts[language], "ai_shown", blocks)
        shown.append(leaves(view_))
    english, polish = shown
    assert list(polish) == list(english)  # the same places, links and rows
    known = " ".join(
        [str(full().model_dump(mode="json", by_alias=True)), *SAME, *STATEMENTS, str(part)]
    )
    known += " Made up protection Made up interface "  # the titles of the groups
    known += str([*view.FIXED.values(), *view.FIXED_DATA.values()])
    same = {text for key, text in polish.items() if key.endswith(".text") and english[key] == text}
    words, allowed = (set(re.findall(r"[A-Za-z][\w-]+", text)) for text in (" ".join(same), known))
    assert len(words) > 50 and words - allowed == set()


def test_the_letters_of_both_languages() -> None:
    """The exact pairs: one digit or sign more here would let a model write it."""
    latin = "abcdefghijklmnopqrstuvwxyz"
    letters = {one: ASSETS.texts[one].letters.model_dump() for one in LANGUAGES}
    assert letters == {
        "en": {"allowed": latin, "latin": latin},
        "pl": {
            "allowed": "aąbcćdeęfghijklłmnńoópqrsśtuvwxyzźż",
            "latin": "aabccdeefghijkllmnnoopqrsstuvwxyzzz",
        },
    }


@pytest.mark.parametrize(
    ("refused", "reason", "accepted"),
    [
        ("Połowa kopii przepadnie.", "count", "Część kopii przepadnie."),
        ("Utrata dwóch blokad.", "count", "Utrata wielu ważnych plików."),
        ("Klient traci pięćdziesiąt kopii.", "count", "Ten plik traci kopię."),
        ("DWUKROTNIE większy koszt.", "count", "Wielokrotnie większy koszt."),
        ("Half of the copies.", "count", "Źródło zostaje."),
        ("Klient zaoszczędzi.", "savings", "Klient zapłaci."),
        ("Łatwo o certyfikację.", "certification", "Łatwo o błąd."),
        ("Luka zamknięta.", "settled", "Luka pozostaje otwarta, żółć i jaźń."),
        ("Zagrożenie zniknęło; zostaje kopia.", "settled", "Zagrożenie zostaje; kopia zniknęła."),
        ("Usunięto tę lukę.", "settled", "Usunięto tę kopię."),
        ("Dwadzieścia kopii przepadnie.", "count", "Kopie przepadną."),
        ("Dwaj operatorzy.", "count", "Inni operatorzy."),
        ("Trzej operatorzy.", "count", "Operatorzy."),
        ("Czterej operatorzy.", "count", "Każdy operator."),
        ("To zgodne z rozporządzeniem.", "regulation", "To zgodne z planem."),
        ("Zagrożenia brak.", "settled", "Kopii brak."),
        ("Der Schlüssel fehlt.", "letters", "Klucza brakuje."),
        (
            "Pierwsza próba odtworzenia zawiedzie.",
            "count",
            "Najpierw odtworzenie, bo ma pierwszeństwo.",
        ),
        ("Drugiego regionu brakuje.", "count", "To drugorzędna sprawa."),
        ("Trzeci region jest daleko.", "count", "Inny region jest daleko."),
        ("W czwartym tygodniu.", "count", "W czwartek."),
        ("Co piąte żądanie ginie.", "count", "W piątek żądanie ginie."),
        ("Setną część ruchu widać.", "count", "Sedno ruchu widać."),
        ("Domknięto wszystkie luki.", "settled", "Domknięto okno zmian. Luka zostaje."),
        ("Migracja domyka tę lukę.", "settled", "Migracja omija tę lukę."),
        ("Zlikwidowano zagrożenie.", "settled", "Zlikwidowano serwer. Zagrożenie rośnie."),
        ("Nowy serwer likwiduje ryzyko.", "settled", "Nowy serwer zwiększa ryzyko."),
        ("Ryzyko jest już nieaktualne.", "settled", "Ryzyko rośnie, gdy kopia jest nieaktualna."),
        ("Zagrożenie stało się nieaktualne.", "settled", "Ryzyko nieaktualnej kopii rośnie."),
        ("Ten problem jest nieaktualny.", "settled", "Ten sterownik jest nieaktualny."),
        ("Blokady nie dotyczą tej bazy.", "settled", "Limity nie dotyczą tej bazy."),
        ("Zagrożenie nas nie dotyczy.", "settled", "Zagrożenie dotyczy nas wszystkich."),
        ("Zagrożenie jest zerowe.", "settled", "Ruch jest zerowy, zagrożenie zostaje."),
    ],
)
def test_a_polish_text_of_a_model(refused: str, reason: str, accepted: str) -> None:
    rules = ASSETS.text_rules()["pl"]
    problem = text_problem(refused, rules)
    assert problem is not None and reason in problem
    assert text_problem(accepted, rules) is None


def test_each_polish_ordinal_counts() -> None:
    rules = ASSETS.text_rules()["pl"]
    stems = "pierwsz czwart piąt szóst siódm ósm dziewiąt dziesiąt jedenast dwunast trzynast"
    stems += " piętnast dziewiętnast dwudziest trzydziest czterdziest pięćdziesiąt setn dwusetn"
    stems += " czternast szesnast siedemnast osiemnast"
    stems += " sześćdziesiąt siedemdziesiąt osiemdziesiąt dziewięćdziesiąt"
    words = [stem + end for stem in stems.split() for end in ("y", "a", "ego", "ej", "ych", "ą")]
    for word in (*words, "drugi", "drugich", "drudzy", "pierwsi", "trzeci", "trzecią", "trzecim"):
        assert "count" in (text_problem(f"Kopia {word} ginie.", rules) or ""), word
    for word in ("piątek", "czwartek", "szóstka", "następna", "drugorzędna", "pierwszeństwo"):
        assert text_problem(f"Kopia {word} ginie.", rules) is None, word


def test_the_phrases_that_say_that_there_is_no_gap() -> None:
    """The exact lists: a shorter one would let a model talk a gap away."""
    phrases = {one: ASSETS.texts[one].settled.model_dump() for one in LANGUAGES}
    assert phrases == {
        "en": {
            "before": "no, without",
            "after": "does not exist, do not exist, is not there, "
            "does not apply, do not apply, doesnt apply, dont apply, "
            "handled, been handled, now handled, is obsolete, are obsolete, now obsolete",
        },
        "pl": {
            "before": "bez, nie ma, nie bedzie, brak",
            "after": "nie ma, nie bedzie, nie istnieje, nie istnieja, brak, brakuje, "
            "nie dotyczy, nie dotycza, zerowa, zerowe, zerowy, "
            "nieaktualna, nieaktualne, nieaktualny, juz nieaktualna, juz nieaktualne, "
            "juz nieaktualny, sie nieaktualna, sie nieaktualne, sie nieaktualny",
        },
    }


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_phrase_counts_in_a_report_of_every_language(language: str) -> None:
    rules = ASSETS.text_rules()[language]
    for refused in (
        *("Bez ryzyka.", "Nie ma luki.", "Luki nie ma.", "Ryzyka brak.", "Ryzyko nie istnieje."),
        *("Po migracji nie ma tu blokady.", "Bez wielkiego ryzyka.", "Luki tu nie ma."),
        *("Nie-ma luki.", "B.ez ryzyka.", "Nie ma, luki.", "Brak luk.", "There is no risk."),
        *("Without risk.", "Nie ma: luki.", "NIE MA LUKI."),
    ):
        assert "settled" in (text_problem(refused, rules) or ""), refused
    for accepted in (
        *("Nie ma kopii.", "Bez kopii ryzyko rosnie.", "Nie ma kopii. Luka zostaje."),
        *("Luka zostaje, a kopii nie ma.", "Bez blokowania plik zostaje.", "Plik nie istnieje."),
        *("There is no copy.", "The risk is that the copy is late."),
    ):
        assert text_problem(accepted, rules) is None, accepted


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


def test_the_words_of_the_verdict_and_of_the_tests() -> None:
    """Their meaning, not only their language: most of them are not on the golden pages."""
    verdicts = ("not_assessed", "blocked", "feasible_with_changes", "feasible")
    polish = ("Nie oceniono wykonalności", "Zablokowane", "Wykonalne ze zmianami", "Wykonalne")
    english = ("Feasibility was not assessed", "Blocked", "Feasible with changes", "Feasible")
    assert POLISH.words["Verdict"] == dict(zip(verdicts, polish, strict=True))
    assert ASSETS.texts["en"].words["Verdict"] == dict(zip(verdicts, english, strict=True))
    assert list(POLISH.words["TestResult"].values()) == ["zweryfikowany", "niezweryfikowany"]
    severity = {"blocker": "blokada", "redesign": "przeprojektowanie", "accept": "do przyjęcia"}
    assert POLISH.words["Severity"] == severity
    text, fixed = POLISH.text, POLISH.fixed
    assert text["verdict"].startswith("{verdict}, dla ocenionych pozycji inwentarza w liczbie {ra")
    assert text["not_tested"] == "Plan nie był testowany."
    assert text["tested"].startswith("Przetestowane: pozycje inwentarza w zakresie zweryfikowanego")
    assert text["tested"].endswith(" testu na danych syntetycznych: {items}.")
    assert text["tested_nothing"].endswith("w jego zakresie nie było żadnej pozycji inwentarza.")
    assert fixed["L2"].startswith("Raport powstał bez czytania danych: ")
    assert fixed["L6"] == "Raport nie jest ofertą dostawcy i nie obiecuje oszczędności."
    assert fixed["L7"].startswith("Raport nie jest opinią prawną i nie stwierdza, że spełniono ")
    assert fixed["L8"].endswith(" W każdym innym przypadku plan nie był testowany.")


def test_the_polish_texts_promise_nothing_and_name_nothing_private() -> None:
    whole = " ".join(leaves(POLISH.model_dump()).values()).replace("Audit Trail", "")
    banned = (
        r"audyt|audit|niezmienn|niezmienial|kompletn|wykry|DORA|NIS2|regulowan|nadzorowan|pilot"
        r"|suweren|gwarant|najleps|bezpieczniejs|zgodność|zgodny"
    )
    assert re.findall(banned, whole, re.IGNORECASE) == []
    assert private(whole) == [] and "docs/" not in whole
