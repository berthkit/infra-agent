"""The models and the texts of the analysis of a readiness file."""

import pytest
from pydantic import ValidationError

from infra.adapters.report import load_report
from infra.domain.readiness.model_names import MODELS, known_model
from infra.domain.readiness.model_text import PUNCTUATION, Letters, text_problem

LETTERS = {language: texts.letters for language, texts in load_report().texts.items()}

# --- models and texts -------------------------------------------------------------------------


def test_the_table_of_models() -> None:
    names = {model.name: known_model(f"EU.anthropic.{model.name}-20261101") for model in MODELS}
    assert names == {model.name: model for model in MODELS}
    assert known_model("claude-opus-5-6[1m]") == known_model("anthropic/claude-opus-5-6")
    for unknown in ("", "claude", "claude-opus-5-5", "x.claude-opus-5-6", "claude-opus-5-6-x"):
        assert known_model(unknown) is None


SIGNS, COUNTS = "may hold only the letters", "must not count"
PROMISES, SETTLES = "must not name a regulation", "is settled"
TEXTS = [
    # (refused, a part of the reason, accepted)
    (" ", "1 to 600", "a"),
    ("x" * 601, "1 to 600", "x" * 600),
    ("A copy 2 is lost.", SIGNS, "A copy is lost."),
    ("The area is m\N{SUPERSCRIPT TWO}.", SIGNS, "The area is small."),
    ("Part \N{ROMAN NUMERAL EIGHT} fails.", SIGNS, "Part (last) fails."),
    (
        "A \N{CYRILLIC SMALL LETTER ES}opy is lost.",
        SIGNS,
        f"A copy{PUNCTUATION}",
    ),
    ("A *copy* is lost.", SIGNS, "A copy, is lost; really!"),
    ("A cafe\N{COMBINING ACUTE ACCENT} fails.", SIGNS, "A cafe fails."),
    ("Half of the copies are lost.", COUNTS, "Some copies are lost."),
    ("It is tw'ice as slow.", COUNTS, "It is slower."),
    ("It costs more per-cent.", COUNTS, "A person pays more."),
    ("Twenty-five copies.", COUNTS, "Many copies."),
    ("Ten copies.", COUNTS, "Often a copy."),
    ("Traci polowe kopii.", COUNTS, "Traci czesc kopii."),
    ("Po trzech dniach.", COUNTS, "Po kilku dniach."),
    ("Dla dwudziestu plikow.", COUNTS, "Dla wielu plikow, jednak wielokrotnie."),
    ("Kopia jest pro-cent mniejsza.", COUNTS, "Kopia jest mniejsza."),
    ("Part VIII fails.", COUNTS, "I know that part CORS fails."),
    ("Part iv fails.", COUNTS, "Part i fails."),
    ("The target is certified.", PROMISES, "The target is certain."),
    ("It fits DORA.", PROMISES, "It fits a door."),
    ("The plan was tested.", PROMISES, "The plan is untested."),
    ("The savings are large.", PROMISES, "Save the file first."),
    ("Plan zostal przetestowany.", PROMISES, "Plan jest nieprzetestowany."),
    ("Klient zaoszczedzi.", PROMISES, "Klient zapisze kopie."),
    ("The gap is closed.", SETTLES, "The gap stays open."),
    ("Luka zamknieta.", SETTLES, "Luka zostaje otwarta."),
    ("Ryzyko znika po migracji.", SETTLES, "Usuniety plik znika. To ryzyko zostaje."),
    ("After the move the risk disappears.", SETTLES, "A file disappears. That is a risk."),
    ("The verdict is better now.", SETTLES, "The state is worse now."),
    ("It removes the risk.", SETTLES, "The risk is that somebody removes a file."),
    ("There is no risk.", SETTLES, "There is no copy."),
    ("To rozwiazuje te luke.", SETTLES, "To pokazuje te luke."),
]


@pytest.mark.parametrize(("refused", "reason", "accepted"), TEXTS)
def test_the_text_of_a_model(refused: str, reason: str, accepted: str) -> None:
    letters = LETTERS["en"]
    problem = text_problem(refused, letters)
    assert problem is not None and reason in problem
    assert refused.strip() == "" or refused.strip(" .") not in problem
    assert text_problem(accepted, letters) is None


def test_the_letters_are_a_pair() -> None:
    assert Letters(allowed="ab", latin="ab").latin == "ab"
    o = "\N{LATIN SMALL LETTER O WITH ACUTE}"
    for wrong in ("ab a", "a1 ab", "a* ab", "aB ab", "aa ab", "ab a-", f"ab a{o}"):
        allowed, latin = wrong.split()
        with pytest.raises(ValidationError):
            Letters(allowed=allowed, latin=latin)
