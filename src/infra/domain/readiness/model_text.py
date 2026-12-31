"""What a text of a model may hold: letters, signs, length and words (ADR-055, point 4).

The letters come with the fixed texts of the language (``texts.<language>.yaml``), each with
its Latin counterpart; everything else is here. The words of both languages are looked for in
every text, without the marks of the letters. The lists are not full: a reviewer and the
reader stand behind them.
"""

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

LENGTH_MAX: Final = 600
PUNCTUATION: Final = (
    " .,;:!?()-\N{EN DASH}\N{DOUBLE LOW-9 QUOTATION MARK}\N{RIGHT DOUBLE QUOTATION MARK}'\""
)
_LATIN: Final = "abcdefghijklmnopqrstuvwxyz"


class Letters(BaseModel):
    """The lowercase letters of a language, and the Latin letter each is compared as."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    allowed: str
    latin: str

    @model_validator(mode="after")
    def _is_a_pair(self) -> Self:
        letters = self.allowed
        if len(letters) != len(self.latin) or len(set(letters)) != len(letters):
            raise ValueError("needs one Latin letter for each letter, and each letter once")
        if not all(one.isalpha() and one == one.lower() != one.upper() for one in letters):
            raise ValueError("allowed holds lowercase letters only")
        if not set(self.latin) <= set(_LATIN):
            raise ValueError("latin holds the letters a to z only")
        return self


class Settled(BaseModel):
    """Phrases of a language that say, before or after the word for a gap or a risk, that there
    is none. Each is a list with commas, in Latin letters without marks."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    before: str = Field(pattern=r"^[a-z]+(?:,? [a-z]+)*$")
    after: str = Field(pattern=r"^[a-z]+(?:,? [a-z]+)*$")


@dataclass(frozen=True)
class TextRules:
    """What the files of fixed texts say about a text of a model: the letters of the language of
    the report, and the phrases of every language."""

    letters: Letters
    settled: tuple[Settled, ...]


def _words(*patterns: str) -> re.Pattern[str]:
    return re.compile(rf"\b(?:{'|'.join(patterns)})\b")


NUMERALS: Final = _words(
    # English
    r"one|two|three|four|five|six|seven|eight|nine|eleven|twelve|zero|both",
    r"(?:thir|four|fif|six|seven|eigh|nine)teen|(?:twen|thir|for|fif|six|seven|eigh|nine)ty",
    r"(?:two|three|four|five|six|seven|eight|nine|ten|hundred)fold|(?:hundred|thousand)s?",
    r"(?:m|b|tr)illions?|dozens?|half|halves|thirds?|quarters?|percent\w*|times|twice|thrice",
    r"doubl\w+|tripl\w+",
    # "first" alone is also an adverb, and "seconds" and "per second" are a unit of time
    r"(?:the|its|each|every) first|(?<!per )second",
    r"(?:four|fif|six|seven|eigh|nin|ten|eleven|twelf)ths?",
    r"(?:(?:thir|four|fif|six|seven|eigh|nine)teen|hundred|thousand|(?:m|b|tr)illion)ths?",
    r"(?:twen|thir|for|fif|six|seven|eigh|nine)tieths?",
    # Polish
    r"jeden|jedn(?:a|o|ego|ej|emu|ym|ych|ymi|i)|dw(?:a|aj|ie|och|om|oma|oje|ojga|u|iema)|ob(?:a|ie|u|ydw\w*)",
    r"trz(?:y|ej|ech|em|ema)|troje|trojga|czter(?:y|ej|ech|em|ema)|czwor(?:o|ga)|zer(?:o|a|em)",
    r"(?:piec|szesc|dziewiec|dziesiec)(?:iu|ioma|ioro)?|siedem|osiem|(?:siedm|osm)(?:iu|ioma|ioro)",
    r"\w+(?:nascie|nastu|nastoma|dziescia?|dziestu|dziestoma|dziesiat|dziesieciu)",
    r"sto|stu|stoma|dwiescie|(?:trzy|cztery)sta|(?:piec|szesc|siedem|osiem|dziewiec)set|set(?:ka|ki|ek)",
    r"tysi[ae]c\w*|milion\w*|miliard\w*|bilion\w*|tuzin\w*|pol|polow\w*|poltor\w*|cwierc\w*",
    r"trzeci(?:a|ej|e|ch|ego|emu|m|mi)?|procent\w*|promil\w*|odset\w*|razy|(?!wielo)\w*krotn\w*|podwoj\w*|potroj\w*",
    r"(?:pierwsz|czwart|piat|szost|siodm|osm|dziewiat|dziesiat|(?:dwu|trzy|czter)dziest|\w*setn"
    r"|(?:jede|dwu|trzy|czter|piet|szes|siedem|osiem|dziewiet)nast"
    r"|(?:piec|szesc|siedem|osiem|dziewiec)dziesiat)(?:y|a|e|ego|ej|emu|ym|ych|ymi|i)",
    r"drug(?:i|a|ie|iego|iej|iemu|im|ich|imi)|drudzy|pierwsi",
)
# These are numerals of English and other words of Polish.
_ENGLISH_NUMERALS: Final = _words("ten", "tens")
_ROMAN: Final = re.compile(
    r"\b(?:[VX]|(?=[IVXLCDM]{2})M{0,3}(?:C[MD]|D?C{0,3})(?:X[CL]|L?X{0,3})(?:I[XV]|V?I{0,3})"
    r"|(?=[ivx]{2})x{0,3}(?:i[xv]|v?i{0,3}))(?<=\w)\b"
)
CLAIMS: Final = _words(
    r"certyf\w*|certif\w*|complian\w*",
    r"dora|nis|rodo|gdpr|hipaa|iso|soc|pci|(?:data|ai|cyber resilience) act",
    r"regulat\w*|rozporzadzen\w*|audit\w*|audyt\w*|guarant\w*|gwaran\w*",
    r"tested|przetestowan\w*",
    r"savings?|saves|cheap\w*|(?:za)?oszczed\w*|tan(?:i|ia|ie|io|iej|sz\w*)",
)
# A gap is closed or a verdict changed: words that say so on their own.
SETTLED: Final = _words(
    r"clos(?:e|es|ed|ing|ure)|resolv\w+|mitigat\w+|eliminat\w+|verdicts?|feasib\w+|severit\w+",
    r"zamkn\w+|zamyk\w+|(?:z|za)?niwel\w+|zazegn\w+|(?:wy)?elimin\w+|werdykt\w*|wykonaln\w+",
    r"risk free|zadn\w+ (?:luk|ryzyk|zagrozen|blokad|problem)\w*",
    r"wag\w* luk\w*",
    r"(?:remov|solv|fix|lift)\w* (?:the|this|that|every|any|all) (?:gap|risk|threat|blocker)s?",
    r"(?:usuw|usun|rozwiaz|naprawi|znosi)\w* (?:t\w+ )?(?:luk|ryzyk|zagrozen|blokad)\w*",
)
# Words that say so only in a sentence about a gap or a risk.
_SUBJECT: Final = _words(
    r"(?:gap|risk|threat|blocker|problem)s?|(?:luk|ryzyk|zagrozen|blokad)\w*|problem\w*"
)
_ENDS: Final = _words(
    r"disappear\w*|vanish\w*|gone|no longer|ends?|ended|solved|fixed|lifted|ceas\w+|addressed",
    r"znik\w*|przestaj\w*|przestan\w*|ustaj\w*|usta(?:l|la|lo)|ustanie|ustep\w*|ustap\w*|rozwiazan\w*|naprawion\w*|mija\w*",
    r"dom(?:kn|yk)\w+|z?likwid\w+",
)
# What a phrase of Settled says to be gone. The Polish words have the forms that follow a negation,
# so a sentence in which the risk grows without a copy passes.
_NONE_OF: Final = (
    r"(?:(?:gap|risk|threat|blocker|problem)s?|problem(?:u|ow)"
    r"|luki?|ryzyka?|zagrozen(?:ia)?|blokady?)"
)

_LENGTH: Final = f"must have 1 to {LENGTH_MAX} characters."
_SIGNS: Final = (
    "may hold only the letters of the language of the report, spaces and the signs "
    ". , ; : ! ? ( ) - ' and quotation marks: no digit, no other sign, in the form NFC."
)
_COUNTS: Final = "must not count: remove the numeral, also one in words or Roman letters."
_PROMISES: Final = (
    "must not name a regulation or a certification, call anything tested or promise savings."
)
_SETTLES: Final = "must not say that a gap or a risk is settled, or speak about the verdict."


def _says_none(sentence: str, settled: Iterable[Settled]) -> bool:
    """Whether a phrase stands beside the word for a gap or a risk, or one word away."""
    for one in settled:
        before, after = (part.replace(", ", "|") for part in (one.before, one.after))
        near = rf"\b(?:{before}) (?:\w+ )?{_NONE_OF}\b|{_SUBJECT.pattern} (?:\w+ )?(?:{after})\b"
        if re.search(near, sentence):
            return True
    return False


def text_problem(text: str, rules: TextRules) -> str | None:
    """Why a text of a model is refused, or None. The reason never repeats the text."""
    letters = rules.letters
    if not text.strip() or len(text) > LENGTH_MAX:
        return _LENGTH
    allowed = {*letters.allowed, *letters.allowed.upper(), *PUNCTUATION}
    if not set(text) <= allowed or unicodedata.normalize("NFC", text) != text:
        return _SIGNS
    plain = text.lower().translate(str.maketrans(letters.allowed, letters.latin))
    # A sign within a word hides it (tw'ice), and one between words joins them (one-time).
    joined = re.sub(r"(?<=[a-z])[^a-z ]+(?=[a-z])", "", plain)
    spaced = re.sub(r"[^a-z]+", " ", plain)
    numerals = [NUMERALS, *([_ENGLISH_NUMERALS] if letters.allowed == _LATIN else [])]
    if _ROMAN.search(text) or any(one.search(joined) or one.search(spaced) for one in numerals):
        return _COUNTS
    if CLAIMS.search(joined) or CLAIMS.search(spaced):
        return _PROMISES
    if SETTLED.search(joined) or SETTLED.search(spaced):
        return _SETTLES
    for sentence in re.split(r"[.!?;](?: |$)", plain):
        # The same two forms, each without the signs that are left.
        for form in (re.sub(r"(?<=[a-z])[^a-z ]+(?=[a-z])", "", sentence), sentence):
            said = re.sub(r"[^a-z]+", " ", form)
            if _says_none(said, rules.settled):
                return _SETTLES
            if _SUBJECT.search(said) and _ENDS.search(said):
                return _SETTLES
    return None
