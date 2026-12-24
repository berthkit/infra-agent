"""The HTML of a readiness report: no text of the file runs or hides (plan Z2.7b.2a, part c).

Two layers, each with its own test: every value is escaped, and the policy of the page allows
no script and only the style sheet of the package. ``Page`` reads the result as a browser
does, so the tests see tags and attributes, not the text of the template.
"""

import base64
import hashlib
import re
import time
from collections.abc import Callable, Iterator
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from jinja2 import nodes
from pydantic import BaseModel
from test_readiness_check import TEXT, _reversed, data, written

from infra.adapters.report import load_report
from infra.domain.readiness import models as m
from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.html import HEADER, LANGUAGES, STYLE, TEMPLATE, environment, render_html
from infra.domain.readiness.summary import summarize
from infra.domain.readiness.view import build_view

GOLDEN = Path(__file__).parents[1] / "golden" / "readiness" / "synthetic.html"
ASSETS = load_report()
TAGS = {
    *("html", "head", "meta", "title", "style", "body", "header", "main", "section", "h1", "h2"),
    *("h3", "p", "table", "thead", "tbody", "tr", "th", "td", "a", "small", "strong", "bdi", "div"),
}
PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "' onclick='alert(1)",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "</style><script>alert(1)</script>",
    "<!-- x",
    "{{ 7*7 }}{% raw %}",
    "javascript:alert(1)",
]


class Page(HTMLParser):
    """The tags, attributes, texts and table cells of a document."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str | None]] = []
        self.comments: list[str] = []
        self.text = ""
        self.cells: list[str] = []
        self.isolated: list[str] = []  # the content of each bdi
        self.in_bdi = False
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attributes += [(tag, name, value) for name, value in attrs]
        if tag == "bdi":
            self.isolated.append("")
            self.in_bdi = True
        if tag in {"td", "th"}:
            self.cells.append("")

    def handle_endtag(self, tag: str) -> None:
        self.in_bdi = self.in_bdi and tag != "bdi"

    def handle_data(self, data: str) -> None:
        self.text += data
        if self.in_bdi:
            self.isolated[-1] += data
        if self.cells:
            self.cells[-1] += data

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)

    def values(self, name: str) -> list[str]:
        return [value or "" for _, found, value in self.attributes if found == name]


def report(changed: Any = None) -> m.Readiness:
    checked, found, _ = check_readiness(TEXT if changed is None else written(changed), "r.yaml")
    assert checked is not None, found
    return checked


def render(shown: m.Readiness, counted: m.Readiness | None = None) -> str:
    return render_html(shown, summarize(counted or shown), ASSETS)


def assert_inert(html: str) -> Page:
    """Nothing in the page runs, loads or leads out, whatever its policy says."""
    page = Page(html)
    assert set(page.tags) <= TAGS and page.comments == []
    assert page.tags.count("style") == 1 and page.tags.count("meta") == 2
    allowed = {"id", "href", "charset", "content", "http-equiv", "lang", "data-report"}
    assert {name for _, name, _ in page.attributes} <= allowed
    ids = page.values("id")
    assert len(ids) == len(set(ids))
    assert all(href.startswith("#") for href in page.values("href"))
    return page


# --- the payload ---------------------------------------------------------------------------


def places(node: object, wanted: Callable[[Any, Any], bool], path: str = "") -> Iterator[str]:
    """The fields of ``node`` whose declaration ``wanted`` accepts, so a new one is found too."""
    if isinstance(node, BaseModel):
        for name, info in type(node).model_fields.items():
            here, value = f"{path}.{name}", getattr(node, name)
            if value is not None and value != () and wanted(info, value):
                yield here
            else:
                yield from places(value, wanted, here)
    elif isinstance(node, dict | tuple):
        for key, value in node.items() if isinstance(node, dict) else enumerate(node):
            yield from places(value, wanted, f"{path}.{key}")


def is_text(info: Any, value: object = None) -> bool:
    return "_check_text" in f"{info.annotation}{info.metadata}"


def is_other(info: Any, value: Any) -> bool:
    """A value that is no text: a date, a number, a word, an identifier or a list of them."""
    first = value[0] if isinstance(value, tuple) else value
    return not is_text(info) and not isinstance(first, BaseModel | dict)


def replaced(node: Any, path: str, value: object) -> Any:
    """A copy with ``value`` at ``path``, past every check of the reader; a list gets it as
    its only entry."""
    step, _, rest = path.strip(".").partition(".")
    if isinstance(node, BaseModel):
        old = getattr(node, step)
        put = (value,) if isinstance(old, tuple) else value
        return node.model_copy(update={step: replaced(old, rest, value) if rest else put})
    if isinstance(node, dict):
        return {k: replaced(x, rest, value) if k == step else x for k, x in node.items()}
    return tuple(replaced(x, rest, value) if str(n) == step else x for n, x in enumerate(node))


def full(language: str = "en") -> m.Readiness:
    """The fixture with the variants that it leaves out."""
    changed = data()
    changed["meta"]["language"] = language
    changed["scope"]["identityCheck"] = {
        **{"status": "assessed", "method": "Made-up method", "result": "match"},
        "date": "2026-11-02",
    }
    changed["attestation"] |= {
        "reviewedBy": "Made-up role",
        "vendorCompensation": {"value": "present", "text": "Made-up payment"},
    }
    changed["evidence"]["tests"][0] |= {"rowChecks": "Made-up rows", "logEntries": ["entry 1"]}
    changed["mapping"][0]["otherTargets"] = [
        {
            **{"provider": "provider-b", "targetService": "Made-up storage"},
            "equivalent": {"status": "not_assessed", "reason": "no_source"},
            "toolScope": "outside",
        }
    ]
    changed["gaps"][3]["restores"] = True
    return report(changed)


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("payload", PAYLOADS)
def test_a_payload_in_every_text_is_shown_and_does_not_run(payload: str, language: str) -> None:
    spoiled = clean = full(language)
    found = sorted(places(clean, is_text))
    assert len(found) > 75
    marks = {path: f"[{n}]{payload}[{n}]" for n, path in enumerate(found)}
    for path, mark in marks.items():
        spoiled = replaced(spoiled, path, mark)
    dumped = spoiled.model_dump(mode="json", by_alias=True, exclude_unset=True)
    assert check_readiness(written(dumped), "r.yaml")[0] == spoiled  # the reader takes them
    page = assert_inert(render(spoiled))
    assert [path for path, mark in marks.items() if mark not in page.isolated] == []


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("payload", PAYLOADS)
def test_a_payload_in_the_name_of_a_resource_does_not_run(payload: str, language: str) -> None:
    changed = data()
    changed["inventory"]["items"][0]["label"] = payload
    refused, found, _ = check_readiness(written(changed), "r.yaml")
    assert refused is None
    assert [f.location.field for f in found if f.location] == ["inventory.items[0].label"]
    # Past the reader the page still shows it as text.
    page = assert_inert(render(replaced(full(language), ".inventory.items.0.label", payload)))
    assert payload in page.text


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("payload", PAYLOADS)
def test_a_payload_past_the_model_does_not_run(payload: str, language: str) -> None:
    """Dates, numbers, words, identifiers and keys, which the reader never lets through."""
    spoiled = clean = full(language)
    found = [path for path in places(clean, is_other) if path != ".meta.language"]
    assert len(found) > 200
    for number, path in enumerate(found):
        spoiled = replaced(spoiled, path, f"[{number}]{payload}")
    page = assert_inert(render(spoiled, clean))
    assert page.text.count(payload) > 200
    keys = clean.model_copy(
        update={
            "sources": {payload: next(iter(clean.sources.values()))},
            "differences": {payload: next(iter(clean.differences.values()))},
        }
    )
    assert payload in assert_inert(render(keys, clean)).text


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_payload_in_the_texts_of_the_package_does_not_run(language: str) -> None:
    clean, texts = full(language), ASSETS.texts[language]
    texts = texts.model_copy(update={"fixed": {**texts.fixed, "L1": PAYLOADS[0]}})
    assets = type(ASSETS)(ASSETS.template, ASSETS.style, {language: texts})
    page = assert_inert(render_html(clean, summarize(clean), assets))
    assert PAYLOADS[0] in page.text


@pytest.mark.parametrize("blank", ["\u034f", "\u17b4", "\u180b\ufe0f", " \u0301"])
def test_a_text_that_shows_nothing_is_named(blank: str) -> None:
    changed = data()
    changed["mapping"][0]["parameters"]["rows"][5]["reason"] = blank
    html = render(report(changed))
    assert "text without visible characters" in html and blank.strip() not in html


# --- the policy and the document -------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_policy_allows_the_style_sheet_and_nothing_else(language: str) -> None:
    html = render(full(language))
    [style] = re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    [policy] = [value for value in Page(html).values("content") if "default-src" in value]
    assert dict(part.split(" ", 1) for part in policy.split("; ")) == {
        "default-src": "'none'",  # so no script, image, font, frame or connection
        "style-src": f"'sha256-{digest}'",
        "base-uri": "'none'",
        "form-action": "'none'",
    }


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_document_starts_with_its_encoding_and_policy(language: str) -> None:
    html = render(full(language))
    start = re.compile(
        r'<!doctype html>\n<html data-report="infra\.readiness" lang="' + language + r'">\n<head>\n'
        r'<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="[^"<>]+">\n'
    )
    found = start.match(html)
    assert found is not None and found.end() < 1024
    assert html.startswith(HEADER)
    assert html.endswith("</html>\n") and "\r" not in html


def test_the_style_sheet_hides_nothing_and_loads_nothing() -> None:
    css = ASSETS.style
    for word in ("display", "visibility", "opacity", "url(", "@import", "content:", "<", "{{"):
        assert word not in css, word
    assert "position" not in css and "{%" not in css and "{#" not in css
    assert "overflow-wrap: anywhere" in css and re.search(r"td[^}]*overflow: hidden", css)
    colours = re.findall(r"(?<![-\w])color: (#\w+)", css)
    assert colours and set(colours) <= {"#1a1a1a", "#444444"}  # dark text on a white page


def test_the_page_is_the_same_bytes() -> None:
    assert render(report()).encode() == GOLDEN.read_bytes()
    assert render(report(_reversed(data()))).encode() == GOLDEN.read_bytes()


def test_a_file_near_the_limit_is_rendered_in_time() -> None:
    changed = data()
    gap = changed["gaps"][2]
    changed["gaps"] += [{**gap, "id": f"gap-{n}", "text": "x" * 200} for n in range(1994)]
    checked = report(changed)
    start = time.monotonic()
    assert len(render(checked)) > 900_000
    assert time.monotonic() - start < 60


# --- the template ----------------------------------------------------------------------------

VALUE = re.compile(r"\{\{.*?\}\}")
TAG = re.compile(r"<[a-z][^<>]*>")


def problems(source: str) -> list[str]:
    """What the template may not hold: a filter, a test, raw HTML, a file named by a value,
    a value outside a quoted attribute or the content of an element (conditions 17, 18)."""
    tree = environment(source, "").parse(source)
    banned = (
        *(nodes.Filter, nodes.FilterBlock, nodes.Test, nodes.Import, nodes.FromImport),
        *(nodes.Extends, nodes.CallBlock, nodes.ScopedEvalContextModifier, nodes.Getitem),
    )
    found = [type(node).__name__ for node in tree.find_all(banned)]
    macros = {macro.name for macro in tree.find_all(nodes.Macro)}
    for call in tree.find_all(nodes.Call):
        if not (isinstance(call.node, nodes.Name) and call.node.name in macros):
            found.append("Call")
    for include in tree.find_all(nodes.Include):
        if not (isinstance(include.template, nodes.Const) and include.template.value == STYLE):
            found.append("Include")
    found += ["private" for node in tree.find_all(nodes.Getattr) if node.attr.startswith("_")]
    plain = re.sub(r"\{%.*?%\}", "", source)
    for tag in TAG.findall(plain):
        rest = re.sub(r'\s[a-z-]+="[^"]*"', "", tag)
        if not re.fullmatch(r"<[a-z][a-z0-9]*>", rest):
            found.append(f"attribute in {tag}")
        for attribute in re.findall(r'\s([a-z-]+)="[^"]*\{\{', tag):
            if attribute not in {"id", "href", "lang", "content"}:
                found.append(f"value in {attribute}")
        if re.search(r'href="(?!#)', tag):
            found.append("a link that leads out")
    outside = TAG.sub("", plain)
    if re.search(r"<style>[^<]*\{\{", plain) or "<!--" in plain or re.search(r"<[^/!]", outside):
        found.append("a value in the style sheet, a comment or a tag")
    return found


def test_the_template_has_no_way_past_the_escaping() -> None:
    assert problems(ASSETS.template) == []


@pytest.mark.parametrize(
    "bad",
    [
        *("{{ x|safe }}", "{{ x|urlize }}", "{% filter upper %}{% endfilter %}"),
        *("{% if x is defined %}{% endif %}", "{% include x %}", "{% import x as y %}"),
        *("{% autoescape false %}{{ x }}{% endautoescape %}", "{{ x.__class__ }}"),
        *("<p id={{ x }}></p>", '<p title="{{ x }}"></p>', "<{{ x }}>", "{{ x() }}"),
        *('<a href="{{ x }}"></a>', "<style>{{ x }}</style>", "<!-- {{ x }} -->", "{{ x['y'] }}"),
        "<p {{ x }}></p>",
    ],
)
def test_the_rule_for_templates_hits(bad: str) -> None:
    assert problems(bad) != []


def test_the_environment_has_nothing_of_its_own() -> None:
    env = environment(ASSETS.template, ASSETS.style)
    assert (env.globals, env.filters, env.tests) == ({}, {}, {})
    assert env.autoescape is True and env.is_async is False
    template = env.get_template(TEMPLATE)
    with pytest.raises(Exception, match="undefined"):
        template.render({})


def test_the_view_holds_plain_values_only() -> None:
    class Trusted(str):
        def __html__(self) -> str:
            return str(self)

    def kinds(node: Any) -> set[type]:
        parts = node.values() if isinstance(node, dict) else node if type(node) is list else ()
        return {type(node)}.union(*map(kinds, parts))

    trusted = replaced(full(), ".meta.customer", Trusted("<b>x</b>"))
    view = build_view(trusted, summarize(trusted), ASSETS.texts["en"])
    assert kinds(view) == {dict, list, str}
    assert "<b>" not in render(trusted)
