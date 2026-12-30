"""``infra readiness price`` through ``main`` on the made-up price list (plan Z2.6.1)."""

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

import pytest

import network_guard
from infra import __version__
from infra.adapters.scaleway.price_list import ScwPriceList
from infra.cli import readiness_price
from infra.cli.main import main
from infra.domain.pricing.scaleway import data_finding, fetch_finding
from infra.domain.readiness.check import check_readiness
from infra.domain.results import Finding
from infra.domain.yaml_input import parse

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RAW = (FIXTURES / "pricing" / "made-up.json").read_bytes()
TEXT = (FIXTURES / "readiness" / "synthetic.yaml").read_text(encoding="utf-8")
READY = (
    TEXT.replace('mode: "manual"', 'mode: "mixed"')
    .replace("toolVersion: null", f'toolVersion: "{__version__}"')
    .replace("highAvailability: true", "highAvailability: false")
)


class Pages:
    def __init__(self, answer: bytes | Finding) -> None:
        self.answer = answer
        self.asked: list[int] = []

    def page(self, number: int, deadline: float) -> bytes | Finding:
        self.asked.append(number)
        return self.answer


@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> Pages:
    found = Pages(RAW)
    monkeypatch.setattr(readiness_price, "public_price_list", lambda: ScwPriceList(found))
    return found


def run(tmp_path: Path, text: str, *options: str) -> int:
    """The exit code; the file and its directory are as before (S15)."""
    source = tmp_path / "customer-name.yaml"
    source.write_bytes(text.encode("utf-8"))
    code = main(["readiness", "price", str(source), *options])
    assert source.read_bytes() == text.encode("utf-8")
    assert list(tmp_path.iterdir()) == [source]
    return code


def written(data: object) -> str:
    return re.sub(r'"(\d{4}-\d\d-\d\d)"', r"\1", json.dumps(data, default=str))


def pasted(text: str, output: str) -> Any:
    data: Any = parse(text, "r.yaml").data
    rows: Any = parse(output, "rows.yaml").data
    data["cost"]["target"] = rows["cost"]["target"]
    data["sources"].update(rows["sources"])
    return data


def test_the_rows_fit_into_the_file(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(tmp_path, READY) == 0
    out, err = capsys.readouterr()
    assert err == "" and pages.asked == [1] and "customer-name" not in out
    assert out.startswith("# Without a cost:\n# inv-002: no option is chosen\n")
    report, findings, _ = check_readiness(written(pasted(READY, out)), "r.yaml")
    assert findings == [] and report is not None
    amounts = re.findall(r'amount: "([^"]+)"', out)
    assert amounts == ["73.00", "365.00"]
    source = report.sources["scaleway-price-list"]
    assert abs(source.read - dt.datetime.now(dt.UTC).date()) <= dt.timedelta(days=1)
    # The same data with --json, and the same bytes again.
    assert run(tmp_path, READY, "--json") == 0
    data = json.loads(capsys.readouterr().out)["data"]
    rows = json.loads(json.dumps(parse(out, "rows.yaml").data, default=str))
    assert {name: data[name] for name in ("cost", "sources")} == rows
    assert (data["hints"], set(data["notes"])) == ([], {f"inv-00{n}" for n in (2, 4, 5, 6)})
    assert run(tmp_path, READY) == 0
    assert capsys.readouterr().out == out


def test_an_analysis_changes_no_row(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str]
) -> None:
    analysis = (FIXTURES / "readiness" / "analysis.yaml").read_text(encoding="utf-8")
    shown = []
    for part in ("", analysis, "analysis: 1\n"):  # none, one of the right shape, a broken one
        assert run(tmp_path, READY + part) == 0
        shown.append(capsys.readouterr())
    assert shown[0] == shown[1] == shown[2]


def test_what_to_set_before_the_rows_are_pasted(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str]
) -> None:
    mode = '# Before you paste the rows, set meta.mode to "mixed".\n'
    version = f'# Before you paste the rows, set meta.toolVersion to "{__version__}".\n'
    assert run(tmp_path, TEXT) == 0
    assert capsys.readouterr().out.startswith(mode + version + "# Without a cost:\n")
    assert run(tmp_path, READY.replace(f'"{__version__}"', '"0.0.0-other"', 1)) == 0
    out = capsys.readouterr().out
    assert out.startswith(version) and "meta.mode" not in out


def test_the_same_requests_for_every_file(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(tmp_path, READY.replace("pl-waw", "fr-par").replace("inv-", "other-")) == 0
    assert run(tmp_path, READY) == 0
    assert pages.asked == [1, 1]


@pytest.mark.parametrize("finding", [fetch_finding(), data_finding()], ids=lambda f: f.code)
def test_without_the_whole_list_there_is_no_row(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str], finding: Finding
) -> None:
    pages.answer = finding
    assert run(tmp_path, READY) == 1
    out, err = capsys.readouterr()
    assert out == "" and f"[{finding.code}]" in err


def test_a_file_with_a_finding_uses_no_network(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str]
) -> None:
    for text, code in ((READY.replace('"en"', '"de"'), "INPUT-SCHEMA-001"), ("[", "INPUT-YAML")):
        assert run(tmp_path, text) == 1
        assert code in capsys.readouterr().err
    assert main(["readiness", "price", str(tmp_path / "x.yml")]) == 1
    assert "CLI-USAGE-001" in capsys.readouterr().err
    assert pages.asked == []


@pytest.mark.parametrize("fits", [True, False])
def test_no_text_of_the_list_reaches_the_output(
    tmp_path: Path, pages: Pages, capsys: pytest.CaptureFixture[str], fits: bool
) -> None:
    mark = "MARK\u001b[31m\n\u202e"
    document = json.loads(RAW)
    for product in document["products"]:
        product |= dict.fromkeys(("product", "variant", "description", mark), mark)
        if not fits:
            product["status"] = product["unit_of_measure"]["unit"] = mark
            product["price"] = {"retail_price": {"currency_code": mark, "units": 1, "nanos": 1}}
    pages.answer = json.dumps(document).encode()
    for options in ((), ("--json",)):
        assert run(tmp_path, READY, *options) == 0
        out, err = capsys.readouterr()
        assert "MARK" not in out + err and "\u001b" not in out
        assert ("known" in re.findall(r'status"?: "(\w+)"', out)) is fits
    pages.answer = json.dumps({"error": mark}).encode()
    assert run(tmp_path, READY) == 1
    assert "MARK" not in "".join(capsys.readouterr())


def test_the_real_composition_is_stopped_by_the_guard_of_the_tests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # S14: nothing stands in for the client here, so the block of the network must see it.
    assert run(tmp_path, READY) == 1
    [attempt] = network_guard.take_attempts()
    assert "socket.getaddrinfo('api.scaleway.com', 443" in attempt
    assert capsys.readouterr().out == ""
