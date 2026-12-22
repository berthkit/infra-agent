"""The files of the readiness report in the package (plan Z2.7b.2a, part c)."""

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

import infra
from infra.adapters.report import load_report


@pytest.fixture
def package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    shutil.copytree(Path(infra.__file__).parent / "report", tmp_path / "report")
    monkeypatch.setattr("infra.adapters.report.resources.files", lambda _: tmp_path)
    load_report.cache_clear()
    yield tmp_path / "report"
    load_report.cache_clear()


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("texts.xx.yaml", "", "exactly the files"),
        ("readiness.css", None, "exactly the files"),
        ("texts.en.yaml", "a: &b 1", "not valid YAML"),
        ("texts.en.yaml", "text: {}", "Field required"),
    ],
)
def test_a_changed_package_is_a_bug(
    package: Path, name: str, content: str | None, message: str
) -> None:
    if content is None:
        (package / name).unlink()
    else:
        (package / name).write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_report()
