"""uv.lock keeps the cooldown of ADR-034: no file younger than its period (plan Z1.5.0, D6).

pyproject.toml sets exclude-newer = "7 days" and uv writes the period into uv.lock as
exclude-newer-span. Every file of every package in uv.lock must carry an upload-time no
newer than now minus that period. This closes the accidental path: a lock merged or edited
by hand, or a fresh release taken in. It reads the lock alone, so a lock forged on purpose
with an older upload-time passes; that risk stays with the review of an external pull
request (plan Z1.5.0, S7). The clock only turns red into green, never green into red.
"""

import copy
import re
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = {"registry": "https://pypi.org/simple"}
FILES = "https://files.pythonhosted.org/packages/"
NO_DATE = "0001-01-01T00:00:00Z"  # what uv writes for a relative period
OPTIONS = {"exclude-newer", "exclude-newer-span", "exclude-newer-package"}
# ADR-034: a package may skip the cooldown only for a fix, keyed by its normalized name
# (PEP 503) with the id of the advisory. None today.
EXCEPTIONS: dict[str, str] = {}
_SPAN = re.compile(r"P([1-9][0-9]*)D")
NOW = datetime(2026, 12, 22, tzinfo=UTC)  # the trials only; the real check reads the clock


def _name(name: object) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _toml(name: str) -> dict[str, Any]:
    return tomllib.loads((ROOT / name).read_text(encoding="utf-8"))


def check(project: dict[str, Any], lock: dict[str, Any], now: datetime) -> tuple[int, list[str]]:
    """(files checked, problems) of a lock and its pyproject.toml at the time now."""
    uv, options = project.get("tool", {}).get("uv", {}), lock.get("options", {})
    found = [] if uv.get("exclude-newer") == "7 days" else ["pyproject: exclude-newer"]
    names = [*uv.get("exclude-newer-package", {}), *options.get("exclude-newer-package", {})]
    exempt = {_name(name) for name in names}
    found += [f"{name}: exception without an advisory" for name in exempt - set(EXCEPTIONS)]
    span = _SPAN.fullmatch(str(options.get("exclude-newer-span")))
    if set(options) - OPTIONS or options.get("exclude-newer") != NO_DATE or not span:
        return 0, [*found, f"uv.lock options: {sorted(options)}"]
    if options["exclude-newer-span"] != "P7D":
        found.append("uv.lock: exclude-newer-span")
    limit, checked = now - timedelta(days=int(span.group(1))), 0
    packages = lock.get("package", [])
    if [p.get("name") for p in packages if p.get("source") == {"editable": "."}] != [
        project["project"]["name"]
    ]:
        found.append("uv.lock: the project is not its one editable package")
    for package in packages:
        name, source = package.get("name"), package.get("source")
        files = [package["sdist"]] if "sdist" in package else []
        files += package.get("wheels", [])
        if source != REGISTRY:
            found += [] if source == {"editable": "."} else [f"{name}: source {source}"]
            continue
        found += [] if files else [f"{name}: no files"]
        for entry in files:
            checked += 1
            if not str(entry.get("url")).startswith(FILES):
                found.append(f"{name}: a file from another host")
            try:
                uploaded = datetime.fromisoformat(entry["upload-time"])
            except KeyError, TypeError, ValueError:
                found.append(f"{name}: no upload-time")
                continue
            if uploaded.tzinfo is None:
                found.append(f"{name}: upload-time without a zone")
            elif uploaded > limit and _name(name) not in exempt:
                found.append(f"{name}: uploaded {uploaded}, after {limit}")
    return checked, found if checked else [*found, "uv.lock: no files"]


def test_the_lock_keeps_the_cooldown() -> None:
    lock = _toml("uv.lock")
    files = sum(("sdist" in p) + len(p.get("wheels", [])) for p in lock["package"])
    assert check(_toml("pyproject.toml"), lock, datetime.now(UTC)) == (files, [])
    assert files > 0


def _package(lock: dict[str, Any], name: str = "pydantic") -> dict[str, Any]:
    packages: list[dict[str, Any]] = [p for p in lock["package"] if p["name"] == name]
    (package,) = packages
    return package


def _fresh(lock: dict[str, Any], name: str = "pydantic") -> None:
    _package(lock, name)["wheels"][0]["upload-time"] = "2026-12-21T00:00:00Z"  # a day before NOW


WEAKENED: dict[str, Callable[[dict[str, Any], dict[str, Any]], object]] = {
    "a minute": lambda p, _: p["tool"]["uv"].update({"exclude-newer": "1 minute"}),
    "a date": lambda p, _: p["tool"]["uv"].update({"exclude-newer": "2026-12-01T00:00:00Z"}),
    "an exception": lambda p, _: p["tool"]["uv"].update({"exclude-newer-package": {"X": False}}),
    "a lock exception": lambda _, k: k["options"].update({"exclude-newer-package": {"x": False}}),
    "a day": lambda _, k: k["options"].update({"exclude-newer-span": "P1D"}),
    "a week": lambda _, k: k["options"].update({"exclude-newer-span": "P1W"}),
    "an absolute date": lambda _, k: k["options"].update({"exclude-newer": "2026-12-01T00:00:00Z"}),
    "another option": lambda _, k: k["options"].update({"prerelease": "allow"}),
    "no options": lambda _, k: k.pop("options"),
    "a fresh file": lambda _, k: _fresh(k),
    "no upload-time": lambda _, k: _package(k)["wheels"][0].pop("upload-time"),
    "no zone": lambda _, k: _package(k)["wheels"][0].update({"upload-time": "2026-01-01T00:00"}),
    "another host": lambda _, k: _package(k)["wheels"][0].update({"url": "https://x.test/a.whl"}),
    "another index": lambda _, k: _package(k).update({"source": {"registry": "https://x.test"}}),
    "a git source": lambda _, k: _package(k).update({"source": {"git": "https://x.test/a"}}),
    "no packages": lambda _, k: k.update({"package": []}),
}


@pytest.mark.parametrize("case", sorted(WEAKENED))
def test_a_weakened_cooldown_is_found(case: str) -> None:
    project, lock = _toml("pyproject.toml"), _toml("uv.lock")
    WEAKENED[case](project, lock)
    assert check(project, lock, NOW)[1] != [], case


def test_an_exception_frees_only_its_own_package(monkeypatch: pytest.MonkeyPatch) -> None:
    project, lock = _toml("pyproject.toml"), _toml("uv.lock")
    # A hit and a miss: the exact normalized name is free, a longer name is not.
    monkeypatch.setitem(EXCEPTIONS, "pydantic", "GHSA-test")
    lock["options"]["exclude-newer-package"] = {"Pydantic": False}
    freed, prefixed = copy.deepcopy(lock), copy.deepcopy(lock)
    _fresh(freed)
    _fresh(prefixed, "pydantic-core")
    assert check(project, freed, NOW)[1] == []
    assert [p.split(":")[0] for p in check(project, prefixed, NOW)[1]] == ["pydantic-core"]
