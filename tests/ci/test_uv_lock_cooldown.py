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
_LOCK = (ROOT / "uv.lock").read_text(encoding="utf-8")
# The trials' clock: a day after the newest file in uv.lock leaves P7D. The real check reads
# the clock, so an honest lock taken any day keeps the trials clean (review r1, U1).
NOW = max(map(datetime.fromisoformat, re.findall(r'upload-time = "(.+?)"', _LOCK))) + timedelta(8)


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
            if not re.fullmatch("sha256:[0-9a-f]{64}", str(entry.get("hash"))):
                found.append(f"{name}: no hash")  # review Fable, Security F3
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


def _fresh(lock: dict[str, Any], name: str = "pydantic", seconds: int = 1) -> None:
    """A file a second inside the window, or right on its limit with no seconds (r1, U2)."""
    uploaded = NOW - timedelta(days=7, seconds=-seconds)
    _package(lock, name)["wheels"][0]["upload-time"] = uploaded.isoformat()


# The problem each trial must give, and how it weakens [tool.uv], [options] or the lock.
WEAKENED: dict[str, tuple[str, Callable[..., object]]] = {
    "a minute": ("pyproject", lambda uv, **_: uv.update({"exclude-newer": "1 minute"})),
    "a date": ("pyproject", lambda uv, **_: uv.update({"exclude-newer": "2026-12-01"})),
    "an exception": ("advisory", lambda uv, **_: uv.update({"exclude-newer-package": {"X": 0}})),
    "lock exempt": ("advisory", lambda opt, **_: opt.update({"exclude-newer-package": {"x": 0}})),
    "a day": ("uv.lock: exclude", lambda opt, **_: opt.update({"exclude-newer-span": "P1D"})),
    "a week": ("uv.lock options", lambda opt, **_: opt.update({"exclude-newer-span": "P1W"})),
    "an absolute date": ("uv.lock options", lambda opt, **_: opt.update({"exclude-newer": "2026"})),
    "another option": ("uv.lock options", lambda opt, **_: opt.update({"prerelease": "allow"})),
    "no options": ("uv.lock options", lambda lock, **_: lock.pop("options")),
    "a fresh file": ("pydantic: uploaded", lambda lock, **_: _fresh(lock)),
    "no upload-time": ("no upload-time", lambda pkg, **_: pkg["wheels"][0].pop("upload-time")),
    "no zone": ("zone", lambda pkg, **_: pkg["wheels"][0].update({"upload-time": "2026-01-01"})),
    "another host": ("host", lambda pkg, **_: pkg["wheels"][0].update({"url": "https://x.test"})),
    "no hash": ("pydantic: no hash", lambda pkg, **_: pkg["sdist"].pop("hash")),
    "another index": ("source", lambda pkg, **_: pkg.update({"source": {"registry": "x"}})),
    "a git source": ("source", lambda pkg, **_: pkg.update({"source": {"git": "x"}})),
    "no files": ("pydantic: no files", lambda pkg, **_: (pkg.pop("sdist"), pkg.pop("wheels"))),
    "no packages": ("package; uv.lock: no files", lambda lock, **_: lock["package"].clear()),
}


@pytest.mark.parametrize("case", sorted(WEAKENED))
def test_a_weakened_cooldown_is_found(case: str) -> None:
    project, lock = _toml("pyproject.toml"), _toml("uv.lock")
    _fresh(lock, seconds=0)  # right on the limit: old enough, so the trial starts clean
    assert check(project, lock, NOW)[1] == [], case
    assert "uploaded" in "; ".join(check(project, lock, NOW - timedelta(seconds=1))[1]), case
    reason, weaken = WEAKENED[case]
    weaken(uv=project["tool"]["uv"], opt=lock["options"], lock=lock, pkg=_package(lock))
    assert reason in "; ".join(check(project, lock, NOW)[1]), case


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
