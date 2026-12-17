"""Does the lock name the sources the generator would name? (plan Z1.1.11, P6)

Offline and without sums: for every tool, the fields the generator derives from
sources.py (install kind, release page, archive and member names, the Checkov wheel)
must equal what tools.lock.yaml says, and the Checkov lock must pin that wheel. The
release page is where `infra tools install` downloads from, so a lock that names
another repository fails here, in every test job, before any network check runs.

The anchor is sources.py on the same branch: a pull request that changes both is the
accepted risk of CONTRIBUTING.md ("What `ci-ok` does not protect").
"""

from infra.adapters.tools._lockgen.errors import VerificationError
from infra.adapters.tools._lockgen.generate import check_checkov_lock, check_checkov_markers
from infra.adapters.tools._lockgen.sources import CHECKOV, SOURCES
from infra.adapters.tools.lock import ToolEntry, ToolName, ToolsLock


def _differ(problems: list[str], tool: str, field: str, found: object, expected: object) -> None:
    if found != expected:
        problems.append(f"{tool}: {field} is {found}, the generator builds {expected}")


def _archive_tool(problems: list[str], tool: ToolName, entry: ToolEntry) -> None:
    source = SOURCES[tool]
    version = entry.version
    tag = source.tag.format(version=version)
    _differ(problems, tool, "install", entry.install, source.install)
    _differ(
        problems,
        tool,
        "release",
        entry.release,
        f"https://github.com/{source.repo}/releases/tag/{tag}",
    )
    if entry.platforms is None:
        problems.append(f"{tool}: no platform archives, the generator builds them")
        return
    _differ(problems, tool, "platforms", sorted(entry.platforms), sorted(source.archives))
    for platform, pinned in sorted(entry.platforms.items()):
        if platform not in source.archives:
            continue
        archive = source.archives[platform].format(version=version)
        member = source.members[platform].format(version=version)
        _differ(problems, tool, f"{platform} archive", pinned.archive.name, archive)
        _differ(problems, tool, f"{platform} member", pinned.binary.member, member)


def _checkov(problems: list[str], entry: ToolEntry, requirements: str) -> None:
    version = entry.version
    _differ(problems, "checkov", "install", entry.install, "pypi")
    release = f"https://pypi.org/project/{CHECKOV.project}/{version}/"
    _differ(problems, "checkov", "release", entry.release, release)
    if entry.wheel is None:
        problems.append("checkov: no wheel, the generator builds one")
        return
    _differ(problems, "checkov", "wheel", entry.wheel.name, CHECKOV.wheel.format(version=version))
    try:
        check_checkov_lock(requirements, version, entry.wheel.sha256)
    except VerificationError as exc:
        problems.append(f"checkov: {exc}")
    try:
        check_checkov_markers(requirements)
    except VerificationError as exc:
        problems.append(f"checkov: {exc}")


def check_provenance(lock: ToolsLock, requirements: str) -> list[str]:
    """What differs between ``lock`` (and the Checkov lock text) and sources.py; sorted."""
    problems: list[str] = []
    expected = {*SOURCES, "checkov"}
    _differ(problems, "lock", "tools", sorted(lock.tools), sorted(expected))
    for tool, entry in sorted(lock.tools.items()):
        if tool == "checkov":
            _checkov(problems, entry, requirements)
        elif tool in SOURCES:
            _archive_tool(problems, tool, entry)
    return sorted(problems)
