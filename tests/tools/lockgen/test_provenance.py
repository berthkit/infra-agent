"""The lock names the sources the generator would name (plan Z1.1.11, P6).

Offline: the shipped lock must pass, and a copy with one field moved elsewhere must
fail with a message that names the tool and the field.
"""

from typing import Any

import pytest

from infra.adapters.tools._lockgen.provenance import check_provenance
from infra.adapters.tools.checkov_env import shipped_lock_text
from infra.adapters.tools.lock import ToolEntry, ToolsLock, load_lock, parse_lock


def _lock_with(tool: str, change: dict[str, Any]) -> ToolsLock:
    """The shipped lock with fields of one tool replaced, validated like a real lock."""
    data: dict[str, Any] = load_lock().model_dump(by_alias=True, exclude_none=True)
    data["tools"][tool].update(change)
    return ToolsLock.model_validate(data)


def _platform_field(tool: str, part: str, field: str, value: str) -> ToolsLock:
    data: dict[str, Any] = load_lock().model_dump(by_alias=True, exclude_none=True)
    data["tools"][tool]["platforms"]["linux_amd64"][part][field] = value
    return ToolsLock.model_validate(data)


def test_the_shipped_lock_matches_its_sources() -> None:
    # The acceptance test of Z1.1.11: it runs in every test job, on every system.
    assert check_provenance(load_lock(), shipped_lock_text()) == []


def test_a_release_in_another_repository_is_refused() -> None:
    version = load_lock().tools["tflint"].version
    lock = _lock_with(
        "tflint", {"release": f"https://github.com/evil/tflint/releases/tag/v{version}"}
    )
    (problem,) = check_provenance(lock, shipped_lock_text())
    assert problem.startswith("tflint: release is https://github.com/evil/tflint/")
    assert "terraform-linters/tflint" in problem


def test_a_release_with_another_tag_is_refused() -> None:
    lock = _lock_with(
        "tofu", {"release": "https://github.com/opentofu/opentofu/releases/tag/v0.0.1"}
    )
    assert [p.split(":")[0] for p in check_provenance(lock, shipped_lock_text())] == ["tofu"]


def test_another_archive_name_is_refused() -> None:
    lock = _platform_field("conftest", "archive", "name", "conftest-evil.tar.gz")
    (problem,) = check_provenance(lock, shipped_lock_text())
    assert problem.startswith("conftest: linux_amd64 archive is conftest-evil.tar.gz")


def test_another_member_is_refused() -> None:
    lock = _platform_field("infracost", "binary", "member", "evil")
    (problem,) = check_provenance(lock, shipped_lock_text())
    assert problem.startswith("infracost: linux_amd64 member is evil")


def test_another_install_kind_is_refused() -> None:
    # model_copy skips the validator, which would refuse most such changes anyway.
    lock = load_lock()
    tofu: ToolEntry = lock.tools["tofu"].model_copy(update={"install": "tflint-plugin"})
    changed = lock.model_copy(update={"tools": {**lock.tools, "tofu": tofu}})
    (problem,) = check_provenance(changed, shipped_lock_text())
    assert problem == "tofu: install is tflint-plugin, the generator builds archive"


def test_a_missing_platform_never_reaches_the_check() -> None:
    # The model already requires every platform (review r1, D2).
    data: dict[str, Any] = load_lock().model_dump(by_alias=True, exclude_none=True)
    del data["tools"]["tofu"]["platforms"]["linux_arm64"]
    with pytest.raises(ValueError, match="platform"):
        ToolsLock.model_validate(data)


def test_a_checkov_release_elsewhere_is_refused() -> None:
    version = load_lock().tools["checkov"].version
    lock = _lock_with("checkov", {"release": f"https://pypi.org/project/checkov-evil/{version}/"})
    (problem,) = check_provenance(lock, shipped_lock_text())
    assert problem.startswith("checkov: release is https://pypi.org/project/checkov-evil/")


def test_another_checkov_wheel_is_refused() -> None:
    sha = load_lock().tools["checkov"].wheel
    assert sha is not None
    lock = _lock_with("checkov", {"wheel": {"name": "checkov-evil.whl", "sha256": sha.sha256}})
    (problem,) = check_provenance(lock, shipped_lock_text())
    assert problem.startswith("checkov: wheel is checkov-evil.whl")


def test_a_checkov_lock_without_the_wheel_sum_is_refused() -> None:
    wheel = load_lock().tools["checkov"].wheel
    assert wheel is not None
    text = shipped_lock_text().replace(wheel.sha256, "0" * 64)
    (problem,) = check_provenance(load_lock(), text)
    assert problem.startswith("checkov: the Checkov lock does not list the wheel sha256")


def test_a_checkov_lock_with_an_unknown_marker_is_refused() -> None:
    text = shipped_lock_text().replace(" ; sys_platform == 'win32'", " ; os_name == 'nt'", 1)
    assert text != shipped_lock_text()
    problems = check_provenance(load_lock(), text)
    assert any("marker infra cannot evaluate" in p for p in problems)


def test_the_parsed_shipped_lock_text_matches_too() -> None:
    # The same lock read from its text, as the generator's --check reads it.
    from importlib import resources

    text = (
        resources.files("infra.adapters.tools")
        .joinpath("tools.lock.yaml")
        .read_text(encoding="utf-8")
    )
    assert check_provenance(parse_lock(text), shipped_lock_text()) == []


def test_the_generator_checks_the_files_the_loaders_read() -> None:
    # Implementation review r2, W1: a pull request that points load_lock at another file
    # must move lockgen --check with it, or lockgen would compare an untouched lock.
    from pathlib import Path

    from infra.adapters.tools import checkov_env
    from infra.adapters.tools._lockgen.__main__ import _parser

    root = Path(__file__).resolve().parents[3]
    if not (root / "src").is_dir():
        pytest.skip("the container image has no source tree")
    args = _parser().parse_args([])
    lock_file, checkov_lock = root / args.lock, root / args.checkov_lock
    # What the loaders return, not only their constants: a loader rewritten to read
    # another file without the constant fails here too.
    assert load_lock() == parse_lock(lock_file.read_text(encoding="utf-8"))
    assert checkov_env.shipped_lock_text() == checkov_lock.read_text(encoding="utf-8")
    assert checkov_env.shipped_lock_path().resolve() == checkov_lock.resolve()
