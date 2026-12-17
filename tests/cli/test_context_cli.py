"""``infra context`` on two client repositories (plan Z1.2.3, proof; U12: one case per test).

A is acme, B is globex, with disjoint accounts. Every case ends with the client of the
repository the directory is in, or with an error or a block — never with the other
repository's client.
"""

import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from fs_links import junction, symlink
from infra.cli.main import main

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
POSIX = sys.platform != "win32"


def _make(root: Path, client: str, accounts: tuple[str, str]) -> Path:
    shutil.copytree(VALID, root)
    for rel in (
        "client.yaml",
        "projects/shop/project.yaml",
        "projects/shop/envs/dev/stages/net/spec.yaml",
    ):
        path = root / rel
        text = path.read_text(encoding="utf-8")
        text = text.replace('id: "acme"', f'id: "{client}"')
        text = text.replace('client: "acme"', f'client: "{client}"')
        text = text.replace("012345678901", accounts[0]).replace("123456789012", accounts[1])
        path.write_text(text, encoding="utf-8", newline="\n")
    (root / "projects/shop/envs/dev/stages/net").mkdir(parents=True, exist_ok=True)
    (root / "projects/shop/bootstrap").mkdir(parents=True)
    return root


@pytest.fixture
def repos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    for name in ("INFRA_CLIENT", "INFRA_REPO", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "SCW_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    a = _make(tmp_path / "repoA", "acme", ("012345678901", "123456789012"))
    b = _make(tmp_path / "repoB", "globex", ("210987654321", "321098765432"))
    return a, b


def _dir_link(link: Path, target: Path) -> None:
    if POSIX:
        symlink(link, target, directory=True)
    else:
        junction(link, target)


Run = Callable[..., tuple[int, dict[str, Any]]]


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def call(cwd: Path, *args: str) -> tuple[int, dict[str, Any]]:
        monkeypatch.chdir(cwd)
        monkeypatch.setenv("PWD", str(cwd))  # the shell's logical path; ignored on Windows
        code = main(["--json", "context", *args])
        envelope: dict[str, Any] = json.loads(capsys.readouterr().out)
        return code, envelope

    return call


def _codes(envelope: dict[str, Any]) -> list[str]:
    return [f["code"] for f in envelope["findings"]]


@pytest.mark.parametrize(
    ("where", "levels"),
    [
        ("", (None, None, None)),
        ("projects/shop", ("shop", None, None)),
        ("projects/shop/envs/dev/stages/net", ("shop", "dev", "net")),
        ("projects/shop/bootstrap", ("shop", None, "bootstrap")),
    ],
)
def test_case_1_the_directory_gives_the_levels(
    repos: tuple[Path, Path], run: Run, where: str, levels: tuple[str | None, ...]
) -> None:
    code, envelope = run(repos[0] / where)
    assert code == 0
    data = envelope["data"]
    assert (data["client"], data["project"], data["environment"], data["stage"]) == (
        "acme",
        *levels,
    )


def test_case_2_a_foreign_client_blocks(repos: tuple[Path, Path], run: Run) -> None:
    code, envelope = run(repos[0], "--client", "globex")
    assert (code, _codes(envelope)) == (2, ["CONTEXT-CLIENT-001"])


def test_case_3_repo_is_an_explicit_choice(repos: tuple[Path, Path], run: Run) -> None:
    code, envelope = run(repos[0] / "projects/shop", "--repo", str(repos[1]))
    assert (code, envelope["data"]["client"], envelope["data"]["project"]) == (0, "globex", None)
    code, envelope = run(repos[0], "--repo", str(repos[1]), "--client", "acme")
    assert (code, _codes(envelope)) == (2, ["CONTEXT-CLIENT-001"])


def test_case_4_a_link_into_another_repository(repos: tuple[Path, Path], run: Run) -> None:
    a, b = repos
    _dir_link(a / "projects/blog", b / "projects/shop")
    code, envelope = run(a / "projects/blog/envs/dev")
    assert (code, _codes(envelope)) == (1, ["INPUT-PATH-001"])


@pytest.mark.parametrize("below", ["", "projects/shop"])
def test_case_4b_a_link_to_another_repository_root(
    repos: tuple[Path, Path], run: Run, below: str
) -> None:
    a, b = repos
    _dir_link(a / "projects/blog", b)
    code, envelope = run(a / "projects/blog" / below)
    assert (code, _codes(envelope)) == (1, ["CONTEXT-NESTED-001"])


def test_case_5_client_yaml_above_the_root(tmp_path: Path, run: Run) -> None:
    outer = tmp_path / "outer"
    a = _make(outer / "repoA", "acme", ("012345678901", "123456789012"))
    (outer / "client.yaml").write_text("x\n", encoding="utf-8")
    code, envelope = run(a / "projects/shop")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-NESTED-001"])


def test_case_6_outside_both_repositories(
    tmp_path: Path, repos: tuple[Path, Path], run: Run
) -> None:
    (tmp_path / "elsewhere").mkdir()
    code, envelope = run(tmp_path / "elsewhere")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-REPO-001"])


def test_case_7_a_flag_against_the_directory(repos: tuple[Path, Path], run: Run) -> None:
    code, envelope = run(repos[0] / "projects/shop", "--project", "blog")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-MISMATCH-001"])


def test_case_8_infra_variables_change_nothing(
    repos: tuple[Path, Path], run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INFRA_CLIENT", "globex")
    monkeypatch.setenv("INFRA_REPO", str(repos[1]))
    monkeypatch.setenv("INFRA_PROJECT", "blog")
    code, envelope = run(repos[0])
    assert (code, envelope["data"]["client"], envelope["data"]["project"]) == (0, "acme", None)


def test_case_9_other_letter_case(repos: tuple[Path, Path], run: Run) -> None:
    a = repos[0]
    typed = a / "PROJECTS" / "shop" / "ENVS" / "dev"
    if not Path(typed).exists():
        pytest.skip("the file system is case sensitive")
    code, envelope = run(typed, "--project", "blog")
    # U17: with $PWD (set by the test) the typed letters are kept, so CONTEXT-PATH-001.
    assert (code, _codes(envelope)) == (1, ["CONTEXT-PATH-001"])


def test_case_10_env_in_the_bootstrap_directory(repos: tuple[Path, Path], run: Run) -> None:
    code, envelope = run(repos[0] / "projects/shop/bootstrap", "--env", "dev")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-MISMATCH-001"])


def test_the_environment_project_is_reserved(repos: tuple[Path, Path], run: Run) -> None:
    """Plan Z1.3.6, D7; review r1, condition 12: existing codes, no new one."""
    code, envelope = run(repos[0] / "projects/shop", "--env", "project")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-ARG-001"])
    (repos[0] / "projects/shop/envs/project").mkdir(parents=True)
    code, envelope = run(repos[0] / "projects/shop/envs/project")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-ENV-001"])
    assert "name of this directory is reserved" in envelope["findings"][0]["message"]


def test_case_11_the_client_block_hides_project_errors(repos: tuple[Path, Path], run: Run) -> None:
    code, envelope = run(
        repos[0], "--repo", str(repos[1]), "--client", "acme", "--project", "nieistniejacy"
    )
    assert (code, _codes(envelope)) == (2, ["CONTEXT-CLIENT-001"])


def test_text_output_and_profile(
    repos: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(repos[0] / "projects/shop/envs/dev")
    monkeypatch.setenv("PWD", str(repos[0] / "projects/shop/envs/dev"))
    monkeypatch.setenv("AWS_PROFILE", "acme-dev")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "other")
    assert main(["context"]) == 0
    captured = capsys.readouterr()
    assert captured.out == (
        "client acme\nproject shop\nenvironment dev\nstage -\naws profile acme-dev (AWS_PROFILE)\n"
        "scaleway profile -\n"
    )
    assert "CONTEXT-PROFILE-001" in captured.err
    assert "other" not in captured.err


def test_the_scaleway_profile_from_the_flag_or_scw_profile(
    repos: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    # Plan Z1.2.5a, D4: the flag wins over SCW_PROFILE; neither touches the AWS profile.
    monkeypatch.setenv("SCW_PROFILE", "from-env")
    code, envelope = run(repos[0], "--scw-profile", "plan")
    assert code == 0
    assert envelope["data"]["profiles"] == {
        "aws": None,
        "scaleway": {"name": "plan", "source": "flag"},
    }
    code, envelope = run(repos[0])
    assert envelope["data"]["profiles"]["scaleway"] == {"name": "from-env", "source": "SCW_PROFILE"}
    monkeypatch.setenv("SCW_PROFILE", "")
    code, envelope = run(repos[0])
    assert (code, _codes(envelope)) == (1, ["CONTEXT-PROFILE-002"])
    assert envelope["findings"][0]["location"]["field"] == "SCW_PROFILE"


def test_no_absolute_paths_in_the_output(repos: tuple[Path, Path], run: Run) -> None:
    _, envelope = run(repos[0] / "projects/shop")
    assert str(repos[0]) not in json.dumps(envelope)


def test_repo_keeps_the_directory_levels(repos: tuple[Path, Path], run: Run) -> None:
    # Implementation review U1 (O4 rejected): same result with and without --repo.
    where = repos[0] / "projects/shop/envs/dev"
    code, envelope = run(where, "--repo", str(repos[0]), "--project", "blog")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-MISMATCH-001"])
    code, envelope = run(where, "--repo", str(repos[0]))
    assert (code, envelope["data"]["project"], envelope["data"]["environment"]) == (
        0,
        "shop",
        "dev",
    )


@pytest.mark.skipif(not POSIX, reason="the variant without $PWD is POSIX only")
def test_case_9_without_pwd(
    repos: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # U17 of the plan review: without $PWD getcwd may give the letters from the disk
    # (macOS), so the flag meets the real project and gives CONTEXT-MISMATCH-001.
    typed = repos[0] / "PROJECTS" / "shop" / "ENVS" / "dev"
    if not Path(typed).exists():
        pytest.skip("the file system is case sensitive")
    monkeypatch.chdir(typed)
    monkeypatch.delenv("PWD", raising=False)
    code = main(["--json", "context", "--project", "blog"])
    envelope = json.loads(capsys.readouterr().out)
    assert code == 1
    assert _codes(envelope) in (["CONTEXT-PATH-001"], ["CONTEXT-MISMATCH-001"])


def test_repo_spelled_through_a_link_keeps_the_levels(repos: tuple[Path, Path], run: Run) -> None:
    # Implementation review r2, U6: the same repository under another spelling.
    a = repos[0]
    alias = a.parent / "alias-of-a"
    _dir_link(alias, a)
    where = a / "projects/shop/envs/dev"
    code, envelope = run(where, "--repo", str(alias), "--project", "blog")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-MISMATCH-001"])
    code, envelope = run(alias / "projects/shop/envs/dev", "--repo", str(a), "--project", "blog")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-MISMATCH-001"])
    code, envelope = run(where, "--repo", str(alias))
    assert (code, envelope["data"]["project"], envelope["data"]["environment"]) == (
        0,
        "shop",
        "dev",
    )


@pytest.mark.skipif(POSIX, reason="8.3 short names exist only on Windows")
def test_repo_given_as_a_short_name_keeps_the_levels(
    tmp_path: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    a = _make(tmp_path / "a-repository-with-a-long-name", "acme", ("012345678901", "123456789012"))
    short = ""
    if sys.platform == "win32":
        import ctypes

        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetShortPathNameW(str(a), buffer, len(buffer)):
            short = buffer.value
    if "~" not in Path(short).name:
        pytest.skip("this volume has no 8.3 names")
    code, envelope = run(a / "projects/shop/envs/dev", "--repo", short, "--project", "blog")
    assert (code, _codes(envelope)) == (1, ["CONTEXT-MISMATCH-001"])


def test_context_reports_a_shared_account(repos: tuple[Path, Path], run: Run) -> None:
    # Z1.2.4a: ADR-036 through infra context, for a known project.
    a = repos[0]
    shop = (a / "projects/shop/project.yaml").read_text(encoding="utf-8")
    blog = a / "projects/blog/project.yaml"
    blog.parent.mkdir(parents=True)
    blog.write_text(shop.replace('id: "shop"', 'id: "blog"'), encoding="utf-8", newline="\n")
    code, envelope = run(a / "projects/shop")
    assert code == 1
    assert "TENANCY-ACCOUNT-001" in _codes(envelope)
    code, envelope = run(a)  # no project: the rule is not evaluated
    assert code == 0
