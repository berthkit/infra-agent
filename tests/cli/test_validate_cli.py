"""``infra validate`` through ``main`` (plan Z1.3.9, D1, D4, D7; conditions 3, 10-12). The
paths of the rules are proved on the service (tests/app/test_validate.py)."""

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from fs_links import tree
from infra.cli import main as cli_main
from infra.cli.main import main
from infra.cli.output import Envelope
from infra.domain import human_file

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
DOC = Path(__file__).resolve().parents[2] / "docs" / "commands" / "validate.md"
DEV = "projects/shop/envs/dev/stages"
CODE = re.compile(r"[A-Z]+-[A-Z]+-[0-9]{3}")
# Findings of a whole file or of a listing: a place without a field (criterion, row 1).
FILE_LEVEL = {"INPUT-READ-001", "INPUT-PATH-001", "SPEC-SECRET-002", "CONTEXT-PATH-001"}

Run = Callable[..., tuple[int, str, str]]


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "INFRA_DEBUG"):
        monkeypatch.delenv(name, raising=False)
    shutil.copytree(VALID, tmp_path / "repo")
    return tmp_path / "repo"


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def call(start: Path, *args: str) -> tuple[int, str, str]:
        monkeypatch.chdir(start)
        monkeypatch.setenv("PWD", str(start))
        code = main(["validate", *args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return call


def edit(repo: Path, rel: str, old: str, new: str) -> None:
    path = repo / rel
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def envelope(out: str) -> dict[str, Any]:
    Envelope.model_validate_json(out)
    document: dict[str, Any] = json.loads(out)
    return document


def test_both_examples_of_the_page_are_the_output(repo: Path, run: Run) -> None:
    """Condition 12: the example of success and of an error (also :478: the catalogues
    reach the service, so storageGb 15 is SPEC-CATALOG-003)."""
    page = DOC.read_text(encoding="utf-8")
    success, failure = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", page, re.S)]
    code, out, _ = run(repo, "--project", "shop", "--json")
    assert (code, envelope(out)) == (0, success)
    edit(repo, f"{DEV}/data/spec.yaml", "storageGb: 20", "storageGb: 15")
    code, out, _ = run(repo, "--project", "shop", "--json")
    assert (code, envelope(out)) == (1, failure)


def test_text_goes_to_stdout_and_findings_to_stderr(repo: Path, run: Run) -> None:
    code, out, err = run(repo / DEV / "net")
    assert (code, err) == (0, "")
    assert out.splitlines()[0].startswith(f"valid {DEV}/data/spec.yaml ")
    edit(repo, f"{DEV}/data/spec.yaml", "storageGb: 20", "storageGb: 15")
    code, out, err = run(repo / DEV / "net")
    assert (code, out) == (1, "")
    assert err.startswith("Error: ") and "[SPEC-CATALOG-003]" in err


def test_a_warning_from_the_day_of_the_cli_keeps_exit_code_zero(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Clock:
            return cls(2028, 12, 1, tzinfo=UTC)  # 89 days before the end of postgres 16

    monkeypatch.setattr(cli_main, "datetime", Clock)
    code, out, err = run(repo, "--project", "shop")
    assert code == 0 and "[SPEC-VERSION-002]" in err and out.startswith("valid ")
    code, out, _ = run(repo, "--project", "shop", "--json")
    document = envelope(out)
    assert (code, [f["code"] for f in document["findings"]]) == (0, ["SPEC-VERSION-002"])
    assert len(document["data"]["stages"]) == 2


def test_context_without_project_and_with_another_client(repo: Path, run: Run) -> None:
    code, out, _ = run(repo, "--json")
    (finding,) = envelope(out)["findings"]
    assert (code, finding["code"], finding["location"]["field"]) == (
        1,
        "CONTEXT-PROJECT-001",
        "--project",
    )
    assert run(repo, "--project", "shop", "--client", "other")[0] == 2


def test_repo_given_relative_and_with_dot_dot(repo: Path, run: Run) -> None:
    assert run(repo.parent, "--repo", "./repo", "--project", "shop")[0] == 0
    code, out, _ = run(repo / "projects", "--repo", "../../repo", "--project", "shop", "--json")
    assert (code, [f["code"] for f in envelope(out)["findings"]]) == (1, ["CONTEXT-REPO-001"])


@pytest.mark.parametrize("broken", [False, True], ids=["success", "error"])
def test_nothing_is_written_and_no_process_starts(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch, broken: bool
) -> None:
    """Conditions 10 and 11: the same files and bytes; no worker of the AWS guard."""
    if broken:
        edit(repo, f"{DEV}/data/spec.yaml", "storageGb: 20", "storageGb: 15")
    before = tree(repo)

    def no_process(*_args: Any, **_kwargs: Any) -> None:
        pytest.fail("infra validate started a process")

    monkeypatch.setattr(subprocess.Popen, "__init__", no_process)
    assert run(repo, "--project", "shop")[0] == int(broken)
    assert tree(repo) == before


def test_the_output_does_not_depend_on_the_order_of_creation(tmp_path: Path, run: Run) -> None:
    net = (VALID / DEV / "net" / "spec.yaml").read_text(encoding="utf-8")
    files = [
        (f"{DEV}/net", net),
        (f"{DEV}/data", (VALID / DEV / "data" / "spec.yaml").read_text(encoding="utf-8")),
        ("projects/shop/envs/prod/stages/net", net.replace('"net"', '"x"')),  # two errors
    ]
    outputs = []
    for name, order in (("forward", files), ("backward", files[::-1])):
        root = tmp_path / name
        shutil.copytree(VALID, root, ignore=shutil.ignore_patterns("envs"))
        for rel, text in order:
            (root / rel).mkdir(parents=True)
            (root / rel / "spec.yaml").write_text(text, encoding="utf-8", newline="\n")
        outputs.append(run(root, "--project", "shop", "--json"))
    assert outputs[0][0] == 1
    assert outputs[0] == outputs[1] == run(tmp_path / "forward", "--project", "shop", "--json")


def test_findings_are_feedback_for_a_model(repo: Path, run: Run) -> None:
    """The criterion: errors of four kinds in two environments, each with a code and a
    place, and a field or a line for a finding from the content of a file."""
    edit(repo, f"{DEV}/net/spec.yaml", 'egress: "nat"', 'egress: "nat"\n      extra: 1')
    edit(repo, f"{DEV}/data/spec.yaml", 'stage: "data"', 'stage: "other"')
    edit(repo, f"{DEV}/data/spec.yaml", 'dependsOn: ["net"]', 'dependsOn: ["net", "ghost"]')
    prod = repo / "projects/shop/envs/prod/stages/net"
    prod.mkdir(parents=True)
    (prod / "Spec.yaml").write_bytes(b"kind: Stack\n")
    code, out, _ = run(repo, "--project", "shop", "--json")
    errors = [f for f in envelope(out)["findings"] if f["severity"] == "error"]
    assert code == 1 and len({f["code"] for f in errors}) >= 4
    assert {f["location"]["path"].split("/")[3] for f in errors} == {"dev", "prod"}
    for finding in errors:
        assert CODE.fullmatch(finding["code"])
        place = finding["location"]
        assert place["path"]
        if place["path"].endswith("/spec.yaml") and finding["code"] not in FILE_LEVEL:
            assert place["line"] or place["field"], finding


def test_the_trace_of_a_failing_check_carries_no_value(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D6, F13: an exception raised while a ValidationError with the value is handled."""
    edit(repo, f"{DEV}/net/spec.yaml", 'type: "network"', 'type: "zqmarker"')

    def broken(*_args: Any, **_kwargs: Any) -> str:
        raise RuntimeError("zqmarker")

    monkeypatch.setattr(human_file, "error_message", broken)
    monkeypatch.setenv("INFRA_DEBUG", "1")
    code, out, err = run(repo, "--project", "shop", "--json")
    assert (code, [f["code"] for f in envelope(out)["findings"]]) == (1, ["CLI-INTERNAL-001"])
    assert "Traceback" in err and "ValidationError" in err
    assert "zqmarker" not in out + err
