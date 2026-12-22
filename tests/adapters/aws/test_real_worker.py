"""The safeguard of D18 for the guard's real subprocess (plan Z1.2.4; decision 2026-11-18).

``real_worker.probe`` fails a test whose real subprocess got past the credentials step (it
would send GetCallerIdentity, or AssumeRole after a helper, outside the network guard of
pytest, F82). This file proves its checks (hit and miss) and makes every test use it: a
static scan of ``tests/`` keeps ``WorkerIdentitySource`` and the worker module's name in
``real_worker.py``, and a scan of ``src/`` stops a new place that builds the real subprocess
(e.g. the composition root of a command) from reaching tests unnoticed. Since Z1.2.6 (D7,
D8) the scan of ``tests/`` also finds ``MODULE`` under any alias, every use of the sandbox
probe ``guard_probe`` (it starts the real subprocess) and the real ports of a cloud command,
``aws_guard_ports``. Since Z1.11.7g (condition 7) the same holds for the log mode: its
runner ``WorkerLogRunner`` and the composition root ``aws_log_backend``. Since Z1.2.5a (D1)
also for ``account_guards``, which builds the guards of both platforms on those ports.
"""

import ast
import subprocess
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import helper_process
import pytest
import real_worker
from aws_isolated import FAKE_WORKER, HELPER, PYTHON, build, process_config, request_for
from s3_log import access_in, target

import infra
from cloud_fuse import FUSE
from infra.adapters.aws import decision_log, identity
from infra.adapters.aws.decision_log import AwsLogBackendAdapter, S3DecisionLog
from infra.adapters.aws.files import TempConfigStore, UserFilesReader
from infra.adapters.aws.protocol import encode_log_answer
from infra.adapters.scaleway.store import TempScwConfigStore
from infra.adapters.tools.runner import ToolRun, run_tool
from infra.app.guard import AwsAccountGuard
from infra.app.scw_guard import ScalewayAccountGuard
from infra.cli.cloud import account_guards, aws_guard_ports, aws_log_backend
from infra.domain.guard.aws_errors import worker_failure_finding
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_log_protocol import BucketResult, LogAnswer
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    IdentityFacts,
)
from infra.domain.results import Failed, Finding
from infra.ports.aws_identity import IsolatedPaths
from log_fakes import PROD

TESTS = Path(__file__).resolve().parents[2]
SRC = Path(infra.__file__).resolve().parent
HELPER_MODULE = Path(real_worker.__file__).resolve()
# This file names the module to find it, and runs the stand-ins through real_worker.probe.
SCANNER = Path(__file__).resolve()
WORKER_NAMES = frozenset({identity.MODULE, identity.MODULE + ".__main__"})

# Files that name the worker package without starting it, with the reason.
NAMES_THE_PACKAGE = {
    TESTS / "test_botocore_boundary.py": "the import boundary of botocore; starts no process",
}
# The cloud fuse names the worker module to refuse it, and only that (plan Z1.11.7i, F2);
# it and conftest.py install and remove it, real_worker.py lifts it (D9 (3)).
FUSE_NAMES = {
    TESTS / "cloud_fuse.py": frozenset({"identity.MODULE", "lifts the cloud fuse"}),
    TESTS / "conftest.py": frozenset({"lifts the cloud fuse"}),
}
# Not collected by pytest (no test_ prefix): the manual probe for the sandbox (U14), which
# is meant to reach STS on the sandbox account.
OUTSIDE_PYTEST = TESTS / "sandbox"
# Places in src/ that may build the real subprocess; each needs its tests on real_worker.
BUILDS_THE_SUBPROCESS = {
    SRC / "adapters" / "aws" / "identity.py",
    SRC / "adapters" / "aws" / "decision_log.py",
    SRC / "cli" / "cloud.py",
}
RUNNERS = frozenset({"WorkerIdentitySource", "WorkerLogRunner"})

FAILS = pytest.fail.Exception
CREDENTIALS = CredentialInfo(access_key_prefix="ASIA", method="custom-process")
CALLER = CallerIdentity(
    account="111122223333", partition="aws", kind="assumed-role", role_name="infra-plan"
)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "home"
    directory.mkdir()
    monkeypatch.setenv("HOME", str(directory))
    monkeypatch.setenv("USERPROFILE", str(directory))
    return directory


@pytest.fixture
def materialize(tmp_path: Path) -> Iterator[Callable[[IsolatedAwsConfig], IsolatedPaths]]:
    parent = tmp_path / "tmp"
    parent.mkdir()
    store = TempConfigStore(parent)
    with ExitStack() as stack:
        yield lambda config: stack.enter_context(store.materialize(config)).paths


# --- the names shared with helper_process.py ----------------------------------------------


def test_the_marker_names_are_the_same() -> None:
    assert helper_process.ISSUED == real_worker.ISSUED
    assert helper_process.REQUEST_FILE == identity.REQUEST_FILE


def _helper(directory: Path, *args: str | Path) -> None:
    subprocess.run(
        [str(PYTHON), "-I", str(HELPER), *map(str, args)],
        cwd=directory,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize(
    "args", [("ok", "3600"), ("sleep", "0"), ("sentinel", "SENTINEL")], ids=lambda a: a[0]
)
def test_a_helper_with_usable_credentials_leaves_the_marker_only_by_a_request(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    alone, generated = tmp_path / "alone", tmp_path / "generated"
    for directory in (alone, generated):
        directory.mkdir()
    (generated / identity.REQUEST_FILE).write_bytes(b"{}")
    for directory in (alone, generated):
        _helper(directory, *(directory / a if a == "SENTINEL" else a for a in args))
    assert (generated / real_worker.ISSUED).is_file()
    assert not (alone / real_worker.ISSUED).exists()


@pytest.mark.parametrize("scenario", ["expired", "no-tz", "no-version", "bad-json", "fail"])
def test_a_helper_without_usable_credentials_leaves_no_marker(
    tmp_path: Path, scenario: str
) -> None:
    (tmp_path / identity.REQUEST_FILE).write_bytes(b"{}")
    _helper(tmp_path, scenario)
    assert not (tmp_path / real_worker.ISSUED).exists()


# --- the check after the answer (hit and miss) -----------------------------------------


@pytest.mark.parametrize(
    "result",
    [
        IdentityFacts(error_step="credentials", error="sso-token-missing"),
        IdentityFacts(error_step="credentials", error="process-timeout"),
        worker_failure_finding("timeout"),
    ],
    ids=["sso-token-missing", "process-timeout", "worker-timeout"],
)
def test_an_answer_from_before_the_caller_step_passes(
    tmp_path: Path, result: IdentityFacts | Finding
) -> None:
    real_worker.check_before_caller(result, tmp_path)


@pytest.mark.parametrize(
    "result",
    [
        IdentityFacts(credentials=CREDENTIALS, caller=CALLER),
        IdentityFacts(credentials=CREDENTIALS, error_step="caller", error="network"),
        IdentityFacts(credentials=CREDENTIALS, error_step="caller", error="auth-rejected"),
        # A helper failure on refresh in a later step is reported as the credentials step
        # (impl-rv Z1.2.4c r1, 4a); the credentials were there, so caller had started.
        IdentityFacts(credentials=CREDENTIALS, error_step="credentials", error="process-failed"),
        IdentityFacts(credentials=CREDENTIALS, caller=CALLER, role_skipped=True),
        IdentityFacts(error_step="caller", error="network"),
        IdentityFacts(),
    ],
    ids=[
        "all-steps",
        "caller-network",
        "caller-auth-rejected",
        "refresh-in-caller",
        "role-skipped",
        "caller-step",
        "no-error",
    ],
)
def test_an_answer_from_the_caller_step_fails_the_test(
    tmp_path: Path, result: IdentityFacts
) -> None:
    with pytest.raises(FAILS, match="D18"):
        real_worker.check_before_caller(result, tmp_path)


@pytest.mark.parametrize(
    "result",
    [
        worker_failure_finding("timeout"),
        IdentityFacts(error_step="credentials", error="network"),
    ],
    ids=["worker-timeout", "assume-role-network"],
)
def test_usable_credentials_from_a_helper_fail_the_test(
    tmp_path: Path, result: IdentityFacts | Finding
) -> None:
    # No facts in the answer (killed by the total limit while in the network), or a
    # request in the credentials step itself (AssumeRole after the helper).
    (tmp_path / real_worker.ISSUED).write_text("issued\n", encoding="utf-8")
    with pytest.raises(FAILS, match="issued usable credentials"):
        real_worker.check_before_caller(result, tmp_path)


# --- the check before the start (hit and miss) -----------------------------------------


@pytest.mark.usefixtures("home")
def test_a_helper_config_in_an_empty_home_passes(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths],
) -> None:
    real_worker.check_before_start(materialize(process_config("ok", "3600")))


def test_a_home_with_aws_files_fails_the_test(
    home: Path, materialize: Callable[[IsolatedAwsConfig], IsolatedPaths]
) -> None:
    (home / ".aws" / "sso" / "cache").mkdir(parents=True)
    with pytest.raises(FAILS, match=r"\.aws"):
        real_worker.check_before_start(materialize(process_config("ok", "3600")))


@pytest.mark.usefixtures("home")
def test_static_keys_fail_the_test(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths],
) -> None:
    paths = materialize(process_config("ok", "3600"))
    paths.credentials_file.write_text(
        "[infra]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n", encoding="ascii"
    )
    with pytest.raises(FAILS, match="static keys"):
        real_worker.check_before_start(paths)


@pytest.mark.usefixtures("home")
def test_another_helper_fails_the_test(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths],
) -> None:
    config = build({"infra": {"credential_process": "aws-vault export --format=json x"}})
    with pytest.raises(FAILS, match="not helper_process"):
        real_worker.check_before_start(materialize(config))


# --- stand-ins of the runner -----------------------------------------------------------


def _fake_ok(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
    """Answers as a subprocess that got through every step (fake_worker.py ``ok``)."""
    return run_tool(PYTHON, ["-I", FAKE_WORKER, "ok"], **kwargs)


@pytest.mark.usefixtures("home")
def test_an_unmarked_replacement_of_the_runner_is_checked(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(identity, "run_tool", _fake_ok)
    config = process_config("ok", "3600")
    with pytest.raises(FAILS, match="caller step"):
        real_worker.probe(materialize(config), request_for(config))


def test_a_marked_stand_in_is_not_checked(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_ok(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
        return _fake_ok(executable, args, **kwargs)

    monkeypatch.setattr(identity, "run_tool", real_worker.stand_in(fake_ok))
    config = process_config("ok", "3600")
    result = real_worker.probe(materialize(config), request_for(config))
    assert isinstance(result, IdentityFacts)
    assert result.credentials is not None


# --- every test goes through real_worker.py (static scan) ------------------------------


PROBE = "guard_probe"
PORTS = "aws_guard_ports"
LOG_BACKEND = "aws_log_backend"
GUARDS = "account_guards"
CLOUD_PORTS = "real_cloud_ports"  # plan Z1.11.7i, D2, A4
COMPOSITION = (PORTS, LOG_BACKEND, GUARDS, CLOUD_PORTS)
LIFTS = "lifts the cloud fuse"  # plan Z1.11.7i, D9 (3)


def _is_probe(name: str | None) -> bool:
    """A dotted module name or a file path whose last part is the sandbox probe."""
    if not name:
        return False
    last = name.replace("\\", "/").rsplit("/", 1)[-1]
    if last.endswith(".py"):
        last = last.removesuffix(".py")
    return last.rsplit(".", 1)[-1] == PROBE


def _import_hits(node: ast.Import | ast.ImportFrom) -> set[str]:
    found: set[str] = set()
    if isinstance(node, ast.ImportFrom) and _is_probe(node.module):
        found.add(PROBE)
    for alias in node.names:
        name = alias.name.rsplit(".", 1)[-1]
        if name in RUNNERS:
            found.add(name)
        if name == "MODULE" and isinstance(node, ast.ImportFrom):
            found.add("identity.MODULE")
        if name in COMPOSITION:
            found.add(name)
        if _is_probe(alias.name):
            found.add(PROBE)
    return found


def _lifts_the_fuse(node: ast.AST) -> bool:
    """``lifted``, ``_lifted``, ``FUSE.remove``/``install``, or a replaced ``runner._Tree``."""
    if isinstance(node, ast.Attribute):
        owner = node.value.id if isinstance(node.value, ast.Name) else ""
        owner = node.value.attr if isinstance(node.value, ast.Attribute) else owner
        return (
            node.attr in ("lifted", "_lifted")
            or (node.attr in ("remove", "install") and owner == "FUSE")
            or (node.attr == "_Tree" and not isinstance(node.ctx, ast.Load))
        )
    return isinstance(node, ast.Constant) and str(node.value).endswith(("_lifted", "_Tree"))


def starts_the_worker(tree: ast.AST) -> set[str]:
    """What in ``tree`` can start the real subprocess other than through real_worker.py.

    Static, so dynamic forms stay out of reach: ``getattr(module, "MODULE")``,
    ``importlib.import_module`` with a computed name, a name glued from parts. Review
    covers them (plan Z1.2.6, D8).
    """
    found: set[str] = set()
    for node in ast.walk(tree):
        if _lifts_the_fuse(node):
            found.add(LIFTS)
        if isinstance(node, ast.ImportFrom | ast.Import):
            found |= _import_hits(node)
        elif isinstance(node, ast.ClassDef) and node.name in RUNNERS:
            found.add(node.name)
        elif isinstance(node, ast.Name) and node.id in (*RUNNERS, *COMPOSITION):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            if node.attr in (*RUNNERS, *COMPOSITION):
                found.add(node.attr)
            elif node.attr == "MODULE":
                # Under any alias of the identity module or by its full path (D18 (a)).
                found.add("identity.MODULE")
            elif node.attr == PROBE:
                found.add(PROBE)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in WORKER_NAMES:
                found.add("the worker module's name")
            elif _is_probe(node.value):
                found.add(PROBE)
    return found


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("WorkerIdentitySource().probe(paths, request)", {"WorkerIdentitySource"}),
        ("from infra.adapters.aws.identity import WorkerIdentitySource", {"WorkerIdentitySource"}),
        ("x = identity.WorkerIdentitySource", {"WorkerIdentitySource"}),
        ("class WorkerIdentitySource:\n    pass", {"WorkerIdentitySource"}),
        (
            "from infra.adapters.aws.identity import WorkerIdentitySource as Source",
            {"WorkerIdentitySource"},
        ),
        ("run_tool(python, ['-I', '-m', identity.MODULE])", {"identity.MODULE"}),
        ("from infra.adapters.aws.identity import MODULE", {"identity.MODULE"}),
        # D18 (a), plan Z1.2.6, D8: MODULE under any alias, by its full path or from any module.
        ("from infra.adapters.aws import identity as i\ni.MODULE", {"identity.MODULE"}),
        ("import infra.adapters.aws.identity as i\nrun(i.MODULE)", {"identity.MODULE"}),
        ("infra.adapters.aws.identity.MODULE", {"identity.MODULE"}),
        ("from x import MODULE as M", {"identity.MODULE"}),
        # D18 (b): the sandbox probe starts the real subprocess (RecordingSource, main).
        ("import guard_probe", {PROBE}),
        ("from guard_probe import RecordingSource", {PROBE}),
        ("from sandbox.guard_probe import main", {PROBE}),
        ("from tests.sandbox import guard_probe", {PROBE}),
        ("import tests.sandbox.guard_probe as p", {PROBE}),
        ("runpy.run_path('tests/sandbox/guard_probe.py')", {PROBE}),
        ("runpy.run_path('tests\\\\sandbox\\\\guard_probe.py')", {PROBE}),
        ("runpy.run_module('sandbox.guard_probe')", {PROBE}),
        ("sandbox.guard_probe.main([])", {PROBE}),
        # D7: the ports of the composition root build the real subprocess.
        ("ports = aws_guard_ports()", {PORTS}),
        ("from infra.cli.cloud import aws_guard_ports", {PORTS}),
        ("cloud_command(cloud.aws_guard_ports)", {PORTS}),
        # Z1.11.7g, condition 7: the log mode's runner and its composition root.
        ("WorkerLogRunner().run(access, path)", {"WorkerLogRunner"}),
        ("from infra.adapters.aws.decision_log import WorkerLogRunner as R", {"WorkerLogRunner"}),
        ("x = decision_log.WorkerLogRunner", {"WorkerLogRunner"}),
        ("class WorkerLogRunner:\n    pass", {"WorkerLogRunner"}),
        ("backend = aws_log_backend()", {LOG_BACKEND}),
        ("from infra.cli.cloud import aws_log_backend", {LOG_BACKEND}),
        ("cloud.aws_log_backend()", {LOG_BACKEND}),
        # Z1.2.5a, D1: the guards of both platforms on the real ports.
        ("guards = account_guards()", {GUARDS}),
        ("from infra.cli.cloud import account_guards as g", {GUARDS}),
        ("cloud_command(cloud.account_guards)", {GUARDS}),
        ("from infra.cli.cloud import real_cloud_ports", {CLOUD_PORTS}),
        ("build_app(cloud=cloud.real_cloud_ports())", {CLOUD_PORTS}),
        (
            "subprocess.run([sys.executable, '-m', 'infra.adapters.aws.worker', 'r.json'])",
            {"the worker module's name"},
        ),
        ("runpy.run_module('infra.adapters.aws.worker.__main__')", {"the worker module's name"}),
        # Plan Z1.11.7i, D9 (3): lifting or replacing the cloud fuse.
        ("with cloud_fuse.FUSE.lifted():\n    main([])", {LIFTS}),
        ("FUSE.remove()\nFUSE.install()", {LIFTS}),
        ("monkeypatch.setattr(FUSE, '_lifted', 1)", {LIFTS}),
        ("monkeypatch.setattr(runner, '_Tree', runner._Tree.__mro__[1])", {LIFTS}),
        ("runner._Tree = Tree", {LIFTS}),
        ("setattr(r, '_Tree', T)", {LIFTS}),
        ("monkeypatch.setattr('infra.adapters.tools.runner._Tree', T)", {LIFTS}),
        ("assert runner._Tree.__name__ == '_FusedTree' and FUSE.active", set()),
        ("items.remove(x)\nplugins.install()\nparametrize('lifted', [lifted])", set()),
        # Miss: the logic in the pytest process (moto, Stubber), patch targets, the runner,
        # stand-in ports and names that only look alike.
        ("from infra.adapters.aws.worker import logic\nlogic.run(request)", set()),
        ("monkeypatch.setattr('infra.adapters.aws.worker.logic.utc_now', now)", set()),
        ("from infra.adapters.aws import identity\nidentity.REQUEST_FILE", set()),
        ("real_worker.probe(paths, request)", set()),
        ("from aws_guard_fixtures import Files, Source, Store", set()),
        ("cloud_command(lambda: AwsGuardPorts(files, store, source))", set()),
        ("cloud_command(lambda: {'aws': AwsAccountGuard(ports)})", set()),
        ("x = account_guard\nguards_of_account()", set()),
        ("real_worker.run_log(access, path)\nS3DecisionLog(a, t, c, p, FakeRunner())", set()),
        ("x = 'guard_probe_notes.txt'\nimport guard_probes\nMODULES = 1", set()),
    ],
)
def test_the_scan_finds_a_start_of_the_worker(source: str, expected: set[str]) -> None:
    assert starts_the_worker(ast.parse(source)) == expected


def _python_files(root: Path) -> list[Path]:
    return sorted(path for path in root.rglob("*.py") if "__pycache__" not in path.parts)


def test_every_real_subprocess_in_the_tests_goes_through_real_worker() -> None:
    offending: dict[str, set[str]] = {}
    for path in _python_files(TESTS):
        if path in (HELPER_MODULE, SCANNER) or OUTSIDE_PYTEST in path.parents:
            continue
        found = starts_the_worker(ast.parse(path.read_text(encoding="utf-8"), str(path)))
        if path in NAMES_THE_PACKAGE:
            found -= {"the worker module's name"}
        found -= FUSE_NAMES.get(path, frozenset())
        if found:
            offending[path.relative_to(TESTS).as_posix()] = found
    assert offending == {}, (
        "run the guard's real subprocess only through tests/adapters/aws/real_worker.py "
        "(plan Z1.2.4, D18), or the logic in the pytest process with moto or Stubber"
    )
    for path in NAMES_THE_PACKAGE:
        assert "the worker module's name" in starts_the_worker(
            ast.parse(path.read_text(encoding="utf-8"))
        ), f"{path.name} no longer needs its entry in NAMES_THE_PACKAGE"
    for path, names in FUSE_NAMES.items():
        found = starts_the_worker(ast.parse(path.read_text(encoding="utf-8")))
        assert names <= found, f"{path.name} no longer needs its entry in FUSE_NAMES"


def test_the_sandbox_probe_is_not_collected() -> None:
    scripts = _python_files(OUTSIDE_PYTEST)
    assert scripts
    assert not [p for p in scripts if p.name.startswith("test_") or p.name.endswith("_test.py")]


def test_a_new_place_that_builds_the_subprocess_is_noticed() -> None:
    builders = {
        path
        for path in _python_files(SRC)
        if RUNNERS & starts_the_worker(ast.parse(path.read_text(encoding="utf-8")))
    }
    assert builders == BUILDS_THE_SUBPROCESS, (
        "a new place builds the guard's real subprocess (e.g. a command's composition root): "
        "its tests must run it through tests/adapters/aws/real_worker.py or with an "
        "in-process source (D18); then add it to BUILDS_THE_SUBPROCESS"
    )


def test_the_ports_of_a_cloud_command_build_the_subprocess_without_starting_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # cli/cloud.py is in BUILDS_THE_SUBPROCESS because of aws_guard_ports (plan Z1.2.6, D7):
    # building the ports starts nothing; only a probe would.
    def no_start(*args: Any, **kwargs: Any) -> ToolRun:
        raise AssertionError("aws_guard_ports started a process")

    monkeypatch.setattr(identity, "run_tool", no_start)
    ports = aws_guard_ports()
    assert isinstance(ports.source, identity.WorkerIdentitySource)
    assert isinstance(ports.store, TempConfigStore)
    assert isinstance(ports.files, UserFilesReader)


def test_the_guards_of_both_platforms_are_built_without_starting_anything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # plan Z1.2.5a, D1: account_guards composes both guards on the real ports; the Scaleway
    # stage gets the AWS guard of the backend account on the same ports.
    def no_start(*args: Any, **kwargs: Any) -> ToolRun:
        raise AssertionError("account_guards started a process")

    made: list[object] = []
    monkeypatch.setattr("tempfile.mkdtemp", lambda *args, **kwargs: made.append(kwargs))
    monkeypatch.setattr(identity, "run_tool", no_start)
    guards = account_guards()
    assert sorted(guards) == ["aws", "scaleway"]
    aws, scaleway = guards["aws"], guards["scaleway"]
    assert isinstance(aws, AwsAccountGuard)
    assert isinstance(scaleway, ScalewayAccountGuard)
    for ports in (aws.ports, scaleway.aws):
        assert isinstance(ports.source, identity.WorkerIdentitySource)
        assert isinstance(ports.store, TempConfigStore)
        assert isinstance(ports.files, UserFilesReader)
    # Plan Z1.2.5k: the reader of the Scaleway configuration file; nothing is read here.
    assert type(scaleway.files).__name__ == "ScwConfigReader"
    # Plan Z1.2.5i: the store of tofu's profile, in the user's temporary directory.
    assert isinstance(scaleway.store, TempScwConfigStore)
    assert made == []


# --- the log mode (plan Z1.11.7g, D1, D12; condition 18) -----------------------------------


def _log_answer(answer: LogAnswer) -> Any:
    def fake(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
        return ToolRun(PYTHON, (), 0, encode_log_answer(answer), b"", False, None)

    return fake


def test_the_helper_leaves_the_marker_for_a_request_in_a_run_directory(tmp_path: Path) -> None:
    (tmp_path / "log-abc").mkdir()
    (tmp_path / "log-abc" / identity.REQUEST_FILE).write_bytes(b"{}")
    _helper(tmp_path, "ok", "3600")
    assert (tmp_path / real_worker.ISSUED).is_file()


@pytest.mark.usefixtures("home")
def test_an_unmarked_replacement_of_the_log_runner_is_checked(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths], monkeypatch: pytest.MonkeyPatch
) -> None:
    config = process_config("ok", "3600")
    access = access_in(materialize(config).directory, request_for(config))
    passed = LogAnswer(credentials=CREDENTIALS, caller=CALLER, result=BucketResult(exists=True))
    monkeypatch.setattr(decision_log, "run_tool", _log_answer(passed))
    with pytest.raises(FAILS, match="caller step"):
        real_worker.run_log(access, access.paths.directory / "log-x" / "request.json")
    monkeypatch.setattr(decision_log, "run_tool", real_worker.stand_in(_log_answer(passed)))
    real_worker.run_log(access, access.paths.directory / "log-x" / "request.json")


@pytest.mark.usefixtures("home")
def test_only_the_real_branch_lifts_the_cloud_fuse(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Plan Z1.11.7i, F4: one run after check_before_start; a stand-in never lifts it.
    seen: list[bool] = []
    early = _log_answer(LogAnswer(error_step="credentials", error="process-failed"))

    def answer(*args: Any, **kwargs: Any) -> ToolRun:
        seen.append(FUSE.active)
        return early(*args, **kwargs)  # type: ignore[no-any-return]

    config = process_config("fail")
    access = access_in(materialize(config).directory, request_for(config))
    request = access.paths.directory / "log-x" / identity.REQUEST_FILE
    monkeypatch.setattr(decision_log, "run_tool", answer)
    real_worker.run_log(access, request)
    monkeypatch.setattr(decision_log, "run_tool", real_worker.stand_in(answer))
    real_worker.run_log(access, request)
    assert (seen, FUSE.active) == ([False, True], True)


@pytest.mark.parametrize(
    "out",
    [
        encode_log_answer(LogAnswer(error_step="credentials", error="process-failed")),
        b"not json",
        "timeout",
    ],
    ids=["credentials-step", "bad-answer", "worker-timeout"],
)
def test_a_log_answer_from_before_the_caller_step_passes_unless_a_helper_issued(
    tmp_path: Path, out: bytes | str
) -> None:
    real_worker.check_log_answer(out, tmp_path)  # type: ignore[arg-type]
    (tmp_path / "log-x").mkdir()
    (tmp_path / real_worker.ISSUED).write_text("issued\n", encoding="utf-8")
    with pytest.raises(FAILS, match="issued usable credentials"):
        real_worker.check_log_answer(out, tmp_path)  # type: ignore[arg-type]


@pytest.mark.usefixtures("home")
def test_the_real_subprocess_of_the_log_mode_ends_in_the_credentials_step(
    materialize: Callable[[IsolatedAwsConfig], IsolatedPaths],
) -> None:
    # One real run through the adapter: the helper fails, so no request leaves (D18).
    config = process_config("fail")
    access = access_in(materialize(config).directory, request_for(config))
    log = S3DecisionLog(access, target(), "acme", "shop", real_worker.CheckedLogRunner())
    with pytest.raises(Failed) as raised:
        log.list_chain(PROD)
    assert [f.code for f in raised.value.findings] == ["GUARD-STS-001"]
    assert sorted(p.name for p in access.paths.directory.iterdir()) == ["config", "credentials"]


def test_the_log_backend_builds_the_subprocess_without_starting_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # cli/cloud.py builds the log mode's runner too (condition 7): building starts nothing.
    def no_start(*args: Any, **kwargs: Any) -> ToolRun:
        raise AssertionError("aws_log_backend started a process")

    monkeypatch.setattr(decision_log, "run_tool", no_start)
    backend = aws_log_backend()
    assert isinstance(backend, AwsLogBackendAdapter)
    assert isinstance(vars(backend)["_runner"], decision_log.WorkerLogRunner)
