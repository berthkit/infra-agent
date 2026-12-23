"""The boundary of ``tofu`` in ``src/infra/``: one way to run it, one place that makes its
working directory, and the environment of an account only from the adapters of the guards.
Only the runner and the worker of AWS start processes, so ``tofu`` has no second way.

The scans follow names, aliases of an import or a plain assignment and copies with
``replace``; they do not follow ``getattr`` with a text, ``importlib`` or the private class of
the runner that starts its process.
"""

import ast
import dataclasses
import re
from pathlib import Path

import infra
from infra.adapters.tools.doctor import PROBES
from infra.adapters.tools.tofu import TofuWork
from infra.domain.tofu import CLI_CONFIG, ENFORCE_SIGNATURES
from infra.ports.aws_identity import ToolEnv

SRC = Path(infra.__file__).resolve().parent
RUNNER = "adapters/tools/runner.py"
# Who may run a tool at all, and why it is not a way around the list of commands of tofu.
RUNNERS = {
    "adapters/aws/decision_log.py": "the worker of the decision log, with the Python of infra",
    "adapters/aws/identity.py": "the worker of the guard, with the Python of infra",
    "adapters/tools/doctor.py": "the version of Checkov; tofu is checked by its sum, never run",
    "adapters/tools/install.py": "uv, for the environment of Checkov",
    "adapters/tools/_lockgen/verify.py": "the checks of signatures by the maintainer",
    "adapters/tools/tofu.py": "tofu, behind the list of commands",
}
# Who may find a tool: a new module here is a new way to a binary, also with a name in a
# constant, which the scan for the text ``tofu`` does not see.
FINDERS = {
    "require_tool": {"adapters/tools/tofu.py"},
    "resolve_executable": {
        "adapters/tools/doctor.py",
        "adapters/tools/install.py",
        "adapters/tools/_lockgen/verify.py",
    },
    "check_tools": {"adapters/tools/doctor.py", "adapters/tools/install.py", "cli/main.py"},
}
# Who may start a process itself: the runner, and the worker of AWS for a credential_process.
STARTERS = {RUNNER, "adapters/tools/_windows.py", "adapters/aws/worker/logic.py"}
PROCESS_MODULES = {"subprocess", "_posixsubprocess", "_winapi", "multiprocessing", "pty"}
PROCESS_CALLS = re.compile(
    r"system|popen|startfile|(exec|spawn)[lv]p?e?|posix_spawnp?|fork(pty)?"
    r"|(create_)?subprocess_(exec|shell)|(Create|Shell)(Process|Execute)\w*|start_in_job"
)


def _tail(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else None


def _aliases(tree: ast.AST, *names: str) -> set[str]:
    found = set(names)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            found |= {a.asname for a in node.names if a.name in names and a.asname}
        elif isinstance(node, ast.Assign) and _tail(node.value) in names:
            found |= {name for target in node.targets if (name := _tail(target))}
    return found


def uses(tree: ast.AST, name: str) -> bool:
    """Whether ``name`` is imported or read, by its name or as an attribute."""
    return any(
        name in {alias.name for alias in node.names}
        if isinstance(node, ast.ImportFrom)
        else _tail(node) == name
        for node in ast.walk(tree)
    )


def callers(tree: ast.AST, *names: str, fields: frozenset[str] = frozenset()) -> set[str]:
    """Who (``Class.method``, a function, ``<module>``) calls one of ``names``, or copies an
    object with ``replace`` and one of ``fields`` or ``**``."""
    called = _aliases(tree, *names)
    copied = _aliases(tree, "replace") | {"__replace__"} if fields else set()
    found: set[str] = set()

    def visit(node: ast.AST, owner: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = owner
            if isinstance(child, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                inner = child.name if owner == "<module>" else f"{owner}.{child.name}"
            if isinstance(child, ast.Call):
                name = _tail(child.func)
                changed = {keyword.arg for keyword in child.keywords}
                if name in called or (name in copied and changed & {*fields, None}):
                    found.add(owner)
            visit(child, inner)

    visit(tree, "<module>")
    return found


def finds_tofu(tree: ast.AST) -> bool:
    """Whether a function that finds a tool gets the text ``tofu``, in any argument."""
    finders = _aliases(tree, *FINDERS)
    return any(
        isinstance(inner, ast.Constant) and inner.value == "tofu"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _tail(node.func) in finders
        for argument in (*node.args, *node.keywords)
        for inner in ast.walk(argument)
    )


def starts_processes(tree: ast.AST) -> bool:
    """Whether a module that starts processes, or a function that does, is imported or read
    as an attribute (``runner.subprocess`` too)."""
    for node in ast.walk(tree):
        names: set[str] = set()
        if isinstance(node, ast.Import):
            names = {alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            names = {(node.module or "").partition(".")[0], *(a.name for a in node.names)}
            if node.module in {"os", "asyncio"} and "*" in names:
                return True
        elif isinstance(node, ast.Attribute):
            names = {node.attr}
        if names & PROCESS_MODULES or any(PROCESS_CALLS.fullmatch(name) for name in names):
            return True
    return False


def _trees() -> dict[str, ast.AST]:
    return {
        path.relative_to(SRC).as_posix(): ast.parse(path.read_text(encoding="utf-8"))
        for path in sorted(SRC.rglob("*.py"))
    }


def _built(kind: type[ToolEnv | TofuWork]) -> set[str]:
    fields = frozenset(field.name for field in dataclasses.fields(kind))
    return {
        f"{path}: {owner}"
        for path, tree in _trees().items()
        for owner in callers(tree, kind.__name__, fields=fields)
    }


def test_tofu_runs_in_one_module() -> None:
    trees = _trees()
    assert {p for p, tree in trees.items() if uses(tree, "run_tool")} - {RUNNER} == set(RUNNERS)
    assert {p for p, tree in trees.items() if finds_tofu(tree)} == {"adapters/tools/tofu.py"}
    for finder, known in FINDERS.items():
        assert {p for p, tree in trees.items() if uses(tree, finder)} - {RUNNER} == known, finder
    # Its binary is checked by its sum; a probe would run it, also with a wrong sum.
    assert "tofu" not in PROBES


def test_only_the_runner_and_the_worker_start_processes() -> None:
    assert {path for path, tree in _trees().items() if starts_processes(tree)} == STARTERS


def test_the_working_directory_and_the_environment_have_known_makers() -> None:
    assert _built(TofuWork) == {"adapters/tools/tofu.py: tofu_work"}
    assert _built(ToolEnv) == {
        "adapters/aws/env.py: aws_tool_env",
        "adapters/scaleway/env.py: scw_tool_env",
    }
    # The one way to change a frozen object after it is made.
    assert not [path for path, tree in _trees().items() if uses(tree, "__setattr__")]


def test_every_caller_of_the_working_directory_is_known() -> None:
    # A new caller is added here by its own change, and the review checks that its bytes come
    # from a render, never from generated/ on the disk.
    found = {f"{p}: {who}" for p, tree in _trees().items() for who in callers(tree, "tofu_work")}
    assert found == set()


def test_the_configuration_leaves_only_the_registry_with_signatures() -> None:
    assert CLI_CONFIG == "provider_installation {\n  direct {}\n}\n"
    assert dict(ENFORCE_SIGNATURES) == {"OPENTOFU_ENFORCE_GPG_VALIDATION": "true"}


def test_the_scan_of_processes_hits_and_misses() -> None:
    for source in (
        "import subprocess\nsubprocess.run(['/usr/bin/tofu', 'apply'])",
        "from subprocess import run as go",
        "from infra.adapters.tools.runner import subprocess",
        "runner.subprocess.run(['tofu'])",
        "import os as o\no.system('tofu apply')",
        "start = os.execv",
        "from os import posix_spawn",
        "from os import *",
        "os.spawnvpe(os.P_WAIT, 'tofu', [], {})",
        "os.popen('tofu')",
        "asyncio.create_subprocess_exec('tofu')",
        "import _winapi",
        "ctypes.windll.kernel32.CreateProcessW(None)",
        "_windows.start_in_job(['tofu'])",
    ):
        assert starts_processes(ast.parse(source)), source
    for source in (
        "import os\nos.environ, os.open('a', os.O_RDONLY)",
        "from infra.adapters.tools.runner import run_tool\nrun_tool(p, [])",
        "popen = logic.Popen\n'subprocess'",
        "re.compile('a').search('b')\ncursor.execute('c')",
    ):
        assert not starts_processes(ast.parse(source)), source


def test_the_scans_hit_and_miss() -> None:
    call = "from infra.adapters.tools.runner import run_tool{}\ndef f(p):\n    {}(p, ['apply'])"
    assert uses(ast.parse(call.format("", "run_tool")), "run_tool")
    assert uses(ast.parse(call.format(" as go", "go")), "run_tool")
    assert uses(ast.parse("import runner\nx = runner.run_tool"), "run_tool")
    assert not uses(ast.parse("from runner import ToolRun\nrun_tools()"), "run_tool")
    for source in (
        "require_tool('tofu')",
        "from doctor import require_tool as need\nneed('tofu')",
        "find = doctor.resolve_executable\nfind(name='tofu')",
        "doctor.check_tools(names=['tflint', 'tofu'])",
    ):
        assert finds_tofu(ast.parse(source)), source
    for source in ("require_tool('tflint')", "require_tool(name)", "CheckResult.of('tofu', f)"):
        assert not finds_tofu(ast.parse(source)), source
    fields = frozenset({"stage", "config"})
    hits = {
        "def f():\n    return TofuWork(a, b)": {"f"},
        "class C:\n    def m(self):\n        x = tofu.TofuWork(a, b)": {"C.m"},
        "from t import TofuWork as W\nW(a, b)": {"<module>"},
        "W = t.TofuWork\ndef f():\n    W(a, b)": {"f"},
        "def f(w):\n    dataclasses.replace(w, stage=p)": {"f"},
        "from copy import replace as r\ndef f(w):\n    r(w, **k)": {"f"},
        "def f(w):\n    w.__replace__(config=p)": {"f"},
    }
    for source, expected in hits.items():
        assert callers(ast.parse(source), "TofuWork", fields=fields) == expected, source
    for source in ("def f(w: TofuWork): w.stage", "'a'.replace('a', 'b')", "replace(w, x=1)"):
        assert callers(ast.parse(source), "TofuWork", fields=fields) == set(), source
