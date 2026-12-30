"""The boundary of the AWS guard after Z1.2.4c (plan Z1.2.4, D27, S5, V6; B38c).

In ``src/infra/app/`` and ``src/infra/cli/`` only ``guard_aws`` calls ``materialize``,
``probe`` and ``tool_env`` on the AWS ports, and only ``ScalewayAccountGuard.run`` calls
``materialize`` and ``tool_env`` on ``self.store``, the store of tofu's Scaleway profile (plan
Z1.2.5i, D1, W-I9): no environment for tofu leaves without the identity guard. Nothing in
``src/infra/`` outside ``adapters/aws/`` refers to ``aws_tool_env``, ``aws_set_env``,
``AWS_STAGE_ENV`` or ``DROPPED`` (a future ``run_tofu`` in ``adapters/tools/`` gets the
environment from ``guard_aws``). B38 of Z1.2.4b had ``app/`` without any of the calls.

In ``src/infra/cli/`` only ``cli/cloud.py`` imports from ``infra.adapters.aws`` or
``infra.app.guard`` and names the guard's cases (plan Z1.2.6, D7): a command marked
``local_command`` cannot reach the cloud through them. ``run_guarded`` reads the attribute
``tool_env`` and calls none of the three, so B38c holds as it was.

Since Z1.2.5a (D1, D12; step 5) the same holds for the EU provider: ``infra.adapters.scaleway``
and ``infra.app.scw_guard`` count like the AWS modules, the guards of both platforms
(``AwsAccountGuard``, ``ScalewayAccountGuard``) are named only in ``cli/cloud.py``, and the
rest of ``cli/`` gets them only through ``account_guards``. ``ScalewayAccountGuard`` is in
``app/``, so the scan of B38c covers it: it calls ``offline_aws_check`` and ``guard_aws``,
never a port of the backend's guard (W-R2). ``scw_tool_env`` stays inside
``adapters/scaleway/`` and ``TempScwConfigStore`` is named only there and in
``cli/cloud.py`` (plan Z1.2.5i). Since Z1.2.5j only it passes the
offline result to ``guard_aws`` and the stage's TLS lists to ``offline_aws_check``, and
only ``offline_aws_check`` passes them on to ``env_findings`` (W-P2, W-P3, W-Q3).

Since Z1.11.7i (D2, D9; S2, S3) ``cli/cloud.py`` also hands out ``CloudPorts``,
``real_cloud_ports`` and the type ``GuardedSession``: the rest of ``cli/`` may name the type,
but only ``cli/cloud.py`` builds a session, and nothing in ``src/`` gives ``build_app`` an
argument, so only a test chooses other ports.
"""

import ast
import dataclasses
import subprocess
import sys
from pathlib import Path

import infra.app.guard
from infra.ports.aws_identity import WorkerAccess

SRC = Path(infra.app.guard.__file__).resolve().parents[1]
CALLS = frozenset({"materialize", "probe", "tool_env", "aws_tool_env", "scw_tool_env"})
NAMES = frozenset({"aws_tool_env", "aws_set_env", "AWS_STAGE_ENV", "DROPPED"})


def calls(tree: ast.AST) -> set[str]:
    """Names of called functions and methods from ``CALLS``."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name in CALLS:
                found.add(name)
    return found


def references(tree: ast.AST, wanted: frozenset[str] = NAMES) -> set[str]:
    """Imports, names and attributes from ``wanted``."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            found |= {alias.name.rsplit(".", 1)[-1] for alias in node.names} & wanted
            found |= {alias.asname for alias in node.names if alias.asname} & wanted
        elif isinstance(node, ast.Name) and node.id in wanted:
            found.add(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in wanted:
            found.add(node.attr)
    return found


def _sources(*parts: str) -> list[Path]:
    return sorted(SRC.joinpath(*parts).rglob("*.py"))


def _parse(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_app_has_the_guard_cases() -> None:
    for name in ("offline_aws_check", "guard_aws", "check_aws_account"):
        assert hasattr(infra.app.guard, name), name


def calls_by_function(tree: ast.AST) -> set[tuple[str, str, str]]:
    """(enclosing function as ``Class.method``, receiver, called name from ``CALLS``); the
    receiver of a plain function is empty."""
    found: set[tuple[str, str, str]] = set()

    def visit(node: ast.AST, owner: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = owner
            if isinstance(child, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                inner = child.name if owner == "<module>" else f"{owner}.{child.name}"
            if isinstance(child, ast.Call) and (name := _tail(child.func)) in CALLS:
                func = child.func
                receiver = ast.unparse(func.value) if isinstance(func, ast.Attribute) else ""
                found.add((owner, receiver, str(name)))
            visit(child, inner)

    visit(tree, "<module>")
    return found


def test_only_the_guards_write_run_and_hand_out_the_environment() -> None:
    found = {
        (path.relative_to(SRC).as_posix(), *hit)
        for path in [*_sources("app"), *_sources("cli")]
        for hit in calls_by_function(_parse(path))
    }
    assert found == {
        ("app/guard.py", "guard_aws", "store", "materialize"),
        ("app/guard.py", "guard_aws", "source", "probe"),
        ("app/guard.py", "guard_aws", "store", "tool_env"),
        # Plan Z1.2.5i, W-I9: on its own store only, never on ``ports.store`` (W-R2).
        ("app/scw_guard.py", "ScalewayAccountGuard.run", "self.store", "materialize"),
        ("app/scw_guard.py", "ScalewayAccountGuard.run", "self.store", "tool_env"),
    }


def test_the_scaleway_environment_and_store_stay_behind_the_guard() -> None:
    # Plan Z1.2.5i, D1, D4: the store's name in its adapter and in the composition only.
    names = frozenset({"scw_tool_env", "TempScwConfigStore"})
    adapters = SRC / "adapters" / "scaleway"
    found = {
        (path.relative_to(SRC).as_posix(), name)
        for path in _sources()
        if not path.is_relative_to(adapters)
        for name in references(_parse(path), names)
    }
    assert found == {("cli/cloud.py", "TempScwConfigStore")}
    inside = set().union(
        *(references(_parse(path), names) for path in _sources("adapters", "scaleway"))
    )
    assert inside == {"scw_tool_env"}  # the class itself is a definition, not a reference


def test_only_adapters_aws_refers_to_the_tofu_environment() -> None:
    aws = SRC / "adapters" / "aws"
    found = {
        f"{path.relative_to(SRC).as_posix()}: {name}"
        for path in _sources()
        if not path.is_relative_to(aws)
        for name in references(_parse(path))
    }
    assert found == set()
    # The scan sees the uses where they belong (files.py, identity.py).
    inside = set().union(*(references(_parse(path)) for path in _sources("adapters", "aws")))
    assert inside == NAMES


def test_the_scanners_find_what_they_look_for() -> None:
    source = """
from infra.adapters.aws.env import aws_tool_env, AWS_STAGE_ENV as LIST
from infra.adapters.aws.env import aws_set_env as four
import infra.adapters.aws.env as env

def f(store, source, paths, request):
    with store.materialize(config) as m:
        source.probe(m.paths, request)
        store.tool_env(m.paths)
    aws_tool_env(paths)
    scw_tool_env(backend, paths, profile)
    return env.AWS_STAGE_ENV, env.DROPPED
"""
    tree = ast.parse(source)
    assert calls(tree) == CALLS
    assert references(tree) == NAMES
    assert calls(ast.parse("x = store.read_user_files(environ)")) == set()
    assert calls_by_function(tree) == {
        ("f", "store", "materialize"),
        ("f", "source", "probe"),
        ("f", "store", "tool_env"),
        ("f", "", "aws_tool_env"),
        ("f", "", "scw_tool_env"),
    }
    two = ast.parse("def check_aws_account(store, paths):\n    return store.tool_env(paths)\n")
    assert calls_by_function(two) == {("check_aws_account", "store", "tool_env")}
    # W-I9: the pair of the Scaleway guard, and the same calls on another receiver or method.
    method = "class ScalewayAccountGuard:\n    def {}(self):\n        {}.materialize(config)\n"
    for owner, receiver in (("run", "self.store"), ("run", "self.aws.store"), ("f", "self.store")):
        found = calls_by_function(ast.parse(method.format(owner, receiver)))
        assert found == {(f"ScalewayAccountGuard.{owner}", receiver, "materialize")}
    assert calls_by_function(ast.parse("self.store.tool_env\ntool_env_allowed(found)")) == set()


# --- cli/: the guard and the AWS adapters only in cli/cloud.py (plan Z1.2.6, D7) ---------------

CLOUD_FILE = SRC / "cli" / "cloud.py"
# Everything of these modules counts, whatever the symbol, alias or form of the import
# (plan-rv Z1.2.6, warunek 6): a new AWS adapter (Z1.7.3, Z1.11.7) is covered without a list.
# The EU provider's adapters and guard count the same way (plan Z1.2.5a, step 5).
GUARDED_MODULES = (
    "infra.adapters.aws",
    "infra.adapters.scaleway",
    "infra.app.guard",
    "infra.app.scw_guard",
)
GUARD_NAMES = frozenset(
    {"guard_aws", "check_aws_account", "offline_aws_check", "run_guarded"}
    | {"AwsAccountGuard", "ScalewayAccountGuard"}
)
# What the rest of cli/ may import from cli/cloud.py: the decorators, the ports' factory and
# the classification. Anything else (the module itself, a re-exported adapter) is a way
# around the scan (impl-rv Z1.2.6 r1, note 3).
CLOUD_MODULE = "infra.cli.cloud"
CLOUD_EXPORTS = frozenset(
    {"cloud_command", "local_command", "aws_guard_ports", "command_kinds", "local_reason"}
    | {"account_guards", "CLOUD", "LOCAL"}
    | {"CloudPorts", "real_cloud_ports", "GuardedSession"}  # plan Z1.11.7i, D2, S3
)
SESSION_CALL = "GuardedSession("


PLATFORM_PACKAGES = frozenset({"aws", "scaleway"})


def _under(name: str) -> bool:
    return any(name == module or name.startswith(module + ".") for module in GUARDED_MODULES)


def _tail(node: ast.expr) -> str | None:
    """The last name of ``x`` or ``a.b.x``."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _absolute(node: ast.ImportFrom, package: str) -> str:
    if node.level == 0:
        return node.module or ""
    base = package.rsplit(".", node.level - 1)[0] if node.level > 1 else package
    return f"{base}.{node.module}" if node.module else base


def cloud_references(tree: ast.AST, package: str = "infra.cli") -> set[str]:
    """Imports from the cloud adapters or the guards' modules, names of the guards and their
    cases, the attributes ``aws`` and ``scaleway`` of ``adapters`` and imports from
    cli/cloud.py beyond ``CLOUD_EXPORTS``."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {
                alias.name
                for alias in node.names
                if _under(alias.name) or alias.name == CLOUD_MODULE
            }
        elif isinstance(node, ast.ImportFrom):
            module = _absolute(node, package)
            for alias in node.names:
                full = f"{module}.{alias.name}"
                reexport = module == CLOUD_MODULE and alias.name not in CLOUD_EXPORTS
                if _under(module) or _under(full) or full == CLOUD_MODULE or reexport:
                    found.add(full)
        elif isinstance(node, ast.Name) and node.id in GUARD_NAMES:
            found.add(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in GUARD_NAMES:
            found.add(node.attr)
        elif isinstance(node, ast.Call) and _tail(node.func) == "GuardedSession":
            found.add(SESSION_CALL)  # the type may be named, a session never built (S3)
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in PLATFORM_PACKAGES
            and _tail(node.value) == "adapters"
        ):
            # infra.adapters.aws.identity.X() after ``import infra.adapters``, or adapters.aws
            found.add(f"adapters.{node.attr}")
    return found


def test_only_cli_cloud_composes_the_guard() -> None:
    elsewhere = {
        f"{path.relative_to(SRC).as_posix()}: {name}"
        for path in _sources("cli")
        if path != CLOUD_FILE
        for name in cloud_references(_parse(path))
    }
    assert elsewhere == set(), (
        "only cli/cloud.py composes the account guard and the AWS adapters; a command that "
        "touches the cloud uses cloud_command (plan Z1.2.6)"
    )
    inside = cloud_references(_parse(CLOUD_FILE))
    assert {"infra.app.guard.run_guarded", "run_guarded"} <= inside
    # account_guards composes the guards of both platforms here (plan Z1.2.5a, D1).
    assert {
        "infra.app.guard.AwsAccountGuard",
        "infra.app.scw_guard.ScalewayAccountGuard",
        "AwsAccountGuard",
        "ScalewayAccountGuard",
    } <= inside
    # Part k reads the Scaleway configuration file; part m reads the API (ScwHttpApi(), W4);
    # part i writes tofu's profile.
    assert {n for n in inside if n.startswith("infra.adapters.scaleway")} == {
        "infra.adapters.scaleway.files.ScwConfigReader",
        "infra.adapters.scaleway.http.ScwHttpApi",
        "infra.adapters.scaleway.store.TempScwConfigStore",
    }
    assert {n for n in inside if n.startswith("infra.adapters.aws.")} == {
        # aws_log_backend, the log's composition root (plan Z1.11.7g, D12)
        "infra.adapters.aws.decision_log.AwsLogBackendAdapter",
        "infra.adapters.aws.decision_log.WorkerLogRunner",
        "infra.adapters.aws.files.TempConfigStore",
        "infra.adapters.aws.files.UserFilesReader",
        "infra.adapters.aws.identity.WorkerIdentitySource",
    }


def test_the_cli_scan_finds_any_import_of_the_aws_adapters() -> None:
    hits = {
        "from infra.adapters.aws.files import TempConfigStore as T": {
            "infra.adapters.aws.files.TempConfigStore"
        },
        "import infra.adapters.aws.identity as i": {"infra.adapters.aws.identity"},
        "from infra.adapters.aws import files": {"infra.adapters.aws.files"},
        "from infra.adapters import aws": {"infra.adapters.aws"},
        "from infra.adapters.aws.worker.logic import run": {"infra.adapters.aws.worker.logic.run"},
        "from ..adapters.aws import identity": {"infra.adapters.aws.identity"},
        "from infra.app.guard import run_guarded as r": {"infra.app.guard.run_guarded"},
        "from infra.app import guard": {"infra.app.guard"},
        "x = app_guard.guard_aws": {"guard_aws"},
        "check_aws_account(context)": {"check_aws_account"},
        # impl-rv Z1.2.6 r1, note 3: an attribute chain and a re-export through cli/cloud.py
        "import infra.adapters\ninfra.adapters.aws.identity.WorkerIdentitySource()": {
            "adapters.aws"
        },
        "from infra import adapters\nadapters.aws.files.TempConfigStore()": {"adapters.aws"},
        "from infra.cli.cloud import WorkerIdentitySource": {
            "infra.cli.cloud.WorkerIdentitySource"
        },
        "from .cloud import TempConfigStore as T": {"infra.cli.cloud.TempConfigStore"},
        "from .cloud import _run": {"infra.cli.cloud._run"},
        "from infra.cli import cloud": {"infra.cli.cloud"},
        "from . import cloud": {"infra.cli.cloud"},
        "import infra.cli.cloud as c": {"infra.cli.cloud"},
        # plan Z1.2.5a, step 5: the EU provider's adapters and the guards of both platforms
        "from infra.adapters.scaleway.files import ScwFiles": {
            "infra.adapters.scaleway.files.ScwFiles"
        },
        "import infra.adapters.scaleway": {"infra.adapters.scaleway"},
        "from infra.adapters import scaleway": {"infra.adapters.scaleway"},
        "from ..adapters.scaleway import files": {"infra.adapters.scaleway.files"},
        "import infra.adapters\ninfra.adapters.scaleway.files.ScwFiles()": {"adapters.scaleway"},
        "from infra.app.scw_guard import ScalewayAccountGuard as S": {
            "infra.app.scw_guard.ScalewayAccountGuard"
        },
        "from infra.app import scw_guard": {"infra.app.scw_guard"},
        "x = guards.AwsAccountGuard(ports)": {"AwsAccountGuard"},
        "ScalewayAccountGuard(ports)": {"ScalewayAccountGuard"},
        "from .cloud import ScalewayAccountGuard": {"infra.cli.cloud.ScalewayAccountGuard"},
        "session = GuardedSession(context, tenancy)": {SESSION_CALL},
        "x = types.GuardedSession(*args)": {SESSION_CALL},
    }
    for source, expected in hits.items():
        assert cloud_references(ast.parse(source)) == expected, source
    misses = [
        "from infra.adapters.fs.discovery import discover",
        "from infra.app.context import resolve_context",
        "from infra.adapters.awsx import y",
        "from infra.app.guards import z",
        "from infra.cli.cloud import local_command",
        "from infra.cli.cloud import cloud_command, aws_guard_ports, command_kinds, LOCAL",
        "from infra.cli.cloud import account_guards",
        "from infra.adapters.scalewayx import y",
        "from infra.app.scw_guards import z",
        "self.scaleway = 1\nconfig.scaleway.project_id",
        "from .cloud import local_command as lc",
        "from . import output",
        "self.aws = 1\nconfig.aws.region",
        "import infra.adapters.fs\ninfra.adapters.fs.discovery.discover()",
        "from infra.cli.cloud import CloudPorts, GuardedSession, real_cloud_ports",
        "def body(session: GuardedSession) -> None:\n    pass",
    ]
    for source in misses:
        assert cloud_references(ast.parse(source)) == set(), source


# --- the offline result and the TLS lists of a Scaleway stage (plan Z1.2.5j, W-P2, W-P3, W-Q3) ---

STAGE_ARGUMENTS = {
    "guard_aws": frozenset({"offline"}),
    "offline_aws_check": frozenset({"tls"}),
    "env_findings": frozenset({"tls"}),
}


def stage_arguments(tree: ast.AST) -> set[tuple[str, str, str]]:
    """(enclosing function as ``Class.method``, callee, keyword) for every call of a function
    of ``STAGE_ARGUMENTS`` with one of its keywords; ``**`` counts as the keyword ``**``."""
    found: set[tuple[str, str, str]] = set()

    def visit(node: ast.AST, owner: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = owner
            if isinstance(child, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                inner = child.name if owner == "<module>" else f"{owner}.{child.name}"
            if isinstance(child, ast.Call) and (callee := _tail(child.func)) in STAGE_ARGUMENTS:
                for keyword in child.keywords:
                    if keyword.arg is None or keyword.arg in STAGE_ARGUMENTS[callee]:
                        found.add((owner, callee, keyword.arg or "**"))
            visit(child, inner)

    visit(tree, "<module>")
    return found


def test_only_the_scaleway_guard_passes_the_offline_result_and_the_lists() -> None:
    found = {
        (path.relative_to(SRC).as_posix(), *hit)
        for path in _sources()
        for hit in stage_arguments(_parse(path))
    }
    assert found == {
        ("app/scw_guard.py", "ScalewayAccountGuard.run", "guard_aws", "offline"),
        ("app/scw_guard.py", "ScalewayAccountGuard.run", "offline_aws_check", "tls"),
        ("app/guard.py", "offline_aws_check", "env_findings", "tls"),
    }


def test_the_stage_arguments_scan_hits_and_misses() -> None:
    hits = {
        "def f():\n    guard_aws(c, backend=b, offline=o)": {("f", "guard_aws", "offline")},
        "class G:\n    def run(self):\n        m.offline_aws_check(c, tls=t)": {
            ("G.run", "offline_aws_check", "tls")
        },
        "env_findings(e, c, s, w, **kw)": {("<module>", "env_findings", "**")},
        "def f():\n    def g():\n        guard_aws(**kw)": {("f.g", "guard_aws", "**")},
    }
    for source, expected in hits.items():
        assert stage_arguments(ast.parse(source)) == expected, source
    misses = [
        "guard_aws(c, t, e, f, s, p, windows=w, backend=b)",
        "offline_aws_check(c, t, e, f, w, backend=b)",
        "env_findings(e, c, s, w)",
        "other(offline=o, tls=t, **kw)",
        "guard_aws(c, tls=t)",
    ]
    for source in misses:
        assert stage_arguments(ast.parse(source)) == set(), source


# --- the decision log's access only from guard_aws (plan Z1.11.7g, D3; conditions 8, 10, 20) ---

WORKER_ACCESS = "WorkerAccess"
WORKER_FIELDS = frozenset(field.name for field in dataclasses.fields(WorkerAccess))


def _aliases(tree: ast.AST, name: str) -> set[str]:
    """``name`` with the names an import or a plain assignment gives it."""
    found = {name}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            found |= {a.asname for a in node.names if a.name == name and a.asname}
        elif isinstance(node, ast.Assign) and _tail(node.value) == name:
            found |= {target.id for target in node.targets if isinstance(target, ast.Name)}
    return found


def worker_constructions(tree: ast.AST) -> set[str]:
    """The top-level functions (or ``<module>``) that call ``WorkerAccess(...)``, also under
    an alias, or copy one with ``replace`` (``dataclasses`` or ``copy``, or ``__replace__``):
    with a field of ``WorkerAccess`` or ``**`` (impl-rv Z1.11.7g r1, note 2)."""
    found: set[str] = set()
    made = _aliases(tree, WORKER_ACCESS)
    copied = _aliases(tree, "replace") | {"__replace__"}
    for node in ast.iter_child_nodes(tree):
        owner = node.name if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) else None
        for inner in ast.walk(node):
            if not isinstance(inner, ast.Call):
                continue
            called = _tail(inner.func)
            fields = {keyword.arg for keyword in inner.keywords}
            if called in made or (called in copied and fields & {*WORKER_FIELDS, None}):
                found.add(owner or "<module>")
    return found


def test_only_guard_aws_builds_the_logs_access() -> None:
    found = {
        f"{path.relative_to(SRC).as_posix()}: {owner}"
        for path in _sources()
        for owner in worker_constructions(_parse(path))
    }
    assert found == {"app/guard.py: guard_aws"}


def test_the_worker_access_scan_hits_and_misses() -> None:
    hits = {
        "def f(p, r):\n    return WorkerAccess(p, r, 'AROA1')": {"f"},
        "x = aws_identity.WorkerAccess(p, r, i)": {"<module>"},
        "class C:\n    def m(self):\n        return ports.WorkerAccess(p, r, i)": {"<module>"},
        "from infra.ports.aws_identity import WorkerAccess as W\ndef f():\n    W(p, r, i)": {"f"},
        "Access = aws_identity.WorkerAccess\ndef f():\n    return Access(p, r, i)": {"f"},
        "def f(a):\n    return dataclasses.replace(a, role_id='AROA2')": {"f"},
        "from dataclasses import replace as r\ndef f(a):\n    return r(a, request=q)": {"f"},
        "def f(a):\n    return copy.replace(a, **changes)": {"f"},
        "def f(a):\n    return a.__replace__(paths=p)": {"f"},
    }
    for source, expected in hits.items():
        assert worker_constructions(ast.parse(source)) == expected, source
    misses = [
        "from infra.ports.aws_identity import WorkerAccess",
        "def f(access: WorkerAccess) -> None:\n    return access.paths",
        "x = WorkerAccessible(p)",
        "from infra.ports.aws_identity import ToolEnv as W\nW(b, s)",
        "text.replace('a', 'b')\nreplace(pin, digest=d)",
    ]
    for source in misses:
        assert worker_constructions(ast.parse(source)) == set(), source


# --- the HTTPS client of the Scaleway guard (plan Z1.2.5h, D3; W4, W-V12) ----------------------

# What would let the environment or a debug switch into the client (D3).
HTTP_BANNED = frozenset(
    {"create_default_context", "load_default_certs", "set_default_verify_paths"}
    | {"set_tunnel", "debuglevel", "set_debuglevel", "getproxies", "urlopen"}
)


def banned_tls(tree: ast.AST) -> set[str]:
    """Imports of ``urllib.request`` and names or attributes from ``HTTP_BANNED``."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names if a.name.startswith("urllib.request")}
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.startswith("urllib.request"):
                found.add(module)
            if module == "urllib" and any(a.name == "request" for a in node.names):
                found.add("urllib.request")
            found |= {a.name for a in node.names} & HTTP_BANNED
        elif isinstance(node, ast.Name) and node.id in HTTP_BANNED:
            found.add(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in HTTP_BANNED:
            found.add(node.attr)
    return found


# The guard's client and the one of the public price list (plan Z2.6.1, S4).
CLIENTS = frozenset({"ScwHttpApi", "ScwPublicApi"})


def client_seams(tree: ast.AST) -> set[str]:
    """A client of Scaleway with any argument or under any other name, and every use of
    ``certifi.where``. A client may only be imported by its name and called at once without an
    argument: an alias, an assignment or ``partial(ScwHttpApi)`` could get one later, unseen.
    It does not follow ``importlib``, ``getattr`` with a text, or ``type(client)``."""
    found: set[str] = set()
    called = {
        id(node.func)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and not node.args and not node.keywords
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            found |= {
                f"{name} as"
                for alias in node.names
                if (name := alias.name.rsplit(".", 1)[-1]) in CLIENTS
                and alias.asname not in (None, name)
            }
        if isinstance(node, ast.Name | ast.Attribute) and _tail(node) in CLIENTS:
            if id(node) not in called:
                found.add(f"{_tail(node)}(...)")
        elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("certifi"):
            found |= {f"certifi.{a.name}" for a in node.names if a.name in ("where", "contents")}
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in ("where", "contents")
            and _tail(node.value) == "certifi"
        ):
            found.add(f"certifi.{node.attr}")
    return found


REQUEST = "ScwRequest"


def request_subclasses(tree: ast.AST) -> set[str]:
    """The classes that inherit from ``ScwRequest``, by a ``class`` statement or by a call with it
    among the bases (``type``), also under an alias."""
    names = _aliases(tree, REQUEST)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and {_tail(base) for base in node.bases} & names:
            found.add(node.name)
        elif isinstance(node, ast.Call):
            for given in (*node.args, *(one.value for one in node.keywords)):
                bases = given.elts if isinstance(given, ast.Tuple | ast.List) else []
                if {_tail(base) for base in bases} & names:
                    found.add(_tail(node.func) or "<call>")
    return found


def test_no_request_in_src_goes_around_the_closed_list() -> None:
    # A subclass with its own ``__post_init__`` could send any GET with the key of the profile,
    # because ``ScwHttpApi`` reads only the operation and the path (plan Z1.2.5c, the review of
    # the probe, d2). The probe has one, for sizes of a page the guard never asks for.
    found = {
        f"{path.relative_to(SRC).as_posix()}: {name}"
        for path in _sources()
        for name in request_subclasses(_parse(path))
    }
    assert found == set()


def test_the_scan_of_the_requests_hits_and_misses() -> None:
    hits = {
        "class R(ScwRequest):\n    pass": {"R"},
        "class R(Other, scw_identity.ScwRequest): ...": {"R"},
        "from x import ScwRequest as S\nclass R(S): ...": {"R"},
        "Base = ScwRequest\ndef f():\n    class R(Base): ...": {"R"},
        "R = type('R', (ScwRequest,), {})": {"type"},
        "R = make_dataclass('R', [], bases=(ScwRequest,))": {"make_dataclass"},
    }
    for source, expected in hits.items():
        assert request_subclasses(ast.parse(source)) == expected, source
    for source in (
        "class ScwRequest: ...",
        "class R(ScwRequests): ...",
        "ScwRequest('GetUser', path)",
        "def get(self, request: ScwRequest) -> None: ...",
    ):
        assert request_subclasses(ast.parse(source)) == set(), source


# Modules that assert one platform at import, with that platform; the test below skips them by name
# elsewhere, and any other import error fails it. A subclass in one of them is still seen by the
# run on its own platform, and by the scan of the sources on every platform.
PLATFORM_ONLY = {"infra.adapters.tools._windows": "win32"}


def platform_asserts(tree: ast.AST) -> list[str]:
    """The conditions of the asserts on ``sys.platform`` at the top level of a module."""
    tests = [
        ast.unparse(node.test)
        for node in ast.iter_child_nodes(tree)
        if isinstance(node, ast.Assert)
    ]
    return [test for test in tests if "platform" in test]


def test_only_the_listed_modules_assert_a_platform() -> None:
    assert platform_asserts(ast.parse("assert sys.platform == 'linux'")) == [
        "sys.platform == 'linux'"
    ]
    assert platform_asserts(ast.parse("assert ready\nif sys.platform == 'linux': ...")) == []
    found = {
        ".".join(("infra", *path.relative_to(SRC).with_suffix("").parts)): asserts
        for path in _sources()
        if (asserts := platform_asserts(_parse(path)))
    }
    assert found == {name: [f"sys.platform == {only!r}"] for name, only in PLATFORM_ONLY.items()}
    # Only these platforms run in the job that a merge requires; a module skipped on both of them
    # would be loaded by no required run.
    assert set(PLATFORM_ONLY.values()) <= {"win32", "linux"}


# Every module of the package, then ``ScwRequest`` and all that inherits from it, however it was
# written; in a process of its own, because the tests load the probe, which has a subclass.
SUBCLASSES = """
import importlib, pkgutil, infra
for one in pkgutil.walk_packages(infra.__path__, "infra."):
    if not one.name.endswith(".__main__") and one.name not in {skipped}:
        importlib.import_module(one.name)
from infra.domain.guard.scw_identity import ScwRequest
{extra}
def below(kind):
    return [name for one in kind.__subclasses__() for name in (one.__name__, *below(one))]
print(sorted(below(ScwRequest)))
"""


def test_no_loaded_class_of_src_inherits_from_the_request() -> None:
    # The forms the scan above cannot see. Known limit: a request made without a subclass
    # (``object.__setattr__``, another object with the two fields) is left to the review and mypy.
    # A class in a branch ``if sys.platform == ...`` is seen only by the run on that platform, and
    # one in a branch for macOS by no required run: that is left to the review as well.
    skipped = [name for name, only in PLATFORM_ONLY.items() if sys.platform != only]
    two_steps = "A: type = ScwRequest\nB = A\nclass R(B): ...\nclass Q(R): ..."
    for extra, expected in (("", "[]"), (two_steps, "['Q', 'R']")):
        code = SUBCLASSES.format(extra=extra, skipped=skipped)
        done = subprocess.run(  # noqa: S603 (this interpreter, a constant text)
            [sys.executable, "-c", code],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        assert (done.returncode, done.stdout.strip()) == (0, expected), done.stderr


def test_the_scaleway_adapters_never_take_tls_from_the_environment() -> None:
    found = {
        f"{path.relative_to(SRC).as_posix()}: {name}"
        for path in _sources("adapters", "scaleway")
        for name in banned_tls(_parse(path))
    }
    assert found == set()


def test_the_client_is_built_without_arguments_and_certifi_read_once() -> None:
    found = {
        f"{path.relative_to(SRC).as_posix()}: {name}"
        for path in _sources()
        for name in client_seams(_parse(path))
    }
    assert found == {"adapters/scaleway/http.py: certifi.where"}


def scaleway_references(path: str, tree: ast.AST) -> set[str]:
    """What the module at ``path`` (below ``src/infra``) takes from the Scaleway adapters; a
    relative import counts from the package of that file, whatever its depth."""
    package = ".".join(("infra", *path.split("/")[:-1]))
    return {name for name in cloud_references(tree, package) if "scaleway" in name}


def test_the_price_list_has_one_door_without_a_secret() -> None:
    # Plan Z2.6.1, D2: the scan of cli/ above sees no module of adapters/, so the one that
    # composes the public client is held here: what it takes, and who takes it.
    door = SRC / "adapters" / "price_list.py"
    assert scaleway_references("adapters/price_list.py", _parse(door)) == {
        "infra.adapters.scaleway.http.ScwPublicApi",
        "infra.adapters.scaleway.price_list.ScwPriceList",
    }
    wanted = frozenset({"public_price_list", "price_list", "ScwPublicApi", "ScwPriceList"})
    users = {
        path.relative_to(SRC).as_posix(): references(_parse(path), wanted)
        for path in _sources()
        if path != door and references(_parse(path), wanted)
    }
    assert users == {"cli/readiness_price.py": {"public_price_list"}}
    outside = {
        name
        for path in _sources("adapters")
        if not path.is_relative_to(SRC / "adapters" / "scaleway")
        and scaleway_references(name := path.relative_to(SRC).as_posix(), _parse(path))
    }
    assert outside == {"adapters/price_list.py"}  # no second door


def test_the_scan_of_the_doors_hits_and_misses() -> None:
    client = "infra.adapters.scaleway.http.ScwHttpApi"
    hits = {
        ("adapters/fs/door.py", "from ..scaleway.http import ScwHttpApi"): client,
        ("adapters/fs/door.py", "from ..scaleway.http import ScwHttpApi as S"): client,
        ("adapters/fs/__init__.py", "from ..scaleway.http import ScwHttpApi"): client,
        ("adapters/a/b/door.py", "from ...scaleway.http import ScwHttpApi"): client,
        ("adapters/a/b/door.py", "from ... import scaleway"): "infra.adapters.scaleway",
        ("adapters/door.py", "from .scaleway.http import ScwHttpApi"): client,
        ("adapters/door.py", "from . import scaleway as s"): "infra.adapters.scaleway",
        ("adapters/fs/door.py", "from infra.adapters.scaleway.http import ScwHttpApi"): client,
        ("adapters/fs/door.py", "import infra.adapters.scaleway.http as h"): client[:-11],
    }
    for (path, source), expected in hits.items():
        assert scaleway_references(path, ast.parse(source)) == {expected}, (path, source)
    for source in ["from ..tools import scaleway_x", "from .paths import RepoRoot"]:
        assert scaleway_references("adapters/fs/door.py", ast.parse(source)) == set(), source


def test_the_tls_scans_hit_and_miss() -> None:
    hits = {
        "import urllib.request": {"urllib.request"},
        "from urllib import request": {"urllib.request"},
        "from urllib.request import getproxies": {"urllib.request", "getproxies"},
        "ssl.create_default_context()": {"create_default_context"},
        "from ssl import create_default_context as c": {"create_default_context"},
        "context.load_default_certs()": {"load_default_certs"},
        "context.set_default_verify_paths()": {"set_default_verify_paths"},
        "connection.set_tunnel('proxy', 3128)": {"set_tunnel"},
        "connection.debuglevel = 1": {"debuglevel"},
        "connection.set_debuglevel(1)": {"set_debuglevel"},
    }
    for source, expected in hits.items():
        assert banned_tls(ast.parse(source)) == expected, source
    for source in ["import urllib.parse", "import ssl\nssl.SSLContext(2)", "x.tunnel = 1"]:
        assert banned_tls(ast.parse(source)) == set(), source
    seams = {
        "ScwHttpApi('h')": {"ScwHttpApi(...)"},
        "http.ScwHttpApi(cafile='x')": {"ScwHttpApi(...)"},
        "ScwHttpApi(*a)": {"ScwHttpApi(...)"},
        "ScwPublicApi('h')": {"ScwPublicApi(...)"},
        "http.ScwPublicApi(connect=x)": {"ScwPublicApi(...)"},
        "from infra.adapters.scaleway.http import ScwPublicApi as S\nS('h', 443, 'ca.pem')": {
            "ScwPublicApi as"
        },
        "from .http import ScwHttpApi as _A\n_A()": {"ScwHttpApi as"},
        "S = ScwPublicApi\nS('h')": {"ScwPublicApi(...)"},
        "S = http.ScwHttpApi": {"ScwHttpApi(...)"},
        "partial(ScwHttpApi, 'h')()": {"ScwHttpApi(...)"},
        "class S(ScwPublicApi): pass": {"ScwPublicApi(...)"},
        "certifi.where()": {"certifi.where"},
        "from certifi import where": {"certifi.where"},
        "from certifi.core import contents": {"certifi.contents"},
    }
    for source, expected in seams.items():
        assert client_seams(ast.parse(source)) == expected, source
    for source in [
        "ScwHttpApi()",
        "http.ScwPublicApi()",
        "from .http import ScwHttpApi",
        "x.where()",
        "certifi.__version__",
    ]:
        assert client_seams(ast.parse(source)) == set(), source


# --- the ports of the cloud commands (plan Z1.11.7i, D2, S2) ------------------------------


def ports_passed(tree: ast.AST) -> list[int]:
    """Lines of the calls of ``build_app`` with an argument."""
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and _tail(node.func) == "build_app"
        and (node.args or node.keywords)
    ]


def test_nothing_in_src_chooses_the_ports_of_the_cloud_commands() -> None:
    found = {
        f"{path.relative_to(SRC).as_posix()}:{n}"
        for path in _sources()
        for n in ports_passed(_parse(path))
    }
    assert found == set(), "only a test gives build_app other ports (P8 A)"
    hits = "build_app(cloud=ports)\nmain.build_app(ports)\nbuild_app(**options)"
    assert ports_passed(ast.parse(hits)) == [1, 2, 3]
    assert ports_passed(ast.parse("build_app()\nbuild_apps(cloud=x)\nx = build_app")) == []
    # The real choice reads no environment variable and no option.
    (factory,) = [
        node
        for node in ast.walk(_parse(CLOUD_FILE))
        if isinstance(node, ast.FunctionDef) and node.name == "real_cloud_ports"
    ]
    assert references(factory, frozenset({"environ", "getenv", "argv", "options"})) == set()
