"""The ADR-028 layers hold (plan Z1.1b.2).

The import-linter contracts from pyproject.toml run on the real package and on small
packages built in tmp_path. Each break is checked per contract and by its message, so a
configuration error (exit code 1 as well) cannot pass for a hit (plan review U1).
"""

import ast
import json
import logging
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from importlinter.cli import lint_imports

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
# The image's test stage has pyproject.toml and tests/ but no src/ (plan Z1.1b.2, N7).
DOMAIN = ROOT / "src" / "infra" / "domain"

# An exact copy of [tool.importlinter]: a contract cannot be weakened (one character is
# enough: "app : adapters" lets app import adapters) without changing this test (D5).
EXPECTED_IMPORTLINTER = {
    "root_package": "infra",
    "include_external_packages": True,
    "contracts": [
        {
            "id": "layers",
            "name": "Hexagonal layers (ADR-028)",
            "type": "layers",
            "containers": ["infra"],
            "layers": ["cli", "app | adapters", "ports", "domain"],
            "exhaustive": True,
            "exhaustive_ignores": ["__main__"],
        },
        {
            "id": "domain-no-io",
            "name": "domain/ without processes, network, OS, clock or cloud SDKs (ADR-028)",
            "type": "forbidden",
            "source_modules": ["infra.domain"],
            "forbidden_modules": [
                "asyncio",
                "boto3",
                "botocore",
                "click",
                "glob",
                "http",
                "httpx",
                "importlib",
                "multiprocessing",
                "os",
                "random",
                "requests",
                "rich",
                "scaleway",
                "scaleway_core",
                "shutil",
                "signal",
                "socket",
                "ssl",
                "subprocess",
                "sys",
                "tempfile",
                "threading",
                "time",
                "typer",
                "urllib3",
            ],
        },
        {
            "id": "botocore-worker-only",
            "name": (
                "botocore only in the guard's subprocess, infra.adapters.aws.worker (plan Z1.2.4)"
            ),
            "type": "forbidden",
            "source_modules": [
                "infra.__main__",
                "infra.adapters.aws.decision_log",
                "infra.adapters.aws.env",
                "infra.adapters.aws.files",
                "infra.adapters.aws.identity",
                "infra.adapters.aws.protocol",
                "infra.adapters.blueprints",
                "infra.adapters.catalog",
                "infra.adapters.fs",
                "infra.adapters.report",
                "infra.adapters.scaleway",
                "infra.adapters.templates",
                "infra.adapters.terminal",
                "infra.adapters.tools",
                "infra.app",
                "infra.cli",
                "infra.domain",
                "infra.ports",
            ],
            "forbidden_modules": ["awscrt", "boto3", "botocore", "moto", "s3transfer"],
        },
        {
            "id": "platform-adapters-independent",
            "name": "The AWS and Scaleway adapters are independent (plan Z1.2.5a)",
            "type": "independence",
            "modules": ["infra.adapters.aws", "infra.adapters.scaleway"],
        },
        {
            "id": "approval-without-log",
            "name": "domain/approval without domain/log (plan Z1.8.3a)",
            "type": "forbidden",
            "source_modules": ["infra.domain.approval"],
            "forbidden_modules": ["infra.domain.log"],
        },
        {
            "id": "certifi-scaleway-http-only",
            "name": "certifi only in infra.adapters.scaleway.http (plan Z1.2.5h)",
            "type": "forbidden",
            "source_modules": ["infra"],
            "forbidden_modules": ["certifi"],
            "ignore_imports": ["infra.adapters.scaleway.http -> certifi"],
        },
        {
            "id": "stage-listing-without-blueprints",
            "name": "adapters/fs/environment without blueprints or stages.py (plan Z1.3.9)",
            "type": "forbidden",
            "source_modules": ["infra.adapters.fs.environment"],
            "forbidden_modules": ["infra.adapters.fs.stages", "infra.domain.blueprints"],
        },
    ],
}
# ruff TID251 in domain/ (D3, D7): io and uuid only in their IO and random parts.
EXPECTED_BANNED_API = {
    "pathlib.Path",
    "pathlib.PosixPath",
    "pathlib.WindowsPath",
    "io.open",
    "io.open_code",
    "io.FileIO",
    "urllib.request",
    "urllib.error",
    "datetime.datetime.now",
    "datetime.datetime.utcnow",
    "datetime.datetime.today",
    "datetime.date.today",
    "uuid.uuid1",
    "uuid.uuid4",
}
DOMAIN_ONLY_RULES = ["TID251", "T20"]
DOMAIN_ONLY_PATTERN = "!src/infra/domain/**"
# Every rule the ruff probe below must hit in domain/; open() is PTH123 (plan, N5).
PROBE = """\
import pathlib
import uuid


def probe() -> None:
    print(pathlib.Path("x"), uuid.uuid4())
    open("x", encoding="utf-8").close()
"""

# Fields that name modules of the linted package; the rest of a contract stays as it is.
_PACKAGE_FIELDS = (
    "root_package",
    "containers",
    "source_modules",
    "modules",
    "ignore_imports",
)
_LINTER_LOGGERS = ("importlinter", "grimp", "_rustgrimp")

# A package in the ADR-028 layout with every allowed direction used once.
_CLEAN = {
    "__main__.py": "from {pkg}.cli import run\n",
    "cli/__init__.py": "from {pkg}.adapters import store\nfrom {pkg}.app import use\n\nrun = 1\n",
    "app/__init__.py": "from {pkg}.ports import Port\n\nuse = 1\n",
    "adapters/__init__.py": "from {pkg}.ports import Port\n\nstore = 1\n",
    "ports/__init__.py": "from {pkg}.domain import Value\n\nPort = 1\n",
    "domain/__init__.py": "import io\nimport json\n\nValue = 1\n",
}


def _importlinter() -> dict[str, Any]:
    options: dict[str, Any] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["tool"][
        "importlinter"
    ]
    return options


def _renamed(value: Any, pkg: str) -> Any:
    if isinstance(value, list):
        return [_renamed(item, pkg) for item in value]
    if value == "infra" or value.startswith("infra."):
        return pkg + value.removeprefix("infra")
    return value


def _config_for(pkg: str) -> str:
    """The contracts from pyproject.toml, pointed at `pkg` instead of `infra`."""

    def line(key: str, value: Any) -> str:
        if key in _PACKAGE_FIELDS:
            value = _renamed(value, pkg)
        # JSON strings, booleans and lists of strings are valid TOML values.
        return f"{key} = {json.dumps(value)}"

    options = _importlinter()
    lines = ["[tool.importlinter]"]
    lines += [line(k, v) for k, v in options.items() if k != "contracts"]
    for contract in options["contracts"]:
        lines += ["", "[[tool.importlinter.contracts]]"]
        lines += [line(k, v) for k, v in contract.items()]
    return "\n".join(lines) + "\n"


@pytest.fixture(autouse=True)
def isolated_linter(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Undo what lint_imports changes in the process: sys.path, logging, console width."""
    # lint_imports puts the working directory on sys.path on every call.
    monkeypatch.setattr(sys, "path", [*sys.path])
    # rich wraps at the terminal width, also under capsys (plan review V2).
    monkeypatch.setenv("COLUMNS", "500")
    manager = logging.root.manager
    disabled = {
        name: logger.disabled
        for name, logger in manager.loggerDict.items()
        if isinstance(logger, logging.Logger)
    }
    handlers = {name: list(logging.getLogger(name).handlers) for name in _LINTER_LOGGERS}
    yield
    # dictConfig disables the loggers it does not name and binds handlers to capsys.
    for name, was_disabled in disabled.items():
        logging.getLogger(name).disabled = was_disabled
    for name, saved in handlers.items():
        logging.getLogger(name).handlers[:] = saved


def _package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pkg: str, extra: dict[str, str]
) -> str:
    """Build `pkg` in tmp_path and return the path of its import-linter configuration."""
    src = tmp_path / "src"
    for relative, body in (_CLEAN | extra).items():
        path = src / pkg / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body.format(pkg=pkg), encoding="utf-8", newline="\n")
    (src / pkg / "__init__.py").write_text("", encoding="utf-8", newline="\n")
    monkeypatch.syspath_prepend(src)
    config = tmp_path / "importlinter.toml"
    config.write_text(_config_for(pkg), encoding="utf-8", newline="\n")
    return str(config)


def _lint(config: str, contract: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = lint_imports(
        config_filename=config, limit_to_contracts=(contract,), no_cache=True, no_logo=True
    )
    # Collapse whitespace so a wrapped line still matches (plan review V2).
    return code, " ".join(capsys.readouterr().out.split())


def test_the_package_keeps_its_layers(capsys: pytest.CaptureFixture[str]) -> None:
    code = lint_imports(config_filename=str(PYPROJECT), no_cache=True, no_logo=True)
    out = capsys.readouterr().out
    assert code == 0, out
    assert "7 kept, 0 broken" in out


def test_app_importing_adapters_breaks_the_layers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = {"app/__init__.py": _CLEAN["app/__init__.py"] + "from {pkg}.adapters import store\n"}
    config = _package(tmp_path, monkeypatch, "la", extra)

    code, out = _lint(config, "layers", capsys)
    assert code == 1, out
    assert "la.app is not allowed to import la.adapters" in out
    assert _lint(config, "domain-no-io", capsys)[0] == 0


def test_domain_importing_subprocess_breaks_domain_no_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = {"domain/__init__.py": _CLEAN["domain/__init__.py"] + "import subprocess\n"}
    config = _package(tmp_path, monkeypatch, "lb", extra)

    code, out = _lint(config, "domain-no-io", capsys)
    assert code == 1, out
    assert "lb.domain is not allowed to import subprocess" in out
    assert _lint(config, "layers", capsys)[0] == 0


def test_a_module_outside_the_layers_breaks_exhaustive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _package(tmp_path, monkeypatch, "lc", {"stray.py": "Stray = 1\n"})

    code, out = _lint(config, "layers", capsys)
    assert code == 1, out
    assert "not listed as layers" in out
    assert "lc.stray" in out
    assert _lint(config, "domain-no-io", capsys)[0] == 0


def test_a_clean_package_keeps_the_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _package(tmp_path, monkeypatch, "ld", {})

    for contract in ("layers", "domain-no-io"):
        code, out = _lint(config, contract, capsys)
        assert code == 0, out
        assert "1 kept, 0 broken" in out


# Both platform adapters, empty: the independence contract needs its modules (Z1.2.5a).
_PLATFORMS = {"adapters/aws/__init__.py": "", "adapters/scaleway/__init__.py": ""}


@pytest.mark.parametrize(
    ("importer", "imported"), [("aws", "scaleway"), ("scaleway", "aws")], ids=["aws", "scaleway"]
)
def test_a_platform_adapter_importing_the_other_breaks_independence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    importer: str,
    imported: str,
) -> None:
    extra = {
        f"adapters/{importer}/__init__.py": f"from {{pkg}}.adapters.{imported} import x\n",
        f"adapters/{imported}/__init__.py": "x = 1\n",
    }
    pkg = f"le{importer}"
    config = _package(tmp_path, monkeypatch, pkg, extra)

    code, out = _lint(config, "platform-adapters-independent", capsys)
    assert code == 1, out
    assert f"{pkg}.adapters.{importer} is not allowed to import {pkg}.adapters.{imported}" in out
    assert _lint(config, "layers", capsys)[0] == 0


def test_independent_platform_adapters_keep_the_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _package(tmp_path, monkeypatch, "lf", _PLATFORMS)

    code, out = _lint(config, "platform-adapters-independent", capsys)
    assert code == 0, out
    assert "1 kept, 0 broken" in out


@pytest.mark.parametrize("sdk", ["scaleway", "scaleway_core"])
def test_domain_importing_the_scaleway_sdk_breaks_domain_no_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], sdk: str
) -> None:
    # The SDK is not installed: grimp records the import as an external package anyway.
    extra = {"domain/__init__.py": _CLEAN["domain/__init__.py"] + f"import {sdk}\n"}
    pkg = f"lg{sdk.replace('_', '')}"
    config = _package(tmp_path, monkeypatch, pkg, extra)

    code, out = _lint(config, "domain-no-io", capsys)
    assert code == 1, out
    assert f"{pkg}.domain is not allowed to import {sdk}" in out


# --- certifi only in the Scaleway HTTPS client (plan Z1.2.5h, W-V2, W-X6) --------------

# The allowed module and the place that composes it: the chain through it is not a break.
_CERTIFI_ALLOWED = {
    **_PLATFORMS,
    "adapters/aws/worker.py": "",
    "adapters/scaleway/files.py": "",
    "adapters/scaleway/http.py": "import certifi\n",
    "cli/cloud.py": "from {pkg}.adapters.scaleway import http\n",
}


@pytest.mark.parametrize(
    "importer", ["adapters/scaleway/files.py", "adapters/aws/worker.py", "app/__init__.py"]
)
def test_certifi_outside_the_scaleway_http_client_breaks_the_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    importer: str,
) -> None:
    body = _CERTIFI_ALLOWED.get(importer, _CLEAN.get(importer, ""))
    extra = {**_CERTIFI_ALLOWED, importer: body + "import certifi\n"}
    pkg = "lh" + importer.split("/")[-2 if importer.endswith("__init__.py") else -1][:4]
    config = _package(tmp_path, monkeypatch, pkg, extra)

    code, out = _lint(config, "certifi-scaleway-http-only", capsys)
    assert code == 1, out
    module = pkg + "." + importer.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
    assert f"{module} -> certifi" in out


def test_the_scaleway_http_client_and_its_composition_keep_the_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _package(tmp_path, monkeypatch, "li", _CERTIFI_ALLOWED)

    code, out = _lint(config, "certifi-scaleway-http-only", capsys)
    assert code == 0, out
    assert "1 kept, 0 broken" in out


# --- The contracts are not weakened (D5, plan review V1) ------------------------------


def _ruff() -> dict[str, Any]:
    ruff: dict[str, Any] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["tool"]["ruff"]
    return ruff


def _ruff_lint() -> dict[str, Any]:
    lint: dict[str, Any] = _ruff()["lint"]
    return lint


def _may_reach_domain(pattern: str) -> bool:
    """Whether a ruff path pattern can match a file in src/infra/domain/ (conservative).

    A pattern without a slash matches the file name alone (plan review V1, S1), a negation
    matches everything it does not name, ruff normalises "." and ".." segments (and so may
    the OS separator), and otherwise the literal part before the first glob character
    decides (implementation review r2, note 3).
    """
    if pattern.startswith("!") or "/" not in pattern or "\\" in pattern:
        return True
    if {".", ".."} & set(pattern.split("/")):
        return True
    prefix = re.split(r"[*?\[{]", pattern, maxsplit=1)[0]
    domain = "src/infra/domain/"
    return domain.startswith(prefix) or prefix.startswith(domain.removesuffix("/"))


def _covers(code: str) -> bool:
    """Whether a rule selector in ruff config switches off one of the domain-only rules."""
    return code == "ALL" or any(rule.startswith(code) for rule in ("TID251", "T201", "T203"))


def _ruff_codes(stdin_filename: str) -> set[str]:
    """Rule codes ruff reports for PROBE as if it were the file `stdin_filename`."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--no-cache",
            # Applies exclude and extend-exclude to the stdin file name as well.
            "--force-exclude",
            "--output-format",
            "json",
            "--stdin-filename",
            stdin_filename,
            "-",
        ],
        input=PROBE,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=60,
        check=False,
    )
    assert proc.returncode in (0, 1), proc.stderr
    return {diagnostic["code"] for diagnostic in json.loads(proc.stdout)}


def test_the_import_contracts_are_not_weakened() -> None:
    assert _importlinter() == EXPECTED_IMPORTLINTER


def test_the_ruff_bans_are_configured_for_domain_only() -> None:
    lint = _ruff_lint()
    assert {"TID251", "T20"} <= set(lint["select"])
    assert set(lint["flake8-tidy-imports"]["banned-api"]) == EXPECTED_BANNED_API
    assert lint["per-file-ignores"][DOMAIN_ONLY_PATTERN] == DOMAIN_ONLY_RULES
    ignores = lint["per-file-ignores"] | lint.get("extend-per-file-ignores", {})
    switching_off = {pattern for pattern, codes in ignores.items() if any(map(_covers, codes))}
    assert switching_off == {DOMAIN_ONLY_PATTERN}


def test_no_other_ruff_pattern_reaches_domain() -> None:
    # The probe below runs as one file name only; a pattern such as "__init__.py" = ["PTH"]
    # or an exclude of one domain/ file would pass it (implementation review r1, note 1).
    lint = _ruff_lint()
    for table in ("per-file-ignores", "extend-per-file-ignores"):
        reaching = [
            pattern
            for pattern in lint.get(table, {})
            if pattern != DOMAIN_ONLY_PATTERN and _may_reach_domain(pattern)
        ]
        assert reaching == [], table
    for section, name in ((_ruff(), "tool.ruff"), (lint, "tool.ruff.lint")):
        for key in ("exclude", "extend-exclude"):
            assert key not in section, f"{name}.{key}: ruff excludes nothing in this repository"
    # Settings from another file, which this test does not read (implementation review r2).
    assert "extend" not in _ruff()
    # A ruff.toml or .ruff.toml takes precedence over pyproject.toml in the same directory.
    assert [name for name in ("ruff.toml", ".ruff.toml") if (ROOT / name).exists()] == []


@pytest.mark.parametrize(
    ("pattern", "reaches"),
    [
        ("__init__.py", True),
        ("*.py", True),
        ("!tests/**", True),
        ("**/domain/*.py", True),
        ("src/**", True),
        ("src/infra/d*/x.py", True),
        ("./src/infra/domain/results.py", True),
        ("src/infra/domain/tenancy/**", True),
        ("src/infra/../infra/domain/results.py", True),
        ("tests/../src/infra/domain/results.py", True),
        ("src/./infra/domain/results.py", True),
        ("src\\infra\\domain\\results.py", True),
        ("tests/**", False),
        ("src/infra/adapters/tools/runner.py", False),
        (".github/scripts/changes.py", False),
    ],
)
def test_may_reach_domain(pattern: str, reaches: bool) -> None:
    assert _may_reach_domain(pattern) is reaches


def test_ruff_bans_file_clock_random_and_print_in_domain_only() -> None:
    # Behaviour rather than glob emulation: ruff matches a pattern without a slash against
    # the file name alone (plan review V1, S1), and exclude or a changed select shows here.
    in_domain = _ruff_codes("src/infra/domain/_probe.py")
    assert {"TID251", "T201", "PTH123"} <= in_domain
    in_app = _ruff_codes("src/infra/app/_probe.py")
    assert "PTH123" in in_app
    assert not {"TID251", "T201"} & in_app


def test_domain_has_no_noqa_and_src_no_nested_ruff_config() -> None:
    if not DOMAIN.is_dir():
        pytest.skip("no src/ here (the image's test stage); CI checks it on every system")
    noqa = [
        path.relative_to(ROOT).as_posix()
        for path in sorted(DOMAIN.rglob("*.py"))
        if "noqa" in path.read_text(encoding="utf-8").lower()
    ]
    assert noqa == []
    nested = [
        path.relative_to(ROOT).as_posix()
        for name in ("ruff.toml", ".ruff.toml", "pyproject.toml")
        for path in sorted((ROOT / "src").rglob(name))
    ]
    assert nested == []


@pytest.mark.parametrize("name", ["generated.py", "shape.py"])
def test_the_check_of_the_product_imports_the_domain_and_the_standard_library(name: str) -> None:
    # Plan Z1.5.9a, W3: the check of what a render writes depends on nothing outside them.
    path = DOMAIN / "render" / name
    if not path.is_file():
        pytest.skip("no src/ here (the image's test stage); CI checks it on every system")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            imported.add(node.module)
    outside = {
        module
        for module in imported
        if module.split(".")[0] not in sys.stdlib_module_names
        and not (module + ".").startswith("infra.domain.")
    }
    assert imported and outside == set()
