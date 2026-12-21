"""``tofu init`` cut off from credentials and from the cloud (plan Z1.5.3c, D8; invariant 3).

The station of a developer may hold real AWS credentials. These layers keep them away from
the child, and ``test_isolated_tofu.py`` proves each of them in every pull request:

1. the environment is built from zero: nothing of the shell (``inherit`` and ``base_env``
   empty; ``SYSTEMROOT`` alone on Windows, which Go needs to start);
2. ``HOME`` and ``USERPROFILE`` are an empty directory of the test: without them the AWS SDK
   falls back to the home of the user;
3. the AWS files are a path that does not exist and IMDS is off;
4. every AWS endpoint and both proxies point to ``127.0.0.1:1``: even without credentials
   the S3 backend asks STS who it is (plan, P2).

A closed port is not the guarantee: on Windows a local process may open port 1. The
guarantee is that the child has no credentials; the closed port only keeps a mistake on
the station. ``without_credentials`` accepts a run only when it stopped at the missing
credentials (for the backend, with its STS call refused at ``127.0.0.1:1``): a credential
that gets in changes the outcome and fails the test (T9).

``tofu`` runs only through the functions here, only on a directory with the files of infra,
each in the grammar of its lines (``render.hcl_shape``; plan Z1.5.3a, D10): an
``encryption`` block with ``key_provider "external"`` runs a command at ``init``. The check
comes before the home and before ``check_tools``; ``_OTHER_PROVIDER`` stays as a second net.
A test names the variant of a file of ``VARIANTS`` by the name of the file (plan Z1.5.3b,
W10): every other file goes to the grammar without one, and no variant is ever taken from
the text of a file.

One run has the network (plan Z1.5.3a, D11): ``provider_mirror`` fetches the provider of
``synthetic_versions()`` from the registry of OpenTofu, its signature required, and refuses
an archive whose sha256 is not a ``zh:`` sum of the lock of the provider (plan Z1.5.7, D5),
before any ``init`` runs it. ``validate`` and ``console`` run with the network closed, the
provider from that mirror; ``validate`` holds ``init`` to the lock of the render
(``-lockfile=readonly``), and the test judges its warnings (D4).

``plan_json`` runs ``plan`` on the contract of the reader of ``plan.json`` (plan Z1.8.1, D8,
C10, C11): only the two pinned files of ``CONTRACT``, read once and checked by sha256 and by
their text, written as those bytes into a new directory of the empty home; the built-in
provider alone, the network closed, no apply; ``show -json`` goes from memory to the test.
"""

import hashlib
import re
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from infra.adapters.tools.doctor import check_tools
from infra.adapters.tools.lock import current_platform
from infra.adapters.tools.runner import ToolRun, run_tool
from infra.domain.render.hcl import MODULE_SOURCE
from infra.domain.render.providers import AWS_PROVIDER, PROVIDER_LOCK_FILE, PROVIDER_LOCKS
from infra.domain.render.stack import AWS_PROVIDER_VERSION, INPUTS_FILE
from render.hcl_shape import shape_problems

CLOSED: Final = "http://127.0.0.1:1"  # nobody should listen on port 1
_ENDPOINTS: Final = ("", "_STS", "_KMS", "_S3", "_IAM", "_DYNAMODB")
# The only names a test may add, to prove that a credential fails the check (T9). Any other
# name could switch a layer off without being one of its variables (plan-rv-security, R2).
LEAKS: Final = frozenset({"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"})
NO_CREDENTIALS: Final = "No valid credential sources found"
# aws_kmz: the unknown type of T8, which tofu refuses before any key provider runs.
_OTHER_PROVIDER: Final = re.compile(r'key_provider(?! "aws_km[sz]" "|\.aws_kms\.)')
# T8 of Z1.5.3c: the only changes of a file of infra a test may hand to init (file, old,
# new). The grammar sees the text with the change taken back (plan Z1.5.3a, D10, C11).
BROKEN: Final = frozenset(
    {
        ("backend.tf", "use_lockfile ", "use_lock_file"),
        ("backend.tf", "    bucket  ", "    # bucket"),
        ("backend.tf", "    key  ", "    # key"),
        ("backend.tf", '"eu-central-1"', '"eu-centrl-1"'),
        ("backend.tf", '"shop/', '"/shop/'),
        ("backend.tf", "= true", '= "maybe"'),
        ("backend.tf", '["123456789012"]', '"123456789012"'),
        ("encryption.tf", "      key_spec  ", "      # key_spec"),
        ("encryption.tf", "AES_256", "AES_257"),
        ("encryption.tf", "      region  ", "      # region"),
        ("encryption.tf", "_alias ", "_aliaz "),
        ("encryption.tf", '"aws_kms" "state', '"aws_kmz" "state'),
        ("encryption.tf", "aws_kms.state_environment", "aws_kms.other"),
        ("encryption.tf", "enforced", "enforcd"),
    }
)
_NEW: Final = re.compile(r'[A-Za-z0-9_ ."#=/-]+')  # no {, } or new line
_OLD: Final = re.compile(r'[A-Za-z0-9_ ."#=/\[\]-]+')  # and the brackets of the account
_STATE_FILES: Final = frozenset({"backend.tf", "encryption.tf"})
_PROVIDER_FILES: Final = frozenset({"providers.tf", "versions.tf", PROVIDER_LOCK_FILE})
_STAGE_FILES: Final = (
    _STATE_FILES | _PROVIDER_FILES | {INPUTS_FILE, "main.tf", "outputs.tf", "variables.tf"}
)
_CONSOLE_FILES: Final = frozenset({"variables.tf", INPUTS_FILE})
SIGNED: Final = "- Package authenticated: signed"  # the whole line, not "signed" in a line
VALIDATE: Final = (
    ("fmt", "-check", "-no-color"),
    ("init", "-backend=false", "-input=false", "-no-color", "-lockfile=readonly"),
    ("validate", "-no-color"),
)
CONSOLE: Final = ("console", "-no-color")
_EXPRESSION: Final = re.compile(r"var\.[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_]*)*")
_SOURCE: Final = re.compile(rf'^( *source += )"{MODULE_SOURCE.pattern}"$', re.MULTILINE)
_MODULE: Final = re.compile(r'^ *module "', re.MULTILINE)
_STS_REFUSED: Final = re.compile(
    r'Error: Retrieving AWS account details: .*"http://127\.0\.0\.1:1/"'
)
# Every error a run without credentials may give, matched on the whole error: its headline
# and its detail (OpenTofu 1.13.12; a bump that changes them fails the tests, ADR-019).
_ALLOWED: Final = tuple(
    re.compile(pattern, re.DOTALL)
    for pattern in (
        r"Error: No valid credential sources found",
        r"Error: failed to refresh cached credentials, no EC2 IMDS role found,",
        r"Error: Unable to build encryption key data\n.*No valid credential sources found",
        _STS_REFUSED.pattern,
        r"Error: Invalid account ID",
    )
)


CONTRACT: Final = Path(__file__).resolve().parents[1] / "fixtures" / "plan_contract"
# Each file of the contract, the name it gets and its sha256: a change of a file changes its
# pin in the same pull request (C10 a).
CONTRACT_FILES: Final = {
    "main.tf": ("main.tf", "bb7df2116842c8c8a74c1cb1bb711597ff83e72be84ab016b8d3cfe19596ca34"),
    "state.json": (
        "terraform.tfstate",
        "a26f8a86d61e10062e3f3b0c8efaa1681b496b41e91928d77be2ac4709a28449",
    ),
}
PLAN_COMMANDS: Final = (
    ("init", "-input=false", "-no-color"),
    ("plan", "-refresh=false", "-lock=false", "-input=false", "-no-color", "-out=plan.bin"),
    ("show", "-json", "-no-color", "plan.bin"),
)
# C11, a net besides the pins: nothing that reads outside the directory at plan. A function
# that reads files is refused by its name, whatever stands before its parenthesis (review D1).
_OUTSIDE: Final = re.compile(
    r"terraform\s*\{|provider|encryption|key_provider|\bmodule\b|provisioner|\w*file\w*"
    r"|pathexpand|abspath|\bbackend\b(?!\s*=\s*\"local\")"
    r'|"?\bpath"?\s*+[=:]\s*+(?!"[A-Za-z0-9_-]+\.tfstate")'
)


def isolated_env(home: Path) -> dict[str, str]:
    """The 17 variables the child gets, besides the runner's own (plan, D8)."""
    missing = str(home / "missing")
    return {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TF_CLI_CONFIG_FILE": str(home / "tofurc"),
        "AWS_CONFIG_FILE": missing,
        "AWS_SHARED_CONFIG_FILE": missing,  # read by the key provider (plan, P4)
        "AWS_SHARED_CREDENTIALS_FILE": missing,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT": CLOSED,
        "HTTPS_PROXY": CLOSED,
        "HTTP_PROXY": CLOSED,
        "NO_PROXY": "",
        **{f"AWS_ENDPOINT_URL{suffix}": CLOSED for suffix in _ENDPOINTS},
    }


def mirror_env(home: Path) -> dict[str, str]:
    """The run with the network: ``isolated_env`` without the proxies, a signature required
    (C7; OpenTofu reads the variable only when it is exactly ``true``, plan R7)."""
    env = {k: v for k, v in isolated_env(home).items() if k not in {"HTTPS_PROXY", "HTTP_PROXY"}}
    return env | {"OPENTOFU_ENFORCE_GPG_VALIDATION": "true"}


def _own_home(home: Path, env: Mapping[str, str]) -> None:
    if home.resolve() == Path.home().resolve():
        msg = "the child must not get the home of the tests"
        raise ValueError(msg)
    homes = [env.get(name) for name in ("HOME", "USERPROFILE")]
    if (home.exists() and any(home.iterdir())) or homes != [str(home)] * 2:
        msg = "the child must get an empty home of its own"
        raise ValueError(msg)


def _checked(
    directory: Path,
    names: frozenset[str],
    broken: tuple[str, str, str] | None = None,
    variants: Mapping[str, str] = {},
) -> dict[str, str]:
    """Refuse ``directory`` unless its files are some of ``names``, each in the grammar of
    infra with ``broken`` taken back, in the variant ``variants`` gives its name, and none
    has another key provider (D10, C6, C11)."""
    paths = list(directory.iterdir())
    if not {path.name for path in paths} <= names or not all(map(Path.is_file, paths)):
        msg = "tofu runs only on the files infra wrote"
        raise ValueError(msg)
    if not set(variants) <= {path.name for path in paths}:
        msg = "a variant names a file that is not there"
        raise ValueError(msg)
    texts = {path.name: path.read_bytes().decode("utf-8") for path in paths}
    shown = dict(texts)
    if broken is not None:
        name, old, new = broken
        text = texts.get(name, "")
        shown[name] = text.replace(new, old)
        if (
            broken not in BROKEN
            or not (_OLD.fullmatch(old) and _NEW.fullmatch(new))
            or text.count(new) != 1
            or shown[name].replace(old, new, 1) != text
        ):
            msg = "broken takes one change of BROKEN, once"
            raise ValueError(msg)
    problems = [
        found
        for name, text in sorted(shown.items())
        if name != INPUTS_FILE  # data, not HCL
        for found in shape_problems(name, text, variant=variants.get(name))
    ]
    if problems or any(_OTHER_PROVIDER.search(text) for text in texts.values()):
        msg = "tofu runs only on the files infra wrote: " + "; ".join(problems)
        raise ValueError(msg)
    return texts


def _run(
    args: tuple[str, ...],
    cwd: Path,
    home: Path,
    env: Mapping[str, str],
    tofurc: str = "",
    *,
    timeout: float = 180.0,
    stdin: bytes | None = None,
) -> tuple[int, str]:
    """``tofu args`` in ``cwd``, after every check: the home and its ``tofurc`` only now."""
    run = _launch(args, cwd, home, env, tofurc, timeout=timeout, stdin=stdin)
    return run.returncode, run.stdout_text() + run.stderr_text()


def _launch(
    args: tuple[str, ...],
    cwd: Path,
    home: Path,
    env: Mapping[str, str],
    tofurc: str = "",
    *,
    timeout: float = 180.0,
    stdin: bytes | None = None,
) -> ToolRun:
    home.mkdir(exist_ok=True)
    (home / "tofurc").write_text(tofurc, encoding="utf-8", newline="\n")
    (check,) = check_tools(names=["tofu"])
    assert check.launch is not None, check.finding
    run = run_tool(
        check.launch.executable,
        [*check.launch.prefix, *args],
        cwd=cwd,
        timeout=timeout,
        inherit=(),
        base_env=("SYSTEMROOT",) if sys.platform == "win32" else (),
        set_env=dict(env),
        stdin_data=stdin,
    )
    return run


def init(
    directory: Path,
    home: Path,
    leak: Mapping[str, str] = {},
    *,
    broken: tuple[str, str, str] | None = None,
    variants: Mapping[str, str] = {},
) -> tuple[int, str]:
    """``tofu init`` of ``directory`` with ``home`` as its home: exit code and output.

    ``leak`` adds invented keys, only for the test that proves the check stops; ``broken``
    is the one change of ``BROKEN`` the directory holds (T8); ``variants`` the variant of a
    file by its name (plan Z1.5.3b, W10).
    """
    if not set(leak) <= LEAKS:
        msg = "leak takes only invented AWS keys"
        raise ValueError(msg)
    env = isolated_env(home) | dict(leak)
    _own_home(home, env)
    _checked(directory, _STATE_FILES, broken, variants)
    return _run(("init", "-input=false", "-no-color"), directory, home, env)


def synthetic_versions() -> str:
    """``versions.tf`` of every stage, from the constants alone: the run with the network
    never reads a text from outside (D11; Security W2 (d))."""
    return (
        "# Written by infra. One version of the provider for each release of infra.\n"
        "terraform {\n  required_providers {\n    aws = {\n"
        f'      source  = "hashicorp/aws"\n      version = "{AWS_PROVIDER_VERSION}"\n'
        "    }\n  }\n}\n"
    )


def checked_mirror(mirror: Path, output: str, platform: str) -> None:
    """Refuse a mirror without the exact line of a signed package, or whose one archive is
    not a pinned archive (C9)."""
    if SIGNED not in (line.strip() for line in output.splitlines()):
        msg = "the run did not authenticate the package of the provider by its signature"
        raise ValueError(msg)
    pinned_mirror(mirror, platform)


def pinned_mirror(mirror: Path, platform: str) -> None:
    """Refuse a mirror whose one archive, the one of ``platform``, is not pinned by a ``zh:``
    sum of the lock of the provider (C9, plan Z1.5.7, D5): also before ``validate`` runs a
    provider from it (impl-rv-security, D1).

    The sums of the lock belong to no platform, so this accepts any archive of the release.
    The lock is no source independent of ``init``: that is the signature ``provider_mirror``
    requires, the line ``SIGNED`` (plan-rv-security Z1.5.7, D3)."""
    name = f"terraform-provider-aws_{AWS_PROVIDER_VERSION}_{platform}.zip"
    archive = mirror / "registry.opentofu.org" / "hashicorp" / "aws" / name
    if list(mirror.rglob("*.zip")) != [archive]:
        msg = f"the mirror has no archive of the provider for {platform} alone"
        raise ValueError(msg)
    with archive.open("rb") as file:
        found = "zh:" + hashlib.file_digest(file, "sha256").hexdigest()
    if found not in PROVIDER_LOCKS[AWS_PROVIDER].hashes:
        msg = f"the archive of the provider for {platform} is not the pinned one"
        raise ValueError(msg)


def provider_mirror(mirror: Path, home: Path) -> None:
    """Fetch the provider of ``synthetic_versions()`` into the new directory ``mirror``: the
    one run with the network, refused unless signed and pinned (D11, C7, C9)."""
    env = mirror_env(home)
    _own_home(home, env)
    if mirror.exists():
        msg = "the mirror must be a new directory"
        raise ValueError(msg)
    platform = current_platform()
    config = home / "synthetic"
    config.mkdir(parents=True)
    (config / "versions.tf").write_text(synthetic_versions(), encoding="utf-8", newline="\n")
    args = ("providers", "mirror", f"-platform={platform}", str(mirror))
    code, output = _run(args, config, home, env, timeout=900.0)
    if code != 0:
        msg = f"tofu providers mirror failed:\n{output}"
        raise ValueError(msg)
    checked_mirror(mirror, output, platform)


def validate(
    stage: Path, module: Path, home: Path, mirror: Path, *, variants: Mapping[str, str] = {}
) -> list[tuple[str, int, str]]:
    """``VALIDATE`` on a copy of the files of ``stage``, each source of a module swapped for
    a copy of ``module``, the provider from ``mirror`` only: (command, code, output) of
    each run up to the first that fails (D12, C8, C10, C18). ``module`` is trusted code: only
    its links are checked, not its text, and an error of ``tofu`` may show what it reads.
    ``variants``: the variant of a file by its name, as for ``init``."""
    return _validate(stage, module, home, mirror, _STAGE_FILES, variants)


def validate_without_provider(stage: Path, module: Path, home: Path) -> list[tuple[str, int, str]]:
    """``validate`` of a stage without ``versions.tf``, ``providers.tf`` and the lock, with an
    empty mirror: for a module without resources (T12, T13)."""
    return _validate(stage, module, home, home / "no-providers", _STAGE_FILES - _PROVIDER_FILES)


def _validate(
    stage: Path,
    module: Path,
    home: Path,
    mirror: Path,
    names: frozenset[str],
    variants: Mapping[str, str] = {},
) -> list[tuple[str, int, str]]:
    env = isolated_env(home)
    _own_home(home, env)
    # The text of the render, before the swap (C10).
    texts = _checked(stage, names, None, variants)
    copied = [p for p in module.rglob("*") if ".terraform" not in p.relative_to(module).parts]
    if any(path.is_symlink() or path.is_junction() for path in (module, *copied)):
        msg = "the module must have no links"
        raise ValueError(msg)
    main = texts.get("main.tf", "")
    local, swaps = _SOURCE.subn(r'\1"../module"', main)
    if swaps != len(_MODULE.findall(main)):
        msg = "each module of main.tf must have a source of infra"
        raise ValueError(msg)
    if names >= _PROVIDER_FILES:
        pinned_mirror(mirror, current_platform())
    texts["main.tf"] = local
    found = f'path = "{mirror.as_posix()}"'
    tofurc = f"provider_installation {{\n  filesystem_mirror {{\n    {found}\n  }}\n}}\n"
    work = home / "stage"
    work.mkdir(parents=True)
    mirror.mkdir(exist_ok=True)
    shutil.copytree(module, home / "module", ignore=shutil.ignore_patterns(".terraform"))
    for name, text in texts.items():
        (work / name).write_text(text, encoding="utf-8", newline="\n")
    runs: list[tuple[str, int, str]] = []
    for args in VALIDATE:
        code, output = _run(args, work, home, env, tofurc)
        runs.append((args[0], code, output))
        if code != 0:
            break
    return runs


def valid(runs: list[tuple[str, int, str]]) -> bool:
    """Each run 0, ``validate`` a success, and no warning of any run: ``init`` with the lock
    of the render warns exactly when a plain ``init`` would change it (plan Z1.5.7, D4, C3)."""
    warned = any(
        line.lstrip().startswith("Warning:") for run in runs for line in run[2].splitlines()
    )
    return (
        [run[:2] for run in runs] == [(args[0], 0) for args in VALIDATE]
        and "Success! The configuration is valid." in runs[-1][2]
        and not warned
    )


def console(directory: Path, home: Path, expression: str) -> tuple[int, str]:
    """``tofu console`` of ``expression`` in ``directory``, which holds ``variables.tf`` and the
    file of inputs alone: no ``init``, provider or network (D14, C20)."""
    env = isolated_env(home)
    _own_home(home, env)
    if {path.name for path in directory.iterdir()} != _CONSOLE_FILES:
        msg = "console runs on variables.tf and the file of inputs alone"
        raise ValueError(msg)
    if not _EXPRESSION.fullmatch(expression):
        msg = "console takes a variable or one of its fields"
        raise ValueError(msg)
    _checked(directory, _CONSOLE_FILES)
    return _run(CONSOLE, directory, home, env, stdin=f"{expression}\n".encode())


def unexpected_errors(output: str) -> list[str]:
    """The errors, each with its detail, that a run without credentials does not give."""
    errors = re.split(r"^(?=Error: )", output, flags=re.MULTILINE)[1:]
    return [error for error in errors if not any(p.match(error) for p in _ALLOWED)]


def without_credentials(output: str, *, backend: bool = True) -> bool:
    """Whether the run stopped at the missing credentials and at nothing else.

    ``backend``: the run reached the backend, so its STS call was refused at 127.0.0.1:1.
    With ``encryption.tf`` the key provider stops first and sends nothing (plan, P2).
    """
    return (
        NO_CREDENTIALS in output
        and not unexpected_errors(output)
        and (_STS_REFUSED.search(output) is not None or not backend)
        and "amazonaws.com" not in output
    )


def contract_problems(text: str) -> list[str]:
    """What in ``main.tf`` of the contract could read outside its directory (C11)."""
    return [found.group() for found in _OUTSIDE.finditer(text)]


def contract_files(directory: Path = CONTRACT) -> dict[str, bytes]:
    """The bytes of the contract by the names they get, each file read once and checked:
    exactly the pinned files, no links (C10 a, b; C11)."""
    paths = [directory, *directory.iterdir()]
    if any(path.is_symlink() or path.is_junction() for path in paths) or not all(
        path.is_file() for path in paths[1:]
    ):
        msg = "the contract must have no links"
        raise ValueError(msg)
    if sorted(path.name for path in paths[1:]) != sorted(CONTRACT_FILES):
        msg = "the contract has exactly its pinned files"
        raise ValueError(msg)
    found: dict[str, bytes] = {}
    for name, (target, pin) in CONTRACT_FILES.items():
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != pin:
            msg = f"{name} of the contract is not the pinned file"
            raise ValueError(msg)
        found[target] = data
    if contract_problems(found["main.tf"].decode("utf-8")):
        msg = "main.tf of the contract may read outside its directory"
        raise ValueError(msg)
    return found


def plan_json(home: Path, directory: Path = CONTRACT) -> bytes:
    """``PLAN_COMMANDS`` on the contract in a new directory of the empty ``home``: the bytes
    ``show -json`` wrote, never saved to a file (C10 d, e)."""
    env = isolated_env(home)
    _own_home(home, env)
    files = contract_files(directory)
    work = home / "contract"
    work.mkdir(parents=True)
    for name, data in files.items():
        (work / name).write_bytes(data)
    for args in PLAN_COMMANDS:
        run = _launch(args, work, home, env)
        if run.returncode != 0:
            msg = f"tofu {args[0]} failed:\n{run.stdout_text()}{run.stderr_text()}"
            raise ValueError(msg)
    return run.stdout
