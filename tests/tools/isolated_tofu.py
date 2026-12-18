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

``tofu`` runs only through ``init``, only on a directory with the files of infra (by name):
an ``encryption`` block with ``key_provider "external"`` runs a command at ``init``.
"""

import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from infra.adapters.tools.doctor import check_tools
from infra.adapters.tools.runner import run_tool

CLOSED: Final = "http://127.0.0.1:1"  # nobody should listen on port 1
_ENDPOINTS: Final = ("", "_STS", "_KMS", "_S3", "_IAM", "_DYNAMODB")
# The only names a test may add, to prove that a credential fails the check (T9). Any other
# name could switch a layer off without being one of its variables (plan-rv-security, R2).
LEAKS: Final = frozenset({"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"})
NO_CREDENTIALS: Final = "No valid credential sources found"
# aws_kmz: the unknown type of T8, which tofu refuses before any key provider runs.
_OTHER_PROVIDER: Final = re.compile(r'key_provider(?! "aws_km[sz]" "|\.aws_kms\.)')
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


def init(directory: Path, home: Path, leak: Mapping[str, str] = {}) -> tuple[int, str]:
    """``tofu init`` of ``directory`` with ``home`` as its home: exit code and output.

    ``leak`` adds invented keys, only for the test that proves the check stops.
    """
    if not set(leak) <= LEAKS:
        msg = "leak takes only invented AWS keys"
        raise ValueError(msg)
    if home.resolve() == Path.home().resolve():
        msg = "the child must not get the home of the tests"
        raise ValueError(msg)
    env = isolated_env(home) | dict(leak)
    homes = [env.get(name) for name in ("HOME", "USERPROFILE")]
    if (home.exists() and any(home.iterdir())) or homes != [str(home)] * 2:
        msg = "the child must get an empty home of its own"
        raise ValueError(msg)
    paths = list(directory.iterdir())
    names = {path.name for path in paths} - {"backend.tf", "encryption.tf"}
    if names or any(_OTHER_PROVIDER.search(path.read_text(encoding="utf-8")) for path in paths):
        msg = "tofu runs only on the files infra wrote"
        raise ValueError(msg)
    home.mkdir(exist_ok=True)
    (home / "tofurc").write_text("", encoding="utf-8")
    (check,) = check_tools(names=["tofu"])
    assert check.launch is not None, check.finding
    run = run_tool(
        check.launch.executable,
        [*check.launch.prefix, "init", "-input=false", "-no-color"],
        cwd=directory,
        timeout=180.0,
        inherit=(),
        base_env=("SYSTEMROOT",) if sys.platform == "win32" else (),
        set_env=env,
    )
    return run.returncode, run.stdout_text() + run.stderr_text()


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
