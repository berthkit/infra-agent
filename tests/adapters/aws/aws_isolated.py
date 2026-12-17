"""Generated configurations for the subprocess tests, built around the grammar (plan D30, W5).

The paths of the interpreter and of tmp_path on CI runners may fall outside the
credential_process grammar (e.g. 8.3 names on Windows), so these tests build
``IsolatedAwsConfig`` directly, with quoted paths that botocore splits correctly also when
they hold a space. The generator and the grammar have their own proofs (B25, B34).
"""

import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import IdentityRequest

# The interpreter without the venv launcher: helpers use the standard library only.
PYTHON = Path(getattr(sys, "_base_executable", sys.executable))
HELPER = Path(__file__).resolve().with_name("helper_process.py")
FAKE_WORKER = Path(__file__).resolve().with_name("fake_worker.py")
REGION = "eu-west-1"
ACCOUNT = "111122223333"

# botocore.configloader reads the config file with configparser and no encoding, that is in
# the locale's encoding, like the AWS CLI. The generated files are ASCII, so the locale does
# not change what is read (B25). The Windows CI job sets PYTHONWARNDEFAULTENCODING=1, and
# with filterwarnings = error that EncodingWarning fails every test which lets botocore read
# a config file in the pytest process. Only this one warning, attributed to this one module,
# is let through; the real subprocess runs with -I and never sees the variable.
BOTOCORE_READS_IN_LOCALE = pytest.mark.filterwarnings(
    r"ignore:'encoding' argument not specified:EncodingWarning:botocore\.configloader"
)
# The same for botocore's JSONFileCache, which reads a cached SSO token (Z1.2.4c, the SSO
# tests with a token in the test's home directory).
BOTOCORE_READS_THE_SSO_CACHE_IN_LOCALE = pytest.mark.filterwarnings(
    r"ignore:'encoding' argument not specified:EncodingWarning:botocore\.utils"
)


def helper_command(*args: str | Path) -> str:
    """A credential_process string that runs helper_process.py with ``args``, quoted."""
    return " ".join(f'"{part}"' for part in (PYTHON, "-I", HELPER, *args))


def build(
    profiles: Mapping[str, Mapping[str, str]],
    sessions: Mapping[str, Mapping[str, str]] | None = None,
) -> IsolatedAwsConfig:
    """Write sections as the generator does: sorted keys, LF, a blank line between them."""
    sessions = sessions or {}
    with_region = {
        name: dict(sorted({**values, "region": REGION}.items()))
        for name, values in profiles.items()
    }
    sorted_sessions = {name: dict(sorted(values.items())) for name, values in sessions.items()}
    blocks = [
        f"[profile {name}]\n" + "".join(f"{k} = {v}\n" for k, v in values.items())
        for name, values in with_region.items()
    ]
    blocks += [
        f"[sso-session {name}]\n" + "".join(f"{k} = {v}\n" for k, v in values.items())
        for name, values in sorted_sessions.items()
    ]
    return IsolatedAwsConfig(
        config_text="\n".join(blocks),
        credentials_text="",
        profile="infra",
        end_role_arn=None,
        sso_account_id=None,
        partitions=frozenset({"aws"}),
        expected_sections={"profiles": with_region, "sso_sessions": sorted_sessions},
    )


def process_config(*args: str | Path) -> IsolatedAwsConfig:
    return build({"infra": {"credential_process": helper_command(*args)}})


def sso_config() -> IsolatedAwsConfig:
    return build(
        {
            "infra": {
                "sso_session": "corp",
                "sso_account_id": ACCOUNT,
                "sso_role_name": "AdministratorAccess",
            }
        },
        {"corp": {"sso_start_url": "https://corp.invalid/start", "sso_region": REGION}},
    )


def chain_config(*args: str | Path) -> IsolatedAwsConfig:
    """infra assumes infra-plan with credentials from the helper in source profile infra-1."""
    return build(
        {
            "infra": {
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/infra-plan",
                "source_profile": "infra-1",
            },
            "infra-1": {"credential_process": helper_command(*args)},
        }
    )


def request_for(config: IsolatedAwsConfig, timeout: float = 30) -> IdentityRequest:
    return IdentityRequest.model_validate(
        {
            "region": REGION,
            "stage_account": ACCOUNT,
            "stage_partition": "aws",
            "expected_sections": {k: dict(v) for k, v in config.expected_sections.items()},
            "process_timeout_s": timeout,
        }
    )
