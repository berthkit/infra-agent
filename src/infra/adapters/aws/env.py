"""The environment of the guard's subprocess and of tofu in an AWS stage (plan Z1.2.4, D3).

One list for both (H8): ``BASE_ENV`` of the runner without the CA and proxy variables,
because Go 1.27 reads ``SSL_CERT_*`` on every system (F74) and CA and proxy need an
approval (H3). The four variables set on top point both SDKs at the generated files.

``aws_tool_env`` gives tofu exactly what the subprocess had (B28). Outside
``infra.adapters.aws`` nothing in ``src/infra/`` may refer to it, to ``aws_set_env``, to
``AWS_STAGE_ENV`` or to ``DROPPED``:
in ``app/`` the only way to it is ``AwsConfigStore.tool_env`` in ``guard_aws`` (Z1.2.4c),
so no environment for tofu leaves without the identity guard (D27, B38).
"""

from typing import Final

from infra.adapters.tools.runner import BASE_ENV
from infra.ports.aws_identity import IsolatedPaths, ToolEnv

DROPPED: Final = frozenset(
    {
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    }
)
AWS_STAGE_ENV: Final[tuple[str, ...]] = tuple(name for name in BASE_ENV if name not in DROPPED)
PROFILE: Final = "infra"


def aws_set_env(paths: IsolatedPaths) -> dict[str, str]:
    """The variables set on top of ``AWS_STAGE_ENV``: the generated files and the profile."""
    return {
        "AWS_CONFIG_FILE": str(paths.config_file),
        "AWS_SHARED_CREDENTIALS_FILE": str(paths.credentials_file),
        "AWS_PROFILE": PROFILE,
        "AWS_EC2_METADATA_DISABLED": "true",
    }


def aws_tool_env(paths: IsolatedPaths) -> ToolEnv:
    """The environment of tofu in this command: the subprocess's list and files (B28)."""
    return ToolEnv(base_env=AWS_STAGE_ENV, set_env=aws_set_env(paths))
