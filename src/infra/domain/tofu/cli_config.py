"""The configuration of the command line of ``tofu`` that every run gets, in one place.

``tofu`` reads the file named by ``TF_CLI_CONFIG_FILE`` instead of the one in the home of the
user. An empty file is not enough: without ``provider_installation`` it still takes providers
from its default directories in the home and in the working directory (``config-file.mdx`` of
OpenTofu 1.13.12, read 2026-12-23). ``direct`` leaves the registry alone.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

CLI_CONFIG: Final = "provider_installation {\n  direct {}\n}\n"
# Read by tofu only when it is exactly "true": a provider needs its signature.
ENFORCE_SIGNATURES: Final[Mapping[str, str]] = MappingProxyType(
    {"OPENTOFU_ENFORCE_GPG_VALIDATION": "true"}
)
