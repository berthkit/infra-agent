"""The files of a stage beside its state: ``versions.tf``, ``providers.tf``, ``variables.tf``,
``main.tf``, ``outputs.tf``, ``inputs.auto.tfvars.json`` and the lock of its providers,
``.terraform.lock.hcl`` (ADR-005, ADR-007, ADR-011, ADR-020, ADR-044, ADR-045; plan
Z1.5.3a, D1-D5, D9; plan Z1.5.7).

Every value of spec.yaml, project.yaml and client.yaml goes to the file of inputs, and the
``.tf`` files hold structure only: labels from identifiers, references ``var.…``, types,
the sources of modules and the literals of infra. So two stages that differ in values only
have the same ``.tf`` files. ``variables.tf``, ``main.tf`` and the file of inputs come from
the same fields of each ``ModuleCall``; ``main.tf`` gets pairs of a name and an expression,
so an input that is an expression (Z1.5.4a) needs no change of the templates (D9).

The source of a module comes from the lock of modules of this release of infra
(``src/infra/modules.lock.yaml``, plan Z1.5.1a), by the exact module of the catalogue
(``ModuleCall`` checks only its form). A module without an entry blocks the render with
``RENDER-SUPPORT-001``. Errors never repeat a value (invariant 8).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue

from infra.domain.catalog.models import Catalogs, ModuleSupport
from infra.domain.human_file import Locate
from infra.domain.naming.tags import stack_tags
from infra.domain.render.calls import StageMapping
from infra.domain.render.hcl import (
    OCI_REPOSITORY,
    HclText,
    attribute_names,
    input_reference,
    input_type,
    label,
    literal,
    module_source,
    variable_label,
)
from infra.domain.render.mapping.stage import NO_PACKAGE, SOURCE, UNSUPPORTED
from infra.domain.render.providers import (
    AWS_PROVIDER,
    AWS_PROVIDER_VERSION,
    PROVIDER_LOCK_FILE,
    lock_file,
)
from infra.domain.render.template import HclValue, render_template
from infra.domain.results import Blocked, Finding
from infra.domain.serialization import dumps_json
from infra.domain.spec.models import Stack
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import aws_partition

__all__ = [
    "AWS_PROVIDER_VERSION",
    "INPUTS_FILE",
    "MODULE_REGISTRIES",
    "MODULE_TAG",
    "TOOL_VARIABLES",
    "AwsProvider",
    "ModulePackage",
    "aws_provider",
    "module_packages",
    "module_sources",
    "stack_files",
]

# The variables of infra, sorted, before those of the components; none starts with
# component_, and their names are the attributes of the provider.
TOOL_VARIABLES: Final = ("allowed_account_ids", "default_tags", "region")
INPUTS_FILE: Final = "inputs.auto.tfvars.json"

# The git tag of a release of a module in infra-modules, <platform>/<module>/v<semver>; the
# generator of the lock holds the same pattern (tests/tools/lockgen/test_modules.py).
MODULE_TAG: Final = (
    r"(aws|scaleway)/[a-z0-9][a-z0-9-]{1,62}/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
)
# The hosts a package of a module may come from (Security D3 of plan Z1.5.3a).
MODULE_REGISTRIES: Final = frozenset({"ghcr.io"})

_REPOSITORY: Final = re.compile(OCI_REPOSITORY)
_DIGEST: Final = re.compile(r"sha256:[0-9a-f]{64}")
_TAG: Final = re.compile(MODULE_TAG)
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_ACCOUNT: Final = re.compile(r"[0-9]{12}")


@dataclass(frozen=True)
class ModulePackage:
    """A module in an OCI registry, ``oci://<repository>//<module>?digest=<digest>``: an
    entry of the lock of modules of infra (ADR-005), with the release it was published from."""

    repository: str  # <registry>/<repository>, e.g. ghcr.io/<organisation>/infra-modules
    digest: str  # sha256:<64 hex>
    tag: str  # the git tag of the release, MODULE_TAG
    commit: str  # the commit of the tag, 40 hex

    def __post_init__(self) -> None:
        if not (
            all(type(v) is str for v in (self.repository, self.digest, self.tag, self.commit))
            and _REPOSITORY.fullmatch(self.repository)
            and self.repository.split("/", 1)[0] in MODULE_REGISTRIES
            and _DIGEST.fullmatch(self.digest)
            and _TAG.fullmatch(self.tag)
            and _COMMIT.fullmatch(self.commit)
        ):
            msg = (
                "a package of a module needs a repository of an allowed registry, a digest "
                "sha256, the tag of a release and its commit"
            )
            raise ValueError(msg)


@dataclass(frozen=True)
class AwsProvider:
    """The values of ``provider "aws"``, all of them for the file of inputs."""

    region: str  # spec.region
    account: str  # of the environment in project.yaml: the account of the credentials (ADR-007)
    tags: Mapping[str, str]  # stack_tags

    def __post_init__(self) -> None:
        if not (
            type(self.account) is str
            and _ACCOUNT.fullmatch(self.account)
            and type(self.region) is str
            and aws_partition(self.region) is not None
            and all(type(k) is str and type(v) is str for k, v in self.tags.items())
        ):
            msg = "the provider of AWS needs an account of 12 digits, a region and text tags"
            raise ValueError(msg)


def aws_provider(stack: Stack, tenancy: Tenancy) -> AwsProvider:
    """The provider of a stage of an AWS environment of the project; ``ValueError`` for a
    stage of another platform or an environment without an account of AWS."""
    environment = tenancy.project.environments.get(stack.metadata.environment)
    if stack.spec.cloud != "aws" or environment is None or environment.aws is None:
        msg = "the stage is no stage of an AWS environment of the project"
        raise ValueError(msg)
    tags = stack_tags(
        client=tenancy.client.metadata.id,
        project=tenancy.project.metadata.id,
        environment=stack.metadata.environment,
        stage=stack.metadata.stage,
        owner=stack.metadata.owner,
    )
    return AwsProvider(stack.spec.region, environment.aws.account, tags)


def module_packages(
    stack: Stack, catalogs: Catalogs, lock: Mapping[str, ModulePackage], locate: Locate
) -> Mapping[str, ModulePackage]:
    """The package of the module of every component of the stage, by module: the one place
    that decides them, for ``main.tf`` and for ``modules.yaml`` (plan Z1.5.1b, D5).

    ``stack`` passed ``stage_mapping``, so every type has a module in the catalogue. Raises
    ``Blocked`` (``RENDER-SUPPORT-001``) at the type of every component whose module has no
    package in ``lock``: nothing of the stage is rendered."""
    catalog = catalogs[stack.spec.cloud]
    found: dict[str, ModulePackage] = {}
    missing: list[Finding] = []
    for index, component in enumerate(stack.spec.components):
        supported = catalog.components[component.type].supported
        if not isinstance(supported, ModuleSupport):
            msg = "a component without a module in the catalogue must not reach the packages"
            raise ValueError(msg)
        package = lock.get(supported.module)
        if package is None:
            missing.append(
                Finding(
                    source=SOURCE,
                    severity="blocked",
                    code=UNSUPPORTED,
                    message=NO_PACKAGE,
                    location=locate(("spec", "components", index, "type")),
                )
            )
        elif type(package) is not ModulePackage:
            msg = "an entry of the lock of modules must be a package of a module"
            raise ValueError(msg)
        else:
            found[supported.module] = package
    if missing:
        raise Blocked(*missing)
    return found


def module_sources(packages: Mapping[str, ModulePackage]) -> Mapping[str, HclText]:
    """The source of each module of ``module_packages``, by module."""
    return {
        module: module_source(f"oci://{package.repository}//{module}?digest={package.digest}")
        for module, package in packages.items()
    }


def stack_files(
    mapping: StageMapping,
    provider: AwsProvider,
    sources: Mapping[str, HclText],
    templates: Mapping[str, str],
) -> dict[str, str]:
    """The text of the seven files by name.

    ``ValueError`` (a bug of infra) for a module without a source and for inputs that are
    not exactly the fields of the calls, in their order."""
    variables: list[HclValue] = []
    modules: list[HclValue] = []
    inputs: dict[str, JsonValue] = {}
    for call in mapping.calls:
        names = tuple(name for name, _ in call.fields)
        padded = attribute_names(names)
        types = (input_type(field.type) for _, field in call.fields)
        references = (input_reference(call.component, name) for name in names)
        if call.module not in sources:
            msg = "a module of the stage has no source"
            raise ValueError(msg)
        values = mapping.inputs.get(call.variable)
        if values is None or list(values) != list(names):
            msg = "the inputs of a component are not the fields of its call"
            raise ValueError(msg)
        variables.append((variable_label(call.component), tuple(zip(padded, types, strict=True))))
        modules.append(
            (
                label(call.component),
                sources[call.module],
                tuple(zip(padded, references, strict=True)),
            )
        )
        inputs[call.variable] = dict(values)
    if set(mapping.inputs) != set(inputs):
        msg = "the inputs of the stage are not the ones of its calls"
        raise ValueError(msg)
    inputs |= {
        "allowed_account_ids": [provider.account],
        "default_tags": dict(provider.tags),
        "region": provider.region,
    }
    version = literal(AWS_PROVIDER_VERSION)
    return {
        PROVIDER_LOCK_FILE: lock_file(AWS_PROVIDER),
        INPUTS_FILE: dumps_json(inputs),
        "main.tf": render_template(templates, "main.tf", {"modules": tuple(modules)}),
        "outputs.tf": render_template(templates, "outputs.tf", {}),
        "providers.tf": render_template(templates, "providers.tf", {}),
        "variables.tf": render_template(
            templates, "variables.tf", {"components": tuple(variables)}
        ),
        "versions.tf": render_template(templates, "versions.tf", {"aws_version": version}),
    }
