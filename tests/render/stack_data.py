"""The files of the stage acme/shop/dev/files with two buckets, from a lock of modules of the
tests with a made-up digest (plan Z1.5.3a, assumption 4)."""

import re
from collections.abc import Mapping

from infra.adapters.catalog import load_catalogs
from infra.adapters.templates import load_templates
from infra.domain.render import (
    ModulePackage,
    aws_provider,
    module_packages,
    module_sources,
    stack_files,
    stage_modules,
    stage_modules_bytes,
    state_files,
)
from infra.domain.render.template import TEMPLATE_OUTPUTS
from render.render_data import Checked, bucket, stage
from render.state_data import BOOTSTRAP, DEV

DIGEST = "sha256:" + "ab" * 32
COMMIT = "1f" * 20
LOCK = {
    "aws/s3-bucket": ModulePackage(
        "ghcr.io/example/infra-modules", DIGEST, "aws/s3-bucket/v0.1.0", COMMIT
    )
}
MANIFEST = stage_modules_bytes(stage_modules(LOCK))  # modules.yaml of the stage
TWO = (bucket("assets"), bucket("logs-archive", versioning=False, expire=30, noncurrent=None))


def files(
    checked: Checked | None = None,
    templates: Mapping[str, str] | None = None,
    lock: Mapping[str, ModulePackage] = LOCK,
) -> dict[str, str]:
    """The seven files of ``checked`` (the stage with ``TWO`` by default)."""
    checked = checked or stage(*TWO)
    sources = module_sources(module_packages(checked.stack, load_catalogs(), lock, checked.locate))
    provider = aws_provider(checked.stack, checked.tenancy)
    return stack_files(checked.mapping(), provider, sources, templates or load_templates())


def module_lines(main: str) -> list[str]:
    """The lines of ``main`` that open a block ``module`` or give a source."""
    return [line for line in main.split("\n") if re.match(r"\s*(module|source)\b", line)]


def call_lines(
    checked: Checked | None = None, lock: Mapping[str, ModulePackage] = LOCK
) -> list[str]:
    """``module_lines`` of one block per call, labelled with its component, with the source of
    its package (Security W1, impl-rv r1: the grammar sees lines, not blocks)."""
    checked = checked or stage(*TWO)
    sources = module_sources(module_packages(checked.stack, load_catalogs(), lock, checked.locate))
    return [
        line
        for call in checked.mapping().calls
        for line in (f'module "{call.component}" {{', f"  source = {sources[call.module].text}")
    ]


def example_files(templates: Mapping[str, str] | None = None) -> dict[str, str]:
    """Every file of a stage, the files of the state too, with the values of the tests."""
    return state_files(DEV, templates or load_templates()) | files(templates=templates)


def template_files(templates: Mapping[str, str] | None = None) -> dict[str, str]:
    """The text each template of ``TEMPLATES`` gives with the values of the tests, by the name
    of the template: the key of the project with the state of the stage bootstrap (plan
    Z1.5.3b, D1)."""
    bootstrap = state_files(BOOTSTRAP, templates or load_templates())
    environment = example_files(templates)
    return {
        name: (bootstrap if variant == "project" else environment)[output]
        for name, (output, variant) in TEMPLATE_OUTPUTS.items()
    }
