"""Checked stages for the tests of the renderer: a stage with buckets only, of two clients that
differ in every value, and one of the EU provider (plan Z1.5.2a, research F23)."""

from dataclasses import dataclass, replace
from functools import cache
from typing import Any

from infra.adapters.catalog import load_catalogs
from infra.domain.human_file import Locate, locator
from infra.domain.naming import LOCK_PATH, NamesLock
from infra.domain.render import StageMapping, stage_mapping
from infra.domain.spec.check import SPEC, check_stack_text, stack_in
from infra.domain.spec.models import Stack
from infra.domain.spec.rules import StageDirs, stage_dirs
from infra.domain.tenancy.check import (
    Tenancy,
    check_accounts,
    check_client,
    check_project,
    check_text,
    tenancy_of,
)
from infra.domain.tenancy.models import Client, Project
from spec.spec_repo import ROOT, TODAY, tenancy
from tenancy.tenancy_repo import CLIENT, PROJECT

ACCOUNT, REGION = "123456789012", "eu-west-1"  # dev of shop in the fixture s3
# Another client, project and account: every value marks itself in a wrong place.
OTHER = {"acme": "globex", "shop": "crm", ACCOUNT: "444455556666", "platform-team": "data-team"}
OTHER_REGION = "eu-central-1"
PATH = "projects/shop/envs/dev/stages/files/spec.yaml"
FILES = (CLIENT, PROJECT)


def bucket(
    name: str, *, versioning: bool = True, expire: int | None = None, noncurrent: int | None = 30
) -> str:
    def days(value: int | None) -> str:
        return "null" if value is None else str(value)

    return (
        f'    - type: "bucket"\n      name: "{name}"\n      versioning: {str(versioning).lower()}\n'
        f"      lifecycle:\n        expireAfterDays: {days(expire)}\n"
        f"        noncurrentExpireAfterDays: {days(noncurrent)}\n"
    )


def stage_text(*components: str, region: str = REGION) -> str:
    return (
        'apiVersion: "infra/v0"\nkind: "Stack"\nmetadata:\n  client: "acme"\n  project: "shop"\n'
        '  environment: "dev"\n  stage: "files"\n  owner: "platform-team"\nspec:\n'
        f'  cloud: "aws"\n  region: "{region}"\n  dataClass: "internal"\n  components:\n'
        + "".join(components)
    )


def _other(text: str) -> str:
    for old, new in OTHER.items():
        text = text.replace(old, new)
    return text


@cache
def other_tenancy() -> Tenancy:
    client, project = (_other((ROOT / name).read_text(encoding="utf-8")) for name in FILES)
    parsed = check_project(check_text(project, _other(PROJECT), Project), "crm")
    return tenancy_of(
        check_client(check_text(client, CLIENT, Client)), check_accounts(parsed, {}, {}), "crm"
    )


@dataclass(frozen=True)
class Checked:
    """A stage after ``stack_in``, with what the caller of the mapping has beside it."""

    stack: Stack
    tenancy: Tenancy
    dirs: StageDirs
    locate: Locate
    path: str

    def mapping(self, lock: NamesLock | None = None) -> StageMapping:
        return stage_mapping(
            self.stack,
            self.tenancy,
            load_catalogs(),
            self.dirs,
            lock=lock,
            lock_path=self.path.replace("spec.yaml", LOCK_PATH),
            locate=self.locate,
        )

    def with_components(self, *components: Any) -> Checked:
        """The stage with ``components`` as they are, past every check of spec.yaml."""
        spec = self.stack.spec.model_copy(update={"components": components})
        return replace(self, stack=self.stack.model_copy(update={"spec": spec}))


def checked(text: str, path: str, own: Tenancy) -> Checked:
    check = check_stack_text(text, path)
    stack = stack_in(check, own, load_catalogs(), today=TODAY).value
    parsed, dirs = check[2], stage_dirs(path)
    assert parsed is not None and dirs is not None
    return Checked(stack, own, dirs, locator(parsed, SPEC), path)


def stage(*components: str, region: str = REGION) -> Checked:
    """The stage ``files`` of acme/shop/dev with ``components``."""
    return checked(stage_text(*components, region=region), PATH, tenancy())


def other_stage(*components: str) -> Checked:
    """The same stage of the other client, in another account and region."""
    text = stage_text(*components, region=OTHER_REGION)
    return checked(_other(text), _other(PATH), other_tenancy())
