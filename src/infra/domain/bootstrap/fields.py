"""The classes of the fields of project.yaml for the bootstrap stages (plan Z1.3.10b, D4;
ADR-033 with its change of 2026-12-01).

One row per leaf of ``Project`` (aliases; ``*`` for a key of a map; a list of humans is one
row, compared as a set; ``environments`` alone is the set of its keys). A list whose entries
have leaves of different classes has a row per leaf of an entry, ``<list>[].<leaf>``; its
place in the specification is the list, compared as a set of the entries' leaves there
(plan Z1.2.8b, W20). Each row has a class
and its place in the specification of ``bootstrap`` and of ``bootstrap-<environment>``
(None: not there). A test holds the table against the model in both directions, so a new
field of project.yaml needs a row, and a row needs a field.

- ``trust``: what the roles of the bootstrap trust; a change blocks the other stages until
  the bootstrap package is applied;
- ``warning``: a change sends the bootstrap back to rolled out, without a block;
- ``outside``: not in the specification (the envelope of the format).

A difference that no row explains (the fixed part of the specification, a field without a
row) counts as ``trust`` in ``classify``.
"""

from dataclasses import dataclass
from typing import Literal

from infra.domain.bootstrap.spec import BOOTSTRAP

FieldClass = Literal["trust", "warning", "outside"]


@dataclass(frozen=True)
class FieldRow:
    field: str  # the path in project.yaml
    klass: FieldClass
    bootstrap: str | None  # the path in the specification of bootstrap
    environment: str | None  # the path in the specification of bootstrap-<environment>

    def at(self, stage: str) -> str | None:
        return self.bootstrap if stage == BOOTSTRAP else self.environment


def _same(field: str, klass: FieldClass, at: str) -> FieldRow:
    return FieldRow(field, klass, at, at)


FIELDS: tuple[FieldRow, ...] = (
    FieldRow("apiVersion", "outside", None, None),
    FieldRow("kind", "outside", None, None),
    _same("metadata.id", "trust", "metadata.project"),
    _same("metadata.owner", "warning", "metadata.owner"),
    _same("backend.type", "trust", "spec.backend.type"),
    _same("backend.account", "trust", "spec.backend.account"),
    _same("backend.region", "trust", "spec.backend.region"),
    # Only bootstrap reads the backend's budget (plan D7).
    FieldRow("backend.budget.amount", "warning", "spec.backend.budget.amount", None),
    FieldRow("backend.budget.currency", "warning", "spec.backend.budget.currency", None),
    # bootstrap-<environment> holds its own environment only: "*" is that environment.
    _same("environments", "trust", "spec.environments"),
    _same("environments.*.production", "trust", "spec.environments.*.production"),
    _same("environments.*.aws.account", "trust", "spec.environments.*.aws.account"),
    _same("environments.*.aws.region", "trust", "spec.environments.*.aws.region"),
    _same("environments.*.budget.amount", "warning", "spec.environments.*.budget.amount"),
    _same("environments.*.budget.currency", "warning", "spec.environments.*.budget.currency"),
    *(
        _same(f"identities.aws.{name}", "trust", f"spec.identities.aws.{name}")
        for name in ("plan_assumers", "apply", "bootstrap_admins", "break_glass")
    ),
    # The EU provider (plan Z1.2.8b, D18): bootstrap only, since bootstrap-<environment> is
    # the stage of an AWS account (ADR-029 A6). application_id is an output field, written
    # after the bootstrap's apply: outside the specification and spec_hash.
    *(
        FieldRow(
            f"environments.*.scaleway.{name}", "trust", f"spec.environments.*.scaleway.{name}", None
        )
        for name in ("project_id", "region")
    ),
    FieldRow(
        "identities.scaleway.organization_id",
        "trust",
        "spec.identities.scaleway.organization_id",
        None,
    ),
    FieldRow(
        "identities.scaleway.operators[].user_id",
        "trust",
        "spec.identities.scaleway.operators[].user_id",
        None,
    ),
    FieldRow("identities.scaleway.operators[].application_id", "outside", None, None),
    *(
        FieldRow(f"identities.scaleway.{name}", "trust", f"spec.identities.scaleway.{name}", None)
        for name in ("apply", "bootstrap_admins")
    ),
    # Notification routes and the list of allowed recipients (plan Z1.3.7, D4, D5; ADR-033):
    # both kinds of stage, as written, so the project's routes are in bootstrap-<env> too.
    _same("monitoring.routes", "warning", "spec.monitoring.routes"),
    *(
        _same(
            f"monitoring.allowed_recipients.{name}",
            "warning",
            f"spec.monitoring.allowed_recipients.{name}",
        )
        for name in ("domains", "addresses")
    ),
    _same("environments.*.monitoring.routes", "warning", "spec.environments.*.monitoring.routes"),
)
# The parts of the specification that come from no field of project.yaml.
FIXED_PART = ("apiVersion", "kind", "metadata.client", "metadata.stage", "spec.components")
# Fields whose change is reverted rather than applied (ADR-023; review r1, condition 4).
NEVER_CHANGED = frozenset({"metadata.id", "backend.type", "backend.account", "backend.region"})

__all__ = ["FIELDS", "FIXED_PART", "NEVER_CHANGED", "FieldClass", "FieldRow"]
