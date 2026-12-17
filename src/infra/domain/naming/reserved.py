"""Component identifiers reserved for the bootstrap stages (plan Z1.3.6, D8; DC8) and the
fixed names of infra's roles (plan Z1.3.6b, D8).

The bootstrap stages have no spec.yaml (ADR-033): infra derives them from project.yaml and
names their resources with the same function as any component. A component of a human's
spec.yaml with one of these identifiers would take their names:

- ``log``: the bucket of the decision log, one per project (ADR-017; plan Z1.11.7h, D7);
- ``state``: the KMS key of the state of an environment, ``{client}-{project}-{env}-state``
  (ADR-040). It lies in the stage ``bootstrap`` in the account of the backend, so it equals
  the base name of a component ``state`` of that environment when the environment's account
  is the account of the backend (research Z1.3.6; golden ``tests/golden/names.jsonl``);
- ``trail``: the CloudTrail trail with its own bucket in ``aws/account-baseline`` (ADR-006).

Z1.4.2 (with the module of the buckets, which takes ``log`` and ``state`` as they are here)
and Z1.4.13 complete the list before the first apply. Adding an identifier after the launch
is an incompatible change (ADR-022): it can hit an existing component.
"""

from typing import Final

__all__ = ["BOOTSTRAP_COMPONENTS", "FIXED_ROLE_NAMES"]

BOOTSTRAP_COMPONENTS: Final = frozenset({"log", "state", "trail"})

# The fixed names of the roles of infra in the accounts of a project: infra-plan,
# infra-log-writer and infra-breakglass (ADR-016), infra-migrate (ADR-016, ADR-053), and
# infra-discover and infra-apply, which ADR-016 names for later. A name of names.lock.yaml
# equal to one of them is NAMES-LOCK-003 (plan Z1.3.6b, D8): the lock never names a role of
# infra as a resource of a component. A computed name has at least three '-' and cannot
# equal any of them. The guard keeps its own PLAN_ROLE (domain/guard/aws_rules.py); a test
# holds it in this list. Z1.4.2 completes the list with the roles of the bootstrap.
FIXED_ROLE_NAMES: Final = frozenset(
    {
        "infra-apply",
        "infra-breakglass",
        "infra-discover",
        "infra-log-writer",
        "infra-migrate",
        "infra-plan",
    }
)
