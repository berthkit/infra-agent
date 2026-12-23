# Bootstrap specification

The bootstrap stages (`bootstrap` and `bootstrap-<environment>`) have no `spec.yaml`: `infra` computes their specification from [`client.yaml`](client.md) and [`project.yaml`](project.md). It is a normalized projection of the fields of `project.yaml`, not the inputs of the modules, so `spec_hash` covers every field a bootstrap module can read. [`infra spec show`](../commands/spec-show.md) prints it. No file holds this specification in this version.

## Stages

- `bootstrap`: always, in the backend account. It has the whole project and the components `log`, `state` and `trail`.
- `bootstrap-<environment>`: for each environment in an AWS account other than the backend account. It has `metadata`, the backend **without** the budget, the lists of AWS people, only its own environment without the section `scaleway`, and of the components only `trail`.

An environment with only a `scaleway` section has no stage of its own: the part of the EU provider belongs to `bootstrap` ([below](#the-eu-provider)). An environment in the backend account has none either: its bootstrap resources are in `bootstrap`. The components `log`, `state` and `trail` are reserved: in a human's `spec.yaml` they give `SPEC-COMPONENT-002`.

## Fields and canonical form

```text
apiVersion "infra/v0", kind "Bootstrap"
metadata: client (from client.yaml), project, stage, owner
spec:
  backend: type, account, region, budget (only in "bootstrap")
  environments: {<environment>: production, aws {account, region} or null,
                  scaleway {project_id, region} (only in "bootstrap", if present), budget,
                  monitoring {routes [{type, address}]} (if present)}
  identities: aws {plan_assumers, apply, bootstrap_admins, break_glass},
              scaleway {organization_id, operators [{user_id}], apply [{user_id}],
                        bootstrap_admins [{user_id}]} (only in "bootstrap", if present)
  components: [{name}]
  monitoring: allowed_recipients {domains, addresses} (if present),
              routes [{type, address}] (if the section is present)
```

The canonical form and `spec_hash` are as in [spec.md](spec.md#canonical-form-and-spec_hash). The lists of AWS people are sorted by (account, kind, name), the lists of the EU provider by `user_id`, components by name, routes by (type, address), and the domains and addresses of the allow-list by value. The order of entries and keys, comments, quotes and the notation of a number in `project.yaml` therefore do not change `spec_hash`.

No field has a default except the budget of the backend, the `scaleway` sections and the `monitoring` sections (with the allow-list of recipients), so every other field is always in `spec_hash`. A project without those two kinds of sections does not have them in its specification, and they do not affect its `spec_hash`. An empty list `domains` or `addresses` is the default, so it does not change `spec_hash`.

## Field classes

Every field of `project.yaml` has one class:

- `trust`: a change blocks the commands of other stages until the bootstrap package is applied;
- `warning`: a change gives a warning and sends the bootstrap back to `expanded`;
- `outside`: not in the specification.

`*` is the key of an environment, in `bootstrap-<environment>` only its own environment; `—` means that the field is not in the specification of the stage.

| Field of `project.yaml` | Class | `bootstrap` | `bootstrap-<environment>` |
| --- | --- | --- | --- |
| `apiVersion` | outside | — | — |
| `kind` | outside | — | — |
| `metadata.id` | trust | `metadata.project` | `metadata.project` |
| `metadata.owner` | warning | `metadata.owner` | `metadata.owner` |
| `backend.type` | trust | `spec.backend.type` | `spec.backend.type` |
| `backend.account` | trust | `spec.backend.account` | `spec.backend.account` |
| `backend.region` | trust | `spec.backend.region` | `spec.backend.region` |
| `backend.budget.amount` | warning | `spec.backend.budget.amount` | — |
| `backend.budget.currency` | warning | `spec.backend.budget.currency` | — |
| `environments` | trust | `spec.environments` | `spec.environments` |
| `environments.*.production` | trust | `spec.environments.*.production` | `spec.environments.*.production` |
| `environments.*.aws.account` | trust | `spec.environments.*.aws.account` | `spec.environments.*.aws.account` |
| `environments.*.aws.region` | trust | `spec.environments.*.aws.region` | `spec.environments.*.aws.region` |
| `environments.*.budget.amount` | warning | `spec.environments.*.budget.amount` | `spec.environments.*.budget.amount` |
| `environments.*.budget.currency` | warning | `spec.environments.*.budget.currency` | `spec.environments.*.budget.currency` |
| `identities.aws.plan_assumers` | trust | `spec.identities.aws.plan_assumers` | `spec.identities.aws.plan_assumers` |
| `identities.aws.apply` | trust | `spec.identities.aws.apply` | `spec.identities.aws.apply` |
| `identities.aws.bootstrap_admins` | trust | `spec.identities.aws.bootstrap_admins` | `spec.identities.aws.bootstrap_admins` |
| `identities.aws.break_glass` | trust | `spec.identities.aws.break_glass` | `spec.identities.aws.break_glass` |
| `environments.*.scaleway.project_id` | trust | `spec.environments.*.scaleway.project_id` | — |
| `environments.*.scaleway.region` | trust | `spec.environments.*.scaleway.region` | — |
| `identities.scaleway.organization_id` | trust | `spec.identities.scaleway.organization_id` | — |
| `identities.scaleway.operators[].user_id` | trust | `spec.identities.scaleway.operators[].user_id` | — |
| `identities.scaleway.operators[].application_id` | outside | — | — |
| `identities.scaleway.apply` | trust | `spec.identities.scaleway.apply` | — |
| `identities.scaleway.bootstrap_admins` | trust | `spec.identities.scaleway.bootstrap_admins` | — |
| `monitoring.routes` | warning | `spec.monitoring.routes` | `spec.monitoring.routes` |
| `monitoring.allowed_recipients.domains` | warning | `spec.monitoring.allowed_recipients.domains` | `spec.monitoring.allowed_recipients.domains` |
| `monitoring.allowed_recipients.addresses` | warning | `spec.monitoring.allowed_recipients.addresses` | `spec.monitoring.allowed_recipients.addresses` |
| `environments.*.monitoring.routes` | warning | `spec.environments.*.monitoring.routes` | `spec.environments.*.monitoring.routes` |

- The row `environments` is the set of keys (an environment added or removed).
- Lists of people are compared as sets of entries. A list whose entries have fields of different classes has a row per field of an entry (`<list>[].<field>`), and in the specification its entries are compared with only their `trust` fields. Removing a whole section with lists of people counts as removing each person (`BOOTSTRAP-TRUST-002`).
- `application_id` is an output field: a human fills it in after the apply of the bootstrap, and adding, changing or removing it does not change `spec_hash`.
- The fixed part of the specification (`apiVersion`, `kind`, `metadata.client`, `metadata.stage`, `spec.components`) does not come from `project.yaml`. A difference in it, or in a field without a row, counts as a `trust` field.
- The budgets of all environments are in `bootstrap` too, so a change of the budget of an environment in another account sends both its `bootstrap-<environment>` and `bootstrap` back to `expanded`.
- The routes of the project and the allow-list of recipients are in both kinds of stages; the routes of an environment (an override) are in the stage that has this environment. The projection does not fill in the default of an environment without its own routes. A change of the project's routes or of the allow-list therefore gives a warning in every bootstrap stage, also in a `bootstrap-<environment>` whose environment has its own routes. Adding or removing the whole section `monitoring` is a `warning` change too.

## The EU provider

The part of the EU provider (the sections `environments.<environment>.scaleway` and `identities.scaleway` without `application_id`) belongs to the stage `bootstrap`: the bootstrap at the EU provider is added to a bootstrap verified in AWS; one plan for the first bootstrap of both clouds is not supported. `bootstrap-<environment>` does not have this part.

No package applies this part in this version, so a stage whose specification has it gives the block `BOOTSTRAP-PLATFORM-001` (exit code 2) instead of the specification, also for an environment with both `aws` and `scaleway`. It blocks the stage `bootstrap` of every project with a part of the EU provider; `bootstrap-<environment>` of AWS accounts still works. The message lists the sections (keys of environments and names of fields, without values): the AWS bootstrap of the project works again after they are removed from `project.yaml`, together with an environment left without a cloud.

The account guard already checks this stage at the EU provider: the first bootstrap on the key of a bootstrap administrator, every later one on the plan key ([the two runs](client.md#the-two-runs-of-the-bootstrap-stage)). An operator cannot be added on the key of an administrator after the first bootstrap in this version. Deleting the plan applications to return to the first run is a way out only after an interrupted apply.

The projection is computed already, so a change of the people, the organization, the project or the region at the EU provider changes the `spec_hash` of the stage `bootstrap`.

## Classification of changes

The specification of a stage is compared with its last confirmed reference point (a specification confirmed by the decision log). No command in this version makes this comparison yet. The result is one of the [`BOOTSTRAP` codes](../codes.md#bootstrap-codes):

- no confirmed reference point (no file, a file that does not match the log, an unreadable file, no access to the log) always blocks (`BOOTSTRAP-REFERENCE-001`), also without a change;
- a change of a `trust` field blocks (`BOOTSTRAP-TRUST-001`). A person removed from a list has a separate code (`BOOTSTRAP-TRUST-002`), because the role in the cloud trusts that person until the package is applied. A change of the backend or of `metadata.id` has to be reverted;
- a change of a `warning` field gives a warning (`BOOTSTRAP-CHANGE-001`). The warning holds against the last confirmed reference point: rendering the bootstrap again before the package is applied may give a block.

## Changes of the format

A change of the shape of the model, the projection to stages, the fixed part or the sorting changes the `spec_hash` of the bootstrap of every project, and after the first release it sends the bootstrap of every client back to `expanded`. Such a change needs a row in the [register of contract changes](README.md#register-of-contract-changes) and a deliberate update of the golden files in `tests/golden/bootstrap/`.
