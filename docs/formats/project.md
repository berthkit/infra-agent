# project.yaml

The file `projects/<project>/project.yaml` in the client repository. It says **what one project uses**: the state backend, the environments with their accounts or Scaleway projects, and the roles of people. Every account, organization, Scaleway project and region must be allowed in [`client.yaml`](client.md) (`TENANCY-SCOPE-001`). Model: `src/infra/domain/tenancy/models.py` (`Project`), JSON schema: `tests/golden/project.schema.json`.

## Example

```yaml
apiVersion: "infra/v0"
kind: "Project"
metadata:
  id: "shop"                       # equal to the name of the project's directory
  owner: "platform-team"           # the owning team or role (tag infra:owner)
backend:                           # does not change after bootstrap
  type: "s3"
  account: "012345678901"
  region: "eu-central-1"
  budget: {amount: 50, currency: "USD"}       # monthly budget of the backend account
environments:
  dev:
    production: false
    aws: {account: "123456789012", region: "eu-west-1"}
    budget: {amount: 300, currency: "USD"}    # monthly budget of the environment
  prod:
    production: true
    aws: {account: "111122223333", region: "eu-central-1"}
    budget: {amount: 1000, currency: "USD"}
    monitoring:                    # routes of the environment; they replace the project's routes
      routes: [{type: "email", address: "prod-alerts@example.com"}]
  eu:                              # an environment at the EU provider (at most one)
    production: false
    scaleway: {project_id: "0b000000-0000-4000-8000-000000000001", region: "fr-par"}
    budget: {amount: 200, currency: "USD"}
identities:
  aws:
    plan_assumers:                 # who can assume the role infra-plan
      - {account: "123456789012", permission_set: "InfraOperator"}
      - {account: "012345678901", permission_set: "AdministratorAccess"}
      - {account: "123456789012", role: "ci/infra-reader"}
    apply:                         # who runs apply; every entry also in plan_assumers
      - {account: "123456789012", permission_set: "InfraOperator"}
    bootstrap_admins:              # the first apply of bootstrap; every entry also in plan_assumers
      - {account: "012345678901", permission_set: "AdministratorAccess"}
    break_glass:                   # the emergency role in the backend account
      - {account: "012345678901", permission_set: "InfraBreakGlass"}
  scaleway:                        # people at the EU provider (identifiers, not keys)
    organization_id: "0a000000-0000-4000-8000-000000000001"
    operators:                     # who plans; application_id is added after bootstrap
      - {user_id: "0c000000-0000-4000-8000-000000000001", application_id: "0d000000-0000-4000-8000-000000000001"}
      - {user_id: "0c000000-0000-4000-8000-000000000002"}
    apply:                         # who runs apply; every entry also in operators
      - {user_id: "0c000000-0000-4000-8000-000000000001"}
    bootstrap_admins:              # separate users, outside operators and apply
      - {user_id: "0c000000-0000-4000-8000-000000000003"}
monitoring:                        # notifications (below, "Notifications")
  allowed_recipients:              # the only allowed recipients
    domains: ["example.com"]       # exactly this domain, without subdomains
  routes:                          # the backend's topic and routes of environments without their own
    - {type: "email", address: "ops@example.com"}
```

## Owner

`metadata.owner` (required) is the identifier of the team or role that owns the project: lower-case ASCII letters, digits and `-`, from 2 to 63 characters, never an e-mail address. It means the same as `metadata.owner` in [`spec.yaml`](spec.md#fields): the tag `infra:owner` of the resources of the bootstrap stages comes from it.

## Budgets

Every environment has a `budget`, and the backend has `backend.budget` (both required). A budget is `{amount, currency}`:
- `amount`: the monthly limit as a whole number from 1 to 1 000 000 000, without quotes or a fraction, e.g. `300`. Write it in decimal digits without a leading zero. The tool reads other YAML forms of a whole number (`0x12C`, `1_000`, `+300`) as the same number. It reads `0300` as 300, but YAML 1.1 tools (e.g. PyYAML) read it as octal 192. `300.0`, `3e2`, `"300"` and `true` give `INPUT-SCHEMA-001`;
- `currency`: the currency of cost estimates; the only value in this version is `"USD"`, any other gives `INPUT-SCHEMA-001`.

The budget of an environment is the budget of its AWS account or Scaleway project, in USD also at the EU provider. The budget of the backend covers only the backend account (state, key, log). The bootstrap stages are to set up the budgets and their alarms.

## Changes after bootstrap

`project.yaml` is the source of the specification of the bootstrap stages ([bootstrap.md](bootstrap.md)). A change of a **trust** field (accounts, the Scaleway organization and project, regions, `production`, environments, roles and lists of people) blocks commands of other stages until a person applies the bootstrap package. A change of a budget, the owner, notification routes or the list of recipients gives only a warning. The backend and `metadata.id` do not change after bootstrap: undo such a change. The classes of all fields are in [bootstrap.md](bootstrap.md#field-classes). The `application_id` of a Scaleway operator is outside the specification, so adding it blocks nothing ([below](#people-at-the-eu-provider)).

**A project with the EU provider has no `bootstrap` stage in this version.** The stage `bootstrap` of a project with a `scaleway` section in an environment or with `identities.scaleway` gives the block `BOOTSTRAP-PLATFORM-001` (exit code 2), also when the environment has both sections. The stages `bootstrap-<environment>` of AWS accounts work. The AWS bootstrap of the whole project comes back when you remove the `scaleway` sections of the environments and `identities.scaleway` ([bootstrap.md](bootstrap.md#the-eu-provider)).

## Backend

| `type` | Fields | Notes |
| --- | --- | --- |
| `s3` | `account`, `region`, `budget` | the backend account (state, KMS key, log) |

`s3` is the only backend in this version. Any other `type` gives `INPUT-SCHEMA-001` with a message that other backends are not supported.

A project has one backend, and it does not change after bootstrap. A change is a migration of the state, which the state guard is to block. Validation of the file alone does not show it.

## Environments

A key of the map `environments` is the identifier of the environment and the name of the directory `envs/<environment>/` (rules as in [client.md](client.md#identifiers)). The key `project` is reserved for resources of the project level ([spec.md](spec.md#resource-names)) and gives `INPUT-SCHEMA-001`. Every environment has:
- `production`: `true` or `false`, without a default; a production environment changes the mode of the decision log;
- at least one platform section: `aws` (`account`, `region`) or `scaleway` (`project_id`, `region`), or both (e.g. during a migration); other platform sections are errors ([client.md](client.md#platforms));
- `budget` ([Budgets](#budgets)).

A stage with `spec.yaml` runs on the platform `spec.cloud`, so the environment must have the section of that platform; without it validation of the stage gives `SPEC-CONTEXT-003` ([spec.md](spec.md#metadata-and-place-of-the-file)).

**The EU provider.** `project_id` is a Scaleway project from the list `projects` of the project's organization (`identities.scaleway.organization_id`) in `client.yaml`, and `region` must be in `clouds.scaleway.regions` (`TENANCY-SCOPE-001`). The default project of the organization (the same identifier as the organization) gives `TENANCY-ORGANIZATION-002` ([client.md](client.md#the-eu-provider-scaleway)). In this version a project of the tool has **at most one** environment with a `scaleway` section: a second one gives `TENANCY-ENVIRONMENT-001` at every environment after the first in the order of the keys. A second environment at the EU provider (e.g. `prod` next to `dev`) needs a separate project of the tool with its own organization.

**Accounts are exclusive.** An AWS account belongs to at most one project in the client repository: a backend or environment account used by another project too gives `TENANCY-ACCOUNT-001` (the message names these projects). An account other than the backend account belongs to at most one environment of the project: two environments with the same account give `TENANCY-ACCOUNT-002`. An environment in the backend account is allowed. When it reads a project, the tool reads all `projects/*/project.yaml`; a broken file of another project gives its own findings and does not hide a collision. The tool does not detect an account used in the repository of another client; the command `infra bootstrap` of a later version will.

An AWS account belongs to one partition, so all regions of the same account in a project (backend and environments) must be of one partition, e.g. not `eu-central-1` with `us-gov-west-1` (`TENANCY-PARTITION-001`).

## AWS roles of people

Every entry is an account and **either** `permission_set` (the name of an IAM Identity Center permission set, up to 32 characters) **or** `role` (the name of an IAM role, optionally with a path, e.g. `ci/infra-reader`). Do not write ARNs or patterns with `*`: the tool derives them. The role of a permission set is called `AWSReservedSSO_<permission set>_<suffix>` in AWS, and the suffix changes when the assignment is created again.

| List | Meaning | Required |
| --- | --- | --- |
| `plan_assumers` | identities that can assume `infra-plan` | always |
| `apply` | roles of the people who run apply; each must be in `plan_assumers` (`TENANCY-ROLE-001`), because the log is written through `infra-plan` | always |
| `bootstrap_admins` | administrator roles for the first apply of bootstrap and for changes of budgets; each must be in `plan_assumers` | always |
| `break_glass` | roles that can assume `infra-breakglass` in the backend account | always |

The account of every entry must be the backend account or the account of an AWS environment (`TENANCY-IDENTITY-002`).

**IAM users** (login `method: "local"`) assume `infra-plan` through a role from the list: write that role (`role: …`), not the user.

## People at the EU provider

`identities.scaleway` is required when an environment has a `scaleway` section, and forbidden without such an environment (`TENANCY-IDENTITY-001`, `TENANCY-IDENTITY-003`). Entries are identifiers of IAM users of the organization (`user_id`, a lower-case UUID as in [client.md](client.md#fields)), never keys. The organization is written once, in `organization_id`; it belongs to at most one project of the tool in the client repository (`TENANCY-ORGANIZATION-003`) and must be in `clouds.scaleway.organizations` (`TENANCY-SCOPE-001`).

| List | Meaning | Rule |
| --- | --- | --- |
| `operators` | people who plan: each logs in with their own profile, and the plan uses the key of their plan application | at least one entry; `user_id` and `application_id` unique (`TENANCY-USER-003`) |
| `apply` | people who run apply; whoever applies a package also plans | at least one entry; each also in `operators` (`TENANCY-USER-001`) |
| `bootstrap_admins` | administrators of the IAM bootstrap: they issue plan keys and apply the bootstrap package | at least one entry; separate users, neither in `operators` nor in `apply` (`TENANCY-USER-002`) |

Unlike AWS there is no list `break_glass`: the emergency role of the backend is in AWS (`identities.aws.break_glass`).

**`application_id` is an output field.** The bootstrap package creates the plan application of an operator, so you add its identifier after the first apply of bootstrap. Until then, and for an operator added later, an entry without `application_id` is valid. The field is outside the specification and `spec_hash` of bootstrap: adding, changing or removing it does not set bootstrap back. Validation does not compare it with the cloud.

**A change of the people on the lists** (a `user_id` added, replaced or removed) needs a new Audit Trail alert on issued keys: the owner of the organization creates it, because an alert cannot be changed, and until then the guard blocks (`GUARD-ALERT-001`; [alerts](client.md#scaleway-profile)). A change of `application_id` needs no new alert.

**Removing a person** from any list (also the whole section) gives `BOOTSTRAP-TRUST-002`: the policies in the cloud still trust them until a person applies the bootstrap package ([bootstrap.md](bootstrap.md#field-classes)).

**Limit of the validation.** The tool checks only the form of a UUID. A Scaleway secret is a UUID too, so a secret pasted by mistake as `user_id` passes validation (it does not reach the output: messages hold no values). Only a check in the cloud can stop it, because the organization has no such user. If this happened, revoke the key at the provider and remove it from the git history.

## Notifications

The section `monitoring` (optional) says where notifications go. A route is `{type: "email", address}`; any other `type` (e.g. `slack`, `teams`) gives `INPUT-SCHEMA-001`. Address and domain: lower-case ASCII letters, an IDN domain as `xn--…`, no IP literals. The project's `monitoring.routes` (required in the section, not empty) feed the topic of the backend's region and are the routes of every environment without its own. `environments.<environment>.monitoring.routes` **replace** the project's routes in that environment. An environment without `aws` inherits the project's routes too, but it has no topic in this version, so nothing goes to it. Routes in `spec.yaml` give `INPUT-SCHEMA-001` ([spec.md](spec.md#platforms-and-region)).

**Allowed recipients.** The address of a route of the project or an environment must be exactly in `allowed_recipients.addresses`, or have a domain exactly from `allowed_recipients.domains` (no subdomains, no change of letter case); otherwise `TENANCY-RECIPIENT-001` at the address. Without the list every route is an error, also when the project has no `monitoring` section and an environment has its own routes: add `monitoring.allowed_recipients` together with the project's `monitoring.routes`. An empty list (`{}`) gives `INPUT-SCHEMA-001`. The list stops a typo and a route added without the list. An address added to the list and to a route in one change passes validation; it shows in `BOOTSTRAP-CHANGE-001` at both fields.

**Platforms.** Only an environment with an `aws` section has its own routes. An environment with only a `scaleway` section has no topic in this version, so its `monitoring` gives `TENANCY-ROUTES-001` (the entry `no-monitoring-routes` of the [platform differences](../catalog.md#platform-differences)). An environment with both sections can have routes; they work on the AWS side. Two environments in the backend account in one region share a topic and will get the sum of their routes.

E-mail addresses are personal data: they go into the bootstrap specification (`infra spec show`) and later into the inputs of the notification module, the plan and the state, but not into the decision log or the messages of validation.

## Writing the YAML and secrets

The same rules as in [client.md](client.md#writing-the-yaml): text values quoted, logical values without quotes, no tags, anchors, aliases or directives, no credentials. The tool reports all findings of `client.yaml` and `project.yaml` at once.
