# spec.yaml

The file `projects/<project>/envs/<environment>/stages/<stage>/spec.yaml` in the client repository. It describes **one stage of one environment**: its owner, its platform and region, the data it stores, the stages it depends on and its components: a network, a PostgreSQL database or a bucket. A stage is a separate OpenTofu state. A person edits the file; the tool only reads it and never rewrites it, except for `infra migrate` of a later version. [`infra validate`](../commands/validate.md) checks the files on disk. Model: `src/infra/domain/spec/models.py` (`Stack`), JSON schema, printed by [`infra spec schema`](../commands/spec-schema.md): `tests/golden/spec.schema.json`.

## Example

```yaml
apiVersion: "infra/v0"
kind: "Stack"
metadata:
  client: "acme"                 # equal to metadata.id in client.yaml
  project: "shop"                # equal to the name of the project's directory
  environment: "dev"             # equal to the name of the environment's directory and the key in project.yaml
  stage: "data"                  # equal to the name of the stage's directory
  owner: "platform-team"         # a team or role, tag infra:owner
spec:
  cloud: "aws"
  region: "eu-west-1"            # allowed in client.yaml
  dataClass: "personal"          # required: internal or personal
  dependsOn: ["net"]             # optional: stages of the same environment
  components:                    # required: at least one component
    - type: "postgres"
      name: "db"                 # immutable after the first apply
      network: {ref: "stage.net.main.privateNetwork"}  # the private network of the stage net
      version: "16"              # major version as text
      size: "small"
      storageGb: 20              # a multiple of 5
      highAvailability: false
      backup:
        retentionDays: 7
    - type: "bucket"
      name: "assets"
      versioning: true
      lifecycle:
        expireAfterDays: null    # current objects do not expire
        noncurrentExpireAfterDays: 90
```

## Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `apiVersion` | yes | `infra/v0` |
| `kind` | yes | `Stack` |
| `metadata.client` | yes | identifier of the client, equal to `metadata.id` in `client.yaml` |
| `metadata.project` | yes | identifier of the project, equal to the name of the directory `projects/<project>/` |
| `metadata.environment` | yes | identifier of the environment, equal to the name of the directory `envs/<environment>/` and to a key of `environments` in `project.yaml`; `project` is reserved for the project level ([Resource names](#resource-names)) |
| `metadata.stage` | yes | identifier of the stage, equal to the name of the directory `stages/<stage>/`; 2–30 characters |
| `metadata.owner` | yes | identifier of the team or role responsible for the stage; goes into the tag `infra:owner`; 2–63 characters. An e-mail address or a name with a dot (`jane.doe`) gives `INPUT-SCHEMA-001`; a surname in the form of an identifier (`jane-doe`) passes |
| `metadata.blueprint` | no | origin of the stage: `name` (identifier of the blueprint) and `version` (the release of the tool that expanded it, e.g. `0.1.0`: three PEP 440 numbers with optional `a`, `b`, `rc`, `.post`, `.dev`, without an epoch or a local part, 5–40 characters). The tool writes it when it expands a blueprint. No rule reads it, so it changes no finding, but it is a part of `spec_hash`. `blueprint: null` means the same as no field (the same `spec_hash`) |
| `spec.cloud` | yes | platform of the stage: `aws` or `scaleway` (the EU provider) |
| `spec.region` | yes | region of the stage's resources on the platform `spec.cloud` |
| `spec.dataClass` | yes | data class of the stage, without a default ([Data class](#data-class)) |
| `spec.dependsOn` | no | stages of the same environment whose outputs the stage reads; empty by default, no duplicates |
| `spec.components` | yes | resources of the stage, at least one ([Components](#components)) |

Identifiers follow the rules of [client.md](client.md#identifiers): lower-case ASCII letters, digits and `-`, starting with a letter, not ending with `-`, without `--` and without Windows device names. Only the length differs: client, project and environment 2–20 characters, stage 2–30, owner 2–63. Identifiers of the project, environment and stage are immutable: they make the state key.

**Names of fields.** Fields of several words are camelCase in `spec.yaml` (`dataClass`, `dependsOn`); `client.yaml` and `project.yaml` use snake_case. Another form (`depends_on`, `data_class`) is an unknown field (`INPUT-SCHEMA-001`).

**Budget.** There is no field `budget`: the budget is per environment in `project.yaml`. The key `budget` at the top level, in `metadata` or in `spec` gives `INPUT-SCHEMA-001` with that advice.

## Components

`spec.components` lists the resources of the stage in the order of the file. Every item has `type` (`network`, `postgres` or `bucket`), `name` and all the fields of its type. Any other `type` gives `INPUT-SCHEMA-001` at `spec.components[i].type` with the list of types. A missing `type` and an empty list are errors too.

**Name.** `name` is an identifier of 2–20 characters. It sets the module (`module.<name>`) and the resource names `{client}-{project}-{environment}-{component}`, so:

- names are unique in a stage: the second and every later use gives `SPEC-COMPONENT-001` at `spec.components[i].name`. Equal resource names in one platform and account, also between stages and environments of the project and after shortening, give `SPEC-NAME-001` ([Resource names](#resource-names)), and the identifiers `log`, `state` and `trail` give `SPEC-COMPONENT-002`;
- a name is **immutable** after the first apply: a change moves the address of the module, so it deletes the resource and creates it again. `prevent_destroy` and the check of the plan (`PLAN-DESTROY-001`, a later version) are to block that.

**No defaults.** No field of a component has a default, because each is about security or cost. The file gives every field, and "none" is an explicit `null` where the field allows it (`lifecycle`). An explicit `null` is a part of the canonical form and `spec_hash`. A blueprint gives convenient values and writes them in the file.

**Strict types.** A number is a whole number without quotes: `"14"`, `14.0` and `true` are errors. A logical value is `true` or `false` without quotes: `"true"` and `1` are errors. The PostgreSQL version is text: `version: 16` without quotes gives advice to quote it (`"16"`). Messages give the limit of the format, never the value from the file.

**Always on, not fields.** Encryption at rest, blocked public access (a bucket is always private), protection from deletion and `prevent_destroy` for resources with data, TLS only, network flow logs and aborting unfinished uploads are to be set by the modules on every platform (a later version). The specification cannot turn them off. Known names of such fields (e.g. `public`, `encrypted`, `deletionProtection`), fields of one platform only (`crossAccount`, `zones`, `azs`) and other names of existing fields (`multiAz` → `highAvailability`, `allocatedStorage` → `storageGb`) give `INPUT-SCHEMA-001` with advice; other unknown fields give a general message.

**The same on every platform.** A field means the same on AWS and at the EU provider. The limits of this format are wide; the narrower limits of a platform (smallest disk, longest retention, versions, node class of a `size`) are in the [platform catalogue](../catalog.md). A value must fit both. Validation rejects what the platform of the stage does not support: a type without a module there (`SPEC-CATALOG-001`), a field that is not supported or has no assessment in the catalogue (`SPEC-CATALOG-002`) and a value outside the limits or list of the platform (`SPEC-CATALOG-003`).

### network

| Field | Type | Meaning |
| --- | --- | --- |
| `cidr` | text | a private IPv4 block of RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) in CIDR notation, with a prefix from `/20` to `/24`; the first address of the network (no host bits), ASCII digits without leading zeros |
| `egress` | `nat` or `none` | `nat`: private resources reach the internet through a gateway with a fixed hourly cost and, depending on the platform, a charge for data (the cost model of each platform is in the [catalogue](../catalog.md)); `none`: no way out to the internet |

`cidr` is **immutable** after the first apply: both platforms replace the network when it changes. Zones and the number of subnets are not fields: the module chooses them.

The blocks of all networks of the environment, also of different stages, regions and platforms, must be disjoint, because connecting networks (peering, VPN) needs it. Overlapping blocks give `SPEC-NETWORK-001` at the `cidr` of each of them.

### postgres

| Field | Type | Meaning |
| --- | --- | --- |
| `network` | reference `{ref: …}` | the private network of the database: the output `privateNetwork` of a `network` component of this stage (`component.<network>.privateNetwork`) or of a stage from `dependsOn` (`stage.<stage>.<network>.privateNetwork`) in the same platform and region ([References](#references)) |
| `version` | text | major version of PostgreSQL, two digits, e.g. `"16"`; the versions of each platform are in the [catalogue](../catalog.md) |
| `size` | `small`, `medium`, `large` | compute power with the same meaning on every platform ([Sizes](#sizes)); the node class of each platform is in the catalogue |
| `storageGb` | whole number | a disk of **at least** this many GB, a multiple of 5, from 5 to 100000 (limits of the format); limits of the platforms are in the [catalogue](../catalog.md) (AWS allocates as many GiB, a little more than GB) |
| `highAvailability` | `true` or `false` | a standby instance with automatic failover, managed by the platform |
| `backup.retentionDays` | whole number | days to keep automatic backups, from 1 to 35; `0` (backups off) is not allowed |

`network` is required: the database is always in a private network and has no public endpoint on any platform. Network fields of one platform (e.g. `subnetIds`, `vpcSecurityGroupIds`, `dbSubnetGroupName`, `privateNetworkId`) and `publiclyAccessible` give `INPUT-SCHEMA-001` with advice: the module is to create subnets and security groups. A change of `network` after the first apply changes the endpoint of the database.

The platform is to manage the password of the main user: the specification has no fields for passwords or keys. `storageGb` is a cost field and does not depend on `size`. Validation of the file does not detect a smaller `storageGb` than before, because it does not know the previous value; a policy on `plan.json` in a later version is to check it.

**Production.** In an environment with `production: true` in `project.yaml`, `backup.retentionDays` must be at least 7 (`SPEC-BACKUP-001`; the default threshold of the AWS Security Hub control RDS.11, the same on every platform). The environment comes from `metadata.environment` and from the directory of the file; when they differ, the stricter one counts.

**End of support of a version.** A version whose standard support ended, by the platform's catalogue, before the day of validation gives `SPEC-VERSION-001` with the versions still supported: after that date the platform charges for extended support or upgrades the version itself. With 180 days or less left, validation gives the warning `SPEC-VERSION-002`. Only these two rules depend on the day of validation (the UTC date).

#### Sizes

`size` has one meaning on every platform; the catalogue gives the node class that meets it ([catalog.md](../catalog.md#neutral-sizes)). No size uses a class with CPU credits.

| Size | vCPU | Memory at least |
| --- | --- | --- |
| `small` | 2 | 8 GB |
| `medium` | 4 | 16 GB |
| `large` | 8 | 32 GB |

### bucket

| Field | Type | Meaning |
| --- | --- | --- |
| `versioning` | `true` or `false` | previous versions of objects; versioning turned on once cannot be turned off, only suspended (`true` → `false` = "suspended") |
| `lifecycle.expireAfterDays` | whole number or `null` | after how many days to delete current objects, from 1 to 36500; `null`: never |
| `lifecycle.noncurrentExpireAfterDays` | whole number or `null` | after how many days to delete previous versions, from 1 to 36500; `null`: never |

`lifecycle` and both its fields are required. Adding or shortening `expireAfterDays` or `noncurrentExpireAfterDays` **deletes data** on the platform without a `delete` action in the plan. Validation does not detect it, because one file does not know the previous value; a policy on `plan.json` with a separate approval is to check it in a later version.

`noncurrentExpireAfterDays` other than `null` with `versioning: false` gives the warning `SPEC-LIFECYCLE-001`: the field works only on a bucket with suspended versioning and does nothing on a bucket that never had versioning. The file does not tell these two apart.

## Resource names

Resource names come from the identifiers: the logical name of a component is `{client}-{project}-{environment}-{component}`, and of a resource of the project level (the state and log buckets, the bootstrap keys) `{client}-{project}-project-{component}`. The parts come from `metadata.id` in `client.yaml`, `metadata.id` in `project.yaml` and the directory of the environment. That is why the environment identifier `project` is reserved: the key `environments.project` in `project.yaml`, `metadata.environment: project` and `--env project` are errors (`INPUT-SCHEMA-001`, for the flag `CONTEXT-ARG-001`).

The platform catalogue gives the kinds of names and their rules ([catalog.md](../catalog.md#resource-names)): `base` (the base name of the component, to which modules add fixed suffixes), `bucket`, `database` and `role`. All kinds of a component come from the same logical name:

- a name that fits the limit of its kind stays as it is;
- a longer one gets a hash: 6 hex characters of the SHA-256 of the logical name. The parts lose one character at a time from the end, always the longest part, on a tie the earlier one (client, project, environment, component), until the name with three `-` and `-<hash>` fits; then a part loses a trailing `-`. Every part keeps at least one character. Example of a bucket in a region of 14 characters (32 characters for the logical part): `acme`, `web`, `dev`, a component of 20 characters `c` → `acme-web-dev-cccccccccccc-59dc4e-<account>-<region>-an`;
- an S3 bucket is always created in the namespace of the account and region (`account-regional`): its name ends with `-<account>-<region>-an`, within the 63 characters. No other account can take such a name, before the bucket is created or after it is deleted. Regions without this namespace (`me-central-1`, `me-south-1`) and regions with unknown support, including the partitions `aws-eusc`, `aws-cn` and `aws-us-gov`, get no new buckets: a bucket there gives `SPEC-NAME-002` at `spec.region`;
- a bucket at the EU provider (`spec.cloud: scaleway`) ends with the suffix of the project: `-` and the first 8 characters of the environment's `project_id`, e.g. `acme-shop-dev-assets-0b000000`, within the 63 characters. With random project identifiers (UUID v4) the bucket names of two projects do not collide, although they are unique on the whole platform ([catalog.md](../catalog.md#resource-names));
- the name of a resource that exists does not change: the frozen name in `generated/names.lock.yaml` wins ([names-lock.md](names-lock.md)).

A component identifier is unique in the environment and in the account or project, whatever the region. The resource name must also be unique between the environments of the project in one account: a name joins the identifiers with hyphens, so `eu-west` with `data` and `eu` with `west-data` give one name. The identifiers `log`, `state` and `trail` belong to resources of the bootstrap stages, so a component called so gives `SPEC-COMPONENT-002`.

Validation checks names with two rules:

- `SPEC-NAME-001`: a resource name of the component (of any kind) equals a resource name of another component in the same platform and account or project, also only after shortening. The other component can be in the same stage, in another stage of this environment or in another environment of the project, so the same component identifier in two stages of an environment is an error. Every component of the group gets a finding at `spec.components[i].name`; the message gives no names. Two components with the same `name` in one stage get `SPEC-COMPONENT-001` instead. Change the identifier of the new component, not of the existing one, because the platform would replace its resources. The same component on two platforms does not collide. The names frozen in `generated/names.lock.yaml` of the stages take part too, also of components gone from `spec.yaml` ([validate.md](../commands/validate.md#scope)). A component with a frozen name other than its computed one is compared with both names: the computed one stays the name due to the component, so a new component cannot take it either;
- `SPEC-NAME-002`: the name cannot be built, because the platform has no rules of names in the catalogue (`naming: null`, at `spec.cloud`), the bucket is in a region without the namespace of the account and region or with unknown support (at `spec.region`), or the name starts with a prefix or ends with a suffix reserved by the platform (at `spec.components[i].name`). The prefix comes from the client identifier, so another component identifier does not help then. A problem of the platform or region gives one finding per stage. A component with `SPEC-NAME-002` is not checked for collisions until the problem is gone. Both packaged catalogues have rules of names, so `SPEC-NAME-002` at `spec.cloud` means a gap in the tool's catalogue. A component of a type that the catalogue has as `planned` gets only `SPEC-CATALOG-001`.

A file with `SPEC-CONTEXT-001`, `SPEC-CONTEXT-002` or `SPEC-CONTEXT-003` and a file that does not pass the model get no findings about names: fix the place of the file first.

## References

A reference is a map with one key `ref`, e.g. `network: {ref: "stage.net.main.privateNetwork"}`. The text has one of three forms:

| Form | Points at |
| --- | --- |
| `component.<component>.<output>` | a component of the same stage |
| `stage.<stage>.<component>.<output>` | a component of a stage from `dependsOn` of the same environment |
| `project.bootstrap.<component>.<output>` | a reserved form: no field takes it yet (`SPEC-REF-003`) |

Stage and component are identifiers (2–30 and 2–20 characters), and the output is a name from the catalogue of outputs: lowerCamelCase ASCII, starting with a letter, 2–40 characters. There is no form with an environment, so a reference to another environment cannot be written. A text outside these forms gives `INPUT-SCHEMA-001` at `….network.ref`, and a bare `network: "stage.net.main.privateNetwork"` gives the message "Must be a mapping.". Outputs of the stages `bootstrap-<environment>` are never written in a specification: the tool connects them from `project.yaml`.

### Catalogue of outputs

A reference reads only an output from the catalogue of the component's type; these outputs are the contract of the module. Catalogue: `src/infra/domain/catalog/outputs.py`.

| Type | Outputs |
| --- | --- |
| `network` | `privateNetwork` |
| `postgres` | – |
| `bucket` | – |

`privateNetwork` is **the private network of the stage: a resource attached to it gets a private address and has no public endpoint**. This meaning is the contract on every platform, not a single identifier: the form of the output depends on the platform (on AWS a VPC with private subnets, at the EU provider a Private Network). `postgres` and `bucket` have no outputs yet. An output never holds the value of a secret.

### Reference fields

| Field | Takes |
| --- | --- |
| `postgres.network` | `privateNetwork` of a `network` component, in the form `component.…` or `stage.…`; the source stage in the same platform and region |

### Rules for references

Every reference gives at most one finding, at `spec.components[i].network.ref`, in this order:

1. a form the field does not take (e.g. `project.bootstrap.…` in `network`): `SPEC-REF-003`;
2. the source stage of `stage.…` is a `bootstrap*` stage, the same stage or a stage outside `dependsOn`: `SPEC-REF-004`;
3. the `spec.yaml` of the source stage does not pass the model: `SPEC-REF-005`;
4. no component with this name: `SPEC-REF-001` (with a repeated name the first component of the list counts);
5. a type of component the field does not take (e.g. `bucket` in `network`): `SPEC-REF-003`;
6. the output is not in the catalogue of the type: `SPEC-REF-002`;
7. an output of the catalogue that the field does not take: `SPEC-REF-003`;
8. the source stage in another platform or region: `SPEC-REF-006`.

Steps 1–2 and the whole form `component.…` need one file only. Steps 3–8 of `stage.…` need the other stages of the environment; `infra validate` checks them ([validate.md](../commands/validate.md)). A stage exists when its `stages/<stage>/spec.yaml` exists; names are compared with the spelling on disk. Messages hold no values from the file.

## Data class

The data class is the highest class of data in the resources of the stage. It means the same on every platform.

| Value | Meaning | Effect |
| --- | --- | --- |
| `personal` | a resource of the stage stores or processes personal data in the sense of the GDPR | the region only from the list of the platform's catalogue (regions in EU states, `SPEC-REGION-002`) |
| `internal` | no resource of the stage stores personal data | no GDPR rules; it **says nothing about confidentiality** (a stage with public static files is `internal` too) |

The field is required and has no default: a missing class is an error, not `internal`. The region must be on the list that the catalogue gives for the data class; for `personal` on AWS these are six regions in EU states ([catalogue](../catalog.md#platforms)). A class without an entry in the catalogue allows no region.

## Platforms and region

`spec.cloud` is `aws` or `scaleway` (the EU provider), the name of a platform in the [catalogue](../catalog.md#platforms). Any other value gives `INPUT-SCHEMA-001` at `spec.cloud` with the message that other clouds are not supported in this version; a missing field gives its own message. Differences in what the platforms can do are in the catalogue: a `scaleway` stage with a type without a module there gets `SPEC-CATALOG-001`.

- The region must have the form of its platform: on AWS a region of a known partition ([client.md](client.md#fields)), at the EU provider `xx-yyy` (e.g. `fr-par`). An AWS region in a `scaleway` stage, and the other way round, gives `INPUT-SCHEMA-001` at `spec.region`.
- The region must be on the list `clouds.<spec.cloud>.regions` in `client.yaml` (`SPEC-REGION-001`; a client without the section of the platform allows none of its regions).
- When the catalogue lists the regions of the platform (four at the EU provider), a region outside that list gives `SPEC-REGION-002` with the regions of the platform.
- The region of the stage does not have to equal the region of the environment in `project.yaml`. Validation does not check yet that it matches the notification topic of the environment.

Notification routes do not belong to a stage: they are in `project.yaml` ([project.md](project.md#notifications)), and `monitoring` in `spec.yaml` (at the top level or in `spec`) gives `INPUT-SCHEMA-001` with that advice.

## Metadata and place of the file

The metadata repeat what follows from the place of the file and from `client.yaml` and `project.yaml`, so that the specification is a self-contained document to accept. A mismatch is always an error and never switches the context:

- a file outside `projects/<project>/envs/<environment>/stages/<stage>/spec.yaml` (e.g. deeper, under another name or in the directory `bootstrap`) gives `SPEC-CONTEXT-001` without a field;
- `metadata.project`, `metadata.environment` or `metadata.stage` that differs from the name of its directory gives `SPEC-CONTEXT-001` at that field; names are compared as they are written on disk, so the directory `stages/Net` with `stage: "net"` is an error also on a system that ignores letter case;
- `metadata.client` that differs from `metadata.id` in `client.yaml` gives `SPEC-CONTEXT-001`;
- `metadata.environment` that is not in `environments` of `project.yaml` gives `SPEC-CONTEXT-002`;
- an environment of the stage (from `metadata.environment` or from the directory) without the section of the platform `spec.cloud` in `project.yaml` (e.g. a stage `cloud: "aws"` in an environment with only a `scaleway` section) gives `SPEC-CONTEXT-003` at `spec.cloud`.

Messages hold no values from the file, names of directories or values from `client.yaml` and `project.yaml`.

## Reserved stages and dependencies

Stage identifiers that start with `bootstrap` are reserved for the stages the tool computes from `project.yaml`: `bootstrap` and `bootstrap-<environment>`. They have no `spec.yaml`, and `metadata.stage` that starts with `bootstrap` gives `SPEC-STAGE-001`.

`dependsOn` lists stages of the same environment:
- an entry equal to the stage itself or a `bootstrap*` stage gives `SPEC-DEPENDS-001`: every stage depends on the bootstrap stages implicitly;
- an entry without `stages/<stage>/spec.yaml` in this environment gives `SPEC-DEPENDS-002`;
- a cycle (e.g. `a` → `b` → `a`) gives `SPEC-DEPENDS-003` at every entry on it.

A stage whose `spec.yaml` does not pass the model exists, but its dependencies are not checked for cycles until the file is fixed. `dependsOn` is a part of `spec_hash`, so a change of it always needs a new acceptance of the specification.

## Canonical form and spec_hash

`spec_hash` binds the acceptance, the execution package and the decision log to the content of the specification. It is computed from the **canonical form**:

1. the file passes the checks and the model;
2. the model is written as JSON: keys are the names of the fields in the file (`apiVersion`, `dataClass`), **without fields equal to their default**, also when the file writes them (`dependsOn: []`);
3. keys are sorted at every level, separators are `,` and `:` without spaces, text is UTF-8 (no `\u` sequences), no `NaN` or `Infinity`, one line ended with one LF, which is a part of the hash;
4. `spec_hash` is the SHA-256 of the UTF-8 bytes of this form, as 64 lower-case hexadecimal digits, **without a prefix** (not `sha256:…`).

The canonical form of the example on this page:

```text
{"apiVersion":"infra/v0","kind":"Stack","metadata":{"client":"acme","environment":"dev","owner":"platform-team","project":"shop","stage":"data"},"spec":{"cloud":"aws","components":[{"backup":{"retentionDays":7},"highAvailability":false,"name":"db","network":{"ref":"stage.net.main.privateNetwork"},"size":"small","storageGb":20,"type":"postgres","version":"16"},{"lifecycle":{"expireAfterDays":null,"noncurrentExpireAfterDays":90},"name":"assets","type":"bucket","versioning":true}],"dataClass":"personal","dependsOn":["net"],"region":"eu-west-1"}}
```

Comments, the order of keys, quotes, YAML style and explicit defaults do not change `spec_hash`. A change of any value, a reference or the order of a list (`dependsOn`, `components`) does. An explicit `null` in a field of a component stays in the canonical form, because the field has no default. A new optional field in a later version of the tool does not change the hash of an existing specification.

**Defaults are a part of the contract.** A change of the default of an existing field is an incompatible change with an entry in the [register](README.md#register-of-contract-changes): a file that leaves the field out keeps its hash while its meaning changes.

## Writing the YAML and secrets

The same rules as in [client.md](client.md#writing-the-yaml): text values quoted, no tags, anchors, aliases or directives. A number or date in a text field gives advice to quote it.

The file cannot hold credentials. A key named like a credential (e.g. `token`, `password`, `clientSecret`) gives `SPEC-SECRET-001`, and a value, key or comment in the shape of a credential `SPEC-SECRET-002`. What the tool does not detect is the same as in [client.md](client.md#secrets). References to secrets (`secretRef`) are not supported yet.

## Codes

Severity `error`, exit code 1, unless the row says `warning`. Warnings alone do not change the exit code ([exit codes](../commands/README.md#exit-codes)); next to errors they are reported too. What to do: [SPEC codes](../codes.md#spec-codes). Findings `INPUT-SCHEMA-001` of `spec.yaml` have `source` equal to `spec`.

| Code | When |
| --- | --- |
| `INPUT-SCHEMA-001` | a field does not fit the model: missing, unknown (also `budget` and the fields that are always on), a wrong type, pattern, length, limit or value outside the list, a platform other than `aws` and `scaleway`, an unknown type of component, an empty list of components, a `ref` text outside the three forms |
| `SPEC-SECRET-001`, `SPEC-SECRET-002` | a credential in the file |
| `SPEC-STAGE-001` | a reserved stage `bootstrap*` |
| `SPEC-DEPENDS-001` | `dependsOn` names the stage itself or a `bootstrap*` stage |
| `SPEC-DEPENDS-002` | `dependsOn` names a stage that is not in the environment |
| `SPEC-DEPENDS-003` | an entry of `dependsOn` is on a cycle |
| `SPEC-REF-001` | a reference to a component that is not in the stage |
| `SPEC-REF-002` | a reference to an output outside the catalogue of the type |
| `SPEC-REF-003` | the target does not fit the field: its form, type or output |
| `SPEC-REF-004` | the stage of the reference is a `bootstrap*` stage, the same stage or a stage outside `dependsOn` |
| `SPEC-REF-005` | the `spec.yaml` of the source stage does not pass validation |
| `SPEC-REF-006` | the source stage is in another platform or region |
| `SPEC-CONTEXT-001` | the file is outside the layout of directories, or its metadata differ from the directories or `client.yaml` |
| `SPEC-CONTEXT-002` | the environment is not in `project.yaml` |
| `SPEC-CONTEXT-003` | the environment has no section of the platform `spec.cloud` in `project.yaml` |
| `SPEC-REGION-001` | the region is outside `clouds.<spec.cloud>.regions` in `client.yaml` |
| `SPEC-REGION-002` | `error`: the region is outside the regions of the catalogue for the data class (`personal`: EU states only) or outside the regions of the platform |
| `SPEC-COMPONENT-001` | two components of the stage have the same name |
| `SPEC-COMPONENT-002` | the component identifier is `log`, `state` or `trail`, reserved for the bootstrap stages |
| `SPEC-NAME-001` | a resource name of the component equals one of another component of this stage, another stage of the environment or another environment of the project in the same platform and account, also after shortening |
| `SPEC-NAME-002` | a resource name cannot be built: a platform without rules of names, a bucket in a region without the namespace of the account and region, a reserved prefix or suffix |
| `SPEC-BACKUP-001` | `error`: backup retention of a database shorter than 7 days in a production environment |
| `SPEC-LIFECYCLE-001` | `warning`: expiration of previous versions with `versioning: false` |
| `SPEC-NETWORK-001` | `error`: the `cidr` blocks of networks of the environment overlap |
| `SPEC-CATALOG-001` | a platform without a catalogue, or a type of component without a module on that platform (planned for later) |
| `SPEC-CATALOG-002` | a field the platform does not support (with a value other than `null`) or without an assessment in the catalogue |
| `SPEC-CATALOG-003` | a value outside the limits or list of the platform (e.g. `storageGb: 15` or `version: "14"` on AWS) |
| `SPEC-VERSION-001` | `error`: the version is past the end of standard support in the platform's catalogue |
| `SPEC-VERSION-002` | `warning`: 180 days or less are left to the end of standard support of the version |
