# Platform catalogue

The catalogue says what each platform supports for each type of component of `spec.yaml`. Validation rejects a type, field or value that the platform of the stage does not support before any OpenTofu code exists, not in the plan or in `apply`. A missing entry never passes silently.

The catalogue files are data of the tool, not of the client: `src/infra/catalog/<platform>.yaml` in the package (`aws.yaml`, `scaleway.yaml`). No flag, environment variable or file in the client repository replaces them. Model: `src/infra/domain/catalog/models.py`, rule: `src/infra/domain/spec/platform.py`.

## Structure

```text
apiVersion: "infra/v0"
kind: "Catalog"
platform: "aws"                       # equal to the file name and to spec.cloud of the platform
sources:                              # sources with the date they were read
  <id>: {title: "…", ref: "https://…" or "<owner>/<repo>@<tag>:<path>", read: 2026-11-25}
cost: {source: "infracost" | "unknown", note: "…" | null, sources: [<id>, …]}
regions:
  known: {kind: "any"} | {kind: "list", regions: [...]}
  dataClasses: {internal: <as known>, personal: <as known>}
  sources: [<id>, …]
components:
  <type>:
    supported:                        # what the platform supports
      status: "module"                # the module exists or is being built
      module: "aws/rds-postgres"      # prefix = platform
      minToolVersion: "0.1.0"
      fields:
        <field path>: <assessment>
    # or
    supported: {status: "planned", milestone: "MD.6"}
naming:                               # rules of names, or an explicit null
  kinds: {base: <kind>, bucket: <kind>, database: <kind>, role: <kind>}
  components: {network: [base, role], postgres: [base, database, role], bucket: [base, bucket]}
  bucketNamespace: {default: "account-regional", regions: [...], unsupported: [...], sources: [...], note: …} | null
  bucketSuffix: "project-id-8" | null   # suffix of the project in the bucket name
tags: {keyMaxLength: 127, valueMinLength: 1, valueMaxLength: 256, punctuation: "…", reservedPrefixes: [...], sources: [...], note: …} | null
modules:                              # lists of allowed types; can be {}
  aws/rds-postgres:                   # reference of the module, prefix = platform
    managed: ["aws_db_instance", …]   # the block resource; sorted, no duplicates
    data: ["aws_caller_identity", …]
    ephemeral: []
    sources: [<id>, …]
    note: "…" | null
differences:                          # differences of the platform; can be {}
  <id>: {kind: "fact", scope: "platform" | <type> | <AWS service>, concerns: [<parameter>, …], text: "…", sources: [<id>, …]}
  <id>: {kind: "boundary", scope: "platform" | <type>, text: "… (ADR-NNN)."}
equivalents:                          # what stands in the place of an AWS service; can be {}
  <AWS service>:
    options:                          # in the order of their fit
      - id: "managed-postgres"        # fixed identifier of the option
        target: "Managed Database for PostgreSQL"
        value: "full" | "partial" | "none"
        component: <type> | null      # the type of spec.yaml that deploys it
        milestone: "MD.6" | null      # the version it comes with
        differences: [<id>, …]        # entries of the section differences
        sources: [<id>, …]
        note: "…" | null
        parameters:                   # each parameter of the service; null for "none"
          <parameter>: {state: "same" | "differs" | "absent" | "not-assessed", sources: [<id>, …], reason: "…" | null}
```

Every type of component (`network`, `postgres`, `bucket`) has an entry in the catalogue of every platform. An entry `status: "planned"` has only a milestone, a label of a later version, and means "not supported" to validation. An entry `status: "module"` assesses **every** leaf field of the model of the type, except `type` and `name`.

**A field path** is the names of the fields in `spec.yaml` from the component down, joined with a dot: `storageGb`, `backup.retentionDays`, `lifecycle.expireAfterDays`, `network.ref`. A field without an assessment, an assessment of a field the model does not have, and a typo (e.g. `storageGB`) are errors when the catalogue loads.

Dates are YAML dates without quotes (`2026-11-25`), versions are quoted text (`"16"`). The texts `title`, `note`, `reason` and the values of `values` are printable ASCII. Messages of validation show only `reason` and the data of assessments (limits with a unit, allowed values, milestone), never `title` and `note`.

## Kinds of assessment

| `kind` | Fields of the assessment | For which field | Meaning |
| --- | --- | --- | --- |
| `any` | `sources`, `note` | any | the platform supports every value the format allows |
| `range` | `min`, `max`, `unit` (`GB`, `GiB`, `days`), `sources`, `note` | whole number | a value from `min` to `max`, both included |
| `values` | `values`, `sources`, `note` | text or enumeration | only these values (for an enumeration: a subset of its values) |
| `sizes` | `sizes` (size → node class), `sources`, `note` | `size` | the node class for every neutral size |
| `versions` | `versions` (version → `standardSupportEnd`), `sources`, `note` | `version` | the major versions offered, with the end of their standard support |
| `unsupported` | `reason`, `milestone` | any | the platform does not support the field; only `null` is allowed |

Every assessment except `unsupported` has at least one source. `note` describes a difference of the platform (e.g. GiB instead of GB) or is an explicit `null`. A node class in `sizes` has `name`, `vcpu`, `memory`, `memoryUnit`, `burstable` and `versions`: the major versions the class supports by its source. The catalogue does not load when a version of the field `version` is not supported by one of the classes.

Limits in the catalogue are limits of the platform. The format has its own ([spec.md](formats/spec.md#postgres)), and a value must fit both. Example: `storageGb` on AWS is from 20 to 65536 GiB in the catalogue, and the format needs a multiple of 5, so in practice from 20 to 65535 is allowed. Backup retention on AWS is from 0 to 35 days in the catalogue, and the format takes from 1 to 35.

## Allow-list of types

The section `modules` says which OpenTofu types each module may use. A type outside the list of its module is to be an error before the plan and in the policy `forbidden-config` on `plan.json`. The renderer, the CI of the modules and that policy come in later versions; today the tool checks only the lists themselves.

The modes are named as in the JSON of OpenTofu: `managed` (the block `resource` in HCL), `data` and `ephemeral`. When the catalogue loads, the model checks that:

- every module with `status: "module"` has an entry in `modules` with at least one type. A list of one mode can be empty. The section is required also without entries (`modules: {}`);
- the prefix of a key is the platform of the file. An entry can be for a module outside the components, e.g. a bootstrap module (`aws/state-backend`);
- lists are sorted, without duplicates, and the name of a type is lower-case letters and digits joined with a single `_` (no wildcards or dots);
- every entry has sources with a date, and a `note` or an explicit `null`;
- no type on a list is forbidden (next section);
- `withData` lists the `managed` types of the module whose delete or replacement destroys data, sorted, possibly empty, never left out; a type with data in one module is with data in every module of the file that lists it.

A broken list is an error of the tool when it loads (exit code 1), not a finding in the client's specification. The message gives the module, mode, type and a fixed reason.

**The lists are a prediction.** The modules `aws/vpc-baseline`, `aws/rds-postgres`, `aws/s3-bucket` and `scaleway/bucket` do not exist yet. The AWS lists (58 entries) come from the schema of the provider aws 6.74.0. The list of `scaleway/bucket` is the smallest set: `scaleway_object_bucket` and `scaleway_object_bucket_server_side_encryption_configuration` (provider scaleway 2.92.1), without the bucket policy, ACL, website and bucket data source. Each list is corrected when its module is added. A test pins the full lists.

**Types with data.** `aws_db_instance` and `aws_kms_key` (`aws/rds-postgres`), `aws_s3_bucket` (`aws/s3-bucket`) and `scaleway_object_bucket` (`scaleway/bucket`), each with the source that says what its deletion destroys. A test holds a fixed list of types that keep data (e.g. `aws_dynamodb_table`, `scaleway_rdb_instance`): such a type in `managed` of any module must be in its `withData`, also for a module added later. The policy `stateful-protection` reads the sum of the lists (`typesWithData`, next sections); the module repository has its own list for `prevent_destroy`, to be kept equal.

**The `ephemeral` lists are empty.** An ephemeral type opens at every plan, and can then run code, create a resource or read a secret (e.g. `aws_lambda_invocation`, `scaleway_cockpit_token`, the ephemeral `aws_ssm_parameter` and `scaleway_secret_version`). A test pins the empty lists until there is a decision on this group.

**The list of the stage file** is one for all platforms and is in the code (`STAGE_TYPES` in `src/infra/domain/catalog/allowed_types.py`): `data` = `terraform_remote_state`, `managed` and `ephemeral` empty. Calls of modules are not types, so they are not on it.

## Forbidden types

The forbidden types are constants in the code of the tool (`FORBIDDEN_TYPES` and `forbidden_reason` in `src/infra/domain/catalog/allowed_types.py`), not in YAML. A catalogue with such a type on the list of a module does not load.

| Group | Types (mode) | Reason |
| --- | --- | --- |
| (a) named types | `random_password`, `tls_private_key`, `aws_iam_access_key`, `aws_secretsmanager_secret_version` (`managed`); `aws_secretsmanager_secret_version`, `aws_ssm_parameter`, `aws_kms_secrets` (`data`) | a secret in the state |
| (b) data sources with a `sensitive` attribute | 16 in `hashicorp/aws` 6.74.0, 20 in `scaleway/scaleway` 2.93.0, `tls_public_key` in `hashicorp/tls` 4.4.2 (`data`) | a secret in the state |
| (c) counterparts at the EU provider | `scaleway_secret_version` (`managed`); `scaleway_iam_api_key` (`managed` and `ephemeral`) | a secret in the state; the ephemeral type creates a key each time it opens |
| (d) rules on the name, in every mode | a type equal to `external`, `http` or `local`, or starting with one of them and `_`; `terraform_remote_state` | a command, the network or a local file at plan; only the stage file reads the state of another stage |

Group (b) follows a rule: a data source with any attribute at any depth (`block_types` and the `nested_type` of an attribute) that has `"sensitive": true` in the output of `tofu providers schema -json` (read on 2026-11-25 with OpenTofu 1.13.8). The providers `external`, `http`, `null` and `random` have no such data sources, and the prefix rule catches `data.local_sensitive_file`. Ephemeral types with the names of group (a) are not forbidden, because they leave nothing in the state.

`managed` resources with a `sensitive` attribute (e.g. `aws_db_instance` with `password`) are not forbidden as types. This version does not check:

- arguments such as `aws_db_instance.password` (`manage_master_user_password` is to replace it) and `scaleway_rdb_instance.password`;
- that `terraform_remote_state` uses only `backend = "s3"` and the `config` of the template;
- that a type comes from its pinned provider (`provider_name`, `full_name`), and an allow-list of providers, also for provider functions;
- that the lists agree with the schema of the pinned provider.

## Review of a new type

A new type in a module is a change of the list in the catalogue file and of the consistency test in the same pull request. The reviewer asks about:

1. **A secret in the state.** Does the type have a `sensitive` attribute, or return a secret without that flag? Then it goes on the forbidden list or under a rule on the argument.
2. **Opening at plan (ephemeral type).** What does the type do at every plan, and which permission does the identity `infra-plan` need? For now the `ephemeral` lists stay empty.
3. **An effect at plan.** Does the data source or ephemeral type run code, create a resource or write anything (e.g. `aws_lambda_invocation`)? Nothing may change in the cloud at plan.
4. **The source.** The type exists in its mode in the provider version of `sources`, is not deprecated, and the source has the date it was read.

## Data for policies

The policies `forbidden-config` and `stateful-protection` (a later version) read the lists from one document built from the models (`policy_data` in `src/infra/domain/catalog/policy_data.py`), not from the YAML files. Its form (sorted keys, LF, no timestamp):

```json
{"infra_catalog": {"apiVersion": "infra/v0",
                   "modules": {"aws/rds-postgres": {"data": [], "ephemeral": [], "managed": []}},
                   "stage": {"data": ["terraform_remote_state"], "ephemeral": [], "managed": []},
                   "typesWithData": ["aws_db_instance", "aws_kms_key", "aws_s3_bucket"]}}
```

`typesWithData` is the sum of `withData` of every module of every catalogue, sorted, each type once: a resource of a removed component has the address of that component, not of a module, so the policy needs one list. The policy gets `plan.json` only after the strict reader, and takes the lists of actions from its table ([plan-json.md](plan-json.md)). The document has no `sources` and no `note`. The full form for the packaged catalogues is in `tests/golden/catalog-policy-data.json`. A change of the form is a change of the contract with `infra-policies` and goes together with the policy.

The consumer must block, not report "no violations", when the document, the key `infra_catalog`, the entry of a planned module, the key of a mode or the key `typesWithData` is missing, or `apiVersion` is unknown. A `deny` rule on `data.infra_catalog` is silent without the document, so the policy checks explicitly that it is there. To run it safely with Conftest:
- write the document to one file in a temporary directory, never to `src/infra/catalog/`, and give `--data` exactly this file, never a directory: Conftest merges the keys of all files of a directory without a warning;
- run without `CONFTEST_*` variables and in a directory without `conftest.toml`: `no-fail = true` gives exit code 0 despite violations;
- read the result from the JSON output, not only from the exit code.

## Neutral sizes

`size` means the same on every platform. The meaning is a constant in the code (`src/infra/domain/catalog/sizes.py`), and the catalogue gives the node class that meets it:

| Size | vCPU | Memory | Class on AWS |
| --- | --- | --- | --- |
| `small` | 2 | from 8 GB, less than 16 GB | `db.m7g.large` (8 GiB) |
| `medium` | 4 | from 16 GB, less than 32 GB | `db.m7g.xlarge` (16 GiB) |
| `large` | 8 | from 32 GB, less than 64 GB | `db.m7g.2xlarge` (32 GiB) |

A class has exactly this many vCPU and memory in this range (compared in bytes: GiB on AWS, GB at the EU provider). No size uses a class with CPU credits, so the whole cost of the database follows from the specification. The EU provider has no classes yet.

## Resource names

The section `naming` gives the rules of resource names of the platform ([spec.md](formats/spec.md#resource-names)). The key is required, without a default: a platform without rules has an explicit `naming: null`, and its stages get the error `SPEC-NAME-002` at `spec.cloud`, not a default name.

| Field of a kind (`kinds.<kind>`) | Meaning |
| --- | --- |
| `maxLength` | the longest final name, with the suffix of the bucket namespace |
| `within` | where the name is unique: `account`, `account-region` or `platform` |
| `reservedPrefixes`, `reservedSuffixes` | starts and ends of names the platform does not accept |
| `sources`, `note` | sources with a date, and a note |

The kinds are neutral: `base` is the base name of a component, `bucket` the name of a bucket, `database` the identifier of a database instance, and `role` the only role of a component. `components` says which kinds each type has. When the catalogue loads:
- every type with `status: module` must have an entry (a `planned` type can have none; its component gets only `SPEC-CATALOG-001`), and only a type of `spec.yaml` can have one;
- every kind of an entry must have rules and leave at least 14 characters for the logical part, for `bucket` in the longest region of `bucketNamespace` or with the suffix of the project;
- `bucketNamespace` and `bucketSuffix` exclude each other, and a bucket with the scope `platform` must have one of them: otherwise the bucket names of two clients could collide.

**AWS.**
- `base` has 63 characters and is unique in the whole account, because a CloudWatch dashboard is global in the account. Modules add a fixed suffix of at most 37 characters, so the name of an auxiliary resource has at most 100, the limit of a budget. Every auxiliary resource has a suffix, never the bare `base` name, and the suffixes of one type of resource have the same number of parts.
- `bucket` has 63 characters with the suffix `-<account>-<region>-an`: 32 characters for the logical part in a region of 14 characters and 34 in `eu-central-1`. The reserved bucket suffixes matter only for `global` names, which exist only as frozen names ([names-lock.md](formats/names-lock.md)).
- `database` has 63 characters in the account and region, `role` 64 characters in the account, without a suffix.

**Bucket namespace.** A bucket gets a name in every region of the partition `aws` except `me-south-1` (Bahrain) and `me-central-1` (UAE), which have no regional namespace. The exact list is `naming.bucketNamespace.regions` in `src/infra/catalog/aws.yaml`. A region on neither list, also of another partition, has unknown support and gets no bucket name. Modules with a bucket need the provider aws 6.37.0 or later (`bucket_namespace`).

**The EU provider.** Only `bucket` has rules, the only type with a module. Its scope is `platform` (bucket names are unique on the whole platform), without reserved prefixes and suffixes, because the documentation gives none. The name ends with the suffix of the project (`bucketSuffix: "project-id-8"`): `-` and the first 8 characters of the environment's `project_id` from `project.yaml`, e.g. `acme-shop-dev-assets-0b000000`. That leaves 54 characters for the logical part. Two assumptions are not confirmed:
- **the limit of 63 characters**: the documentation of Scaleway gives no length, and the provider does not check it;
- **random project identifiers (UUID v4)**: two projects whose identifiers start the same are one place for names. Signs that this failed: a `project_id` with a version digit other than `4` (the first character of the third group), or `BucketAlreadyExists` at apply for a name the tool did not give.

**Refreshing the regions.** After a new botocore in `uv.lock` the test `tests/catalog/test_naming.py` compares `regions` and `unsupported` together with the partition `aws` of that version. Add a new region to `regions` only with a source that says it has the regional namespace. A change of the rules of names after the first apply changes the names of existing resources, so it works only together with `generated/names.lock.yaml`, which freezes the names already given ([names-lock.md](formats/names-lock.md)).

## Tags

Every resource of a stage is to get six tags in a fixed order: `infra:client`, `infra:project`, `infra:env`, `infra:stage`, `infra:owner` and `infra:stack`, the first four values joined with `/` (e.g. `acme/shop/project/bootstrap`). One function gives them (`stack_tags` in `infra.domain.naming.tags`). The stage `bootstrap` belongs only to the environment `project`, and `bootstrap-<environment>` only to its environment.

The section `tags` gives the rules of tags of the platform. The key is required, without a default.

| Field | Meaning |
| --- | --- |
| `keyMaxLength`, `valueMinLength`, `valueMaxLength` | lengths of a key and a value in characters |
| `punctuation` | characters allowed besides letters, digits and the space (printable ASCII, no duplicates) |
| `reservedPrefixes` | starts that neither a key nor a value can have; can be `[]` |
| `sources`, `note` | sources with a date, and a note |

When the catalogue loads, every key `infra:*` and the shortest and longest value of every key (2–20 characters for the client, project and environment, 2–30 for the stage, 2–63 for the owner, 11–93 for `infra:stack`) must fit the rules, use only letters, digits and `punctuation`, and not start with a reserved prefix. Otherwise the catalogue does not load. Prefixes are compared without letter case. The sources do not say whether AWS does the same (e.g. `AWS:`), so this is the stricter choice of the tool.

**AWS** (read on 2026-11-27) takes the strictest values of the sources:

| Value | Source |
| --- | --- |
| a key of up to 127 characters (other sources give 128) | `ec2-api-tag` |
| a value of 1–256 characters, prefixes `aws:` and `rds:` in keys and values | `rds-tagging`, `tag-editor` (256) |
| characters `_ . : / = + - @`, prefix `aws:` | `tag-editor`, `iam-tags` |

The RDS page is not consistent about `@` and `:`. The colon in keys on RDS rests on the expression on that page, not on its description, and is not confirmed by an apply yet. The tags `infra:*` use only letters, digits, `:`, `/` and `-`.

**The EU provider** has `tags: null`: the rules are not known yet. What is known is in the entry `bucket-tags-map` of [Platform differences](#platform-differences). Rendering a stage of a platform with `tags: null` is to be an error, not a silent lack of tags.

## Validation

The rule chooses the catalogue by `spec.cloud`. [`infra validate`](commands/validate.md) uses the packaged catalogues and the day of validation (the UTC date). It does not read the cost.

| Code | When | What to do |
| --- | --- | --- |
| `SPEC-CATALOG-001` | a platform without a catalogue (at `spec.cloud`); a type without an entry or planned for a later milestone (at `spec.components[i].type`, one finding without findings of fields) | use another platform for this stage, or wait for the milestone in the message |
| `SPEC-CATALOG-002` | a field assessed `unsupported` with a value other than `null`; a field without an assessment (its own message) | remove the value or use another platform; a field without an assessment is a gap in the catalogue: report it as an error of the tool |
| `SPEC-CATALOG-003` | a value outside `range`, `values`, `sizes` or `versions` | the message gives the limits with a unit or the allowed values of the platform |
| `SPEC-REGION-002` | the region of the stage is outside `regions.dataClasses[<dataClass>]`; a class without an entry allows no region | choose a region from the list in the message, or correct `dataClass` |
| `SPEC-VERSION-001`, `SPEC-VERSION-002` | the day of validation is after the `standardSupportEnd` of the version (error), or 180 days or less before it (warning) | move to one of the versions in the message |

`null` means "not used" and passes every assessment. Messages hold only fixed text and data of the catalogue, never a value from the file. Severity `error`, exit code 1, except the warning. All codes: [SPEC codes](codes.md#spec-codes). A broken catalogue file in the package is an error of the tool when it loads, not a finding in the client's specification.

## Platforms

**AWS** (`aws.yaml`). The types have the modules `aws/vpc-baseline`, `aws/rds-postgres` and `aws/s3-bucket` with `minToolVersion: "0.1.0"`; the modules themselves come later. Infracost gives the cost. It prices parts that depend on use (e.g. GB through a NAT gateway) only with a usage file, and counts them as zero without one. The region can be any region of a known partition, and for `dataClass: personal` one of six regions in EU states: `eu-central-1`, `eu-north-1`, `eu-south-1`, `eu-south-2`, `eu-west-1`, `eu-west-3`. Zurich, London and the partition `aws-eusc` are not on that list.

| Field of `postgres` | Values on AWS |
| --- | --- |
| `version` | `"15"` (until 2028-02-29), `"16"` (until 2029-02-28), `"17"` (until 2030-02-28) |
| `storageGb` | from 20 to 65536 GiB (gp3) |
| `backup.retentionDays` | from 0 to 35 days |

**The EU provider** (`scaleway.yaml`). `bucket` has the module `scaleway/bucket` with `minToolVersion: "0.1.0"` (the module itself comes later) and the assessment `any` for every field. `network` and `postgres` are planned for a later version and give `SPEC-CATALOG-001`. The regions are `fr-par`, `it-mil`, `nl-ams` and `pl-waw`, all in the EU; any other gives `SPEC-REGION-002`. The cost is unknown. A stage `spec.cloud: "scaleway"` with a bucket passes validation, and the bucket gets a name with the suffix of the project ([Resource names](#resource-names)).

| Field of `bucket` | The EU provider |
| --- | --- |
| `versioning` | turned on once, it never returns to the state without versions (`tf-scw-bucket`) |
| `lifecycle.expireAfterDays` | with versioning on it deletes only the current version (`scw-lifecycle`) |
| `lifecycle.noncurrentExpireAfterDays` | the block `noncurrent_version_expiration` is in the schema of the provider 2.92.1 (`tf-scw-bucket`); it is not confirmed yet that the API takes a rule with this field alone |

## Platform differences

The section `differences` says what a platform does differently from the others, beyond the assessment of a field. The key is required, without a default. AWS has `differences: {}`, because the other platforms describe their differences from it. The identifier of an entry is fixed (lower-case letters, digits and `-`, 2–40 characters), because messages point at it (e.g. `TENANCY-ORGANIZATION-002`). Keys in the file are sorted.

| Field of an entry | Meaning |
| --- | --- |
| `kind` | `fact`: a fact of the platform with dated sources; `boundary`: a limit of the tool in this version, without sources |
| `scope` | `platform`, a type of component (`network`, `postgres`, `bucket`), or the key of an AWS service when an option of that service without a component names the entry ([Equivalents](#equivalents)); any other scope is an error when the catalogue loads |
| `text` | printable ASCII, at most 300 characters; a `boundary` ends with the number of the internal decision it rests on and gives no numbers or behaviour of the API (that would be a `fact` with a source) |
| `concerns` | only in a `fact`: the [parameters](#parameters) it is about, sorted; `[]` for a fact outside all of them, such as logs or migration |
| `sources` | only in a `fact`: at least one source from `sources` of the catalogue |

A test compares the identifiers, kinds and scopes of the catalogue with the table below, so a new entry changes the file, the test and this page in one pull request.

**The EU provider** (79 entries):

| Identifier | Kind | Scope | Text | Sources |
| --- | --- | --- | --- | --- |
| `bucket-always-private` | boundary | `bucket` | a bucket is always private on every platform (`spec.yaml` has no field `public`); the bucket policy of the tool never names the principal `*` | – |
| `bucket-encryption-opt-in` | fact | `bucket` | encryption at rest (SSE-ONE) is enabled for a bucket; objects uploaded before that remain unencrypted | `aws-s3-encryption`, `scw-sse-one` |
| `bucket-limits` | fact | `bucket` | objects up to 5 TB, 1,000 parts of an upload, 100 buckets per project by default; per connection 3,000 `GET` or `HEAD` and 1,000 other requests per second | `aws-s3-buckets`, `aws-s3-multipart`, `aws-s3-performance`, `scw-s3-limits` |
| `bucket-multi-az-by-region` | fact | `bucket` | the class Standard Multi-AZ keeps data in three zones; the availability of storage classes varies by region | `aws-s3-durability`, `scw-storage-classes` |
| `bucket-no-event-notifications` | fact | `bucket` | no notifications of events: the documentation lists the two S3 calls for them as in development | `scw-s3-notifications` |
| `bucket-no-replication` | fact | `bucket` | versioning and object lock, but no request for the replication of a bucket | `aws-s3-replication`, `scw-object-lock`, `scw-s3-notifications` |
| `bucket-policy-allow-only` | fact | `bucket` | according to the documentation, a bucket policy only allows: `Deny` statements are useless, an unlisted principal loses access, and IAM must allow the request too | `aws-iam-evaluation`, `scw-access-control`, `scw-bucket-policy` |
| `bucket-private-access-by-vpc` | fact | `bucket` | private access is enabled on a VPC, covers every bucket of the region and restricts nothing at the bucket; a bucket policy can name a VPC, not one Private Network | `aws-s3-vpc-policy`, `scw-bucket-private-access` |
| `bucket-request-logs-without-identity` | fact | `bucket` | according to the documentation, Cockpit logs each request with the operation, the path (the names of objects), the status and the source address, and without an identity or access key; kept for 7 days by default (a setting from 1 to 1825) | `scw-bucket-logs`, `scw-log-retention` |
| `bucket-tags-map` | fact | `bucket` | the tags of a bucket are a map of at most 10 tags; the documentation gives no limits of their length or characters | `aws-s3-bucket-tags`, `scw-bucket-ops`, `scw-s3-limits`, `tf-scw-bucket` |
| `container-amd64-only` | fact | `ecs` | images for `linux/amd64` only | `aws-fargate-tasks`, `scw-container-limits` |
| `container-http-only` | fact | `ecs` | only requests over HTTP, HTTP/2, WebSockets or gRPC; no long tasks in the background | `scw-container-faq` |
| `container-logs-and-audit` | fact | `ecs` | logs in Cockpit are kept for 7 days by default (a setting from 1 to 1825); Container Registry is not in Audit Trail yet | `scw-audit-trail`, `scw-container-logs`, `scw-log-retention` |
| `container-namespace-access` | fact | `ecs` | a private container is called with an IAM API key, and a condition names a namespace, not one container; a new namespace creates an IAM application with full access to two services | `scw-container-access`, `scw-container-namespace` |
| `container-network-filtering` | fact | `ecs` | one Private Network; the private endpoint takes traffic from the Private Networks of the same VPC, the public one has to be disabled separately; no field for filter rules | `aws-fargate-network`, `scw-container-api`, `scw-container-network` |
| `container-no-disk-encryption` | fact | `ecs` | no encryption at rest of the filesystem of a container | `aws-fargate-storage`, `scw-container-faq` |
| `container-no-fixed-egress` | fact | `ecs` | no guarantee of static IP addresses; an external service has to allow all IP prefixes of Scaleway | `aws-ecs-outbound`, `aws-nat-gateway`, `scw-container-faq` |
| `container-no-rollback` | fact | `ecs` | no versions and no automatic rollback; the previous container serves for up to 24 hours after a failed deployment, then no requests are served until one succeeds | `aws-ecs-rollback`, `scw-container-limits` |
| `container-no-workload-identity` | fact | `ecs` | no field gives the code an identity; access to other services needs an API key, which does not expire by default | `aws-ecs-task-role`, `scw-api-key-expiry`, `scw-container-api` |
| `container-secrets-as-values` | fact | `ecs` | secrets are environment variables with an entered value, not linked with Secret Manager yet | `aws-ecs-secrets`, `scw-container-glossary` |
| `container-single` | fact | `ecs` | one image per container, no field for a second one, such as a sidecar | `aws-ecs-task-definition`, `scw-container-api` |
| `container-size-limit` | fact | `ecs` | at most 6 vCPU, 12,228 MB of memory and 60 minutes for a request | `aws-fargate-tasks`, `scw-container-limits` |
| `container-stateless` | fact | `ecs` | no persistent local storage and no Block Storage | `aws-ecs-volumes`, `scw-container-faq` |
| `dedicated-organization` | boundary | `platform` | the organization is dedicated to the tool: no other IAM applications or API keys, not even of the owner, the client's CI or tools outside `infra` | – |
| `default-project-unchecked` | boundary | `platform` | the guard does not check the contents of the organization's default project; stages never use it, and validation of the client's files rejects it (`TENANCY-ORGANIZATION-002`) | – |
| `kapsule-audit-logs-dedicated` | fact | `ecs` | audit logs of the Kubernetes API only with a dedicated control plane; a downgrade to a shared one disables them | `scw-k8s-audit` |
| `kapsule-control-plane-one-zone` | fact | `ecs` | the control plane is reached through the primary zone of the region, also for a cluster in several zones | `scw-k8s-multi-az` |
| `kapsule-kubernetes-api` | fact | `ecs` | an application is deployed with the interfaces of Kubernetes, not with a task definition | `aws-ecs-task-definition`, `scw-k8s-service` |
| `kapsule-no-udp-load-balancer` | fact | `ecs` | the Load Balancer does not support UDP, also for the services of a cluster | `aws-nlb`, `scw-k8s-load-balancer`, `scw-lb-faq` |
| `kapsule-node-pools` | fact | `ecs` | the user chooses the type and number of the nodes, or the limits of their autoscaling | `aws-fargate`, `scw-k8s-faq` |
| `kapsule-public-addresses` | fact | `ecs` | nodes have public IP addresses by default, for outgoing traffic; the control plane always has one | `scw-k8s-network` |
| `kapsule-static-api-key` | fact | `ecs` | the documentation stores an API key in a secret of the cluster to read Secret Manager; an API key does not expire by default | `scw-api-key-expiry`, `scw-k8s-secrets` |
| `kapsule-user-updates` | fact | `ecs` | the user applies patches and security updates to the cluster and replaces its nodes | `aws-fargate-maintenance`, `scw-k8s-service` |
| `kapsule-volumes-one-zone` | fact | `ecs` | a persistent volume is limited to one zone; the application replicates the data between zones | `aws-efs-zones`, `scw-k8s-multi-az` |
| `network-acl-between-networks` | fact | `network` | the network ACL has stateless rules, none at first, and filters only between Private Networks; inside one there are security groups, for Instances only | `scw-network-acl` |
| `network-gateway-limits` | fact | `network` | at most 10 Gbps by the offer, about 100,000 packets per second with any offer, only IPv4 | `aws-nat-gateway`, `scw-gateway-faq`, `scw-gateway-limits` |
| `network-gateway-zonal` | fact | `network` | a Public Gateway belongs to one zone and fails with it; with several gateways the one in use depends on the operating system of the resource | `aws-regional-nat`, `scw-gateway-faq`, `scw-routing` |
| `network-no-flow-logs` | fact | `network` | the documentation does not describe flow logs; in Cockpit the VPC and Domains and DNS have no logs | `aws-flow-logs`, `scw-cockpit-products` |
| `network-no-public-access-block` | fact | `network` | no setting of the VPC blocks access from the internet; a database can have a public and a private endpoint at once | `aws-vpc-block-public`, `scw-rdb-provider`, `scw-vpc-api` |
| `network-peering-one-region` | fact | `network` | two VPCs can only be peered in the same region | `aws-vpc-peering`, `scw-vpc-peering` |
| `network-quotas` | fact | `network` | 100 Private Networks per VPC, 255 per organization, 512 Instances in one; 50 DNS requests per second per resource | `aws-vpc-quotas`, `scw-quotas`, `scw-vpc-dns` |
| `network-security-group-rules` | fact | `network` | a rule names a range of IP addresses, not another group; one stateful group per Private Network interface, set with the API or the CLI | `aws-security-group-rules`, `scw-instance-api`, `scw-security-group-networks` |
| `network-security-groups-instances-only` | fact | `network` | security groups are for Instances of one zone; a detached Instance returns to the default group, which is stateless when Scaleway creates it | `aws-rds-security-groups`, `scw-security-groups` |
| `no-access-for-other-identities` | boundary | `bucket` | access to a bucket for other identities, such as the client's applications, is not supported in this version | – |
| `no-monitoring-routes` | boundary | `platform` | an environment with only a `scaleway` section has no notification topic and no routes of its own in this version (`environments.<env>.monitoring` in `project.yaml`, `TENANCY-ROUTES-001`); the project's routes still feed the topic of the backend's region in AWS | – |
| `no-policy-change-alarm` | fact | `bucket` | the tool has no alarm on a change of the bucket policy: Object Storage is not in Audit Trail, so an alert of Audit Trail does not cover it, and there is no other | `scw-audit-trail` |
| `no-secret-ref` | boundary | `platform` | `secretRef` in a stage of the EU provider is not supported in this version | – |
| `no-sse-kms` | boundary | `bucket` | encryption with the client's key (SSE-KMS) is not supported in this version; a bucket of the tool has SSE-ONE | – |
| `no-stolen-key-read-detection` | fact | `bucket` | the tool does not detect a read of data with a stolen key: according to the documentation, the request logs (kept for 7 days by default) hold no identity and no access key, and Object Storage is not in Audit Trail | `scw-audit-trail`, `scw-bucket-logs`, `scw-log-retention` |
| `object-acl-checked-by-policy` | boundary | `bucket` | a public ACL on an object in a private bucket is caught only by the Rego policy on the plan and by the bucket policy | – |
| `postgres-aws-extensions` | fact | `postgres` | no `aws_commons`, `aws_lambda`, `aws_s3` (RDS and Aurora), `apg_plan_mgmt` or `aws_ml` (Aurora) | `aws-aurora-extensions`, `aws-rds-extensions`, `scw-rdb-extensions` |
| `postgres-connections` | fact | `postgres` | `max_connections` is 100 by default, from 50 to 10,000, and a change needs a restart (recorded API answer) | `aws-aurora-connections`, `aws-aurora-serverless-capacity`, `aws-rds-quotas`, `scw-rdb-engines` |
| `postgres-daily-backups` | fact | `postgres` | an automatic backup once a day, kept for 7 days by default (both are settings); a manual snapshot also expires after 7 days by default | `aws-aurora-snapshots`, `aws-rds-snapshots`, `scw-rdb-backups`, `scw-rdb-snapshots` |
| `postgres-fixed-compute` | fact | `postgres` | the node type is changed by hand; the documentation does not describe automatic scaling or pausing | `aws-aurora-pause`, `aws-aurora-serverless`, `scw-rdb-nodes` |
| `postgres-ha-one-data-centre` | fact | `postgres` | both nodes of a high-availability cluster are in one data centre | `aws-aurora-storage`, `aws-rds-standby`, `scw-rdb-faq` |
| `postgres-iops-limit` | fact | `postgres` | Block Storage with 5,000 or 15,000 IOPS | `scw-rdb-concepts` |
| `postgres-logs` | fact | `postgres` | according to the documentation, `log_statement` is set to `none`; logs in Cockpit are kept for 7 days by default (a setting from 1 to 1825) | `scw-log-retention`, `scw-rdb-logs` |
| `postgres-migration` | fact | `postgres` | dump and restore, or logical replication into PostgreSQL 16 or higher, which reaches the source through a public interface | `scw-rdb-migration`, `scw-rdb-replication` |
| `postgres-no-deletion-protection` | fact | `postgres` | no field protects an instance against deletion; according to the documentation, backups and snapshots remain until they expire or are deleted | `aws-aurora-deletion`, `aws-rds-deletion`, `scw-rdb-api`, `scw-rdb-backups`, `scw-rdb-snapshots` |
| `postgres-no-point-in-time-restore` | fact | `postgres` | no operation of the API restores to a point in time, only to a backup or snapshot that is still kept | `aws-aurora-restore`, `aws-rds-restore`, `scw-rdb-api`, `scw-rdb-backups` |
| `postgres-no-private-filter` | fact | `postgres` | no limit of access by address on a Private Network; the allowed IPs of the public endpoint start with any address | `scw-rdb-concepts`, `scw-rdb-faq` |
| `postgres-node-limit` | fact | `postgres` | at most 48 vCPU and 256 GB of memory, only with high availability; 32 vCPU and 128 GB in the second generation (recorded API answer) | `aws-aurora-classes`, `aws-rds-classes`, `scw-rdb-node-types` |
| `postgres-password-only` | fact | `postgres` | a user has a name and a password; no field for a login with IAM or Kerberos, an automatic rotation or Secret Manager | `aws-aurora-iam-login`, `aws-rds-iam-login`, `scw-rdb-api` |
| `postgres-platform-key` | fact | `postgres` | encryption at rest is an option, activated for an instance and never disabled again, with a key Scaleway manages; the documentation does not describe your own key; no encryption of logical backups | `scw-rdb-concepts` |
| `postgres-public-by-default` | fact | `postgres` | a public endpoint when no Private Network is given, and at first after a clone or a restore from a snapshot; it allows any address by default | `scw-rdb-concepts`, `scw-rdb-provider` |
| `postgres-read-replicas` | fact | `postgres` | at most 3 read replicas, in the region and with the node type of the main node, promoted by hand | `aws-aurora-replicas`, `aws-rds-quotas`, `scw-rdb-api`, `scw-rdb-replicas` |
| `postgres-storage-limit` | fact | `postgres` | a volume of at most 15 TB by the documentation and 10,000 GB by the recorded API answer; it cannot be made smaller | `aws-aurora-limits`, `aws-rds-storage`, `scw-rdb-node-types`, `scw-rdb-volumes` |
| `postgres-versions` | fact | `postgres` | PostgreSQL 14 (end of life on 12 November 2026), 15, 16 and 17, not 18 (recorded API answer) | `aws-aurora-extensions`, `aws-rds-extensions`, `scw-rdb-engines`, `scw-rdb-upgrade` |
| `public-access-by-policy` | fact | `bucket` | the list of S3 requests and the settings of a bucket have none to block public access; the bucket stays private by a bucket policy without `*`, which a person applies from the package | `scw-bucket-settings`, `scw-s3-api` |
| `serverless-sql-api-key-password` | fact | `aurora-postgresql-serverless-v2` | the login is an IAM identifier and the password its secret API key | `scw-sql-concepts` |
| `serverless-sql-backups` | fact | `aurora-postgresql-serverless-v2` | a backup once a day kept for 7 days; the documentation does not describe a longer retention or a restore to any point in time | `aws-aurora-restore`, `scw-sql-backups` |
| `serverless-sql-extensions` | fact | `aurora-postgresql-serverless-v2` | no extensions of AWS, `dblink` or `postgres_fdw`; `pg_cron` needs a minimum of 1 vCPU | `aws-aurora-extensions`, `scw-sql-extensions` |
| `serverless-sql-idle` | fact | `aurora-postgresql-serverless-v2` | idle after 5 minutes without a query, then a delay of a few seconds; a minimum of 1 vCPU avoids it | `aws-aurora-pause`, `scw-sql-faq`, `scw-sql-overview` |
| `serverless-sql-migration` | fact | `aurora-postgresql-serverless-v2` | `pg_dump` and `pg_restore`, best below about 100 GB; no logical replication into the database | `scw-sql-differences`, `scw-sql-import` |
| `serverless-sql-one-region` | fact | `aurora-postgresql-serverless-v2` | the SDK of the platform lists only the region `fr-par` | `scw-sql-regions` |
| `serverless-sql-public-access` | fact | `aurora-postgresql-serverless-v2` | the condition that limits access by address supports only public addresses | `scw-sql-ip` |
| `serverless-sql-scaling` | fact | `aurora-postgresql-serverless-v2` | from 0 to 15 vCPU, 4 GB of memory each, up to 1 TB of data and 1,000 connections | `aws-aurora-serverless`, `scw-sql-overview` |
| `serverless-sql-session-features` | fact | `aurora-postgresql-serverless-v2` | no temporary tables, subscriptions or `PREPARE TRANSACTION`; `LISTEN`, `NOTIFY`, advisory locks and `SET` without a guarantee | `scw-sql-differences` |
| `totp-only` | boundary | `platform` | a second factor of login is recognised only as TOTP; any other gives a block | – |

## Equivalents

The section `equivalents` says what a platform offers in the place of an AWS service, whether or not `infra` deploys it. It is a list of its own, apart from `components`, and **no rule of validation reads it**: a stage is valid or not only by `supported`. A later version reports it. The key is required; AWS has `equivalents: {}`, because it is the platform the others are compared with.

**The keys** are a closed list, made from the service, the engine and the mode of Aurora: `s3`, `vpc`, `ecs`, `rds-postgresql` (RDS with the engine PostgreSQL), `aurora-postgresql` (a fixed instance class) and `aurora-postgresql-serverless-v2` (the serverless mode). A service without an entry, such as RDS with another engine, is not assessed, which is not the value `none`.

**The value** follows from the differences of the option, by one rule that the model checks:

| `value` | Rule |
| --- | --- |
| `full` | the option names no difference of the kind `fact`, and there is none of the scope `platform`; every [parameter](#parameters) is `same`; its component has no `unsupported` field |
| `partial` | it names at least one difference of the kind `fact`; the value does not say how large the difference is |
| `none` | the platform has no managed service of this kind; the only option, with `id`, `target`, `component`, `milestone` and `parameters` equal to `null` |

A `boundary` is a limit of the tool, so it is shown but lowers no value. A lack of differences is no proof, so `full` also needs a source for each parameter.

**The options** stand in the order of their fit to the AWS service, and the first one stands when nobody chose another; an option `full` stands before the others. An option names differences of one scope: its `component`, or the key of its AWS service when `component` is `null`. With a component it names every difference of that scope; the two options of `ecs` share its scope, and each names its own. The one exception: `postgres-fixed-compute` is left out for `rds-postgresql` and `aurora-postgresql`, which have a fixed class too. Differences of the scope `platform` hold for every option and are not repeated. `component` and `milestone` both `null` mean that the tool does not plan to deploy the option; a `milestone` without a `component` means that it does, but `spec.yaml` has no type for it yet.

**The EU provider** (each fact in the last column decides the value; texts in [Platform differences](#platform-differences)):

| AWS service | Option | Target | Value | Component | Milestone | Facts |
| --- | --- | --- | --- | --- | --- | --- |
| `s3` | `object-storage` | Object Storage | partial | `bucket` | `MD.3` | `bucket-encryption-opt-in`, `bucket-limits`, `bucket-multi-az-by-region`, `bucket-no-event-notifications`, `bucket-no-replication`, `bucket-policy-allow-only`, `bucket-private-access-by-vpc`, `bucket-request-logs-without-identity`, `bucket-tags-map`, `no-policy-change-alarm`, `no-stolen-key-read-detection`, `public-access-by-policy` |
| `rds-postgresql` | `managed-postgres` | Managed Database for PostgreSQL | partial | `postgres` | `MD.6` | `postgres-aws-extensions`, `postgres-connections`, `postgres-daily-backups`, `postgres-ha-one-data-centre`, `postgres-iops-limit`, `postgres-logs`, `postgres-migration`, `postgres-no-deletion-protection`, `postgres-no-point-in-time-restore`, `postgres-no-private-filter`, `postgres-node-limit`, `postgres-password-only`, `postgres-platform-key`, `postgres-public-by-default`, `postgres-read-replicas`, `postgres-storage-limit`, `postgres-versions` |
| `aurora-postgresql` | `managed-postgres` | Managed Database for PostgreSQL | partial | `postgres` | `MD.6` | `postgres-aws-extensions`, `postgres-connections`, `postgres-daily-backups`, `postgres-ha-one-data-centre`, `postgres-iops-limit`, `postgres-logs`, `postgres-migration`, `postgres-no-deletion-protection`, `postgres-no-point-in-time-restore`, `postgres-no-private-filter`, `postgres-node-limit`, `postgres-password-only`, `postgres-platform-key`, `postgres-public-by-default`, `postgres-read-replicas`, `postgres-storage-limit`, `postgres-versions` |
| `aurora-postgresql-serverless-v2` | `managed-postgres` | Managed Database for PostgreSQL | partial | `postgres` | `MD.6` | `postgres-aws-extensions`, `postgres-connections`, `postgres-daily-backups`, `postgres-fixed-compute`, `postgres-ha-one-data-centre`, `postgres-iops-limit`, `postgres-logs`, `postgres-migration`, `postgres-no-deletion-protection`, `postgres-no-point-in-time-restore`, `postgres-no-private-filter`, `postgres-node-limit`, `postgres-password-only`, `postgres-platform-key`, `postgres-public-by-default`, `postgres-read-replicas`, `postgres-storage-limit`, `postgres-versions` |
| `aurora-postgresql-serverless-v2` | `serverless-sql` | Serverless SQL Database | partial | – | – | `serverless-sql-api-key-password`, `serverless-sql-backups`, `serverless-sql-extensions`, `serverless-sql-idle`, `serverless-sql-migration`, `serverless-sql-one-region`, `serverless-sql-public-access`, `serverless-sql-scaling`, `serverless-sql-session-features` |
| `vpc` | `vpc` | VPC, Private Networks and Public Gateway | partial | `network` | `MD.6` | `network-acl-between-networks`, `network-gateway-limits`, `network-gateway-zonal`, `network-no-flow-logs`, `network-no-public-access-block`, `network-peering-one-region`, `network-quotas`, `network-security-group-rules`, `network-security-groups-instances-only` |
| `ecs` | `serverless-containers` | Serverless Containers | partial | – | `M5.9` | `container-amd64-only`, `container-http-only`, `container-logs-and-audit`, `container-namespace-access`, `container-network-filtering`, `container-no-disk-encryption`, `container-no-fixed-egress`, `container-no-rollback`, `container-no-workload-identity`, `container-secrets-as-values`, `container-single`, `container-size-limit`, `container-stateless` |
| `ecs` | `kapsule` | Kubernetes Kapsule | partial | – | – | `kapsule-audit-logs-dedicated`, `kapsule-control-plane-one-zone`, `kapsule-kubernetes-api`, `kapsule-no-udp-load-balancer`, `kapsule-node-pools`, `kapsule-public-addresses`, `kapsule-static-api-key`, `kapsule-user-updates`, `kapsule-volumes-one-zone` |

### Parameters

A state says what the platform can give in the place of what AWS gives. It does not say what `infra` sets, and it holds no value such as a class or a number of days.

| `state` | Meaning | Proof |
| --- | --- | --- |
| `same` | the platform gives the whole parameter, without a condition on the region, class, mode or plan | `sources` of its own: a page of the platform and a page of AWS |
| `differs` | it gives a part of it, or gives it in another way or only in some regions or modes | the facts of the option (or of the platform) that `concern` the parameter |
| `absent` | a source says that the platform does not have it | as above |
| `not-assessed` | no source, or not compared; never read as `same` | a `reason` |

| Parameter | Meaning | Services without it |
| --- | --- | --- |
| `size` | the size or class and its scaling | `s3`: a bucket has no size to choose; `vpc`: a network has no class |
| `high-availability` | work through the failure of a zone | – |
| `backups` | backups, versions, copies and their retention | `vpc`: holds no data; `ecs`: the data of a service lie in other services |
| `encryption` | encryption at rest and its key | `vpc`: holds no data |
| `private-network` | access over a private network and its limits by network | – |
| `versions` | versions of the engine and its extensions | `s3`, `vpc`, `ecs`: no engine with versions to choose |
| `limits` | the quantities listed below | – |

`limits` compares only these quantities: for `s3` the size of an object, the parts of an upload, the number of buckets and the rate of requests; for the databases the storage and its IOPS, the connections and the read replicas; for `vpc` the numbers of networks, routes, rules of a network ACL and resources in a network, the throughput and packets of the gateway and the DNS requests; for `ecs` the vCPU and memory of a task and the duration of a request.

**The EU provider** (`–`: the parameter does not apply):

| AWS service | Option | `size` | `high-availability` | `backups` | `encryption` | `private-network` | `versions` | `limits` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `s3` | `object-storage` | – | differs | differs | differs | differs | – | differs |
| `rds-postgresql` | `managed-postgres` | differs | differs | differs | differs | differs | differs | differs |
| `aurora-postgresql` | `managed-postgres` | differs | differs | differs | differs | differs | differs | differs |
| `aurora-postgresql-serverless-v2` | `managed-postgres` | differs | differs | differs | differs | differs | differs | differs |
| `aurora-postgresql-serverless-v2` | `serverless-sql` | differs | not-assessed | differs | not-assessed | differs | differs | differs |
| `vpc` | `vpc` | – | differs | – | – | differs | – | differs |
| `ecs` | `serverless-containers` | differs | not-assessed | – | absent | differs | – | differs |
| `ecs` | `kapsule` | differs | differs | – | not-assessed | differs | – | not-assessed |

### Recommendation

A service with several options gives each of them a `profile` and names in `recommended` one option for each selection priority, or an explicit `null`. An only option is recommended for both, with `profile: null` and without a reason, since there is no choice. **The profile and the recommendation are an assessment of the authors of the catalogue**: they weigh only the aspects below, and they are not an assessment of compliance with any regulation. The catalogue has no prices, so it knows no priority of the lowest cost.

`fewest-changes` means the fewest changes in the code, the queries and the definition of the deployment. Its reasons are `compatibility` (the standard features and protocols the code relies on; features of AWS alone stay in the differences) and `migration` (moving the data, the image and the definition of the deployment with standard tools and without a rewrite). `most-managed` means the most work of operation on the side of the provider. Its reasons are `operations` (running and updating the service) and `scaling` (who follows the load, not how far it goes).

The effect of these aspects is `gain`, `neutral` or `loss` against the AWS service, each with a text and sources. The recommended option has no worse effect than another one on any aspect it names, and of options with equal effects only the first one is recommended. An option `full` is recommended for both priorities. `conditions` are facts a service must fit before the recommendation holds; when it does not, look at the other options. An option with a `loss` of `compatibility` cannot be recommended for `fewest-changes` without them.

The protective aspects are never a `gain` and never a reason. `security` covers the parameters `encryption` and `private-network`, and also logs, public access and security updates; `durability` covers `backups`, the durability of data, such as local storage and volumes, and the protection of an instance against deletion; `availability` covers `high-availability` and the regions. `loss` names every fact of the option about these parameters, `neutral` needs every parameter `same` and sources, and anything else is `unknown`. When the first option has `loss` or `unknown` and another one has `neutral`, the catalogue does not load.

`weaker` is computed and checked when the catalogue loads: the protective aspects with a loss or an unknown that the **first** option does not have. It says that a loss is another one, not that it is larger, and an empty list does not mean that nothing is lost: the differences of the option show that. `outside-infra` joins it when the tool does not plan to deploy the option but plans another one, which is a limit of the tool and not a fault of the option.

**The EU provider**, for the services with several options (the effects of each option are in the file):

| AWS service | Priority | Option | Aspects | Conditions | Weaker |
| --- | --- | --- | --- | --- | --- |
| `aurora-postgresql-serverless-v2` | `fewest-changes` | `managed-postgres` | `compatibility`, `migration` | `postgres-node-limit` | – |
| `aurora-postgresql-serverless-v2` | `most-managed` | `serverless-sql` | `operations`, `scaling` | `serverless-sql-scaling` | `availability`, `durability`, `outside-infra`, `security` |
| `ecs` | `fewest-changes` | `serverless-containers` | `migration` | `container-amd64-only`, `container-http-only`, `container-no-fixed-egress`, `container-single`, `container-size-limit`, `container-stateless` | – |
| `ecs` | `most-managed` | `serverless-containers` | `operations`, `scaling` | `container-amd64-only`, `container-http-only`, `container-no-fixed-egress`, `container-single`, `container-size-limit`, `container-stateless` | – |

## Refreshing the data

Every number, version, date, class and region has a source with the date it was read. A change of a value changes its source or adds a new one, in the same pull request:

1. read the source (dated documentation, the code of the provider at a tag, an API only on a sandbox after checking the identity) and write it in `sources` with today's date in `read`; a change of a list of types also goes through [Review of a new type](#review-of-a-new-type);
2. change the value; add a new version also to `versions` of every class, if the source confirms it;
3. run `uv run pytest tests/catalog tests/spec`.

**A change of `sizes` or `versions` changes resources of clients.** After a new render of a stage the resource changes its class or version without a change of `spec_hash`. Adding a version or a value is a compatible change. Removing one, or narrowing a limit, rejects existing specifications, so it is an incompatible change and needs an entry in the [register](formats/README.md#register-of-contract-changes).

**End of support of a version.** The date in the catalogue is the last day of standard support. From the next day the version gives the error `SPEC-VERSION-001`, and from 180 days before that date the warning `SPEC-VERSION-002`. The test in pull requests checks only, without a clock, that the date is later than the day the source was read. The weekly run (`weekly.yml`, job `catalogue support dates`, `INFRA_CATALOG_DATES=1`) compares the dates with today and fails 180 days before the end. A version past its standard support is removed from the catalogue with the next release.
