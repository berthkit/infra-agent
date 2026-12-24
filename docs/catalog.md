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
switches:                             # settings of an AWS service, compared one by one; can be {}
  <switch>:
    row: 17                           # the number in the table of the service, not a key
    group: "data-protection"          # an identifier, without a title
    name: "Replication (CRR, SRR, RTC)"
    appliesTo: [<AWS service>, …]
    aws: {fields: ["s3.GetBucketReplication", …], sources: [<id>, …]}
    aspects: ["availability", …]
    options:                          # each option of these services in equivalents
      <option>: {state: "same" | "differs" | "absent" | "not-assessed", basis: "explicit" | "list" | null, difference: "…" | null, caveat: "…" | null, sources: [<id>, …]}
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

A test compares the identifiers, kinds and scopes of the catalogue with the table below, and the text of a `fact` word for word (without the number of a decision at its end), so a new entry changes the file, the test and this page in one pull request.

**The EU provider** (79 entries):

| Identifier | Kind | Scope | Text | Sources |
| --- | --- | --- | --- | --- |
| `bucket-always-private` | boundary | `bucket` | a bucket is always private on every platform (`spec.yaml` has no field `public`); the bucket policy of the tool never names the principal `*` | – |
| `bucket-encryption-opt-in` | fact | `bucket` | According to the documentation, encryption at rest (SSE-ONE) is enabled for a bucket, and objects uploaded before that remain unencrypted; it can be disabled again. Amazon S3 encrypts every new object by default. | `aws-s3-encryption`, `scw-sse-one` |
| `bucket-limits` | fact | `bucket` | An object has at most 5 TB and an upload 1,000 parts; a project has 100 buckets by default. A connection carries up to 3,000 GET or HEAD and 1,000 other requests per second. Amazon S3 allows 48.8 TiB, 10,000 parts and 10,000 buckets per account by default, and counts requests per prefix. | `aws-s3-buckets`, `aws-s3-multipart`, `aws-s3-performance`, `scw-s3-limits` |
| `bucket-multi-az-by-region` | fact | `bucket` | The class Standard Multi-AZ keeps data in three Availability Zones of a region, but the availability of storage classes varies by region. S3 Standard keeps data in at least three Availability Zones. | `aws-s3-durability`, `scw-storage-classes` |
| `bucket-no-event-notifications` | fact | `bucket` | Notifications of events in a bucket are not available: the documentation lists GetBucketNotification and PutBucketNotification as in development. | `scw-s3-notifications` |
| `bucket-no-replication` | fact | `bucket` | Versioning and object lock are available, but the list of all available S3 requests has none for the replication of a bucket. Amazon S3 can replicate objects to another bucket or region automatically. | `aws-s3-replication`, `scw-object-lock`, `scw-s3-notifications` |
| `bucket-policy-allow-only` | fact | `bucket` | According to the documentation, a policy of version 2023-04-17 only allows: Deny statements are useless, and an unlisted principal loses access. IAM must allow the request too. A principal is a user or an application of Scaleway, or *. On AWS, IAM and bucket policies of one account add up. | `aws-iam-evaluation`, `scw-access-control`, `scw-bucket-policy` |
| `bucket-private-access-by-vpc` | fact | `bucket` | Private access, enabled on a VPC for chosen Private Networks, covers every bucket of the region and restricts nothing at the bucket: a client of the public endpoint still uses the internet. A bucket policy can limit access to a VPC, not one Private Network. On AWS it can also name one VPC endpoint. | `aws-s3-vpc-policy`, `scw-bucket-private-access` |
| `bucket-request-logs-without-identity` | fact | `bucket` | According to the documentation, Cockpit logs each request to a bucket with the operation, the path (the names of objects), the status and the source address. The documented fields hold no identity and no access key. The logs are kept for 7 days by default, a setting from 1 to 1825 days. | `scw-bucket-logs`, `scw-log-retention` |
| `bucket-tags-map` | fact | `bucket` | The tags of a bucket are a map of keys to values, at most 10 per bucket; the documentation gives no limits of their length or characters. A bucket of Amazon S3 can have 50 tags. | `aws-s3-bucket-tags`, `scw-bucket-ops`, `scw-s3-limits`, `tf-scw-bucket` |
| `container-amd64-only` | fact | `ecs` | The image of a container must be built for linux/amd64. Fargate also runs images for ARM64. | `aws-fargate-tasks`, `scw-container-limits` |
| `container-http-only` | fact | `ecs` | A container must handle requests over HTTP, HTTP/2, WebSockets or gRPC. It is not meant for long tasks in the background, for which the documentation names Serverless Jobs. | `scw-container-faq` |
| `container-logs-and-audit` | fact | `ecs` | The logs of a container go to Cockpit and are kept for 7 days by default, a setting from 1 to 1825 days. According to the documentation, Serverless Containers is integrated with Audit Trail, but Container Registry is not yet. | `scw-audit-trail`, `scw-container-logs`, `scw-log-retention` |
| `container-namespace-access` | fact | `ecs` | A private container is called with an IAM API key in a header, and a condition of the policy names a namespace, not one container. Creating a namespace also creates an IAM application with full access to Container Registry and to Messaging and Queuing. | `scw-container-access`, `scw-container-namespace` |
| `container-network-filtering` | fact | `ecs` | A container joins one Private Network. Its private endpoint, when enabled, takes traffic from resources on the Private Networks of the same VPC, and its public endpoint has to be disabled separately. The API has no field for filter rules. A Fargate task can take up to 5 security groups. | `aws-fargate-network`, `scw-container-api`, `scw-container-network` |
| `container-no-disk-encryption` | fact | `ecs` | According to the documentation, the filesystem of a container has no encryption at rest. Fargate encrypts the ephemeral storage of Linux tasks on the platform version 1.4.0 or later, launched since 28 May 2020. | `aws-fargate-storage`, `scw-container-faq` |
| `container-no-fixed-egress` | fact | `ecs` | According to the documentation, it is not possible to guarantee static IP addresses for a container, and an external service has to allow all IP prefixes of Scaleway instead. A task of Amazon ECS can use the fixed address of a NAT gateway. | `aws-ecs-outbound`, `aws-nat-gateway`, `scw-container-faq` |
| `container-no-rollback` | fact | `ecs` | Versions and automatic rollback are not supported. After a failed deployment the previous container serves requests for up to 24 hours; then no requests are served until a deployment succeeds. Amazon ECS has an option that rolls a failed deployment back automatically. | `aws-ecs-rollback`, `scw-container-limits` |
| `container-no-workload-identity` | fact | `ecs` | The API has no field that gives the code of a container an identity, so access to other services needs an API key. An API key does not expire by default; a maximum duration of the organization applies to new keys only. A task role of Amazon ECS gives credentials to the containers of a task. | `aws-ecs-task-role`, `scw-api-key-expiry`, `scw-container-api` |
| `container-secrets-as-values` | fact | `ecs` | According to the documentation, secrets are environment variables with a value entered for the container or its namespace, not linked with Secret Manager yet. Amazon ECS can reference secrets in AWS Secrets Manager. | `aws-ecs-secrets`, `scw-container-glossary` |
| `container-single` | fact | `ecs` | A container has one image: the API has no field for a second one, such as a sidecar for logs or a proxy. A task definition of Amazon ECS describes one or more containers. | `aws-ecs-task-definition`, `scw-container-api` |
| `container-size-limit` | fact | `ecs` | A container has at most 6 vCPU and 12,228 MB of memory, and a request lasts at most 60 minutes. A Linux task on Fargate has at most 32 vCPU and 244 GB of memory. | `aws-fargate-tasks`, `scw-container-limits` |
| `container-stateless` | fact | `ecs` | A container has no persistent local storage, and Block Storage cannot be attached to it. Tasks of Amazon ECS can use persistent Amazon EFS volumes. | `aws-ecs-volumes`, `scw-container-faq` |
| `dedicated-organization` | boundary | `platform` | the organization is dedicated to the tool: no other IAM applications or API keys, not even of the owner, the client's CI or tools outside `infra` | – |
| `default-project-unchecked` | boundary | `platform` | the guard does not check the contents of the organization's default project; stages never use it, and validation of the client's files rejects it (`TENANCY-ORGANIZATION-002`) | – |
| `kapsule-audit-logs-dedicated` | fact | `ecs` | The audit logs of the Kubernetes API are only available for a cluster with a dedicated control plane, and a downgrade to a shared one disables them. | `scw-k8s-audit` |
| `kapsule-control-plane-one-zone` | fact | `ecs` | Node pools can run in several zones, but the control plane is reached through a Load Balancer in the primary zone of the region: when that zone fails, the control plane cannot be reached, even for a cluster that spans several zones. | `scw-k8s-multi-az` |
| `kapsule-kubernetes-api` | fact | `ecs` | An application is deployed to a cluster of Kubernetes with its own interfaces, such as kubectl. Amazon ECS takes a task definition, a JSON file of another form. | `aws-ecs-task-definition`, `scw-k8s-service` |
| `kapsule-no-udp-load-balancer` | fact | `ecs` | According to the documentation, the Load Balancer does not support UDP, also for the services of a cluster. The Network Load Balancer of AWS takes UDP. | `aws-nlb`, `scw-k8s-load-balancer`, `scw-lb-faq` |
| `kapsule-node-pools` | fact | `ecs` | The user chooses the type and number of the nodes of a pool; with autoscaling enabled the number follows the load between a minimum and a maximum. Fargate has no servers to choose or scale. | `aws-fargate`, `scw-k8s-faq` |
| `kapsule-public-addresses` | fact | `ecs` | New clusters are in a Private Network, but by default the nodes also have public IP addresses for outgoing traffic. Nodes without them are an option that needs a Public Gateway. A control plane without a public IP address is not possible. | `scw-k8s-network` |
| `kapsule-static-api-key` | fact | `ecs` | To read secrets from Secret Manager in a cluster, the documentation stores an API key of Scaleway in a secret of the cluster. An API key does not expire by default; a maximum duration of the organization applies to new keys only. | `scw-api-key-expiry`, `scw-k8s-secrets` |
| `kapsule-user-updates` | fact | `ecs` | Scaleway manages the control plane and provides the images of the nodes. The user is expected to apply patches and security updates to the cluster regularly and advised to replace each node within 30 days. AWS maintains the infrastructure under Fargate tasks. | `aws-fargate-maintenance`, `scw-k8s-service` |
| `kapsule-volumes-one-zone` | fact | `ecs` | According to the documentation, a persistent volume is limited to its Availability Zone, and an application must replicate its data between volumes in different zones. An Amazon EFS file system can be accessed from several zones of a region. | `aws-efs-zones`, `scw-k8s-multi-az` |
| `network-acl-between-networks` | fact | `network` | The network ACL of a VPC has stateless rules and filters only between Private Networks. It has no rules at first, so that traffic flows freely. For traffic inside one Private Network the documentation names security groups, for Instances only. | `scw-network-acl` |
| `network-gateway-limits` | fact | `network` | A Public Gateway carries at most 10 Gbps, by its offer, and about 100,000 packets per second with any offer, and it supports only IPv4. A NAT gateway of AWS scales up to 100 Gbps and 10 million packets per second. | `aws-nat-gateway`, `scw-gateway-faq`, `scw-gateway-limits` |
| `network-gateway-zonal` | fact | `network` | A Public Gateway belongs to one zone and does not serve other zones when that zone fails. Several gateways can share a Private Network, but which one a resource uses depends on its operating system, and the pages differ on it. AWS also has NAT gateways that expand across zones. | `aws-regional-nat`, `scw-gateway-faq`, `scw-routing` |
| `network-no-flow-logs` | fact | `network` | The documentation does not describe flow logs of a VPC, and in Cockpit the VPC and Domains and DNS have no logs. Amazon VPC has flow logs of the traffic of network interfaces. | `aws-flow-logs`, `scw-cockpit-products` |
| `network-no-public-access-block` | fact | `network` | The public API of VPC has no setting that blocks access from the internet, and a database can have a public and a private endpoint at once. AWS has VPC Block Public Access for the VPCs of an account. | `aws-vpc-block-public`, `scw-rdb-provider`, `scw-vpc-api` |
| `network-peering-one-region` | fact | `network` | Two VPCs can only be peered in the same region. AWS also peers VPCs across regions. | `aws-vpc-peering`, `scw-vpc-peering` |
| `network-quotas` | fact | `network` | A VPC has up to 100 Private Networks, an organization 255 and a Private Network 512 Instances. A resource can send 50 DNS requests per second. AWS allows 200 subnets per VPC by default and, per network interface, 1,024 packets per second to its DNS. No limit of custom routes is given. | `aws-vpc-quotas`, `scw-quotas`, `scw-vpc-dns` |
| `network-security-group-rules` | fact | `network` | A rule of a security group names a range of IP addresses; the API has no field for another security group, as AWS has. A Private Network interface takes one stateful group, which is set with the API or the CLI, not in the console. | `aws-security-group-rules`, `scw-instance-api`, `scw-security-group-networks` |
| `network-security-groups-instances-only` | fact | `network` | Security groups are for Instances and belong to one zone. An Instance detached from its group returns to the default group of the zone, which is stateless when Scaleway creates it. On AWS a security group can also protect a database of RDS. | `aws-rds-security-groups`, `scw-security-groups` |
| `no-access-for-other-identities` | boundary | `bucket` | access to a bucket for other identities, such as the client's applications, is not supported in this version | – |
| `no-monitoring-routes` | boundary | `platform` | an environment with only a `scaleway` section has no notification topic and no routes of its own in this version (`environments.<env>.monitoring` in `project.yaml`, `TENANCY-ROUTES-001`); the project's routes still feed the topic of the backend's region in AWS | – |
| `no-policy-change-alarm` | fact | `bucket` | infra has no alarm on a change of the bucket policy. Object Storage is not in Audit Trail, so an alert of Audit Trail does not cover the change, and infra has no other alarm for it. | `scw-audit-trail` |
| `no-secret-ref` | boundary | `platform` | `secretRef` in a stage of the EU provider is not supported in this version | – |
| `no-sse-kms` | boundary | `bucket` | encryption with the client's key (SSE-KMS) is not supported in this version; a bucket of the tool has SSE-ONE | – |
| `no-stolen-key-read-detection` | fact | `bucket` | infra does not detect a read of data with a stolen key. According to the documentation, the request logs, kept for 7 days by default, hold no identity and no access key, so these fields do not link a read to a key, and Object Storage is not in Audit Trail. | `scw-audit-trail`, `scw-bucket-logs`, `scw-log-retention` |
| `object-acl-checked-by-policy` | boundary | `bucket` | a public ACL on an object in a private bucket is caught only by the Rego policy on the plan and by the bucket policy | – |
| `postgres-aws-extensions` | fact | `postgres` | The list of extensions has none of aws_commons, aws_lambda and aws_s3, which RDS and Aurora have, nor apg_plan_mgmt and aws_ml, which only Aurora has. | `aws-aurora-extensions`, `aws-rds-extensions`, `scw-rdb-extensions` |
| `postgres-connections` | fact | `postgres` | The setting max_connections is 100 by default, from 50 to 10,000, and a change needs a restart, according to the API answer recorded on 17 September 2026 (fr-par). The default of RDS and Aurora for PostgreSQL grows with the memory, up to 5,000. | `aws-aurora-connections`, `aws-aurora-serverless-capacity`, `aws-rds-quotas`, `scw-rdb-engines` |
| `postgres-daily-backups` | fact | `postgres` | Automatic backups run once a day and are kept for 7 days by default; both are settings. A manual snapshot expires after 7 days by default too, while manual snapshots of RDS and Aurora do not expire. | `aws-aurora-snapshots`, `aws-rds-snapshots`, `scw-rdb-backups`, `scw-rdb-snapshots` |
| `postgres-fixed-compute` | fact | `postgres` | The node type is changed by hand, with several seconds of unavailability; the documentation does not describe automatic scaling or pausing. Aurora serverless scales by itself and can pause. | `aws-aurora-pause`, `aws-aurora-serverless`, `scw-rdb-nodes` |
| `postgres-ha-one-data-centre` | fact | `postgres` | Both nodes of a high-availability cluster are in the same data centre, in separate racks. RDS Multi-AZ keeps the standby in a different Availability Zone, and Aurora keeps copies of the data across three. | `aws-aurora-storage`, `aws-rds-standby`, `scw-rdb-faq` |
| `postgres-iops-limit` | fact | `postgres` | Block Storage of a database has 5,000 or 15,000 IOPS. | `scw-rdb-concepts` |
| `postgres-logs` | fact | `postgres` | According to the documentation, the parameter log_statement is set to none, and the extension pgaudit can record more. Logs are in Cockpit and are kept for 7 days by default, a setting from 1 to 1825 days. | `scw-log-retention`, `scw-rdb-logs` |
| `postgres-migration` | fact | `postgres` | Data comes in with a dump and restore, with downtime, or with logical replication into PostgreSQL 16 or higher. The replication reaches the source database through a public interface, even when the target has a private endpoint. | `scw-rdb-migration`, `scw-rdb-replication` |
| `postgres-no-deletion-protection` | fact | `postgres` | The public API has no field that protects an instance against deletion. According to the documentation, backups and snapshots remain after the instance is deleted, until they expire or are deleted too. RDS refuses to delete an instance, and Aurora a cluster, with deletion protection turned on. | `aws-aurora-deletion`, `aws-rds-deletion`, `scw-rdb-api`, `scw-rdb-backups`, `scw-rdb-snapshots` |
| `postgres-no-point-in-time-restore` | fact | `postgres` | The public API has no operation that restores a database to a point in time: it returns to a backup or snapshot that is still kept, by default one per day. RDS and Aurora restore to any point in time within the retention period. | `aws-aurora-restore`, `aws-rds-restore`, `scw-rdb-api`, `scw-rdb-backups` |
| `postgres-no-private-filter` | fact | `postgres` | Access to a database on a Private Network cannot be limited by address. The list of allowed IPs applies only to the public endpoint, and by default it allows any address. | `scw-rdb-concepts`, `scw-rdb-faq` |
| `postgres-node-limit` | fact | `postgres` | The largest node type in the API answer recorded on 17 September 2026 (fr-par) has 48 vCPU and 256 GB of memory and requires high availability; the largest of the second generation has 32 vCPU and 128 GB. RDS and Aurora have larger classes, such as db.r8g.48xlarge with 192 vCPU and 1,536 GiB. | `aws-aurora-classes`, `aws-rds-classes`, `scw-rdb-node-types` |
| `postgres-password-only` | fact | `postgres` | A user of a database has a name and a password. The public API has no field for a login with IAM or Kerberos, for an automatic rotation of the password or for a link to Secret Manager. RDS and Aurora also have a login with IAM. | `aws-aurora-iam-login`, `aws-rds-iam-login`, `scw-rdb-api` |
| `postgres-platform-key` | fact | `postgres` | Encryption at rest is an option of an instance: it is activated for the instance, also after its creation, and cannot be disabled afterwards. Scaleway manages the key; the documentation does not describe the use of your own key. Encryption of logical backups is not available. | `scw-rdb-concepts` |
| `postgres-public-by-default` | fact | `postgres` | According to the OpenTofu provider, an instance gets a public endpoint when no Private Network is given, and a clone or a restore from a snapshot first gets one too. By default it allows any address. | `scw-rdb-concepts`, `scw-rdb-provider` |
| `postgres-read-replicas` | fact | `postgres` | An instance has at most 3 read replicas, in its own region, with the node type and the configuration of the main node. A replica is promoted by hand and becomes a separate instance. RDS allows 15 read replicas of an instance, and an Aurora cluster has up to 15 Aurora Replicas. | `aws-aurora-replicas`, `aws-rds-quotas`, `scw-rdb-api`, `scw-rdb-replicas` |
| `postgres-storage-limit` | fact | `postgres` | The documentation gives at most 15 TB for a volume, while the API answer recorded on 17 September 2026 (fr-par) gives 10,000 GB. A volume cannot be made smaller. RDS has up to 64 TiB with most instance classes, and Aurora up to 256 TiB by engine version. | `aws-aurora-limits`, `aws-rds-storage`, `scw-rdb-node-types`, `scw-rdb-volumes` |
| `postgres-versions` | fact | `postgres` | The API answer recorded on 17 September 2026 (fr-par) lists PostgreSQL 14 (end of life on 12 November 2026), 15, 16 and 17, not 18, which RDS and Aurora have. An upgrade is mandatory when a version reaches its end of life. | `aws-aurora-extensions`, `aws-rds-extensions`, `scw-rdb-engines`, `scw-rdb-upgrade` |
| `public-access-by-policy` | fact | `bucket` | The list of all available S3 requests and the settings of a bucket have none to block public access. The bucket stays private by a bucket policy without the principal *, which a person applies from the package. | `scw-bucket-settings`, `scw-s3-api` |
| `serverless-sql-api-key-password` | fact | `aurora-postgresql-serverless-v2` | The login of a database is the identifier of an IAM user or application and the password is its secret API key. | `scw-sql-concepts` |
| `serverless-sql-backups` | fact | `aurora-postgresql-serverless-v2` | A backup runs automatically once a day and is kept for 7 days. The documentation does not describe a longer retention or a restore to any point in time, which Aurora offers within its retention period. | `aws-aurora-restore`, `scw-sql-backups` |
| `serverless-sql-extensions` | fact | `aurora-postgresql-serverless-v2` | The list of extensions has none of apg_plan_mgmt, aws_commons, aws_lambda, aws_ml, aws_s3, dblink and postgres_fdw, which Aurora has. The extension pg_cron needs a minimum of 1 vCPU. | `aws-aurora-extensions`, `scw-sql-extensions` |
| `serverless-sql-idle` | fact | `aurora-postgresql-serverless-v2` | A database without a query for 5 minutes becomes idle, and queries that wake it up may take a few seconds longer; a minimum of 1 vCPU avoids it. Aurora serverless pauses only with a minimum of 0 ACUs. | `aws-aurora-pause`, `scw-sql-faq`, `scw-sql-overview` |
| `serverless-sql-migration` | fact | `aurora-postgresql-serverless-v2` | Data comes in with pg_dump and pg_restore, which the documentation finds best below about 100 GB. Subscriptions cannot be created, so logical replication cannot bring the data in. | `scw-sql-differences`, `scw-sql-import` |
| `serverless-sql-one-region` | fact | `aurora-postgresql-serverless-v2` | The list of regions in the SDK of the platform holds only fr-par (Paris) for Serverless SQL Databases. | `scw-sql-regions` |
| `serverless-sql-public-access` | fact | `aurora-postgresql-serverless-v2` | Access can be limited by address with a condition of an IAM policy, and the condition supports only public IP addresses. | `scw-sql-ip` |
| `serverless-sql-scaling` | fact | `aurora-postgresql-serverless-v2` | Compute scales by itself from 0 to 15 vCPU with 4 GB of memory each, at most once a minute, with up to 1 TB of data and 1,000 connections. Aurora serverless scales up to 384 ACUs of about 2 GiB each, by engine version. | `aws-aurora-serverless`, `scw-sql-overview` |
| `serverless-sql-session-features` | fact | `aurora-postgresql-serverless-v2` | Temporary tables, subscriptions and PREPARE TRANSACTION are not supported. LISTEN and NOTIFY, advisory locks and SET outside a transaction work without a guarantee, since connections are pooled. | `scw-sql-differences` |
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

## Switches

The section `switches` compares single settings of an AWS service with each option of [Equivalents](#equivalents). It holds facts with sources and no assessment: what a difference means depends on the client's use of the setting. **No rule of validation reads it.** The key is required; AWS has `switches: {}`. A service without an entry was not compared setting by setting, which is a gap and not a result.

| `state` | Meaning |
| --- | --- |
| `same` | the documentation of the platform describes the same function; `caveat` may name a condition |
| `differs` | the function exists and works in another way, given in `difference` |
| `absent` | the platform does not have the function |
| `not-assessed` | the documentation does not decide it; `difference` says what is open. It is never read as "the same" |

`basis` says how the page proves the state: `explicit`, a sentence of the page, or `list`, the function is missing from a complete list of the platform. A page that is silent proves nothing, so `not-assessed` has `null`. Every other state has a source. `aws.fields` names where the setting lives in the API of AWS, with `[]` when no field holds it; it is not a list of what `infra` reads.

The entries and their sources stand between comments `# generated` and are not edited by hand: report a wrong fact with a link to the page, and a maintainer corrects it where it is generated from.

## Refreshing the data

Every number, version, date, class and region has a source with the date it was read. A change of a value changes its source or adds a new one, in the same pull request:

1. read the source (dated documentation, the code of the provider at a tag, an API only on a sandbox after checking the identity) and write it in `sources` with today's date in `read`; a change of a list of types also goes through [Review of a new type](#review-of-a-new-type);
2. change the value; add a new version also to `versions` of every class, if the source confirms it;
3. run `uv run pytest tests/catalog tests/spec`.

**A change of `sizes` or `versions` changes resources of clients.** After a new render of a stage the resource changes its class or version without a change of `spec_hash`. Adding a version or a value is a compatible change. Removing one, or narrowing a limit, rejects existing specifications, so it is an incompatible change and needs an entry in the [register](formats/README.md#register-of-contract-changes).

**End of support of a version.** The date in the catalogue is the last day of standard support. From the next day the version gives the error `SPEC-VERSION-001`, and from 180 days before that date the warning `SPEC-VERSION-002`. The test in pull requests checks only, without a clock, that the date is later than the day the source was read. The weekly run (`weekly.yml`, job `catalogue support dates`, `INFRA_CATALOG_DATES=1`) compares the dates with today and fails 180 days before the end. A version past its standard support is removed from the catalogue with the next release.
