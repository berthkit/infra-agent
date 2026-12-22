# generated/names.lock.yaml

The names `infra` gave to the resources of a stage. The file is in `generated/` of the directory of the stage, also of the stages `bootstrap` and `bootstrap-<environment>`, and is part of `render_hash`. Only `infra` writes it: a human does not edit it, only commits it with the rest of `generated/`. No command in this version writes it yet.

A name in the file wins over a computed one: an existing resource keeps its name, even when a newer version of `infra`, the platform catalogue or the way names are shortened would compute another. Without that, a change of the rules of names after the first apply would replace resources.

## Example

```yaml
# The names infra gave to the resources of this stage. infra writes this
# file: do not edit it. A name here is kept, whatever the rules of names of a later
# version, so an existing resource is never renamed. If the file changed by hand,
# restore it from the history of the repository (docs/formats/names-lock.md of infra).
apiVersion: "infra/v0"
kind: "NamesLock"
metadata:
  client: "acme"
  project: "shop"
names:
  "dev":
    "state":
      "base":
        name: "acme-shop-dev-state"
        namespace: null
  "project":
    "state":
      "bucket":
        name: "acme-shop-project-state-123456789012-eu-central-1-an"
        namespace: "account-regional"
```

The full golden file: `tests/golden/names_lock/bootstrap.names.lock.yaml`.

## Fields

Every field is required and has no default; an unknown field is an error.

| Field | Value |
| --- | --- |
| `apiVersion` | `infra/v0` |
| `kind` | `NamesLock` |
| `metadata.client`, `metadata.project` | identifiers of the client and the project from `client.yaml` and `project.yaml` |
| `names` | map that is not empty: environment (its identifier, or `project` for the level of the project) → identifier of the component → kind of name (`base`, `bucket`, `database`, `role`; [catalog.md](../catalog.md#resource-names)) → entry |
| `name` of an entry | name of the resource: lowercase ASCII letters, digits, `.` and `-`, a letter or a digit at the start and the end, 2–128 characters |
| `namespace` of an entry | namespace of a bucket: `account-regional` or `global`; `null` for any other name and for a platform without namespaces of buckets (also for a bucket of the EU provider, whose name ends with the suffix of the project) |

Whether the namespace fits the kind and the platform (for example `namespace: null` for an AWS bucket, or a namespace for a `role`) is checked when the entry is used, not when the file is read. An entry of a kind that the type of the component does not have stays in the file unused.

## Writing

The file has the style of [every YAML file `infra` writes](README.md#files-of-the-client-repository): keys of maps from data in quotes and sorted, `null` written out, UTF-8 and LF, and at the start a fixed header of four ASCII comment lines, without the version of `infra` or a date.

New names are merged in: an existing entry stays as it is and no entry disappears, also when its component is gone from `spec.yaml`. A new name other than the frozen one for the same entry is an error of `infra`.

## Reading

A file in the client repository is untrusted data. The reading goes step by step, and a finding ends it without a result:

1. size up to 1 MiB and UTF-8 (`INPUT-READ-001`);
2. the strict YAML reader: no anchors, aliases, `<<`, tags, directives or second document (`INPUT-YAML-001`, `INPUT-YAML-002`);
3. the model with the fields above (`INPUT-SCHEMA-001`, `source` `names`);
4. the canonical check: the bytes of the file must be exactly what `infra` writes for the model it read (`NAMES-LOCK-002`), so a diff shows exactly what `infra` reads;
5. a name equal to a fixed name of a role of `infra` (`infra-plan` and others) is `NAMES-LOCK-003`.

The `INPUT-*` messages add that `infra` writes this file and that it must be restored from the history of the repository. No message holds a value from the file, and a location holds one only at `SPEC-NAME-001`: the field `names.<environment>.<component>.<kind>` of the entry, after the check of the component against the pattern of identifiers. Elsewhere a key from data is shown as `<key>`, and the location gives the line.

When an entry is used, the name must fit its place (`NAMES-LOCK-001`): a file of the same client and project, the alphabet and the length of the kind on the platform, a namespace that fits the platform, an `account-regional` bucket with the account and the region of the stage, a `global` bucket without the form of a regional name, and a bucket of a platform with a project suffix (the EU provider, `namespace: null`) that ends with `-` and the first 8 characters of the `project_id` of the environment. A bucket of the EU provider without that suffix (for example an imported one) is therefore `NAMES-LOCK-001` in this version. When a stage is rendered, `NAMES-LOCK-001` is also a bucket outside the `account-regional` namespace and a name that `infra` gives to another component of the same stage (for example two entries with swapped names). When the place of a state is read, `NAMES-LOCK-001` is also a bucket of the state outside the `account-regional` namespace or with dots, and a bucket or key of the state with the name of another entry of the bootstrap or of another environment.

`infra validate` and the render of a stage read the file of every directory of `stages/` of the project except `bootstrap*`, also without `spec.yaml`, and compare its names with the names of every other component of the project ([validate.md](../commands/validate.md#scope)): an equal name is `SPEC-NAME-001` at the entry. An entry of a component gone from `spec.yaml`, an entry with a `namespace` of another form than the one `spec.yaml` computes and a file without `spec.yaml` take part too, on every platform of the environment that names the kind and in the whole account or project. A lock holds no platform, so a `namespace` that fits one platform does not narrow this to it. A file of another client or project, an entry under another environment than the directory of the file, a file in an environment outside `project.yaml` and an entry of a kind that no platform of its environment names are `NAMES-LOCK-001`. Not detected there: a file deleted or moved to `stages/bootstrap*`, a change of the account in `project.yaml` after a render, an entry of a component in use after a change of `spec.region` when the kind has no namespace but a region in its uniqueness (today `database`), and two entries with swapped names (the render blocks them). To move a stage to another region or platform, create a new stage (a migration), not a change in place.

A name of the right form that no entry of the lock and no derived name has (a bucket or a key alias of another project, a former frozen name, the base name of a component) is not detected yet: review every change of this file; a check of the bucket and the key against something outside the client repository is planned before the first state outside a sandbox.

**The bytes are a contract.** The style and the fixed header are part of the format: any change of them, even a corrected typo in the header, invalidates the files of clients like a change of a field, and needs a row in the [register of contract changes](README.md#register-of-contract-changes) or a migration.

## Codes

| Code | Severity | When | What to do |
| --- | --- | --- | --- |
| `NAMES-LOCK-001` | `blocked`, exit code 2 | the name does not fit its place: alphabet or length of the kind, a namespace that does not fit the platform or the kind, an `account-regional` bucket with another account of the environment or another `spec.region` than when it was frozen, a `global` bucket in the form of a regional name, a bucket of the EU provider without the project suffix of the environment, a file of another client or project; in `infra validate` and before every render, also an entry under another environment than the directory of the file, a file in an environment outside `project.yaml` and an entry of a kind that no platform of its environment names; when the place of a state is read, also a bucket of the state outside the `account-regional` namespace or with dots and a bucket or key of the state with the name of another entry of the bootstrap or of another environment | restore `spec.yaml`, `project.yaml` or the file from the history of the repository; moving an existing bucket to another account, region or project is a migration, not a change of names |
| `NAMES-LOCK-002` | `blocked`, exit code 2 | the file is not as `infra` writes it: a comment, the order or quotes of keys, the indentation, a BOM; a separate message for CRLF line endings | restore the file from the history of the repository; with CRLF add `* text=auto eol=lf` to `.gitattributes` (`infra init` writes it) and check the file out again |
| `NAMES-LOCK-003` | `blocked`, exit code 2 | the name equals a fixed name of a role of `infra` | restore the file from the history of the repository; a role of `infra` is never the resource of a component |
| `NAMES-LOCK-004` | `blocked`, exit code 2 | `infra` needs the name of an existing resource and the stage has no file or no entry in it; it never computes the name then (the bucket of the decision log, [log-protection.md](log-protection.md#the-name-of-the-bucket), the bucket of the state and the key of the state of an environment) | restore the file from the history of the repository; if the stage `bootstrap` was never rendered, start with `infra bootstrap` (a later version) |

Editing the file is not a way out of a block: a deliberate change of the name of an existing resource is a migration.
