# infra validate

Checks every `spec.yaml` of the project: the model of the file, its place in the repository, the rules against `client.yaml` and `project.yaml`, the platform catalogue of the stage, the rules between stages of one environment (`dependsOn`, `stage.…` references, overlapping networks), and the resource names of all environments together with the names frozen in `generated/names.lock.yaml` of the stages (`SPEC-NAME-001`). It works locally, without a cloud and without network, and writes nothing. The `--json` result is also meant as feedback for a model: every finding has a code and a place, and messages contain no values from the files.

```text
infra validate [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | all stages of the project pass; warnings (for example `SPEC-VERSION-002`, `SPEC-LIFECYCLE-001`, `CONTEXT-PROFILE-001`) do not change the code |
| 1 | error: context (also no project: `CONTEXT-PROJECT-001`), `client.yaml` or `project.yaml` (also of another project), the listing of directories (`INPUT-PATH-001`, `INPUT-READ-001`, `CONTEXT-PATH-001`), or any error `SPEC-*` or `INPUT-*` in any file, also in a lock of names; an error covers a block |
| 2 | blocked: `--client` differs from the client of the repository (`CONTEXT-CLIENT-001`), or, without an error, a lock of names that `infra` did not write so (`NAMES-LOCK-001`, `NAMES-LOCK-002`, `NAMES-LOCK-003`) |

## Scope

The command needs a project, from the current directory or from `--project`, and always checks the **whole project**: the environment and stage from the current directory or from `--env` do not narrow the result, and `--env` only has to be a valid environment. Every finding has `location.path`, so select the result for one file by that path.

- The environments are the keys of `environments` in `project.yaml` together with the directories `projects/<project>/envs/*` on disk. An environment without a directory has no stages; a directory that is not in `project.yaml` gets the findings of its files (`SPEC-CONTEXT-002` or `SPEC-CONTEXT-001`).
- A stage is a directory `stages/<stage>/` with a file `spec.yaml` (exactly this name in the listing of the directory). A file in another letter case (for example `Spec.yaml`) is `CONTEXT-PATH-001` on every system, and a stage directory that cannot be listed is `INPUT-READ-001`.
- A file `spec.yaml` (in any letter case) in another place of the project tree, for example `envs/dev/net/spec.yaml` without `stages/`, gives `SPEC-CONTEXT-001` without reading its content, and a directory of the project that cannot be listed `INPUT-READ-001`; the command does not enter links. No `spec.yaml` in the project tree is skipped silently.
- A directory `stages/bootstrap*/` with a `spec.yaml` is not a stage (the tool computes the bootstrap stages from `project.yaml`), but the file always gets an error: `SPEC-STAGE-001` when `metadata.stage` has the prefix `bootstrap`, otherwise `SPEC-CONTEXT-001`. Move the file to a stage directory without the prefix `bootstrap` (for example `stages/db/`) with the same `metadata.stage`; such a directory was never a stage, so the warning against renaming a stage directory does not apply to it. A directory `bootstrap*` without `spec.yaml` gives no finding.
- A file that cannot be read gives `INPUT-READ-001` or `INPUT-PATH-001`, and a reference to it from another stage `SPEC-REF-005`.
- The resource names of all environments are compared together, also when another file has an error. A file without a valid model, or in the wrong place, takes no part until it is fixed, and it always has its own error. Two branches can each pass and collide after the merge, so run `infra validate` after a merge.
- A broken `project.yaml` of another project also gives exit code 1: the rules for accounts and organizations read all projects of the repository (fail-closed).
- The findings of all environments come together, without repetitions, in a fixed order; warnings of the context come first.

Frozen names: the file `generated/names.lock.yaml` of every directory of `stages/` except `bootstrap*`, also of a directory without `spec.yaml`, is read as untrusted data ([names-lock.md](../formats/names-lock.md#reading)), also when a `spec.yaml` has an error. Its names take part in the comparison of names:

- A frozen name equal to a computed or frozen name of another component on the same platform and in the same account or project gives `SPEC-NAME-001` at the entry of the lock (`names.<environment>.<component>.<kind>`); a component of a `spec.yaml` in the group gets its own finding.
- An entry of a component in `spec.yaml` of its stage, of a kind computed for that component and with a namespace that fits the platform of the stage, has the platform, account and region of the stage. Any other entry, for example of a component gone from `spec.yaml` or in a lock without `spec.yaml`, is compared on every platform of its environment in `project.yaml`, in the whole account or project, whatever the region, so it can also collide with a name in another region of the same account.
- A lock that cannot be read gives its `INPUT-*` error (exit code 1), `NAMES-LOCK-002` or `NAMES-LOCK-003` (exit code 2). A lock of another client or project, an entry under another environment than the directory of the lock, a lock in an environment outside `project.yaml` and an entry of a kind that no platform of its environment names give `NAMES-LOCK-001`. Exit code 1 shows no block: fix the errors, and the block shows up.
- Every lock of the project, up to 1 MiB each, is read on every run and before every render, so many stage directories with locks make the command slower.

What the command does not check:

- that resource names are unique against the names of the bootstrap, for example the state bucket;
- that names are unique in the whole client repository. The rules for accounts and organizations (`TENANCY-ACCOUNT-001`, `TENANCY-ORGANIZATION-003`) and the account or project identifier in a bucket name exclude collisions between projects; the rest of the risk stays;
- a lock that was deleted or moved to `stages/bootstrap*`: its names no longer take part, because the locks of `stages/bootstrap*` are not read;
- a change of the account or project in `project.yaml` after a render: a lock holds no account, so its entries take the one of `project.yaml` as it is now;
- an entry of a component in use after a change of `spec.region` of its stage, when the kind has no namespace and its name is unique per region (today `database`): a lock holds no region, so the entry takes the new one, and a collision in the former region is not found;
- two components of one stage with swapped names in the lock; the render blocks it (`NAMES-LOCK-001`).

The command does not use `--aws-profile` and `--scw-profile` and does not start the account guard. A profile name from `--aws-profile`, `AWS_PROFILE`, `--scw-profile` or `SCW_PROFILE` that cannot be a profile name still gives `CONTEXT-PROFILE-002`.

## Result

Text (not a contract): on stdout one line `valid <path> <spec_hash>` per stage, the findings on stderr.

The `--json` data ([README.md](README.md#--json)): `project` and the list `stages`, sorted by environment, then stage, with `environment`, `stage`, `path` and `spec_hash` (the SHA-256 of the canonical form, [spec.md](../formats/spec.md#canonical-form-and-spec_hash)). A project without stages gives `"stages": []` and exit code 0. On an error or a block `data` is `null`, and all findings are in `findings`. Example for a repository with two stages in the environment `dev`:

```json
{
  "data": {
    "project": "shop",
    "stages": [
      {
        "environment": "dev",
        "path": "projects/shop/envs/dev/stages/data/spec.yaml",
        "spec_hash": "506946eacfa88984a59118ce90b401937553675d5a1e3eda2342adfafcfbc3a2",
        "stage": "data"
      },
      {
        "environment": "dev",
        "path": "projects/shop/envs/dev/stages/net/spec.yaml",
        "spec_hash": "4dc81dc054bf1c93752550cd0e50de0532cf9de35ef060852bc2ecb970fb1fbd",
        "stage": "net"
      }
    ]
  },
  "exit_code": 0,
  "findings": [],
  "schema": "infra.cli/v0",
  "status": "ok"
}
```

The same repository with `storageGb: 15` in the stage `data`:

```json
{
  "data": null,
  "exit_code": 1,
  "findings": [
    {
      "code": "SPEC-CATALOG-003",
      "location": {
        "address": null,
        "column": 7,
        "field": "spec.components[0].storageGb",
        "line": 22,
        "path": "projects/shop/envs/dev/stages/data/spec.yaml"
      },
      "message": "Not within the limits of aws: from 20 to 65536 GiB. Use a value within them or another platform for this stage. See docs/catalog.md.",
      "severity": "error",
      "source": "spec"
    }
  ],
  "schema": "infra.cli/v0",
  "status": "error"
}
```

`location.field` in `client.yaml`, `project.yaml` and `spec.yaml` has a fixed syntax ([README.md](README.md#--json)).

Codes: [SPEC](../codes.md#spec-codes), [INPUT](../codes.md#input-codes), [CONTEXT](../codes.md#context-codes), [TENANCY](../codes.md#tenancy-codes), [NAMES](../codes.md#names-codes).
