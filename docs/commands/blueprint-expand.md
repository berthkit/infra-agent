# infra blueprint expand

Writes the `spec.yaml` files of new stages of one environment from the blueprint `NAME`. It works locally, without a cloud and without network. It never changes an existing file or stage, and it writes all files or none.

```text
infra blueprint expand NAME [--set NAME=VALUE]... [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | files written; warnings (for example `SPEC-VERSION-002`, `CONTEXT-PROFILE-001`) and `BLUEPRINT-EXISTING-002` (`info`) do not change the code |
| 1 | error: context, blueprint name, `--set`, parameters, availability on the platform, stage collision, validation, writing; nothing was written except the entries in `BLUEPRINT-CLEANUP-001` |
| 2 | blocked: `--client` differs from the client of the repository (`CONTEXT-CLIENT-001`), before the files of the project are read |

The command never ends with exit code 3.

## Context

The command needs a project and an environment, from the current directory or from `--project` and `--env` ([context.md](context.md)). Without one of them it ends with `CONTEXT-ENV-002`, also in the `bootstrap` directory of the project. The stage of the current directory does not matter: run in `stages/net/`, the command writes next to it, in `stages/<new stage>/`, and the result gives full paths.

The command does not use `--aws-profile` and `--scw-profile`. The rules for `AWS_PROFILE` and `SCW_PROFILE` still apply: an empty or invalid value gives `CONTEXT-PROFILE-002` and exit code 1, although the command calls no cloud. Unset the empty variable or correct its value.

## --set

- Each occurrence is one pair `NAME=VALUE`, split at the first `=`: `--set note=a=b` gives the value `a=b`.
- `--set` without `=`, with an empty name, an empty value or a name given a second time is `BLUEPRINT-SET-001` at `--set`. The message gives the number of the occurrence, never its text. The last occurrence does not win.
- A name the blueprint does not have gives `BLUEPRINT-PARAM-001`; a missing required parameter gives `BLUEPRINT-PARAM-002`.
- The type of a value comes from the parameter, not from how the value looks. Platform, region, owner, stage and data class are text. A parameter of a number field takes a number only in decimal form without a sign or leading zeros (`0`, `17`) or `null`, and a parameter of a boolean field only `true` or `false`. Anything else stays text, and the domain of the parameter rejects it (`BLUEPRINT-PARAM-003`). So `--set postgresVersion=17` gives the text `"17"`, not a number.
- For a number of days after which data is deleted, `null` means never: `--set expireAfterDays=null`. Only this exact word works: `0`, `never` and `Null` give `BLUEPRINT-PARAM-003`. Such a number has no default, so a person always decides about the deletion. `null` is not a way to leave out another parameter: `--set stage=null` names the stage `null`; omit the `--set` instead.
- Before `--` every separate argument equal to exactly `--json` is the flag ([README.md](README.md#--json)). In `--set --json` the flag is taken away, so `--set` gets the next argument or ends with a usage error (`CLI-USAGE-001`). `--set note=--json` and `--set=--json` are one argument, so a value of `--set`.

Values from `--set` appear neither in messages nor in the result. The identifier of a new stage appears only in `location.field`, `location.path`, `data.stages`, `data.created` and the `created` lines.

## Order of checks

1. Context: flags, `client.yaml` and `--client`, the levels of the directory, `project.yaml`, the environment, the AWS profile.
2. The blueprint (`BLUEPRINT-NAME-001`) and `--set` (`BLUEPRINT-SET-001`).
3. Expansion: parameters, availability on the platform (`BLUEPRINT-PLATFORM-001`) and the own checks of the files, as for a file written by hand. An error in a new file has the place `stages.<stage>.<field>`, without a path, line and column, because the file does not exist yet.
4. The list of `stages/` and collisions (below).
5. The stages already in the environment, on their own. An error in them gives their findings with path, line and column and `BLUEPRINT-EXISTING-001` (`info`), and ends the command.
6. The existing stages together with the new files: rules between stages (`dependsOn`, `stage.…` references, `SPEC-NETWORK-001`, `SPEC-NAME-001`) and rules of the client (for example a region not in `client.yaml`, `SPEC-REGION-001`). An error here comes from the expansion, so there is no `BLUEPRINT-EXISTING-001`, even when the finding is in an existing file. When networks overlap (`SPEC-NETWORK-001`) and no resource name collides, the result also has the hint `BLUEPRINT-NETWORK-001` (`info`) at `parameters.cidr`. The resource names of the new stages are also compared with the other environments of the project ([below](#other-environments)).
7. Writing.

Steps 1–6 only read. A warning appears in the result once.

**An existing stage that depends on a new one.** A stage that already has a `dependsOn` entry or a reference to a stage only this expansion creates does not pass step 5 (`SPEC-DEPENDS-002` in its file and `BLUEPRINT-EXISTING-001`). Remove that entry, expand the blueprint, then add the `dependsOn` entry and the reference back.

**A second expansion of the same blueprint** on the same platform and account gives `SPEC-NAME-001` when a component identifier repeats. The blueprints [bucket](../../src/infra/blueprints/bucket/README.md#next-bucket-in-the-same-environment) and [bucket-scratch](../../src/infra/blueprints/bucket-scratch/README.md#next-bucket-in-the-same-environment) take the identifier as the parameter `component`: give the next bucket `--set stage=<stage> --set component=<identifier>`, both new. The component identifiers of `data` are fixed; the workaround is in [its README](../../src/infra/blueprints/data/README.md#second-expansion-in-the-same-environment).

## Other environments

Two environments in one account can give one resource name: `eu-west` with the component `data` and `eu` with `west-data`. When a new stage takes part in such a collision, the command writes nothing and gives `SPEC-NAME-001` at the new component (`stages.<stage>.spec.components[i].name`) and at the component in the file of the other environment. A collision without a new stage is not reported here; `infra validate` reports it. The command does not compare the names frozen in `generated/names.lock.yaml` yet: run `infra validate` after the expansion.

An error in another environment does not stop the command. When it leaves a resource name unknown, the command gives `BLUEPRINT-EXISTING-002` (`info`) at the directory of that environment, or at `envs/` when the directory is not an environment of `project.yaml` or a `spec.yaml` lies outside a stage. Exit code 0 with `BLUEPRINT-EXISTING-002` is not a result of the check of names: run [`infra validate`](validate.md) and fix its findings before the first apply of the new stages. A result without `BLUEPRINT-EXISTING-002` does not mean that the other environments pass `infra validate`: an error that leaves the names known (for example in `dependsOn`) and a `spec.yaml` in `stages/bootstrap*` give no `info`. The command compares the files as they are when it runs, so run `infra validate` again after a merge of branches.

## Collision

A collision is any entry in `stages/` (a directory or a file; a link is `INPUT-PATH-001`) whose name equals the identifier of a new stage, whatever the letter case: `Data`, `DATA` and a file `data` next to a stage `data` give `BLUEPRINT-STAGE-002` on Linux, Windows and macOS. The finding is at the parameter of the stage (`parameters.netStage`) with the path of the entry. The message tells an existing stage (a directory with `spec.yaml`) from an entry without `spec.yaml` (for example leftovers of an interrupted write: check and remove it). A stage directory that appears between the listing and the write gives the same code.

The command creates missing directories above the stage (`envs`, `<environment>`, `stages`). A directory that exists in another letter case than the identifier (also `projects` and the directory of the project) is `CONTEXT-PATH-001`, never a second directory. A link or junction on the way is `INPUT-PATH-001`.

## All-or-nothing write

The command creates the missing directories above the stage, then the stage directories, then each `spec.yaml` through a temporary file and `link`, which never overwrites a name. After an error (also Ctrl+C; on Linux SIGTERM and SIGHUP) it removes, in reverse order, only what this call created: files with `unlink`, directories with `rmdir` without recursion, and each entry only if it is still the one the call created (the same `st_dev` and `st_ino`, for a file also the same bytes). An entry that appeared in the meantime or was replaced (for example by a link or someone else's file) stays.

- `BLUEPRINT-WRITE-001`: the write stopped at the entry in `path`. The message gives the kind of error and advice (permissions, disk space), or says that the write was interrupted. An interrupted write does not end with `CLI-INTERRUPTED-001`.
- `BLUEPRINT-CLEANUP-001`: one for each entry of this call that could not be removed, also a temporary file and a directory with someone else's file. An entry that is no longer what the call created, or that could not be checked, has a separate message: check it first. Remove the entries by hand; without that the next call ends with a collision, never with a write next to the leftovers.

Limits of the guarantee:

- killing the process (`SIGKILL`, a power loss) leaves directories or a temporary file; the next call reports them as an entry without `spec.yaml` (`BLUEPRINT-STAGE-002`);
- a second interruption during the cleanup stops the cleanup and ends with `CLI-INTERRUPTED-001`: what was not removed stays, without a list;
- an interruption after the last file is written and before the result is printed leaves the complete set of files; check `stages/` and run `infra validate`.

## Result

With `--json` the field `data` on success has:

| Field | Description |
| --- | --- |
| `blueprint` | the name of the blueprint |
| `version` | the version of `infra` that expanded the files (also in `metadata.blueprint.version`) |
| `stages` | a list of `{"stage", "path", "spec_hash"}` in the order of the blueprint; `path` is relative to the root of the repository, in POSIX form |
| `created` | sorted POSIX paths of the created directories and files |

On an error `data` is `null`. Without `--json` stdout has one line `created <path>` per created entry, in the order of `created`, and the findings go to stderr.

Codes: [BLUEPRINT](../codes.md#blueprint-codes), [SPEC](../codes.md#spec-codes), [CONTEXT](../codes.md#context-codes).
