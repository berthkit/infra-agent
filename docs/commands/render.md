# infra render

Renders the OpenTofu code of one stage of an environment into `generated/` of the directory of the stage ([generated.md](../formats/generated.md)). It works locally, without a cloud and without network, and writes nothing outside that directory.

```text
infra render [STAGE] [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

**This version always ends with exit code 2 (`RENDER-SUPPORT-001`) and writes nothing:** the [lock of modules](../modules-lock.md) shipped with it has no entry yet. The rest of this page describes the command as it works from the first entry on.

A component whose module has no entry in that lock is blocked with `RENDER-SUPPORT-001`. No flag, variable or file of the client repository replaces the lock.

| Exit code | Meaning |
| --- | --- |
| 0 | the files are written; warnings (for example `SPEC-VERSION-002`, `RENDER-MODULES-001`, `RENDER-MODULES-003`) do not change the code |
| 1 | error: context (also `CONTEXT-STAGE-001`, `CONTEXT-MISMATCH-001`), any error `SPEC-*` or `INPUT-*` of the project, the lock of names of the stage that cannot be read, `RENDER-CODE-001`, `INPUT-PATH-001` and `RENDER-WRITE-001` while writing, `CLI-INTERRUPTED-001` |
| 2 | blocked: what this version cannot render (`RENDER-SUPPORT-001`, also a stage of the EU provider), the lock of names (`NAMES-LOCK-00x`), a manifest of modules that `infra` did not write (`RENDER-MODULES-002`), `--client` that differs from the client of the repository (`CONTEXT-CLIENT-001`) |

## Stage

One stage per call: the argument `STAGE` or the stage of the current directory `projects/<project>/envs/<environment>/stages/<stage>/`; the environment from the directory or from `--env`. A bootstrap stage is not rendered by this command. `STAGE` is compared with the stages of the environment before it becomes a path, and the message never repeats it: a value that is not one of them gives `CONTEXT-STAGE-001`, and a value other than the stage of the current directory `CONTEXT-MISMATCH-001`. An empty `STAGE` is no stage.

Before anything is written, the whole project passes the checks of [infra validate](validate.md): an error in another stage or another environment also stops the render. The command does not use `--aws-profile` and `--scw-profile` and does not start the account guard.

## A changed module

The render compares the packages of the modules with `generated/modules.yaml` of the last render ([manifest of modules](../formats/generated.md#manifest-of-modules)). A module with another package is the warning `RENDER-MODULES-001` with both packages, exit code 0; the next render does not repeat it. The warning also comes with an error of the writing (`RENDER-WRITE-001`), because the new manifest may be on disk already. Bound: a run that ends without a result after it replaced the last file (process killed, interrupted before the output) loses the warning; the diff of `modules.yaml` still shows the change.

`RENDER-MODULES-003` says that a stage with `names.lock.yaml` has no manifest: it was removed, the stage was rendered by an older `infra`, or its first render stopped before it wrote every file.

## What changes on disk

- With exit code 0 only the files of `generated/` of the stage were written; other entries in `generated/` (such as `override.tf`) stay as they are, and OpenTofu loads every `.tf` file there, so review a file that `infra` did not write before `tofu plan`.
- With exit code 1 or 2 and without `RENDER-WRITE-001` among the findings the repository is as it was before the call, except for the bounds below: `generated/` is not made, or stays as it was.
- With `RENDER-WRITE-001` at most the files of `generated/` of this stage changed. Do not run `tofu` in it before a later `infra render` succeeds; that render writes all of the files. An interruption (Ctrl+C) or an unexpected error after the first file was replaced, also in the final clean-up, carries this code next to `CLI-INTERRUPTED-001` or `CLI-INTERNAL-001`.
- Bounds: a run that ended without a result (process killed, console closed, power lost), or with exit code 1 and only `CLI-INTERRUPTED-001` or `CLI-OUTPUT-001`, may have changed `generated/`. The output does not tell whether writing had started, so treat every such run as `RENDER-WRITE-001`: run `infra render` successfully before `tofu`. An interruption during the clean-up after an error or after an earlier interruption ends this way too, and may leave `.<name>.infra-tmp-<hex>` files.
- On Windows a temporary file opened through a link gives `INPUT-PATH-001` with `RENDER-WRITE-001`: an empty file may have been made at the target of the link, also outside the repository; inspect and remove it.
- A leftover `.<name>.infra-tmp-<hex>` file in `generated/` can be removed; do not commit it.
- On Windows a read-only file at the name of a file of `generated/` ends with `RENDER-WRITE-001`, and no file is replaced.
- New files get the mode of the umask of the process (POSIX).
- Two renders of one stage at the same time are not supported.

## Result

Text: on stdout one line `rendered <directory> (<n> files, names.lock.yaml <created|changed|unchanged>)`, the findings on stderr. The line does not say that `generated/` holds only these files.

The `--json` data ([README.md](README.md#--json)) with exit code 0:

```json
{"project": "shop", "environment": "dev", "stage": "files", "directory": "projects/shop/envs/dev/stages/files/generated", "files": [".terraform.lock.hcl", "backend.tf", "encryption.tf", "inputs.auto.tfvars.json", "main.tf", "modules.yaml", "names.lock.yaml", "outputs.tf", "providers.tf", "variables.tf", "versions.tf"], "names_lock": "created"}
```

`directory` is relative to the root of the repository, with `/` on every system; `files` are the names written, sorted; `names_lock` is `created` when the stage had no `names.lock.yaml`, `unchanged` when its bytes stay the same, and `changed` when new names were added. The data never holds the content of a file or a name from the lock. With exit codes 1 and 2 `data` is `null`.
