# infra spec show

Shows the specification of the bootstrap stages, which the tool computes from `client.yaml` and `project.yaml` ([bootstrap.md](../formats/bootstrap.md)), with its `spec_hash`. It works locally, without a cloud and without network, and writes nothing.

```text
infra spec show [STAGE] [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | specification printed; warnings (for example `CONTEXT-PROFILE-001`) do not change the code |
| 1 | error: context, `client.yaml` or `project.yaml`, a stage that is not a bootstrap stage (`SPEC-SHOW-001`), or a bootstrap stage the project does not have (`SPEC-SHOW-002`) |
| 2 | blocked: `--client` differs from the client of the repository (`CONTEXT-CLIENT-001`), or the specification of the stage has a part of the EU provider (`BOOTSTRAP-PLATFORM-001`, in this version) |

## Selecting stages

The command needs a project, from the current directory or from `--project` (without it `CONTEXT-PROJECT-001`). It selects stages in this order:

1. the argument `STAGE` (`bootstrap` or `bootstrap-<environment>`); it is checked like a stage identifier, and the message never repeats it; an argument other than the stage of the current directory gives `CONTEXT-MISMATCH-001`;
2. the stage of the current directory: `projects/<project>/bootstrap/` or `…/envs/<environment>/stages/bootstrap-<environment>/`; the directory of a person's stage (for example `stages/net/`) gives `SPEC-SHOW-001`;
3. the stage `bootstrap-<environment>` of the environment from the current directory or from `--env`;
4. without a stage and an environment: all bootstrap stages of the project, `bootstrap` first, then `bootstrap-<environment>` in alphabetical order.

`--env` has one meaning: it selects the stage `bootstrap-<environment>` of that environment. A stage of another environment, or `bootstrap` together with an environment, gives `CONTEXT-MISMATCH-001`: at the flag when the environment comes from `--env`, and at `STAGE` when it comes from the current directory, with the advice to remove the argument or to change to the directory of the project. An environment in the backend account has no stage of its own (its bootstrap resources are in `bootstrap`), so it gives `SPEC-SHOW-002`, and the message lists the stages of the project. The command does not use `--aws-profile` and `--scw-profile`.

## The EU provider

The specification of the `bootstrap` stage of a project with a `scaleway` section in an environment, or with `identities.scaleway`, has a part of the EU provider that no execution package applies in this version ([bootstrap.md](../formats/bootstrap.md#the-eu-provider)). The command then gives `BOOTSTRAP-PLATFORM-001` (exit code 2) instead of it. In such a project a call without a stage ends with this block and prints no specification, not even of the `bootstrap-<environment>` stages; a call with the argument `bootstrap-<environment>` or with `--env` shows those.

## Result

Text (not a contract): for each stage the lines `stage <stage>` and `spec_hash <hash>`, then the specification as indented JSON.

The `--json` data ([README.md](README.md#--json)):

```json
{"project": "shop", "stages": [{"stage": "bootstrap", "spec_hash": "<64 hex digits>", "spec": {"apiVersion": "infra/v0", "kind": "Bootstrap", "...": "..."}}]}
```

`spec` is the canonical form of the specification as a JSON object: `spec_hash` is the SHA-256 of its canonical text ([spec.md](../formats/spec.md#canonical-form-and-spec_hash)). The result contains account numbers, regions and role names from `project.yaml` of this project, so data that is already in the repository; it contains no secrets.

Codes: [SPEC-SHOW](../codes.md#spec-show-codes), [CONTEXT](../codes.md#context-codes), [BOOTSTRAP](../codes.md#bootstrap-codes).
