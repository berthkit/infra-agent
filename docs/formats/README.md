# File formats

The files in the client repository and their contracts. Every YAML file of the client repository has `apiVersion` (`infra/v0`) and `kind`; a [readiness report](readiness.md), a document outside it, has the field `format` instead. `infra` only reads the files of a human and never rewrites them (later only `infra migrate` will); only `infra` writes its own files.

## Files of the client repository

| File | Written by | Format | Content |
| --- | --- | --- | --- |
| `client.yaml` | human | YAML, `kind: Client` | what the client may use: accounts, regions, login ([client.md](client.md)) |
| `projects/<project>/project.yaml` | human | YAML, `kind: Project` | what the project uses: state backend, environments, roles of people ([project.md](project.md)) |
| `projects/<project>/bootstrap/`, `…/stages/bootstrap-<environment>/` | `infra` (no specification file in this version) | `kind: Bootstrap`, canonical form | specification of the bootstrap stages, computed from `project.yaml` ([bootstrap.md](bootstrap.md)) |
| `projects/<project>/envs/<environment>/stages/<stage>/spec.yaml` | human; `infra blueprint expand` creates it for a new stage | YAML, `kind: Stack` | specification of the stage ([spec.md](spec.md)) |
| `…/stages/<stage>/approvals.yaml`, `projects/<project>/bootstrap/approvals.yaml` | human | YAML, `kind: ApprovalRequests` | requests for approval of changes of a plan, with the reason; a request approves nothing ([approvals.md](approvals.md)) |
| `…/stages/<stage>/stage.yaml` | `infra` | YAML, `kind: Stage` | status of the stage, last 50 transitions ([stage.md](stage.md); the rules are in [stage-transitions.md](stage-transitions.md)), copy of `dependsOn` from `spec.yaml` (a later version) |
| `…/stages/<stage>/generated/` | `infra` | HCL and `inputs.auto.tfvars.json` ([generated.md](generated.md)), `names.lock.yaml` ([names-lock.md](names-lock.md)), `modules.yaml` ([manifest](generated.md#manifest-of-modules)) | result of the renderer; all of it is in `render_hash` (a later version) |
| `…/stages/<stage>/package/<hash>/` | `infra` | directory of the package | execution package without `plan.bin` (a later version) |
| `.infra/log/<environment>/<stage>.jsonl` | `infra` | JSON Lines | mirror of the decision log from the backend of the project (a later version) |
| `.infra/state-registry.yaml` | `infra` | YAML | cache of states; the source is the log in the backend (a later version) |
| `.infra/pending-log/<project>/_bootstrap/<NNNNNNNN>.json` | `infra` | one file per entry `infra.log/v0` | queue of the entries of the stage `bootstrap`, only before bootstrap ([log.md](log.md#the-queue-before-bootstrap)) |
| `.gitignore`, `.gitattributes`, `README.md` | `infra init`, then human | text | layout of the repository ([init.md](../commands/init.md)) |

Outside the client repository: the entries of the decision log in the backend of the project, one object `<client>/<project>/…/<NNNNNNNN>.json` per entry, format `infra.log/v0` ([log.md](log.md)), protected by Object Lock ([log-protection.md](log-protection.md)). The mirror and the queue carry the same bytes. An `approval` entry carries an approval document `infra.approval/v0` ([approval.md](approval.md)). In the home directory of the user, `~/.infra/runs/<run_id>/report.json` is the report of one run, format `infra.run/v0` ([run.md](run.md)). `readiness.yaml` holds the data of a report on leaving AWS, format `infra.readiness/v0`, in a directory that a human chooses ([readiness.md](readiness.md)).

The directories of the bootstrap stages have the layout of a stage but **no `spec.yaml`**. `blueprint.yaml` is a file of `infra`, not of the client repository; a specification records only its origin in `metadata.blueprint`.

**YAML files written by `infra`** all have one style: the canonical form of the model in the order of its fields, every text in double quotes, `null` written out, numbers and booleans without quotes, keys of maps from data in quotes and sorted, block style, no anchors, tags or directives, UTF-8 and LF, and at the start a fixed header of ASCII comments. So `no`, `on` and `12:30` stay text in YAML 1.1 readers too. `infra` checks that the result reads back as the same data in YAML 1.2 and 1.1. Limits (past them an error of `infra`, never a silent result): text up to 256 characters, a key of a map up to 100 characters and without a line break, every value on one line, no fractional numbers (`float`).

**Reading them back:** in the client repository these files are untrusted data. `infra` reads them with the strict reader of human files (no anchors, aliases, `<<`, tags or directives), a model without defaults and a canonical check: the bytes must be exactly what `infra` writes for the model it read. A file changed by hand in another style, with a comment, a BOM or CRLF, is a block; restore it from the history of the repository. The style and the fixed header are therefore part of the contract of every such file. The first one is [names-lock.md](names-lock.md). In [`stage.yaml`](stage.md) an anchor, a tag, an alias, `<<` and a directive are a block too (`STAGE-FILE-001`, not `INPUT-YAML-002`). A `spec.yaml` made by `infra blueprint expand` is a human's file from then on, without this check.

## Register of contract changes

One place for changes of contracts: the formats of the client's files, the JSON schemas in `tests/golden/` and the [`--json`](../commands/README.md#--json) envelope of the CLI. Until the first release an incompatible change does not raise `v0`, but every change has a row here. From the release on, an incompatible change raises the version and needs `infra migrate`.

- **Incompatible**, among others: a field removed or renamed, a value removed from an allow-list, a changed meaning of a field or a value, and **a changed default of an existing field** ([`spec_hash`](spec.md#canonical-form-and-spec_hash) leaves out fields equal to their default).
- **Compatible**, among others: a new optional field, a new value on a list, a new platform variant, a pattern in a JSON schema that describes an existing validation. A consumer that validates with a schema with `additionalProperties: false` has to update the schema after a new field.

The baseline is the first published commit; changes after it get a row here.

| Contract | Change | Kind | What to do |
| --- | --- | --- | --- |
| [Approval document](approval.md), log entry `approval` | new kind `resource-action` (address and action of one change of a plan, `spec_hash` and `plan_hash`, no `op_id`) | compatible (a new kind); an older `infra` cannot read it | an older `infra` stops with `LOG-ENTRY-001` on such an entry only while a query reaches it: after the next status entry of the chain it reads and writes the chain again. `infra log verify` of an older version always reports the entry; update `infra` |
| [`--json`](../commands/README.md#--json) of `infra log verify-bucket` | new command and its `--json` data ([log-verify-bucket.md](../commands/log-verify-bucket.md)) | compatible (a new command) | nothing; a consumer reads the new fields only from this command |
| [Stage transitions](stage-transitions.md) | new page: the table of transitions of a stage, the outcomes of `decide`, the hash of each entry; in an entry `-> held`, `spec_hash` is that of the last status entry | compatible (a new page; no field of the log changes) | none |
| [Requests for approval](approvals.md) | new format `approvals.yaml` (`kind: ApprovalRequests`): requests for approval of changes of a run report, with a reason; read only, never written by `infra` | compatible (a new file) | none |
| [`generated/`](generated.md#manifest-of-modules) and [`--json`](../commands/README.md#--json) of `infra render` | new file `modules.yaml` (`kind: StageModules`), also in `files` of the data; new codes `RENDER-MODULES-001`, `RENDER-MODULES-002` and `RENDER-MODULES-003` | compatible (a new file) | render each stage again and commit the file; the first render of a stage rendered before warns with `RENDER-MODULES-003` |
| [Readiness report](readiness.md) | new format `infra.readiness/v0`, read by `infra readiness render` | compatible (a new format) | none |
| [Readiness report](readiness.md) and [`--json`](../commands/README.md#--json) of `infra readiness render` | new required fields `switches`, `switchAssessments`, `mapping[].switches` and `switches`, `restores`, `consent` of a gap; new kind of gap `not_compared`; new codes `READINESS-SWITCH-001` and `READINESS-WEIGHT-001`; `feasible` needs every setting compared; five new counts in the data | incompatible; `v0` stays before the first release | add the fields; a service without a table gets `{status: "not_compared"}` and a gap of that kind |
| [Readiness report](readiness.md) and [`--json`](../commands/README.md#--json) of `infra readiness render` | new required fields `mapping[].conditions`, `mapping[].profile` and `conditions` of a gap; a condition that is not met or not known, and a protection of the chosen option that nobody assessed, need a gap of at least `redesign`; `priority` excludes a condition that is not met; two new counts in the data | incompatible; `v0` stays before the first release | write `conditions: []` in each gap, and the conditions of the option, or `[]`, and `profile`, or `null`, in each row of `mapping`; add the gaps |
| [Readiness report](readiness.md) and [`--json`](../commands/README.md#--json) of `infra readiness render` | new optional key `analysis` with five new codes, all warnings; new field `analysis` in the data | compatible | none |
| [stage.yaml](stage.md) | new page and format: status, last 50 transitions, position in the decision log | compatible (a new file; no command writes it yet) | none |
