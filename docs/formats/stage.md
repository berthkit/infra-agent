# stage.yaml

The status of a stage and its last changes, as a file a human can read in a review. The file is in the directory of the stage, next to `spec.yaml`, also for the stages `bootstrap` and `bootstrap-<environment>`. Only `infra` writes it: a human does not edit it, only commits it. No command in this version writes or reads it yet.

The source of the status is the [decision log](log.md), never this file: `stage.yaml` is a view of the log, written after the entry of the log is confirmed. A stage without a change of its status has no `stage.yaml`, and its status is `planned`.

## Example

```yaml
# The status of this stage and its last changes, a readable view of the decision log.
# infra writes this file: do not edit it. infra takes the status from the log, never
# from here. If the file changed by hand, restore it from the history of the repository
# or run infra stage sync (docs/formats/stage.md of infra).
apiVersion: "infra/v0"
kind: "Stage"
metadata:
  client: "acme"
  project: "shop"
  environment: null
  stage: "bootstrap"
dependsOn: []
status: "expanded"
tool_version: "0.1.0"
history:
  - seq: 1
    entry_hash: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
    status: "expanded"
    time: "2026-12-01T10:00:00Z"
    role: "infra-log-writer"
    op_id: "0000000000000001"
    author: null
    tool_version: "0.1.0"
    run_id: null
    spec_hash: "1111111111111111111111111111111111111111111111111111111111111111"
    render_hash: null
    plan_hash: null
```

This is the golden file `tests/golden/stage_file/bootstrap.stage.yaml`; `data.stage.yaml` next to it has three changes, `dependsOn` and an `author`.

## Fields

Every field is required and has no default; an unknown field is an error.

| Field | Value |
| --- | --- |
| `apiVersion` | `infra/v0` |
| `kind` | `Stage` |
| `metadata` | the stage the file belongs to |
| `dependsOn` | the stages this stage depends on, a copy from `spec.yaml` in its order: at most 1000, without repetitions; `[]` for a bootstrap stage |
| `status` | the status of the stage, that of the last item of `history`; the statuses are in [log.md](log.md#statuses-of-a-stage) |
| `tool_version` | the version of `infra` that wrote the last item of `history` |
| `history` | the last changes of the status, the oldest first, at least one |

Fields of `metadata`:

| Field | Value |
| --- | --- |
| `client` | identifier of the client |
| `project` | identifier of the project |
| `environment` | identifier of the environment; `null` exactly for the stage `bootstrap` |
| `stage` | identifier of the stage |

Fields of an item of `history`, each from one `transition` entry of the log:

| Field | Value |
| --- | --- |
| `seq` | number of the entry in the log; it grows from item to item and may have gaps, because approvals take numbers of the same log |
| `entry_hash` | SHA-256 of the bytes of the entry, 64 lowercase hex digits; the pair (`seq`, `entry_hash`) of the last item is the position of the file in the log |
| `status` | the status after the change (`to` of the entry); `applied` means executed: a change of the state was proved |
| `time` | time of the entry, UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `role` | name of the identity that wrote the entry, today of an IAM role, without the account and the path; the log has its full ARN |
| `op_id` | identifier of the operation, 16 hex digits; the same as in the entry |
| `author` | e-mail address from the configuration of git of the person who ran the command, in lower case, or `null` |
| `tool_version` | version of `infra` that wrote the entry |
| `run_id` | identifier of the run, 16 hex digits, or `null` |
| `spec_hash` | hash of the specification, 64 hex digits without a prefix, or `null` |
| `render_hash` | hash of the rendered code, 64 hex digits without a prefix, or `null` |
| `plan_hash` | hash of the plan, 64 hex digits without a prefix, or `null` |

## The window of the history

The file keeps the last 50 changes of the status. The next change adds an item at the end and drops the oldest. The full record is the decision log; the history of the repository has only the versions of the file that were committed, so a change that came and went between two commits is in the log alone.

## What the file does not prove

The file is in the client repository, so anyone who can write there can change it. It is untrusted data:

- No field is a proof or a source. `infra` takes the status, the hashes, the role and the time from the log. The position (`seq`, `entry_hash`) can show that the file and the log differ; it does not prove that they agree.
- `author` is a declaration: `infra` does not check it, and the log does not have it, so nothing can be compared with it.
- The reader does not compare `status` with the last item, nor count the items. A file agrees with the log only when the whole file, apart from every `author`, equals what `infra` builds from the entries of the log: `status` and `tool_version` at the top too, and every field of every item. `dependsOn` is not in the log; it is compared with `spec.yaml`. Only that comparison can tell (a later version).

## Writing

The file has the style of [every YAML file `infra` writes](README.md#files-of-the-client-repository), with the fields in the order above, and at the start a fixed header of four ASCII comment lines, without the version of `infra` or a date. The same entries of the log give the same bytes.

**The bytes are a contract.** Any change of the style, the header, a field or the number 50 invalidates the files of clients and needs a row in the [register of contract changes](README.md#register-of-contract-changes). The way over such a change is `infra stage sync` (a later version), which writes the file again from the log; only the e-mail addresses are lost (`author: null`).

## Reading

The reading goes step by step, and a finding ends it without a result:

1. size up to 1 MiB (`INPUT-READ-001`);
2. UTF-8 (`INPUT-READ-001`);
3. at most 2000 lines (`INPUT-READ-001`); the largest file `infra` writes has fewer;
4. the header and the form of every line, before any YAML is read (`STAGE-FILE-001`): the indentation of `infra`, one key, one value that is `null`, `[]`, a whole number or a text in double quotes of printable ASCII;
5. the strict YAML reader (`INPUT-YAML-001`), for example a key that appears twice;
6. the model with the fields above (`INPUT-SCHEMA-001`, `source` `stage`);
7. the canonical check: the bytes must be exactly what `infra` writes for the model it read (`STAGE-FILE-001`), so a diff shows exactly what `infra` reads;
8. the stage: `metadata` names the stage whose directory the file is in (`STAGE-FILE-002`).

A tag, an anchor, an alias, a merge `<<` and a directive are `STAGE-FILE-001` in this file, at step 4; the code that other YAML files have for them does not occur. No message and no location holds a value from the file: a key outside the format is shown as `<key>`, and the location gives the line.

## Codes

| Code | Severity | When | What to do |
| --- | --- | --- | --- |
| `STAGE-FILE-001` | `blocked`, exit code 2 | the file is not as `infra` writes it: a comment, another header, the order or quotes of keys, the indentation, an anchor, an alias, a tag, a directive, `<<`, an empty file; separate messages for a BOM and for CRLF line endings | restore the file from the history of the repository or run `infra stage sync`; with CRLF first add `* text=auto eol=lf` to `.gitattributes` (`infra init` writes it) and check the file out again |
| `STAGE-FILE-002` | `blocked`, exit code 2 | the file belongs to another client, project, environment or stage | as above; never copy the file from one stage to another |
| `INPUT-READ-001` | `error`, exit code 1 | more than 1 MiB, more than 2000 lines or not UTF-8 | run `infra stage sync` |
| `INPUT-YAML-001`, `INPUT-SCHEMA-001` | `error`, exit code 1 | a key that appears twice or another error of YAML; a missing, unknown or wrong field | restore the file from the history of the repository or run `infra stage sync` |
