# Requests for approval (approvals.yaml)

A request approves nothing. `approvals.yaml` of a stage lists the changes of a plan that a person wants approved and why; the approval itself is an entry in the decision log that a person confirms in a terminal ([approval.md](approval.md)). The file stays in the client repository, so the reason goes through the review of changes like `spec.yaml`. `infra` only reads it and never writes it. There is one file per stage, next to its `spec.yaml`: `projects/<project>/envs/<environment>/stages/<stage>/approvals.yaml`, and `projects/<project>/bootstrap/approvals.yaml` for the stage `bootstrap` of the project.

Until the first release the format may change without a new `infra/v0`, with a row in the [register of contract changes](README.md#register-of-contract-changes).

## Fields

| Field | Value |
| --- | --- |
| `apiVersion` | `infra/v0` |
| `kind` | `ApprovalRequests` |
| `requests` | the requests, in any order; may be empty (`[]`) |

## Requests

| Field | Value |
| --- | --- |
| `address` | address of the resource from the run report ([resource address](approval.md#resource-address)) |
| `action` | action of the change from the run report ([actions](approval.md#actions)) |
| `reason` | why the change is wanted: 1 to 500 characters after white space at both ends is removed, on one line, without control or format characters (no tab, line break, escape sequence or direction mark) |

Two requests with the same `address` and `action` are an error. The file is read like the other files of a person: no anchors, aliases or tags, no unknown fields, no credentials (`APPROVAL-SECRET-001` for a field named like one, `APPROVAL-SECRET-002` for a value, key or comment that looks like one). The reason is checked and never shown: no output, log entry or approval document carries it.

```yaml
apiVersion: "infra/v0"
kind: "ApprovalRequests"
requests:
  - address: "module.assets.aws_s3_bucket.this[0]"
    action: "forget"
    reason: "The bucket moves to the archive project; its data stays."
```

## Matching the run report

No command in this version reads the file yet. Each change of the run report ([run.md](run.md)) that needs an approval needs a request with the same `address` and `action`. When one is missing, nothing is asked: the command stops with `APPROVAL-MISSING-001` (exit code 3) for each such change and gives a snippet in the output (`approvals_file.snippet` in the `--json` data). Without a file the snippet is the whole file; save it as `approvals.yaml`. With a file the snippet holds the items only: paste them under the key `requests:` with the indent of the items already in the list (2 in a new list), and when the file has `requests: []`, remove the `[]` first. Write each reason (an empty reason is an error) and run the command again. A request without a change of the report is a warning, `APPROVAL-REQUEST-001`: remove it when the change is no longer planned.

An address that looks like a credential (for example a name that starts with `cfk_`) gives a snippet that, pasted, stops with `APPROVAL-SECRET-002`. Rename the resource or the key of `for_each` or `count`.

## The report and the repository

All run reports of a user lie in one directory, so before the file is read the report must belong to this repository: its client is the client of `client.yaml`, and its project, environment and stage are those of the directory or the flags when they give them. The directory of its stage must exist, spelled as its identifiers on every level. Otherwise `RUN-CONTEXT-001` (exit code 2); the message names the level that differs, never a value of the report. A missing report of the run is `APPROVAL-RUN-001`. The file itself spelled in other letter case (`Approvals.yaml`) is `CONTEXT-PATH-001`. The codes are listed in [codes.md](../codes.md).
