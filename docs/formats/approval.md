# Approval document (infra.approval/v0)

A decision that needs a separate approval of a human has an approval document: canonical JSON with what the human agrees to. The human sees the document and its hash in the terminal and types the first 8 characters of the hash ([confirmation in the terminal](../codes.md#confirmation-in-the-terminal)). After that `infra` writes an `approval` entry to the [decision log](log.md). The entry carries **the whole document**, so the log itself says what was approved.

Until the first release the format may change without a new `infra.approval/v0`, with a row in the [register of contract changes](README.md#register-of-contract-changes). A new kind of document changes the format of the log entry too: an older `infra` reads an entry with such a document as `LOG-ENTRY-001`.

## Fields

A flat union of kinds told apart by the field `kind`. No field has a default: each one is in the bytes, `null` too. Every kind of document has the `common` fields.

| Field | Kind | Value |
| --- | --- | --- |
| `schema` | common | `infra.approval/v0` |
| `kind` | common | kind of the document ([kinds](#kinds)) |
| `client` | common | identifier of the client, equal to the client of the log entry |
| `project` | common | identifier of the project, equal to the project of the log entry |
| `environment` | common | scope of a stage: the environment of the stage (`null` for `bootstrap`); scope of a project: `null` |
| `stage` | common | scope of a stage: the stage of the log entry; scope of a project: `null` |
| `op_id` | common | `op_id` of the call that writes the entry, or `null`, depending on the kind |
| `spec_hash` | common | 64 hex digits or `null`, depending on the kind |
| `plan_hash` | common | 64 hex digits or `null`, depending on the kind |
| `account` | bootstrap-exception | AWS account (12 digits) in which the plan runs on the credentials of a human |
| `identity_source` | mfa-setting | `identity-center` |

## Scope

- **Stage:** `stage` is required, and the pair `environment` and `stage` is a stage of the project (`environment` is `null` exactly for `bootstrap`). The approval entry is in the chain of that stage and has the same `environment` and `stage`.
- **Project:** `environment` and `stage` are `null`. The approval holds for all stages of the project, and its entry is in the log of the stage where it was given. No kind in this version has this scope.

The kind sets the scope and whether `op_id`, `spec_hash` and `plan_hash` are required; a field the kind does not use must be `null`.

## Kinds

The shape of a kind may change before the first release, with a row in the register.

| Kind | Scope | `op_id` | `spec_hash` | `plan_hash` | Subject |
| --- | --- | --- | --- | --- | --- |
| `bootstrap-exception` | stage `bootstrap` or `bootstrap-<environment>` | required | required (the bootstrap specification) | `null` | `account` |
| `mfa-setting` | stage `bootstrap` or `bootstrap-<environment>` | required | `null` | `null` | `identity_source` |

Kinds in this version: `bootstrap-exception`, `mfa-setting`.

## Canonical form and hash

The bytes of the document are in canonical form, like those of [`spec_hash`](spec.md#canonical-form-and-spec_hash): JSON without spaces, sorted keys, ASCII only and one LF at the end. `document_hash` is the SHA-256 of these bytes (64 lowercase hex digits), and the human confirms its **first 8 characters**. A change of any field changes the hash. The document has no person, session name, e-mail address or free text.

In the log entry `document_hash` must be the hash of the canonical form of the raw object `document`. `client`, `project`, `op_id` (when not `null`) and, for the scope of a stage, `environment` and `stage` must equal the fields of the entry. Otherwise `GUARD-LOG-001`.

## Approval in a command

No command in this version asks for an approval yet. An approval asked for in a command (for example the bootstrap exception) is for one use. The document carries the `op_id` of the call, so two calls about the same subject have different hashes, and a command never looks for earlier approvals in the log: it asks every time. It asks only for documents with the scope of a stage.

The approval exists only after the write of the `approval` entry is confirmed. **An `approval` entry proves the confirmation, not that the operation ran:** when the write was not confirmed (`LOG-WRITE-001`, the entry may exist), the entry can be in the log although the command ended without an approval and without the operation.

The confirmation in the terminal is an obstacle, not a security boundary: a process that emulates a terminal passes it.

## Proof of the method tty

The only method in this version is `tty`. `proof_hash` is the SHA-256 of the canonical form of `{"confirmed": <document_hash>, "method": "tty", "shown": <SHA-256 of the shown text in UTF-8>}`. It is computed from the text before it goes to the stream (no change of LF to CRLF), so it is the same on every system. Neither the shown text nor the answer of the human goes to the log.

Examples of the bytes and hashes: `tests/golden/approval/`.
