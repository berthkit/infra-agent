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
| `address` | resource-action | address of the resource in the plan, from a closed grammar ([resource address](#resource-address)) |
| `action` | resource-action | action of the change, from a closed list ([actions](#actions)) |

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
| `resource-action` | any stage | `null` | required (the current specification) | required (the packed `plan.bin`) | `address`, `action` |

Kinds in this version: `bootstrap-exception`, `mfa-setting`, `resource-action`.

## Resource address

`address` of `resource-action` is the literal `resource_changes[].address` of `plan.json`, accepted only when the whole value matches a closed ASCII grammar (no escapes, so one address has one form):

- zero or more segments `module.<label>` with an optional index, each followed by `.`; then `<type>.<name>` with an optional index;
- `<label>`, `<type>` and `<name>`: `[a-z_][a-z0-9_-]*`; the type is never `module` or `data` (no data sources);
- an index is either a number of `count`, `[0]` or `[<1-9><up to 8 digits>]` (no sign, no leading zero), or a key of `for_each`, `["<key>"]` with a key of `[a-z0-9_-]+`. `[1]` and `["1"]` are two addresses with two hashes;
- at most **512 characters**.

The limit comes from this calculation: the renderer names a module after a component (at most 20 characters), and a module of `infra-modules` nests at most one more module, so a real address such as `module.assets.aws_s3_bucket.this[0]` stays under 250 characters. An `approval` entry with an address of 512 characters has about 1.5 KiB (about 1 KiB with a short address such as `terraform_data.x`; the exact number depends on the other fields), far below the 64 KiB limit of an entry (`MAX_ENTRY_BYTES`).

An address outside the grammar or longer than the limit blocks the change with `APPROVAL-ADDRESS-001` (exit code 2), with no way of approval: change the key of the resource (`for_each`, `count`) or the change. A resource with a rule that needs an approval should therefore have `for_each` keys of `[a-z0-9_-]` only (for example no dots). The message shows the address cut to the limit and escaped to printable ASCII.

## Actions

`action` names the whole list `change.actions` of `plan.json`, in its order:

| `change.actions` | `action` |
| --- | --- |
| `["create"]` | `create` |
| `["update"]` | `update` |
| `["delete"]` | `delete` |
| `["delete","create"]` | `delete-create` (replacement, the old object first) |
| `["create","delete"]` | `create-delete` (replacement with `create_before_destroy`, both objects for a while) |
| `["forget"]` | `forget` (a `removed` block with `lifecycle { destroy = false }`) |

Any other list (`["no-op"]`, `["read"]`, `["forget","create"]`, an empty list, three actions), a value that is not a list of texts (an object, `null`, a number) and a change of a deposed object (`deposed` in the change) block with `APPROVAL-ACTION-001` (exit code 2): one approval never covers two objects under one address. The message names at most the first five actions and gives their number.

The grammar and the list may be revised without a migration until they are tested on the output of a real plan of the locked `tofu`; after the first real entry they are in the immutable log, where only a compatible extension is possible.

## Canonical form and hash

The bytes of the document are in canonical form, like those of [`spec_hash`](spec.md#canonical-form-and-spec_hash): JSON without spaces, sorted keys, ASCII only and one LF at the end. `document_hash` is the SHA-256 of these bytes (64 lowercase hex digits), and the human confirms its **first 8 characters**. A change of any field changes the hash. The document has no person, session name, e-mail address or free text.

In the log entry `document_hash` must be the hash of the canonical form of the raw object `document`. `client`, `project`, `op_id` (when not `null`) and, for the scope of a stage, `environment` and `stage` must equal the fields of the entry. Otherwise `GUARD-LOG-001`.

## Approval in a command

No command in this version asks for an approval yet. An approval asked for in a command (for example the bootstrap exception) is for one use. The document carries the `op_id` of the call, so two calls about the same subject have different hashes, and a command never looks for earlier approvals in the log: it asks every time. It asks only for documents with the scope of a stage.

The approval exists only after the write of the `approval` entry is confirmed. **An `approval` entry proves the confirmation, not that the operation ran:** when the write was not confirmed (`LOG-WRITE-001`, the entry may exist), the entry can be in the log although the command ended without an approval and without the operation.

The confirmation in the terminal is an obstacle, not a security boundary: a process that emulates a terminal passes it.

## Approval of a change of a plan

A `resource-action` document approves one change of one plan in one stage. No command in this version writes or evaluates it yet. It has no `op_id`: the package, another call, uses the approval, so `plan_hash` binds it. The entry is written in the chain of its stage.

- **What holds:** the package looks for an `approval` entry whose `document_hash` is the hash of the expected document: the same client, project, environment, stage, address, action, `spec_hash` and `plan_hash`. Another value of any field is another hash, and a `transition` entry that lists the hash in `approvals` is no approval. `plan_hash` is computed from the `plan.bin` that goes into the package and `spec_hash` from the current specification, never taken from a report of a run.
- **How long:** the approval holds for every package of the same `plan_hash` and `spec_hash`, until the plan expires (7 days). A new plan of the same configuration has another `plan.bin` and so needs a new approval.
- **Which entry:** in the scope of a stage the newest matching entry of its chain. In the scope of a project the chains of the project in a fixed order (`bootstrap` first, then by environment and stage) and the newest match of the first chain that has one. An entry this version cannot read ends the search with `LOG-ENTRY-001` and a broken chain with `GUARD-LOG-001`: never "approved", never "not approved".
- **The queue before bootstrap:** an entry is from the queue when the log is read from the local queue (`.infra/pending-log/`) **or** the entry has `queued: true`. A file of the queue may say `queued: false`, because its author sets the field, so the field alone proves nothing. An entry from the queue counts only where the caller accepts the queue explicitly. The rule is part of the search: a newer entry from the queue never hides an older matching entry from outside it.
- **The list of required approvals:** the check is exact for the list of required approvals it gets. That list comes from the report of the run of the plan, a file that a process with the rights of the human can change: an item removed from it needs no approval, and an item with a weaker action or another address gets a correct approval of a false description. Until the package computes the list again from `plan.bin` and compares it with the report, "only the given address and action" holds only for an unchanged report; the fields `policy_codes` and `approvals` of the package entry come from the same list and are no trace of such a change.

## Proof of the method tty

The only method in this version is `tty`. `proof_hash` is the SHA-256 of the canonical form of `{"confirmed": <document_hash>, "method": "tty", "shown": <SHA-256 of the shown text in UTF-8>}`. It is computed from the text before it goes to the stream (no change of LF to CRLF), so it is the same on every system. Neither the shown text nor the answer of the human goes to the log.

Examples of the bytes and hashes: `tests/golden/approval/`.
