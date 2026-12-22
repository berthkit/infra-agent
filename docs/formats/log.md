# Decision log entry (infra.log/v0)

The decision log is the source of truth for the status of a stage. Every change of status and every approval is one immutable entry in the backend of the project, and `stage.yaml` changes only after the write of the entry is confirmed. This page describes the bytes of an entry, its keys, the checks of the chain, the S3 backend and the local queue before bootstrap. Object Lock, the anchor with an empty queue and the name of the bucket are in [log-protection.md](log-protection.md).

In this version [`infra log verify`](../commands/log-verify.md) reads the local queue and [`infra log verify-bucket`](../commands/log-verify-bucket.md) the log in the bucket. The commands that write entries or send the queue and the mirror `.infra/log/` come in later versions.

Until the first release the format may change without a new `infra.log/v0`, but every change has a row in the [register of contract changes](README.md#register-of-contract-changes). After it an incompatible change is `infra.log/v1`, and old entries stay readable through the chain header.

## Keys

One object per entry, with the number `seq` from 1 to 99 999 999 written as eight digits:

- a stage of an environment: `<client>/<project>/<environment>/<stage>/<NNNNNNNN>.json` (`bootstrap-<environment>` too);
- the stage `bootstrap` of the project: `<client>/<project>/_bootstrap/<NNNNNNNN>.json` (`_bootstrap` cannot be an identifier, so the two forms never collide).

Only the canonical form of a key counts: `1.json`, `+0000001.json` or another segment is a [foreign name](#foreign-names-under-the-prefix).

## Bytes of an entry

An entry is one JSON object in canonical form: sorted keys, no spaces, ASCII only, exactly one LF at the end and no other LF or CR, at most 64 KiB. `entry_hash` is the SHA-256 of the raw bytes (64 lowercase hex digits). `prev_hash` of entry `seq` is the `entry_hash` of entry `seq - 1`; for `seq` 1 it is `null`.

**No field of v0 has a default:** every field is always in the bytes, `null` and `false` too, so the meaning of an immutable entry never depends on the version of `infra`. A field added after v0 may have a default (it is then left out of the bytes at that value), but **a default value, once added, never changes**.

An entry has no free text, person, session name, e-mail address or secret: every value comes from a closed ASCII alphabet.

## Reading: chain header and full interpretation

Bytes from the backend, the queue and the mirror are untrusted data. `infra` first checks the size and the byte rules, then that the JSON has no duplicate keys, `NaN`, `Infinity` or nesting over 32 levels, and then reads two levels:

1. **the chain header**, from the JSON object alone, without the model: `schema` (`infra.log/vN`), `seq`, `prev_hash`, `kind`, `client`, `project`, `environment`, `stage`. The chain needs nothing else, so an entry of a newer version does not break it;
2. **the full interpretation** with the model of v0 and strict types. For a known kind the bytes must be exactly what `infra` writes for the model it read. An entry `infra.log/v0` of an unknown kind must be canonical JSON too (sorted keys, no spaces, no escape sequence where a plain character is enough); an entry with another `schema` is not checked for that.

The result of a deviation:

- `LOG-ENTRY-001` (exit code 1) when the only deviation is another `schema`, an unknown `kind` or fields this version does not know, and the rest is a valid entry in canonical JSON. The verification of the chain lets such an entry pass. Every command that needs its content (a query for the end of the chain, any write after such an entry, approvals too) stops with the error: an entry is never skipped.
- `GUARD-LOG-001` (exit code 2) for anything else that is not the canonical form of a valid v0 entry: a broken byte rule or header, a missing field, a wrong value, another form of the same data. An entry of a known kind with an unknown field and any other error is `GUARD-LOG-001` too.

The same holds for the document in an `approval` entry ([approval.md](approval.md)). A document with another `schema`, an unknown `kind` or a field this version does not know is `LOG-ENTRY-001` when the rest of the entry is valid and canonical and `document_hash` is the hash of the raw object `document`, unknown fields included. A wrong `document_hash`, a document without a readable `schema` and `kind`, or a document of a known kind with an unknown field and another error is `GUARD-LOG-001`.

## Fields

Names as in the JSON. Every kind of entry has the `common` fields.

| Field | Kind | Value |
| --- | --- | --- |
| `schema` | common | `infra.log/v0` |
| `seq` | common | 1…99 999 999, equal to the number in the key |
| `prev_hash` | common | 64 hex digits; `null` if and only if `seq` = 1 |
| `kind` | common | `transition` or `approval` |
| `client` | common | identifier of the client |
| `project` | common | identifier of the project |
| `environment` | common | identifier of the environment; `null` if and only if `stage` = `bootstrap` |
| `stage` | common | identifier of the stage |
| `state_key` | common | key of the state of the stage: `<project>/_bootstrap.tfstate` or `<project>/<environment>/<stage>.tfstate` |
| `actor` | common | `{kind: "aws-role", account, role_arn}`: the account (12 digits) and the ARN of the role `arn:<partition>:iam::<account>:role/<path><name>` with the same account; never `assumed-role`, a session name, `user/` or `root` |
| `run_id` | common | 16 lowercase hex digits or `null` |
| `op_id` | common | 16 lowercase hex digits, one per operation (makes the write idempotent) |
| `tool_version` | common | version of `infra` (the alphabet of PEP 440, up to 32 characters) |
| `mfa` | common | result of the guard's MFA check ([values](#values-of-mfa)) |
| `time` | common | `YYYY-MM-DDTHH:MM:SSZ` (UTC, seconds); for information, the order comes from `seq` |
| `queued` | common | `true` for an entry written to the local queue before bootstrap |
| `from` | transition | status before the transition; `from` = `to` is allowed |
| `to` | transition | status after the transition (the result) |
| `spec_hash` | transition | 64 hex digits or `null` |
| `render_hash` | transition | 64 hex digits or `null` |
| `plan_hash` | transition | 64 hex digits or `null` |
| `lineage` | transition | UUID of the state in lowercase or `null` |
| `serial` | transition | serial number of the state (a number ≥ 0) or `null` |
| `policy_codes` | transition | codes `AREA-NAME-NNN`, sorted, without repetitions |
| `approvals` | transition | `document_hash` of the approvals, sorted, without repetitions |
| `approval` | approval | `{document, document_hash, method: "tty", proof_hash}`: the whole approval document ([approval.md](approval.md)), its hash (64 hex digits) and the hash of the proof; the document agrees with the entry (client, project, `op_id`, and environment and stage for the scope of a stage) |

## Kinds of entry

- `transition`: a change of the status of a stage from `from` to `to`.
- `approval`: an approval without a change of status, with the whole [approval document](approval.md). It proves the confirmation, not that the operation ran. The only method in this version is `tty`. A new kind of document changes the format of the entry.

## Statuses of a stage

Order of the statuses: `planned`, `expanded`, `spec-approved`, `package-ready`, `applied`, `verified`, `held`, `retired`.

The transitions between them are in [stage-transitions.md](stage-transitions.md). In an entry `-> held`, `from` is the status `stage resume` goes back to, and `spec_hash` is that of the last status entry of the stage (`null` after a hold from `planned`), never the hash of the files.

## Values of mfa

Values of the AWS guard: `checked-trust-policy`, `unchecked`, `absent`, `not-applicable`.

`unchecked` means that `infra` could not check MFA (for example with Identity Center). The list is part of the format of the log.

## The chain and its checks

Every problem with the integrity of the chain is `GUARD-LOG-001`, and missing protection of the bucket or of an entry is `GUARD-LOG-002` ([log-protection.md](log-protection.md), [codes](../codes.md#guard-codes)). Messages give the key of the entry, never values from it or the hash of the anchor.

- **Listing without content:** numbers 1…n without gaps, one version of each key, no delete marker, no foreign name under the prefix.
- **Link:** the header matches the key (chain and `seq`), `prev_hash` equals the `entry_hash` of the previous entry, and a v0 entry of a known kind is valid and canonical.
- **Anchor `(seq, hash)`:** a caller that has a trusted position of the chain (the manifest of the bootstrap package, `stage.yaml`) gives it to the verification. No entry `seq`, or another `entry_hash` of it, is `GUARD-LOG-001`. Entries after the anchor are allowed: appending is the normal work of the log.

Queries for the end of the chain (the last entry, the last entry of a status, the last `verified` entry not from the queue) read content from the newest entry back to the first match and check the links of that part only; they always check the whole listing. The check of all content is the work of `infra log verify`, today for the local queue.

## Limits of the chain

Without an anchor, the chain of `prev_hash` detects every change of entries 1…n-1, but it **does not detect**:

- the last entry replaced by another valid entry with the same `seq` and `prev_hash`;
- the end of the chain cut off;
- a correctly linked entry appended.

In the bucket the check of the listing detects a replacement and a removal (versions, delete markers), and Object Lock prevents them. In files of the client repository (the queue, the mirror) only the caller's anchor protects, and only up to its `seq`: a consistent rewrite of the entries after the anchor passes the verification. Without an anchor the last entry is protected only against a change that breaks the format.

## Foreign names under the prefix

An object under the log prefix of the project whose name is not a canonical key is `GUARD-LOG-001`. A write lists only the prefix of its own stage, so a foreign name there blocks it. A foreign name elsewhere under the prefix of the project (for example a directory of an unknown stage) shows only in a listing of the whole project (for the queue: `infra log verify` without `STAGE`). An object with Object Lock retention cannot be removed, so such a block lasts until an `incident` entry (a kind of a later version) or the break-glass procedure.

## The S3 backend

The entries of a stage are in the log bucket of the backend account, with versioning and Object Lock, under the [keys](#keys) above. The main process of `infra` does not connect to AWS: each operation is one or more runs of the log mode of the AWS subprocess, with the configuration generated by the account guard. Each run repeats the identity check of the guard (account, role, `RoleId`). The name of the bucket comes only from `names.lock.yaml` of the stage `bootstrap` ([log-protection.md](log-protection.md#the-name-of-the-bucket)); the account and the region come from `backend` in `project.yaml`.

- **Chain of roles:** in the mode `plan` the session of `infra-plan` in the account of the stage assumes `infra-log-writer` in the backend account. In the bootstrap the session of the human assumes `infra-plan` in the backend account, and that one `infra-log-writer`. Each step has the session name `infra-<op_id>` with the `op_id` of the command, the same as in the entries, so CloudTrail connects a write with its entry.
- **Opt-in region of a stage** (for example `af-south-1`): it must be enabled in the backend account too, because STS is called in the region of the stage. Otherwise `AssumeRole` ends with `LOG-AWS-001` and a message about the region, not with `LOG-ROLE-001`.
- **Bucket:** each run starts with `HeadBucket` with `ExpectedBucketOwner` equal to the backend account and compares `BucketRegion` with the region of the backend (`LOG-BUCKET-001`, `LOG-BUCKET-002`); 404 is `LOG-BUCKET-003`. Every S3 request has `ExpectedBucketOwner`.
- **Queue or bucket:** only the stage `bootstrap` in the bootstrap of the project checks the bucket before a write (with the session of the human, without `AssumeRole`). Only a 404 sends entries to the [queue](#the-queue-before-bootstrap). A denied access, another region, a refused `AssumeRole` and any other error end the command with exit code 1, never with the queue. When the bucket is there and the queue is not empty, the queue is [sent](#sending-the-queue) first. Other stages write to the bucket without this check, and a missing bucket is `LOG-BUCKET-003`.
- **Write:** `PutObject` with `If-None-Match: *` and a SHA-256 checksum, without SSE headers (the bucket's default encryption applies). 412 means "the key existed"; 409, a network error, 5xx after the retries and a crash of the subprocess after its start mean "result unknown". A read of the key settles both ([below](#writing-as-a-condition-of-the-operation)). `infra` says "not written" only when the subprocess did not start, the error came before `PutObject`, or S3 refused the write (denied access, expired credentials, a request error).
- **Listing:** `ListObjectVersions` under the prefix of the stage (a write) or of the project, up to 5000 versions per run. Further runs go on from the markers S3 returned until an answer has none. A listing that does not end in 20 runs (over 100 000 versions), or whose markers do not move forward, is `LOG-LIST-001` (exit code 1); a partial listing is never used. A pair of key and version repeated between runs is a bad answer (`GUARD-WORKER-001`). The time of writing of an entry is `LastModified` of its newest version that is not a delete marker.
- **Read:** an entry with exactly one version and no delete marker is read by the `VersionId` of the listing, whose bytes never change. One run reads that entry and up to 15 older entries of the stage, and further reads backwards take them from memory. An error in reading any of them ends the write with exit code 1, also when only the first was needed. A key outside the listing (for example after a conflict) is read without a version and not kept. An answer that is cut off, longer than announced or with another checksum is `LOG-AWS-001`, never the content of an entry. An entry over 64 KiB in the bucket is `LOG-AWS-001` with the key in `location.address`; a retry does not help.
- **Number of runs:** each run starts the subprocess and the `credential_process` helper (if configured), and calls `GetCallerIdentity`, one or two `AssumeRole` and `HeadBucket`. A write to an empty chain takes 2 runs (listing and write), an ordinary write 3, a write based on a status k entries back 2 + k/16 (rounded up). A conflict adds a read and at most one write, and the check of the bucket in the bootstrap one run.
- **Files:** each run has its own directory inside the directory of the generated configuration (owner only), removed as soon as the results are read. The answer and the result files are untrusted data: only names from the protocol, regular files without links, within the size limit, and as many items as the answer says.
- **Limits:** an ordinary write does not check Object Lock, the retention or the whole chain in the bucket; the verification in the bucket ([`infra log verify-bucket`](../commands/log-verify-bucket.md)) does. Of the writes, only the sending of the queue checks the Object Lock configuration.

## The queue before bootstrap

Before the log bucket exists, the entries of the stage `bootstrap` go to a queue in the client repository, which is then the source of truth for the status of that stage. Entries of other stages never go to the queue: `infra` reports such a write as its own error.

- **Layout:** one file per entry, `.infra/pending-log/<project>/_bootstrap/<NNNNNNNN>.json`, with the [bytes of the entry](#bytes-of-an-entry) and `queued: true` (another value is `GUARD-LOG-001`). The path under `.infra/pending-log/` is the key of the object without `<client>/`, because a repository belongs to one client. Sending the queue therefore maps files to keys one to one and changes no hash.
- **Create only:** a temporary file `.<NNNNNNNN>.json.infra-tmp-<16 hex>` in the directory of the queue and a hard link under the final name (exclusive creation where the system has no hard links), never an overwrite. The missing directories `.infra/`, `pending-log/`, `<project>/` and `_bootstrap/` are made with the first entry. A failed write gives `LOG-WRITE-001` and right after it `LOG-FILE-001` (exit code 1), and `stage.yaml` does not change.
- **Temporary files:** the listing skips them. A write of an entry removes them before it creates its file (the sending of the queue removes only the temporary file of the entry it removes): a temporary file with one link and older than an hour, and one that an interrupted write left as the second link of the entry with the same number (the same `st_dev` and `st_ino`, exactly two links), whatever its age. Such an entry can be read. A temporary file linked to anything else is never removed. An abandoned one can end up in a commit; after a clone it is skipped, and it disappears with the next write.
- **Foreign names:** any other name in the directory of the queue (also `.DS_Store`, `Thumbs.db`, a subdirectory, a link, `1.json`, `00000000.json`, a directory with the name of an entry) is a foreign name and `GUARD-LOG-001`, without a list of exceptions. `infra` does not remove it. Unlike an object with a retention, a human can remove the file. A queue directory written in other letter case (for example `_Bootstrap`) is no queue on any system: `CONTEXT-PATH-001`.
- **Safe paths:** a link or a junction on the way to the queue, and a file of an entry with a second link (other than its own temporary file), is `INPUT-PATH-001`. A regular file in the place of a queue directory, an unreadable directory, a file over 64 KiB and over 10 000 names in a directory are `LOG-FILE-001`.
- **CRLF:** the bytes of the file are the entry, so `infra` does not normalize line endings. A clone with `core.autocrlf=true` and without `.gitattributes` changes the bytes and gives `GUARD-LOG-001`; the message for such a file advises `* text=auto eol=lf` in `.gitattributes` (written by `infra init`) and `git add --renormalize .`.
- **Limits:** the queue is in the client repository, so a consistent rewrite of the queue together with `stage.yaml` passes the verification. Only the caller's anchor and the git history protect against it ([limits of the chain](#limits-of-the-chain)). The directory is not synced with `fsync`, so the name of an entry can disappear after a power failure; the comparison with `stage.yaml` then detects a status ahead of the end of the queue.

## Sending the queue

Once the bucket exists, the entries of the queue go to it with their original bytes, numbers and `queued: true`, so no hash changes, and the files of the queue are removed. Only an operation that opens the log of the stage `bootstrap` for writing sends the queue, before it writes its own entry: otherwise its entry would take a number of the queue for the whole retention. An operation that only reads the status of this stage sends and removes nothing: with a queue that is not empty it ends with exit code 2 (`LOG-QUEUE-001`; a foreign name in the queue has its own `GUARD-LOG-001`). Other stages do not look at the queue, and a log opened for another stage does not write an entry of the stage `bootstrap`.

1. **Check before the first write:** every file is read once, then the same check as in `infra log verify`, with the caller's anchor. An entry with `queued: false` is `GUARD-LOG-001`, because in the bucket it would pass for an entry written after the bootstrap. An entry this version does not interpret stops the sending (`LOG-ENTRY-001`). Entries the bucket already has must have the same bytes, otherwise `GUARD-LOG-001`. The last check is the Object Lock configuration of the bucket: without it `GUARD-LOG-002`, also when only the removal is left ([log-protection.md](log-protection.md#when-the-protection-is-checked)).
2. **Write:** the missing entries one by one in the order of `seq`, with the bytes from step 1. A read of the key settles any result other than "created"; no confirmation is `LOG-WRITE-001`, without a retry in the same run.
3. **Read back:** a new listing (one version per key, no delete markers) and a comparison of the bytes of all entries of the queue.
4. **Removal of the copies** from the highest number, only when all entries agree and the queue did not change meanwhile. Only a regular file with the name of an entry, the same bytes and no foreign link is removed. A file open in another program or read-only (Windows) stays and gives `LOG-FILE-001`.

An interruption at any point leaves a valid beginning of the chain in the bucket and in the queue, and running the command again finishes the sending or the removal. After an interrupted removal the anchor can point to an entry whose file is gone: `infra` then looks for it in the bucket, and an entry in neither place is `GUARD-LOG-001`. Files brought back by another branch or present in a second clone are only compared and removed. Commit the removal of the files. For n entries and an empty bucket the sending takes n + 3 + n/16 (rounded up) runs of the subprocess. An empty queue takes two runs with an anchor (the listing and the read of the anchor's entry) and none without.

**Limits:** the sending does not compare the mode and the period of the retention with what the project expects (`project.yaml` has no field for them yet) and does not check the retention of the entries. Only the anchor from the manifest of the bootstrap package detects a consistently rewritten queue with `queued: true`. The stages of the EU provider, and the stage `bootstrap` of a project with `identities.scaleway`, have no access to the log yet, so they send nothing.

## Local verification

[`infra log verify`](../commands/log-verify.md) reads the queue of the project without the network and without writing, and runs the whole chain through the [checks above](#the-chain-and-its-checks). It detects every change of entries 1…n-1 and a change of the last entry that breaks the format; with an anchor `--anchor SEQ:HASH` also a replaced last entry and a cut-off end. Without the argument `STAGE` the scope is the whole queue of the project (a foreign name under `.infra/pending-log/<project>/`, for example a directory of another stage); `STAGE` `bootstrap` is the chain alone (foreign names under `_bootstrap/`). An anchor needs an explicit `STAGE`.

**Existing copy:** the queue exists when there is at least one entry or foreign name under `.infra/pending-log/<project>/` (with `STAGE`: under `_bootstrap/`). Without a copy and without an anchor the result is exit code 0 and a note that there is no copy. An anchor without a copy is `GUARD-LOG-001`: an anchor never passes silently.

Findings give the file of the entry in `location.path`; for a foreign name they give the directory of the queue, and the sanitized name in `location.address`.

## Writing as a condition of the operation

An entry is made once, as bytes, and the create-only write never overwrites. After "the key existed" or "result unknown" `infra` reads the key:

- the same bytes: success;
- no object after an unknown result: one retry of the same bytes;
- an entry of another operation: `infra` checks again whether the operation is still valid and writes under the next number.

No entry is written after one that this version does not interpret (the end of the chain, or the entry of another operation in a conflict), also when the new entry does not depend on the status, such as an approval: `LOG-ENTRY-001` without a write. There is at most one extra write; after that `LOG-WRITE-001`, or `LOG-WRITE-002` for an operation based on a status that has changed meanwhile (both exit code 1, [codes](../codes.md#log-codes)). Two entries with the same `op_id` are never made.

Examples of the bytes: `tests/golden/log/`.
