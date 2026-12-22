# infra log verify

Checks the integrity of the local copy of the project's decision log in the client repository. In this version the local copy is the queue before the bootstrap, `.infra/pending-log/<project>/_bootstrap/` ([log.md](../formats/log.md#the-queue-before-bootstrap)); the log in the bucket of the backend account is not checked. The command works locally, without a cloud and without network, and writes and removes nothing, not even temporary files or directories of the queue. It is meant for people and CI, for example to review a pull request of the client repository.

```text
infra log verify [STAGE] [--anchor SEQ:HASH] [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | the queue is intact within the limits of the chain, or there is no local copy (and no anchor); warnings (for example `CONTEXT-PROFILE-001`) do not change the code |
| 1 | error: context (`CONTEXT-…`, also no project: `CONTEXT-PROJECT-001`), `LOG-VERIFY-001`, `LOG-FILE-001`, `INPUT-PATH-001`, a queue directory in another letter case (`CONTEXT-PATH-001`), `--anchor` in a wrong form (`CLI-USAGE-001`); an error takes precedence over a block |
| 2 | blocked: `GUARD-LOG-001` (a changed entry, a gap in the numbers, an entry with `queued: false`, a foreign name, a mismatch with the anchor), or `--client` differs from the client of the repository (`CONTEXT-CLIENT-001`) |

## Scope

The command needs a project, from the current directory or from `--project`.

- **Without `STAGE`:** the whole queue of the project. A foreign name under `.infra/pending-log/<project>/` (for example the directory of another stage) gives `GUARD-LOG-001`.
- **`STAGE`:** one chain; today only `bootstrap`, because only it has a local copy. Another value gives `LOG-VERIFY-001`; the argument is checked like a stage identifier, and the message never repeats it.
- The environment and stage of the current directory change neither the scope nor the result. An explicit `--env` gives `LOG-VERIFY-001`, because the command has no scope of an environment yet. The command does not use `--aws-profile` and `--scw-profile`.

## Anchor

`--anchor SEQ:HASH` is a position of the chain the caller trusts (the manifest of the bootstrap package, a person's note, `stage.yaml`): `SEQ` is decimal without leading zeros (1…99 999 999), `HASH` is the `entry_hash` of that entry (64 lower-case hex digits). Another form is `CLI-USAGE-001`, without repeating the value. An anchor needs an explicit argument `STAGE` (also in the directory of the `bootstrap` stage); without it `LOG-VERIFY-001`.

Without an anchor the chain detects every change of the entries 1…n-1 and a change of the last entry that breaks the format. It does **not** detect that the last entry was replaced by another valid one, or that the end was cut off ([Limits of the chain](../formats/log.md#limits-of-the-chain)). With an anchor, a missing entry `SEQ` or another hash of that entry is `GUARD-LOG-001`; entries after the anchor are allowed. The hash of the anchor does not appear in messages.

**When a copy exists:** there is at least one entry or foreign name under `.infra/pending-log/<project>/` (with `STAGE`: under `_bootstrap/`). Without a copy and without an anchor: exit code 0 and "No local copy of the decision log of project …". An anchor without a copy is `GUARD-LOG-001` "the chain has no entry at the anchor's position", because an anchor never passes silently. After the queue was sent to the bucket ([Sending the queue](../formats/log.md#sending-the-queue)) there is no local copy any more; the message then says that the queue may have been sent. The log in the bucket, also with an anchor, is checked by [`infra log verify-bucket`](log-verify-bucket.md).

## Result

A `GUARD-LOG-001` finding gives the file of the entry in `location.path` (for example `.infra/pending-log/shop/_bootstrap/00000002.json`). A foreign name has the directory of the queue in `location.path` and the sanitized name in `location.address` (at most 10 names and one summary line). A change of an entry `k` < n that leaves a valid entry shows at the link of the entry `k + 1`. For a file with CRLF line endings the message advises `.gitattributes`. What to do after a block: [GUARD codes](../codes.md#guard-codes).

Text (not a contract): `queue .infra/pending-log/shop/_bootstrap: 3 entries` (with `, anchor checked` for an anchor), or the information that there is no copy.

The `--json` data ([README.md](README.md#--json)), also with exit code 2:

```json
{"project": "shop", "copies": [{"source": "queue", "path": ".infra/pending-log/shop/_bootstrap", "environment": null, "stage": "bootstrap", "entries": 3, "anchor": true}]}
```

`copies` is empty when there is no copy. Only a chain with an entry or a foreign name under `_bootstrap/` has a row; a foreign name next to it alone (for example a directory `prod`) blocks without a row. A directory `_bootstrap` in another letter case (for example `_Bootstrap`) is `CONTEXT-PATH-001` (exit code 1) with the advice to rename it, with and without `STAGE`. The result does not contain the content of entries.

Codes: [LOG](../codes.md#log-codes), [GUARD](../codes.md#guard-codes), [CONTEXT](../codes.md#context-codes).
