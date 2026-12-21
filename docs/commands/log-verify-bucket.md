# infra log verify-bucket

Checks the decision log of the stage of the current directory in the log bucket of the backend account, and the bucket's S3 Object Lock protection. A cloud command: it passes the [account guard](../codes.md#guard-codes) of the stage first, then reads with the role `infra-log-writer`. It writes and removes nothing, in the bucket and in the client repository, and writes no log entry.

```text
infra log verify-bucket [--anchor SEQ:HASH] [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | the chain and the protection have no finding, also a chain with 0 entries without `--anchor` |
| 1 | error: no stage (`GUARD-CONTEXT-001`, `LOG-VERIFY-001`), `--anchor` in a wrong form (`CLI-USAGE-001`, before the guard), a failed run of the log's subprocess (`LOG-*`), a file of the repository (`INPUT-*`) |
| 2 | blocked: the account guard (`GUARD-*`), `GUARD-LOG-001` (the chain), `GUARD-LOG-002` (the protection), no name of the log bucket (`NAMES-LOCK-00x`), a queue of the `bootstrap` stage not sent yet (`LOG-QUEUE-001`) |

The `--json` data ([README.md](README.md#--json)):

```json
{"project": "shop", "environment": null, "stage": "bootstrap", "bucket": "acme-shop-project-log-012345678901-eu-central-1-an", "entries": 3, "anchor": true, "runs": 3, "object_lock": {"enabled": true, "mode": "GOVERNANCE", "days": 1, "event_hold": false}, "expectation": "unchecked"}
```

Codes: [GUARD](../codes.md#guard-codes), [LOG](../codes.md#log-codes), [NAMES](../codes.md#names-codes).
