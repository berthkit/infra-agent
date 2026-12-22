# infra log verify-bucket

Checks the decision log of the stage of the current directory in the log bucket of the backend account, and the bucket's S3 Object Lock protection. A cloud command: it passes the [account guard](../codes.md#guard-codes) of the stage first, then reads with the role `infra-log-writer`. It writes and removes nothing, in the bucket and in the client repository, and writes no log entry.

```text
infra log verify-bucket [--anchor SEQ:HASH] [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | the chain and the protection have no finding, also a chain with 0 entries without `--anchor` |
| 1 | error: an error of the account guard (`GUARD-*` of severity `error` in [codes.md](../codes.md#guard-codes)), no stage (`GUARD-CONTEXT-001`, `LOG-VERIFY-001`), a backend region outside the stage's partition (`LOG-VERIFY-001`), `--anchor` in a wrong form (`CLI-USAGE-001`, before the guard), a failed run of the log's subprocess (`LOG-*`), a file of the repository (`INPUT-*`) |
| 2 | blocked: a block of the account guard (`GUARD-*` of severity `blocked`), `GUARD-LOG-001` (the chain), `GUARD-LOG-002` (the protection), no name of the log bucket (`NAMES-LOCK-00x`), a queue of the `bootstrap` stage not sent yet (`LOG-QUEUE-001`) |

The `--json` data ([README.md](README.md#--json)):

```json
{"project": "shop", "environment": null, "stage": "bootstrap", "bucket": "acme-shop-project-log-012345678901-eu-central-1-an", "entries": 3, "anchor": true, "runs": 3, "object_lock": {"enabled": true, "mode": "GOVERNANCE", "days": 1, "event_hold": false}, "expectation": "unchecked"}
```

| Field | Meaning |
| --- | --- |
| `project`, `environment`, `stage` | the chain; `environment` is `null` for `bootstrap` |
| `bucket` | the frozen name of the log bucket from `names.lock.yaml` of the `bootstrap` stage |
| `entries` | the number of entries in the listing of the chain |
| `anchor` | whether an anchor was checked |
| `runs` | the runs of the log's subprocess: the configuration, the listing and the readings |
| `object_lock` | the bucket's rule: `enabled`, `mode` (`GOVERNANCE`, `COMPLIANCE` or `null`), `days` (a year counted as 365 days; `null` without a default retention) and `event_hold` |
| `expectation` | `unchecked` in this version: `project.yaml` declares no expected mode and period yet |

The data comes whole or not at all: with exit code 0, and with exit code 2 from findings of the check (`GUARD-LOG-001`, `GUARD-LOG-002`), `--json` has every field above; a stop before the first run of the log (`NAMES-LOCK-00x`, `LOG-QUEUE-001`, a block of the account guard) and an error (exit code 1) have no data of this command, never a part of it. `runs` does not count the subprocess of the account guard itself.

Text (not a contract): the name of the bucket, the chain with the number of entries and of runs, the Object Lock rule, the sentence that the expected mode and period were not checked and, without `--anchor`, the sentence on the limits of the chain.

## Scope

- **The chain:** the stage of the current directory, without an argument `STAGE`: in the directory of the project's bootstrap the chain `bootstrap` (no environment), in the directory of a stage of an environment that stage. The directory of the project, or of an environment outside `project.yaml`, is `GUARD-CONTEXT-001`; the directory of an environment without a stage is `LOG-VERIFY-001`. One chain per call.
- **The bucket:** only the name frozen in `names.lock.yaml` of the `bootstrap` stage, never an option. Every call gives `ExpectedBucketOwner`, so a bucket of another account is an error.
- **What is checked:** the bucket's Object Lock configuration (`GUARD-LOG-002` at `ObjectLockConfiguration`: no Object Lock, no default retention with a mode and a period, a default event hold); the listing (a gap in the numbers, a key with more than one version or a delete marker, a foreign name: `GUARD-LOG-001`); every entry, read back from the end, with its links, its format and its retention. An entry needs the mode of the bucket's default retention, at least its period counted from the writing of the entry, and no event hold; otherwise `GUARD-LOG-002` with the key in `location.address`. A listed entry without contents (a delete marker, or no object at the reading) is `GUARD-LOG-001` under its key, never skipped.
- **All findings at once:** a finding of the configuration does not stop the reading of the chain. The findings of the listing and of the entries' retention are cut to 10, in the order of the entry numbers, and one more finding gives the number of the rest.
- **Read only:** the command writes no log entry, sends no queue and creates no bucket. A queue of the `bootstrap` stage that was not sent yet is `LOG-QUEUE-001`, because the bucket does not hold those entries yet.
- **Platform:** AWS only. A stage on Scaleway stops at the account guard (`GUARD-INCOMPLETE-001`), before the command reads anything.

## Anchor

`--anchor SEQ:HASH` has the form and the meaning of [`infra log verify`](log-verify.md#anchor), and is allowed for every chain. A wrong form is `CLI-USAGE-001` before the account guard and before any run. A missing entry `SEQ`, another hash, or an anchor on a listed entry without contents is `GUARD-LOG-001`, and so is an empty chain with an anchor. The hash of the anchor does not appear in the data, the text or the messages.

## Limits

- **Without an anchor** the chain cannot show an end that was cut off, a last entry replaced by another valid one, or a whole chain deleted ([Limits of the chain](../formats/log.md#limits-of-the-chain)); the text says so. An empty chain without an anchor is exit code 0 with "0 entries".
- **The expectation is not checked:** the reference is the bucket's own current rule, so a bucket with any mode and any period passes, for example one day where the project needs a year. Compare `object_lock` with the bootstrap package yourself.
- **A decoy bucket:** a bucket of the same account whose name somebody put into `names.lock.yaml` passes like the real one. The text and the data give the name of the bucket: compare it with the bucket of the bootstrap package and with the history of `names.lock.yaml` in git.
- **A false `GUARD-LOG-002` after a change of the rule:** an entry keeps the retention it was written with. After the bucket's default retention was made longer, or got another mode, every older entry gives `GUARD-LOG-002`, although nobody changed it. Check in the audit logs of the backend account when the rule changed and whether the entries are older; a rule for such entries comes with a later version.
- **An entry over 64 KiB** is `LOG-AWS-001` with its key in `location.address` and exit code 1, not a finding of the chain. infra never writes such an entry, so treat it as a violation, not a passing error: running the command again does not help; check the bucket for objects the tool did not write.
- **A long chain:** a clean chain takes 2 + ⌈n/16⌉ runs of the subprocess for n entries, each with the identity check of the role; this version has no warning about the time and no limit of memory.
- A failed run (network, permissions of `infra-log-writer`, throttling, an unknown answer) is exit code 1, never the result "protected".

Codes: [GUARD](../codes.md#guard-codes), [LOG](../codes.md#log-codes), [NAMES](../codes.md#names-codes).
