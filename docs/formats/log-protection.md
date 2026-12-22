# Protection of the decision log

The decision log ([log.md](log.md)) lives in an S3 bucket with Object Lock. This page says what infra checks about that protection, what a caller's anchor guarantees when the queue or the bucket is missing, and where the name of the bucket comes from. The codes are in the [table of codes](../codes.md#guard-codes).

## What "protected" means

infra reads the facts with the role `infra-log-writer`: the Object Lock configuration of the bucket, and the retention S3 returns with each entry. Every problem is `GUARD-LOG-002` (exit code 2). A broken chain of entries is `GUARD-LOG-001`: the way out is a different one.

**The bucket** is protected when Object Lock is enabled, its default retention has a mode (`GOVERNANCE` or `COMPLIANCE`) and one period in days or years, and there is no default event hold.

> **Without an expectation, "protected" does not mean "as the project declares".** `project.yaml` has no field for the mode and the period yet, so infra cannot compare them: a bucket with one day of retention passes in a project that should keep the log for a year. The result then carries the expectation `unchecked`. With an expectation, any other mode or period is a problem, a longer one too.

**An entry** is protected when it has no event hold, its mode is the expected one (or the bucket's own, without an expectation), and its retain-until date is not earlier than its time of writing plus the period. One second of rounding is allowed; a day is 86,400 seconds and a year 365 days.

- An entry whose retention has run out is not a problem: the rule never asks for the time now.
- An entry written under another mode, for example before the mode of the bucket was raised, is a problem today, also when its own mode is the stricter one.
- No mode or no date can mean two things: the entry has no retention, or the role `infra-log-writer` has no `s3:GetObjectRetention`. The message names both.
- A legal hold is never reported: the role cannot read it.

Any answer infra does not know is an error (exit code 1), never "protected". That holds for every reading of an entry, also the one an ordinary write does at the end of the chain: an unknown retention mode or event hold, or a date without a time zone, stops it, although the write does not judge the retention.

## When the protection is checked

| Operation | Configuration of the bucket | Retention of the entries |
| --- | --- | --- |
| sending the [queue](log.md#sending-the-queue) to the bucket | once, before the first write, also when only the removal of the files is left | no |
| an ordinary write, with an empty queue | **no** | no |
| verification of the log in the bucket ([`infra log verify-bucket`](../commands/log-verify-bucket.md)) | yes | yes |

The default retention covers only objects written after it was set. An entry sent to a bucket without it would stay without a retention, so the sending stops first: nothing is sent, and the files of the queue stay. This happens when the apply of the bootstrap was interrupted between the bucket and its configuration: finish the apply of the current package, then run the command again. If the apply is finished, somebody changed the bucket: check the audit logs of the backend account and follow the break-glass procedure.

## The anchor when the queue is empty or the bucket is missing

An operation that writes to the log of the stage `bootstrap` can hold an anchor: the last entry its package knows, as `(seq, hash)`. infra writes nothing until it has found that entry, because a new entry would otherwise take the number of a lost one for the whole retention.

| Bucket | Queue | infra looks for the anchor in |
| --- | --- | --- |
| missing (404, bootstrap only) | any | the queue |
| there | empty | the bucket |
| there | not empty | the queue, or the bucket when the entry's file was already removed |

An anchor that is not there, or has another hash, is `GUARD-LOG-001`: restore the files of the queue from the history of the repository. Without them the bootstrap has to start anew. A bucket deleted after the queue was sent looks the same and stops the same way.

## The name of the bucket

The name comes only from the entry `names.project.log.bucket` of `projects/<project>/bootstrap/generated/names.lock.yaml` ([names-lock.md](names-lock.md)). There is no option for it, and infra never computes it: without the file or the entry the operation stops with `NAMES-LOCK-004`. The component `log` belongs to the stage `bootstrap` and is reserved in `spec.yaml`.

**Limit.** infra checks the form of the name, the client and project of the file, and the account and region of the backend. It does **not** check that the bucket is the one of the log: a lock changed by hand can name another bucket of the backend account, any one with `namespace: global`. The policy of `infra-log-writer` and the check of Object Lock stand behind that. A bucket of another account is refused by `ExpectedBucketOwner`.
