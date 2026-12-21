# Run report (infra.run/v0)

A run of `infra` that plans a stage has its own directory outside the client repository, `~/.infra/runs/<run_id>/`, and in it one file, `report.json`: what the run planned or why it stopped, and the changes of the plan that need a separate approval of a human ([approval.md](approval.md)). The commands that continue a run read its report. No command of this version starts a run yet.

Until the first release the format may change without a new `infra.run/v0`, with a row in the [register of contract changes](README.md#register-of-contract-changes).

## Directory of runs

- **Place:** `runs/` in the directory `.infra` of the home directory of the user (`HOME` on Linux and macOS, `USERPROFILE` on Windows). There is no variable or option to move it. A home directory that is not set, not an absolute path, has a `..` part or is the root of a file system stops the command with `RUN-WRITE-001` before anything is created, so the runs never land in the current directory, for example a client repository.
- **Identifier:** `run_id` is 16 lowercase hex digits from a random source. Every command that takes a `run_id` refuses any other text with `RUN-ID-001` before it builds a path, so `..`, a separator, a device name such as `CON` or a capital letter never reach the file system. When the drawn name is already taken, the command ends with `RUN-WRITE-001` without a second try.
- **Owner only:** `infra` creates each missing level (`~/.infra`, `runs/`, the directory of a run) for its owner only: on Linux and macOS with mode `0700` whatever the `umask`, on Windows with a protected access list for `SYSTEM`, the administrators and the owner. `report.json` has mode `0600` on Linux and macOS; on Windows it gets the same three entries from its directory (marked inherited or not, as Windows decides) and no others.
- **Existing directories:** `infra` never changes them, it only checks them. A link or a junction in the place of any level is `RUN-DIR-001`. On Linux and macOS `~/.infra` must belong to the user and must not let the group or others write; `runs/` and the directory of a run must belong to the user with exactly mode `0700`. Otherwise `RUN-DIR-001`: correct the owner and the mode, or remove the directory and let `infra` create it again.
- **Written once:** `report.json` is created once and never replaced; a report that already exists, also as a link, is `RUN-WRITE-001`. Nothing is removed after a failed write: a broken report is found when it is read.

The codes are listed in [codes.md](../codes.md).

## Fields

No field has a default: each one is in the bytes, `null` too.

| Field | Value |
| --- | --- |
| `schema` | `infra.run/v0` |
| `run_id` | identifier of the run, equal to the name of its directory |
| `kind` | `plan` (the run made a plan) or `blocked` (the run stopped before a plan) |
| `client` | identifier of the client |
| `project` | identifier of the project |
| `environment` | environment of the stage, `null` for the stage `bootstrap` of the project |
| `stage` | identifier of the stage; together with `environment` a stage of the project |
| `spec_hash` | 64 hex digits: hash of the specification of the stage |
| `plan_hash` | 64 hex digits for `plan` (hash of the plan), `null` for `blocked` |
| `requirements` | changes that need an approval, sorted; empty for `blocked` |

## Requirements

One item per change of the plan that a policy lets pass only with a human's approval. The items are sorted by `kind`, `address` and `action`, without repetitions; two rules about the same change are one item with both codes. A blocked run has no plan, so it has no item of kind `resource-action`.

| Field | Value |
| --- | --- |
| `kind` | `resource-action` |
| `address` | address of the resource in the plan, from a closed grammar ([resource address](approval.md#resource-address)) |
| `action` | action of the change, from a closed list ([actions](approval.md#actions)) |
| `policy_codes` | codes of the rules that ask for the approval, sorted, at least one |

An approval document of kind `resource-action` takes `client`, `project`, `environment`, `stage`, `spec_hash` and `plan_hash` from the report and `address` and `action` from the item.

## Canonical form

The bytes of a report are JSON in ASCII with sorted keys, no spaces and one LF at the end, without a time stamp, so the same report has the same bytes on every system:

```json
{"client":"shop","environment":"prod","kind":"blocked","plan_hash":null,"project":"web","requirements":[],"run_id":"3f9a0c1d2e4b5a69","schema":"infra.run/v0","spec_hash":"<64 hex digits>","stage":"data"}
```

## Reading a report

A report read back is untrusted data. `infra` accepts it only when all of these hold, and otherwise stops with `RUN-REPORT-001` (exit code 1), whose message repeats no value and no key of the file:

- it is a regular file (not a link, a directory or a pipe) of at most **1 MiB**;
- it is a valid report of this format, with the rules above;
- its bytes are exactly the canonical form of what was read (so no BOM, CRLF, spaces, repeated keys or unsorted lists);
- its `run_id` is the run whose directory holds it: a report copied from another run is refused.

A missing run or report is not an empty list of requirements: a command that needs the report stops. Do not edit a report by hand; start the run again.

## Limits

- **Windows does not check existing directories.** `infra` checks only that an existing `~/.infra`, `runs/` or directory of a run is not a link or a junction; it does not read their access lists. If `.infra` or `.infra\runs` in your profile already lets other users write (for example a profile copied or restored with wide permissions), another user can replace the directory of a run with their own before `infra` writes into it. Changing a mode does not help on Windows. Remove such a directory and let `infra` create it, or check it with `icacls`.
- **File systems without permissions** (FAT, exFAT, some network drives) are not detected on Windows; on Linux and macOS such a volume stops the command with `RUN-WRITE-001` or `RUN-DIR-001`. Keep the home directory on a local disk with permissions.
- **The report is not protected against your own processes.** Any program that runs with your rights can change it; it is a record for the next command of the run, not a proof of what was planned.
- **No human-readable form.** The report is JSON only; this version has no rendering of it in Markdown.
- **No clean-up.** This version does not remove old directories of runs; they hold only reports. Remove them by hand when you no longer need them.
