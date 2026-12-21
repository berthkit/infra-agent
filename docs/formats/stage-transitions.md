# Stage transitions

How the status of a stage changes, and which entries of the decision log record it. The rules are data in `infra.domain.stage.transitions`, and `decide` is the only place that reads them; the tests compare this page with the data. The statuses and the entry that records a change are in [log.md](log.md#statuses-of-a-stage). No command of this version calls `decide` yet: the commands that write status entries take it on later, with their own codes.

A stage without status entries is `planned`: the status is computed, and `infra` never writes an entry with `to: planned`.

## Commands

Commands with rows: `stage-new`, `bootstrap`, `spec-approve`, `plan`, `package`, `guard`, `verify`, `stage-hold`, `stage-resume`, `retire`.

A name is the path of the CLI joined with `-` (`infra stage hold` is `stage-hold`). Every other command reads or works on local files only, `infra blueprint expand` too: no row, no entry, never a `spec_hash`. `bootstrap` has only the row `planned -> expanded`, for the stages `bootstrap*`; the later steps of a bootstrap stage use the other commands of the table. A test puts every command of the CLI in exactly one of the two groups.

## The table

Within one pair (status, command) the rows are in the order of precedence: the first row whose condition holds wins. `before-hold` is the status the stage had before the hold, the `from` of its entry `-> held`. The rows with `planned-first` and `spec-hash-changed` are the rule "a command that sees a changed `spec_hash` records `expanded`", for `spec-approve`, `plan`, `package`, `guard` and `verify`; in `planned` it holds whatever the hash. The rows `expanded -> expanded` stay in the table, but `decide` never returns them and a history with that pair is refused.

| # | From | Command | To | Condition |
| --- | --- | --- | --- | --- |
| 1 | `planned` | `stage-new` | `expanded` | `always` |
| 2 | `planned` | `bootstrap` | `expanded` | `bootstrap-stage` |
| 3 | `expanded` | `spec-approve` | `spec-approved` | `approval-confirmed` |
| 4 | `spec-approved` | `package` | `package-ready` | `plan-to-package` |
| 5 | `spec-approved` | `verify` | `verified` | `empty-plan-verified` |
| 6 | `package-ready` | `package` | `package-ready` | `plan-to-package` |
| 7 | `package-ready` | `verify` | `applied` | `execution-proved` |
| 8 | `package-ready` | `verify` | `verified` | `empty-plan-verified` |
| 9 | `applied` | `package` | `package-ready` | `plan-to-package` |
| 10 | `applied` | `verify` | `retired` | `retirement-verified` |
| 11 | `applied` | `verify` | `verified` | `verification-ok` |
| 12 | `verified` | `verify` | `applied` | `drift` |
| 13 | `verified` | `verify` | `verified` | `empty-plan-verified` |
| 14 | `verified` | `package` | `package-ready` | `plan-to-package` |
| 15 | `planned` | `spec-approve` | `expanded` | `planned-first` |
| 16 | `planned` | `plan` | `expanded` | `planned-first` |
| 17 | `planned` | `package` | `expanded` | `planned-first` |
| 18 | `planned` | `guard` | `expanded` | `planned-first` |
| 19 | `planned` | `verify` | `expanded` | `planned-first` |
| 20 | `expanded` | `spec-approve` | `expanded` | `spec-hash-changed` |
| 21 | `expanded` | `plan` | `expanded` | `spec-hash-changed` |
| 22 | `expanded` | `package` | `expanded` | `spec-hash-changed` |
| 23 | `expanded` | `guard` | `expanded` | `spec-hash-changed` |
| 24 | `expanded` | `verify` | `expanded` | `spec-hash-changed` |
| 25 | `spec-approved` | `spec-approve` | `expanded` | `spec-hash-changed` |
| 26 | `spec-approved` | `plan` | `expanded` | `spec-hash-changed` |
| 27 | `spec-approved` | `package` | `expanded` | `spec-hash-changed` |
| 28 | `spec-approved` | `guard` | `expanded` | `spec-hash-changed` |
| 29 | `spec-approved` | `verify` | `expanded` | `spec-hash-changed` |
| 30 | `package-ready` | `spec-approve` | `expanded` | `spec-hash-changed` |
| 31 | `package-ready` | `plan` | `expanded` | `spec-hash-changed` |
| 32 | `package-ready` | `package` | `expanded` | `spec-hash-changed` |
| 33 | `package-ready` | `guard` | `expanded` | `spec-hash-changed` |
| 34 | `package-ready` | `verify` | `expanded` | `spec-hash-changed` |
| 35 | `applied` | `spec-approve` | `expanded` | `spec-hash-changed` |
| 36 | `applied` | `plan` | `expanded` | `spec-hash-changed` |
| 37 | `applied` | `package` | `expanded` | `spec-hash-changed` |
| 38 | `applied` | `guard` | `expanded` | `spec-hash-changed` |
| 39 | `applied` | `verify` | `expanded` | `spec-hash-changed` |
| 40 | `verified` | `spec-approve` | `expanded` | `spec-hash-changed` |
| 41 | `verified` | `plan` | `expanded` | `spec-hash-changed` |
| 42 | `verified` | `package` | `expanded` | `spec-hash-changed` |
| 43 | `verified` | `guard` | `expanded` | `spec-hash-changed` |
| 44 | `verified` | `verify` | `expanded` | `spec-hash-changed` |
| 45 | `planned` | `stage-hold` | `held` | `always` |
| 46 | `expanded` | `stage-hold` | `held` | `always` |
| 47 | `spec-approved` | `stage-hold` | `held` | `always` |
| 48 | `package-ready` | `stage-hold` | `held` | `always` |
| 49 | `applied` | `stage-hold` | `held` | `always` |
| 50 | `verified` | `stage-hold` | `held` | `always` |
| 51 | `held` | `stage-resume` | `before-hold` | `hold-hash-matches` |
| 52 | `held` | `stage-resume` | `expanded` | `hold-hash-differs` |
| 53 | `planned` | `retire` | `retired` | `never-had-state` |
| 54 | `expanded` | `retire` | `retired` | `never-had-state` |
| 55 | `spec-approved` | `retire` | `retired` | `never-had-state` |
| 56 | `spec-approved` | `retire` | `retired` | `retirement-plan-empty` |
| 57 | `package-ready` | `retire` | `retired` | `retirement-plan-empty` |

## Conditions

`None` (a fact the command did not count) never satisfies a condition: a row that needs it is an error of the caller, never a move.

| Condition | Holds when |
| --- | --- |
| `always` | always |
| `bootstrap-stage` | the stage is `bootstrap` or `bootstrap-<environment>` |
| `approval-confirmed` | a human confirmed the approval of the current spec |
| `plan-to-package` | the plan is not empty and the checks are green |
| `empty-plan-verified` | the stage has a state, the plan is empty, the verification passed and the spec is not a retirement spec |
| `execution-proved` | the state proves that the package ran ([proof](#proof-of-execution)) |
| `verification-ok` | the plan is empty, the verification passed and the spec is not a retirement spec |
| `drift` | the plan is not empty or the verification failed |
| `planned-first` | always: in `planned` no hash was ever settled |
| `spec-hash-changed` | the current `spec_hash` differs from that of the last status entry; an unknown recorded hash is different |
| `hold-hash-matches` | the hold was not from `planned` and its entry carries the current `spec_hash` |
| `hold-hash-differs` | `hold-hash-matches` does not hold |
| `retirement-verified` | the spec is a retirement spec and the checks of the retirement passed |
| `never-had-state` | the stage never had a state and a human confirmed the approval |
| `retirement-plan-empty` | the stage has a state, the spec is a retirement spec, the plan is empty and the checks of the retirement passed |

The condition `spec-hash-changed` and the refusal `spec-changed` of `retire` are two different things.

## Outcomes

`decide(status, command, facts)` returns one of:

- `Moved(entries)`: write these one or two entries, in this order. Each entry names the source of its `spec_hash` ([below](#the-hash-of-each-entry)).
- `Stayed(reason)`: nothing to write, and the command did what it should. Reasons: `no-change`, `not-applied`, `use-retire`, `nothing-to-record`.
- `Refused(kind)`: the command may not change the status here. Kinds: `no-edge`, `condition`, `held`, `retired`, `bootstrap-retire`, `spec-changed`. The code of the block and the exit code belong to the command that reports it.

| Input | Outcome |
| --- | --- |
| `retired`, any command | `Refused("retired")` |
| `held`, any command but `stage-resume`, also with a changed `spec_hash` | `Refused("held")`, no entry `-> expanded` |
| `held`, `stage-resume` | `held -> before-hold` or `held -> expanded` |
| `retire` on a stage `bootstrap*`, which `infra retire` never removes | `Refused("bootstrap-retire")` |
| `retire` in `spec-approved` or `package-ready` with a changed `spec_hash` | `Refused("spec-changed")`: approve the new spec first |
| `spec-approve`, `plan`, `package`, `guard`, `verify` in `planned` | `planned -> expanded` first; only a confirmed `spec-approve` goes on to `spec-approved` |
| `plan` or `guard` in `expanded`, `spec-approved`, `package-ready`, `applied`, `verified` without a changed `spec_hash`, and in `expanded` with one | `Stayed("nothing-to-record")`; whether the command may run in the status is the command's rule |
| one of the five with a changed `spec_hash` in `spec-approved`, `package-ready`, `applied`, `verified` | `-> expanded`, then the own row of `expanded` if its condition holds (only `spec-approve` has one) |
| `verify` in `package-ready` with a proof | `package-ready -> applied` first, then at most one of `applied -> expanded`, `applied -> retired`, `applied -> verified` |
| a command with rows elsewhere but none in the status | `Refused("no-edge")` |
| own rows, every condition false | `Stayed("no-change")` (`package`, empty plan), `Stayed("not-applied")` (`verify` without a proof, plan not empty), `Stayed("use-retire")` (an empty plan of a retirement spec), otherwise `Refused("condition")` |
| a fact a row needs is unknown, or the facts do not fit the status | `ValueError`, never a move |

A write that stops after the first of two entries leaves a history that agrees with the table, and the same command with the same facts writes exactly the second one.

## The hash of each entry

An entry takes the `spec_hash` of the current spec (`current`) only when it goes to `expanded` and for `expanded -> spec-approved`, which confirms the current spec. Every other entry takes the `spec_hash` of the last status entry (`recorded`). So an entry with the hash of a spec nobody confirmed can only be `-> expanded`, and only a confirmed approval moves it on.

The entry `-> held` carries the `spec_hash` of the last status entry, `null` after a hold from `planned`, never the hash of the files. `stage-resume` goes back to the status before the hold only when that hash equals the current one; otherwise it records `held -> expanded`. A hold from `planned` therefore resumes to `expanded`: the pair `held -> planned` is in the table and accepted in a history, but `infra` does not write it. The entry `resume` to `package-ready` carries the `plan_hash` of the entry before the hold.

## Proof of execution

`verify` in `package-ready` settles the package first: `package-ready -> applied` with the hashes of the package, when the state proves that the package ran (`execution_proved`):

- no state: no proof;
- no `serial` in the `package` entry of the package (the first package of a stage without a state): the proof is the first state of this package, taken by a `state record` entry after the package's `guard` entry;
- otherwise the state has the same `lineage` (checked after the state guard) and a `serial` higher than the `serial` of the `package` entry, taken from the log, never only from the manifest file in the working copy.

A higher `serial` proves a change of the state, not that this package made it; `infra guard` binds the apply to the package. `verified` still needs a passed verification.

A repeated `verify` that shows a difference moves `verified -> applied`; a repair package then goes `applied -> package-ready`; the same holds for a failed verification and for an interrupted apply. A plan that is not empty is a difference, so no row goes to `verified` with it: a stage with drift stays `applied` until a `verify` shows no difference.

## Where the facts come from

Callers take the facts from the decision log after the check of its chain and from the state, never from `stage.yaml`, which is untrusted. An entry of the queue `.infra/pending-log/` is a source of the status only for the stage `bootstrap` before its bucket, and never of "the stage has a state" or of a proof of execution for the stages that depend on it. "The stage has a state" means a `state record` entry or a result of `verify` in its log, never only a state object that exists now. A state of another `lineage` is the state guard's to refuse before `decide`: with an empty plan the table does not look at the `lineage`. `decide` validates the facts again and raises `ValueError` for an unknown status or command.

## Retirement

A retirement spec goes to `retired` by `retire` (empty plan) or by `verify` after its package. The rows `-> verified` on an empty plan do not take it (`Stayed("use-retire")`). `retire` without a state (`planned`, `expanded`, `spec-approved`) needs a confirmed approval; a package that was never applied leaves `package-ready` by `retire` only with a state and an empty plan, not by the row without a state.

## Checking a history

`history_problem(pairs)` checks the pairs (`from`, `to`) of one stage's status entries, in the order of `seq`. Rules of a history: `unknown-status`, `after-retired`, `first-from`, `chain`, `not-a-transition`, `resume-target`.

The first `from` is `planned`, each `from` is the previous `to`, each pair is one of the table without `expanded -> expanded`, a resume goes back to the status before its hold or to `expanded`, and nothing follows `retired`. The result is `pair <n>: <rule>` for the first problem, never a value of the log. A history without a problem agrees with the table, not where it came from: it proves no status. The caller gives the pairs of one stage after the check of the log's chain and applies the rule of the queue itself. A pair is a tuple or a list of two values; anything else is a `ValueError`.
