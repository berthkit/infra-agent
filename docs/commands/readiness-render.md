# infra readiness render

Checks a [readiness file](../formats/readiness.md) and writes its report as one HTML page. It works locally, without a cloud, a profile, a client repository and network. It reads only `FILE`, never the [catalogue](../catalog.md), so the same file gives the same bytes on every system with the same version of `infra`.

```text
infra readiness render FILE [--json]
```

`FILE` has the extension `.yaml` and at most 1 MiB. The report stands beside it with the same name and `.html`: `readiness.yaml` gives `readiness.html`. You choose the directory by where you keep the file.

**The report is confidential:** it describes the account of a customer, like the file. Do not commit it to a shared repository.

| Exit code | Meaning |
| --- | --- |
| 0 | report written, whatever its verdict is, also when its [analysis by AI](#analysis-by-ai) was left out |
| 1 | error: `FILE` cannot be read or has a finding, or the report cannot be written (`READINESS-WRITE-001`); nothing was written |

## Writing

- The whole file is checked first ([codes](../codes.md#readiness-codes)). With any finding there is no report.
- An older report of `infra` at the same name is replaced. Anything else there, such as another file, a link or a directory, is `READINESS-WRITE-001` and stays as it is.
- `FILE` itself is never a link (`INPUT-PATH-001`). Its directory may be named by one; the report then goes where the file really is.
- An older report that cannot be read or replaced, for example a read-only one on Windows or one that another program holds, is `READINESS-WRITE-001` too.
- The report is written under a temporary name and then renamed, so there is never half of one. Only its owner can read it on Linux and macOS. A process that was killed can leave `.<name>.html.infra-tmp-<16 hex digits>`; it holds the same confidential data, so remove it.

## The report

One page without scripts, images, fonts and links to other pages. Its content security policy allows nothing but its own style sheet, and every text of the file is shown as text, also when it holds HTML. The address of a source is text and not a link.

- **First page:** the verdict in one sentence with the number of rated and unrated rows, the rows outside `infra` and the resources that were not assessed; blockers and decisions; what has to be confirmed; the [settings](../formats/readiness.md#settings-gaps-and-weights) that limit the verdict; the counts of [conditions](../formats/readiness.md#conditions-of-an-option) that are not known and not met; [sums](../formats/readiness.md#the-first-page) with their state; whether the plan was tested; whether the provider pays the authors.
- **Every section** repeats that the report is confidential, and that its data is synthetic when `meta.synthetic` is `true`.
- **Every text of the author** has a note about its origin. A value that is missing or was not assessed says so, and a comparison that nobody made is "not compared", never "none".
- **Every difference and gap** shows its source and the date it was read. A fact that stands on search results only is "to be confirmed".
- **Settings:** each one with its use, its state at the target with the source, and what the customer loses, or the sentence that the effect was not assessed. The page says that the states, the facts and the list of settings come from the file and were not compared with the catalogue.
- **Conditions:** whether the resource fits each [condition](../formats/readiness.md#conditions-of-an-option) of its option, with the origin and the source. The page says that the conditions and the profile come from the file, and that an empty list is no proof that the option fits.
- **Against AWS:** what the option gains, keeps or loses in seven aspects, or the sentence that the file has no profile.
- **Costs:** a difference is shown only for one resource with both amounts in one currency and period, never between the two sums.
- **Fixed statements** about the limits of the report are always there. No field of the file removes one.

### Analysis by AI

A file can hold the claims of an AI model in the optional key [`analysis`](../formats/readiness.md#analysis). The models are called outside `infra`. When the part passes [every check](../formats/readiness.md#checks-of-the-analysis), the report has a section for it after the gaps: the claims with the present state of what each one names, the notes of the reviewer, the combinations that the reviewer missed among the claims, and the record of the review. Fixed sentences say what `infra` did not check. The first page gets one sentence; the verdict, the sums and every other section stay as they are.

When a check fails, the report has no such section and one sentence on its first page says so. **The exit code does not show this:** it is 0, each finding is a warning, and `analysis` in the `--json` data is `left_out`.

Without the key `analysis` the file always gives the report without this part, the same bytes as before the part was added. Remove the key when the command ends with `CLI-INTERNAL-001` on a file that has it.

The fixed texts are in the language of `meta.language`: English (`en`) or Polish (`pl`). Texts of the author, identifiers, dates and amounts stay as they are in the file.

## Result

Text (not a contract): the path of the report, the verdict with its numbers, the line `settings:` with the counts of open rows and of rows that were not compared, the line `conditions:` with the counts of conditions that are not known and not met, a line when the analysis was left out, and the reminder that the report is confidential.

The `--json` data ([README.md](README.md#--json)):

```json
{"path": "readiness.html", "sha256": "<64 hex digits>", "analysis": "absent", "verdict": "feasible_with_changes", "rated": 5, "not_rated": 1, "outside": 1, "protection_not_applicable": 0, "resources": 19, "unassessed_resources": 10, "switches_unread": 2, "switches_without_effect": 2, "switches_not_assessed": 1, "switches_blocking_condition": 0, "not_compared": 5, "conditions_unknown": 1, "conditions_not_met": 1}
```

| Field | Meaning |
| --- | --- |
| `path`, `sha256` | the report beside `FILE`, as `FILE` was given; the digest of its bytes |
| `analysis` | `absent` (the file has none), `shown` or `left_out` |
| `verdict` | `not_assessed`, `blocked`, `feasible_with_changes` or `feasible`; read it only with the numbers below |
| `rated`, `not_rated` | rows of `inventory.items` with and without a rating |
| `outside` | rows that `infra` cannot deploy and does not plan to |
| `protection_not_applicable` | rows with a protection that the author marked as not applicable |
| `resources`, `unassessed_resources` | all resources, counted with `count`; those of `inventory.unassessed` |
| `switches_unread`, `switches_without_effect`, `switches_not_assessed`, `switches_blocking_condition` | [open rows](../formats/readiness.md#settings-gaps-and-weights) of settings: not read; without an assessment; in the state `not-assessed`; with `blocksWhen`. One row can count in several |
| `not_compared` | rows of `mapping` with `not_compared` |
| `conditions_unknown`, `conditions_not_met` | conditions of the chosen options with `met: unknown` and with `met: no` |

Codes: [READINESS](../codes.md#readiness-codes), [INPUT](../codes.md#input-codes).
