# Reading plan.json

`plan.json` is the output of `tofu show -json` for a saved plan. The tool treats it as untrusted data: it reads it only through one strict reader, `read_plan` in `src/infra/domain/plan/` (no command yet; the report, the policy wrapper and the plan check call it in later versions). The reader only reads and counts. Rules on the content of the changes (protection of data, forbidden configuration, DNS, blast radius) are policies in Rego ([catalog.md](catalog.md#data-for-policies)), not Python.

## What the reader accepts

`read_plan(raw, tofu_version=...)` takes the bytes of the file and the version of `tofu` from `tools.lock.yaml`. It never raises for any bytes: it returns the changes or one finding with severity `blocked` (exit code 2). Only a `tofu_version` that is not `X.Y.Z` raises `ValueError`, because that is a bug of the caller. The checks run in this order, and the first block wins:

| # | Check | Code |
| --- | --- | --- |
| 1 | at most `MAX_PLAN_BYTES` (32 MiB) | `PLAN-FORMAT-001` |
| 2 | UTF-8 without a byte order mark; nesting at most `MAX_DEPTH` (128) levels, counted without recursion; strict JSON: no repeated key, no `NaN` or infinite number, no lone surrogate | `PLAN-FORMAT-001` |
| 3 | an object at the top | `PLAN-FORMAT-001` |
| 4 | `format_version` is the text `"1.2"` | `PLAN-FORMAT-002` |
| 5 | `terraform_version` is the text equal to the version of `tofu` in the lock | `PLAN-TOFU-001` |
| 6 | only the keys of OpenTofu 1.13.12, with their types (strict, no conversion); `errored` present and `false`; `planned_values` present | `PLAN-FORMAT-001` |
| 7 | every entry of `resource_changes`: known keys and types, the grammar of the fields it carries | `PLAN-FORMAT-001` |
| 7 | the pair (mode, list of actions) is in the table below | `PLAN-ACTION-001` |
| 7 | each pair (address, deposed key) once; the current object and a deposed object of one address are two entries | `PLAN-FORMAT-001` |

A plan without `resource_changes` has no changes. `prior_state`, `configuration`, `variables`, `output_changes`, `resource_drift`, `relevant_attributes`, `checks` and `timestamp` are accepted as any JSON within the limits and are not interpreted.

A finding holds no value of the file. It names the place by the keys of the reader's models (a key of the file outside them is shown as `(unknown key)`) and the address of the change, escaped and cut like approvals show it.

## The table of actions

| `change.actions` | Action | Modes |
| --- | --- | --- |
| `["no-op"]` | `no-op` | `managed` |
| `["create"]` | `create` | `managed` |
| `["read"]` | `read` | `data` only |
| `["update"]` | `update` | `managed` |
| `["delete"]` | `delete` | `managed` |
| `["delete", "create"]` | `delete-create` | `managed` |
| `["create", "delete"]` | `create-delete` | `managed` |
| `["forget"]` | `forget` | `managed` |
| `["forget", "create"]` | `forget-create` | `managed` |

The table is closed (`PLAN_ACTIONS` and `ALLOWED_PAIRS` in `actions.py`). Any other list, any other mode and any other pair is `PLAN-ACTION-001`, never a counter "other": OpenTofu writes an action it does not know as its bare name and keeps `format_version` `1.2` (it did for `forget` in 1.7 and for `forget`, `create` in 1.12). `ephemeral` is a known mode of OpenTofu 1.13.12, written to `resource_changes`, and it is blocked with `PLAN-ACTION-001` until there is a decision on ephemeral types (the catalogue has none, [catalog.md](catalog.md#allow-list-of-types)). Policies take their fixtures of action lists from this table.

## What the result carries

`PlanChanges`: `format_version`, `terraform_version`, `source_sha256` (sha256 of the bytes given, without any normalisation), `changes` sorted by address and deposed key, and `counts` with one counter per action and `imports` apart from the action (`replace` is `delete-create` plus `create-delete`). Each `PlannedChange` has `address`, `previous_address`, `module_address`, `mode`, `type`, `name`, `provider_name`, `deposed`, `action`, `action_reason` and `importing`.

It never carries a value: no `before`, `after`, `after_unknown`, sensitivity masks, `replace_paths`, import identifiers, generated configuration, identities or prior state. These hold secrets in plain text (a variable with `sensitive = true` is in `after`). Every text it carries has a grammar without control, format or surrogate characters, so a report or `--json` can show it.

## What it does not check

- **Authenticity.** `terraform_version` and `source_sha256` are consistency checks against an honest mistake (a plan of another `tofu`), not proof of origin: a forged file can write `"1.13.12"`. The binding of `plan.json` to `plan.bin` belongs to the plan check and the report (later versions). `source_sha256` names bytes for a report and a log; it does not prove that they passed the reader, because any code in the process can build a `PlanChanges`.
- **The path to the policies.** The policy wrapper must call `read_plan` itself on exactly the bytes it gives Conftest (stdin or a file it wrote in its own new temporary directory), never the path of the input file, and stop before Conftest on a block. The Rego packages do not repeat the checks of format.
- **The consistency of an address** with `module_address`, `mode`, `type` and `name`.
- **Values**: secrets, dangerous settings or a destructive `update` are for the policies and the scan of values.

## A bump of tofu

The contract test `tests/tools/test_plan_contract.py` runs with `INFRA_REAL_TOOLS=1` in the step with the tools of the CI jobs on Linux, Windows and macOS (macOS in a pull request only when the lock changes, weekly on `main`; through `tests/tools/test_real_tools.py`, which imports it) and in the image: `tofu init`, `plan` and `show -json` of the binary of the lock on `tests/fixtures/plan_contract/` (built-in provider only, closed network, a hand-written local state, no apply). It checks that the reader accepts the real output, that every pair is in the table, and that its reading equals the reading of the fixture `tests/fixtures/plan/tofu-1.13.12-actions.json`. A pull request that bumps `tofu` in the lock fails it until the table, the models and the fixtures are updated with the new output, in the same pull request.
