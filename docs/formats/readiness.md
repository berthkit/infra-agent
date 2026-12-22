# readiness.yaml

The data of a readiness report: what an organization runs on AWS, what stands in its place at the target, what is missing and what it costs. A human fills in the file, or a later version of `infra` does. `infra` never changes it. The report is made from this file only, and never from the [catalogue](../catalog.md), so the same file gives the same report after the catalogue changes.

**The file is confidential:** it describes the account of a customer. Do not commit it to a shared repository. An example with made-up data only is [synthetic.yaml](../../tests/fixtures/readiness/synthetic.yaml).

In this version no command reads the file. The reader checks its shape, the grammar of each value and secrets; the rules between sections and the report come later.

## Rules of the file

- One YAML document with the strict rules of [files that people edit](../codes.md#input-codes). The field `format` stands in place of `apiVersion` and `kind`.
- **Every key is written.** Only `via` of a source, `targetRegion` of a mapping and single attributes of a resource may be left out. A value that nobody assessed is `{status: "not_assessed", reason: …}`, never a missing key.
- A list that can be unassessed is `{status: "assessed", rows: […]}`; empty `rows` mean that there is nothing.
- Lists may be in any order: the reader sorts them.
- **Labels, not identifiers.** `redaction: "collected"` states that the author replaced the identifiers of the account with labels: `account-1`, `bucket-3`, and `service-1..3` for a `count` of 3. The reader does not check that statement in this version.
- **Secrets** have no field here. A key named like a credential is `READINESS-SECRET-001`, a value or a comment that looks like one is `READINESS-SECRET-002` ([codes](../codes.md#readiness-codes)).

## Values

| Value | Form |
| --- | --- |
| text | one line in any language, 1 to 1000 characters; spaces other than the plain one, control, invisible and direction characters and more than 4 combining marks in a row are refused |
| id | 1 to 63 lowercase letters, digits and `-`, not starting with `-`; also the keys of `differences` and `sources` |
| date | a day without quotes and without a time: `2026-11-02` |
| amount | text of digits with at most 4 after the point: `"100.00"` |
| digest | SHA-256, 64 lowercase hex digits |
| version, region, milestone, module | `0.1.0`; `pl-waw`; `MD.6`; `scaleway/bucket` |
| list, map | at most 2000 entries |

`ref` of a source has one of three forms, at most 300 characters:

- `https://<host>/<path>`: a lowercase host name; no user, port, IP address, `xn--` or `?`;
- `<owner>/<repository>@<commit or version>:<path>`: a commit of at least 12 hex digits or a version such as `v2.92.1`, in one of these repositories: `berthkit/infra-agent`, `boto/botocore`, `hashicorp/terraform-provider-aws`, `infracost/infracost`, `scaleway/docs-content`, `scaleway/scaleway-sdk-go`, `scaleway/terraform-provider-scaleway`;
- `customer:<name>`: a document of the customer; 1 to 120 ASCII letters, digits, spaces, `.`, `-` and `_`.

## Fields

A name in *italics* is a list of [words](#words). `origin`, `claim` and `sources` (ids of `sources`) say where a value comes from, what kind of statement it is and what it stands on.

### The file

| Field | Value |
| --- | --- |
| `format` | `infra.readiness/v0` |
| `meta`, `scope`, `inventory`, `mapping`, `gaps`, `dataAndState`, `cost`, `evidence`, `limitations`, `attestation` | sections below |
| `differences` | map from an id to `{kind, text, sources}`: each difference used in `mapping`, a `fact` of the target or a `boundary` of `infra` (*DifferenceKind*) |
| `exitPlan`, `testPlan` | sections below, or not assessed |
| `sources` | map from an id to `{title, ref, read, via}`: a text, a [ref](#values), the date of reading and *Via*, which is optional |

### `meta`

| Field | Value |
| --- | --- |
| `reportId` | id |
| `classification`, `redaction` | `confidential-customer-account-data`, `collected` |
| `mode`, `synthetic` | *Mode*: who filled in the file; `true` for made-up data |
| `priority` | *Priority* of the choice between options |
| `language` | language of the fixed texts of the report: `en` |
| `toolVersion`, `catalogVersion`, `scanDate` | version or `null`; date of the described state |
| `target`, `targetRegion` | `scaleway`; region of every mapping without its own |
| `customer` | text |

### `scope`

| Field | Value |
| --- | --- |
| `accounts`, `regions` | at least one `{label, role}`; at least one region |
| `access` | at least one *Access* |
| `identityCheck` | `{status: "assessed", method, result, date}` with the result `match` or `mismatch`, or not assessed |
| `callList` | version of the closed list of calls, or `null` |
| `dataReadCheck` | `{status, evidence}` with the status `policy_simulation` or `declared`, or not assessed: how it was shown that no data was read |
| `notExamined` | texts |

### `inventory`

| Field | Value |
| --- | --- |
| `items` | [resources](#resource) that the report assesses |
| `unassessed` | `{awsService, resourceType, count, origin}`: resources without an assessment |
| `dependencies` | rows `{from, to, kind, origin}`, or not assessed |

### Resource

| Field | Value |
| --- | --- |
| `id`, `awsService`, `resourceType` | id |
| `region`, `count` | region; 1 to 1000000 |
| `component` | *Component* or `null` |
| `label` | label that fits `count` |
| `attributes` | any of `{engine, engineVersion, auroraMode, sizeClass, awsClass, storageGb, versioning, encrypted, highAvailability}`, with *AuroraMode* and *SizeClass* |
| `dataClass` | `{value, origin, claim, sources}` with the value `internal` or `personal`; or `{value: "undeclared", origin}` |
| `criticalFunction` | `{value, origin, claim, sources}` with the value `yes` or `no`; or `{value: "undeclared", origin}`: whether the resource supports a critical or important function, as the customer declares |
| `dataVolume` | `{status: "assessed", sizeGb, objectCount, origin, claim, sources}` with `objectCount: null` for a resource without objects, or not assessed |
| `managedBy` | `{value, origin, claim, sources}` with the value `cloudformation`, `terraform` or `none`; or `{value: "unknown", origin}` |
| `origin`, `sources` | of the row |

### `mapping`

One row for each resource, also for one without an assessment.

| Field | Value |
| --- | --- |
| `item` | id of the resource |
| `targetService` | text, or `null` when the target has no such service |
| `targetRegion` | region; left out when it is `meta.targetRegion` |
| `option` | id of the option in the catalogue, or `null` when the author mapped without it |
| `optionReason` | `{value, text}` with *OptionReason* and a text or `null` |
| `weaker` | *Aspect*: where the option is weaker than the first one |
| `equivalent` | `{status: "assessed", value, origin, claim, sources}` with a *Rating*, or not assessed |
| `supported` | whether `infra` can deploy it, see [below](#support-by-infra) |
| `differences` | ids of `differences` |
| `parameters` | `rows` `{parameter, state, reason, sources}` with *Parameter* and *ParameterState*, or not assessed. **Every parameter stands once.** `not-assessed` and `not-applicable` need a `reason` |
| `alternatives` | `{id, targetService, equivalent, differences, parameters, sources}`: the options that were not chosen |
| `otherTargets` | `{provider, targetService, equivalent, toolScope: "outside"}`: another provider, e.g. `provider-b` |

### Support by infra

| `status` | Other fields | Meaning |
| --- | --- | --- |
| `module` | `module`, `minToolVersion`, `origin` | a module deploys it |
| `after_parameter_change` | `module`, `minToolVersion`, `origin` | a module deploys it with other parameters |
| `planned` | `milestone`, `origin` | planned for a later version |
| `outside` | `origin` | the catalogue has no component and no milestone for this target. This is not a status of support: the catalogue does not have this value |

### `gaps`

| Field | Value |
| --- | --- |
| `id`, `kind` | id; *GapKind* |
| `items`, `covers` | ids of resources; *Parameter* or *Aspect*: what the gap is about |
| `text` | what is missing |
| `severity` | *Severity* |
| `treatment` | text of the author, or `null` when no solution is known |
| `origin`, `claim`, `sources` | of the row |

### `dataAndState`

| Field | Value |
| --- | --- |
| `stores` | rows `{item, method, verification, downtimeTolerance, pointOfNoReturn}` with *CopyMethod*, *Verification*, a text `{status: "assessed", text, origin, claim, sources}` and the `seq` of a step or `null`; or not assessed |
| `remainsInAws` | rows `{resource, until, origin, sources}`, or not assessed; `until` is `{kind: "date", date}`, `{kind: "after_last_write", days}` or `{kind: "not_assessed", reason}` |

### `cost`

Each field is a list of rows or not assessed. An amount is `{status: "known", amount, currency, basis, origin, claim, sources}` or `{status: "unknown", reason}`, never zero for a missing price. A `monthly` amount also has `period` and `method`: `{status: "known", amount, currency, basis, period, method, origin, claim, sources}` with *Period* and *CostMethod*. There are no sums in the file.

| Field | Value |
| --- | --- |
| `source` | `{item, awsService, monthly}`: one of the first two is `null` |
| `target` | `{item, monthly}` |
| `oneOff` | `{kind, text, cost}` with *OneOffKind* |
| `commitments` | `{kind, ends, origin: "customer", sources}` |

### `exitPlan`

| Field | Value |
| --- | --- |
| `status` | `assessed` |
| `steps` | `{seq, kind, items, executor: "human", pointOfNoReturn, rollback, requires}` with *StepKind*; `requires` holds `step-<seq>` and ids of gaps |
| `duration` | text with `claim: "assessment"`, `{status: "assessed", text, origin, claim, sources}`, or not assessed |

### `testPlan`

What to test. This is not a proof of a test.

| Field | Value |
| --- | --- |
| `id`, `items` | id; ids of resources |
| `scenario`, `responsibleRole` | text; a role, never a person |
| `expectedEvidence`, `requires` | `{status: "assessed", text}`, or not assessed; ids of gaps to settle first |
| `origin`, `claim`, `sources` | of the row |

### `evidence`

| Field | Value |
| --- | --- |
| `tested` | whether a test has the result `verified` |
| `tests` | `{id, plan, scope, environment: "sandbox", dataKind: "synthetic", executedOn, executor, manifests, rowChecks, result, logEntries, toolVersions}` with *TestResult*; `manifests` is `{source, target, objectCount}` with two digests, or `null`; `toolVersions` holds `{name, version}` |
| `requirements` | `{requirement, source, evidence, claim: "assessment", text}`; `evidence` holds ids of tests and `section:<section>` |

### `limitations` and `attestation`

| Field | Value |
| --- | --- |
| `manual` | `{id, text, origin}`: limitations of this report; the fixed ones are always in the report and never in the file |
| `preparedBy`, `reviewedBy` | role; the second may be `null` |
| `declarationProof` | `{method, digest}` or `null` |
| `vendorCompensation` | `{value: "none"}` or `{value: "present", text}` |

## Words

| Name | Values |
| --- | --- |
| *Mode* | `manual`, `tool`, `mixed` |
| *Priority* | `fewest-changes`, `most-managed`, `undeclared` |
| *Origin* | `tool`, `catalog`, `customer`, `manual` |
| *Claim* | `fact`, `assumption`, `assessment` |
| *Reason* | `not_in_scope`, `no_access`, `no_tool_support`, `no_source`, `no_equivalent`, `pending_decision` |
| *Via* | `page`, `api`, `search_snippet` |
| *Access* | `customer_export`, `customer_identity`, `cross_account_role`, `tool_discover` |
| *Component* | `network`, `postgres`, `bucket`, `service` |
| *AuroraMode* | `provisioned`, `serverless-v2` |
| *SizeClass* | `small`, `medium`, `large`, `no_neutral_class` |
| *Rating* | `full`, `partial`, `none` |
| *OptionReason* | `priority`, `default`, `author` |
| *DifferenceKind* | `fact`, `boundary` |
| *Parameter* | `size`, `high-availability`, `backups`, `encryption`, `private-network`, `versions`, `limits` |
| *ParameterState* | `same`, `differs`, `absent`, `not-assessed`, `not-applicable` |
| *Aspect* | `availability`, `durability`, `outside-infra`, `security` |
| *GapKind* | `no_equivalent`, `capability_difference`, `field_unsupported`, `tool_not_supported_yet`, `data_residency`, `operational`, `contractual` |
| *Severity* | `blocker`, `redesign`, `accept` |
| *CopyMethod* | `object_copy`, `dump_restore`, `other` |
| *Verification* | `manifest`, `row_counts_checksums` |
| *CostMethod* | `billing`, `list_price` |
| *Period* | `month`, `year` |
| *OneOffKind* | `transfer_out`, `parallel_run`, `labor`, `commitment_exit`, `other` |
| *StepKind* | `preflight`, `build_target`, `snapshot`, `lower_ttl`, `freeze_writes`, `copy`, `dump_restore`, `post_data`, `verify`, `cutover`, `monitor`, `decommission` |
| *TestResult* | `verified`, `not_verified` |
