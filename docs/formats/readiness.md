# readiness.yaml

The data of a readiness report: what an organization runs on AWS, what stands in its place at the target, what is missing and what it costs. A human fills in the file, or a later version of `infra` does. `infra` never changes it. The report is made from this file only, and never from the [catalogue](../catalog.md), so the same file gives the same report after the catalogue changes.

**The file is confidential:** it describes the account of a customer. Do not commit it to a shared repository. An example with made-up data only is [synthetic.yaml](../../tests/fixtures/readiness/synthetic.yaml).

[`infra readiness render`](../commands/readiness-render.md) makes the report. The reader checks its shape, the grammar of each value, secrets, identifiers of the account and the [rules between the sections](#rules-between-the-sections). A file with any finding gives no report, but a finding of the optional [`analysis`](#checks-of-the-analysis) only takes that part out.

## Rules of the file

- One YAML document with the strict rules of [files that people edit](../codes.md#input-codes). The field `format` stands in place of `apiVersion` and `kind`.
- **Every key is written.** Only `analysis`, `via` of a source, `targetRegion` of a mapping and single attributes of a resource may be left out. A value that nobody assessed is `{status: "not_assessed", reason: …}`, never a missing key.
- A list that can be unassessed is `{status: "assessed", rows: […]}`; empty `rows` mean that there is nothing.
- Lists may be in any order: the reader sorts them.
- **Labels, not identifiers.** `redaction: "collected"` states that the author replaced the identifiers of the account with labels: `account-1`, `bucket-3`, and `service-1..3` for a `count` of 3. A label has no run of 8 digits. The reader looks for [known forms of identifiers](#identifiers-that-the-reader-finds), but it cannot prove that statement.
- **Secrets** have no field here. A key named like a credential is `READINESS-SECRET-001`, a value or a comment that looks like one is `READINESS-SECRET-002` ([codes](../codes.md#readiness-codes)).

## Rules between the sections

What to do about each code is in [codes](../codes.md#readiness-codes). The field of a finding shows `<key>` in place of a key of a map.

| Code | Rule |
| --- | --- |
| `READINESS-REDACTION-001` | no value, key or comment holds an identifier of the account, see [below](#identifiers-that-the-reader-finds) |
| `READINESS-REF-001` | an id, a `seq`, and a resource or service in a list with one row for each, stands once; what an id points at exists; every resource has one row in `mapping` |
| `READINESS-SOURCE-001` | a source is named by every `fact`, amount, `dataVolume` and rating, and by every parameter and every option of a setting in the state `same`, `differs` or `absent`; `met` of a [condition](#conditions-of-an-option) has a source for `yes` and `no` and none for `unknown`; every aspect with a text in a [profile](#profile-of-an-option) has a source; in `security`, `durability` and `availability` a `loss` has differences and no source, `neutral` the reverse and `unknown` neither; `method: "billing"` has `origin: "customer"`; `mode: "manual"` excludes `origin: "tool"`; the origins `tool` and `catalog` need `toolVersion` and `catalogVersion` |
| `READINESS-EQUIVALENT-001` | the proof of a rating, of the chosen option and of each alternative. `full`: a `targetService`, no difference of the kind `fact`, no `weaker` aspect, no effect other than `neutral` in `security`, `durability` and `availability` of the profile, assessed parameters, all of them `same`; only `size`, `versions` and `limits` may be `not-applicable`. `partial`: a `targetService` and at least one difference of the kind `fact` |
| `READINESS-GAP-001` | a gap for the same resource exists: of the kind `no_equivalent` for the rating `none`; with the parameter in `covers` when `encryption`, `private-network`, `backups` or `high-availability` is `absent`; with the aspect in `covers` for each entry of `weaker`; with the setting in `switches` for each [open row](#settings-gaps-and-weights); of the kind `not_compared` for a resource with `not_compared`; for a [condition or a protection](#conditions-of-an-option) that needs one |
| `READINESS-SWITCH-001` | the [settings](#settings) of a resource: each setting of its service has one row, and the chosen `option` is one of theirs; `not_compared` stands only without such settings, without an `option` or with the rating `none`; `yes` and `no` have a source and `unknown` has none; the impact `none` belongs to the state `same` only, `unknown` to `not-assessed` only |
| `READINESS-WEIGHT-001` | the heaviest gap of an open row has at least the [lowest weight](#settings-gaps-and-weights); a gap `not_compared` is never `accept`, and neither is the heaviest gap of a [condition or a protection](#conditions-of-an-option) that needs one; `restores` and `consent` have a value only in a gap of the origin `manual` or `customer` |
| `READINESS-OPTION-001` | `priority` as the reason needs a declared `meta.priority` and no condition with `met: no`; `author` always needs a text, `default` when a priority is declared; without an `option`, `weaker`, `alternatives` and `conditions` are empty and `profile` is `null`; the differences of a profile stand in `differences` of the same row; a condition stands in `differences` of the same row and is a `fact`; resources of one AWS service with the same `option` have the same conditions |
| `READINESS-COST-001` | a row of `cost.source` has either `item` or `awsService`; a service and its own resources never both have a row; all amounts of `cost.source`, and all of `cost.target`, have one currency |
| `READINESS-PLAN-001` | at most one point of no return; in a plan with a `cutover` it is the `cutover`; a step requires earlier steps only; `stores` names no other step as that point |
| `READINESS-EVIDENCE-001` | `tested` is `true` exactly when a test has the result `verified` |

The reader checks that a rating fits its proof, not that the proof is true.

### Checks of the analysis

These read [`analysis`](#analysis) only. One finding takes the whole part out of the report, and `infra` corrects nothing in it. A finding is a warning, because the report without the part is still made.

| Code | Rule |
| --- | --- |
| `READINESS-PROPOSAL-001` | the shape of `proposal`: at most 40 claims, 12 of them for one resource, each with 1 to 8 different `refs`; an id stands once; a ref names a setting or a condition of the resource, or a gap, that is in the file; the resource of a claim is one of those that its refs name; a `loss` names an [open](#settings-gaps-and-weights) setting, a condition with `no` or `unknown`, or a gap |
| `READINESS-PROPOSAL-002` | a claim names each used open setting with the aspect `security`, `durability` or `availability`, each condition with `no` or `unknown`, and each gap `blocker`, itself or through one of its settings or conditions |
| `READINESS-TEXT-001` | each `text` has 1 to 600 characters: letters of `meta.language`, spaces and `. , ; : ! ? ( ) - ' "`, a dash and the quotation marks of Polish, in the form NFC. It has no digit and no numeral in words or Roman letters, names no regulation and no certification, calls nothing tested, promises no savings, and does not say that a gap or a risk is settled or speak about the verdict |
| `READINESS-REVIEW-001` | the shape of `review`; two different [models that `infra` knows](#analysis), whatever name of each the file uses; at most 40 combinations, each with 2 to 8 different refs that are in the file; at most 40 notes, each about a claim and none `blocking`; `undescribed` names combinations, each once |
| `READINESS-DIGEST-001` | the digests of `proposal`, `reviewResult`, `report` and `blindList` fit the file, and so do the three in `acceptance` |

The words are looked for in English and Polish, whatever the language of the report. **The lists of words are not full,** and no rule compares a text with its refs: read the texts before you accept them.

A secret or an identifier of the account in `analysis` stops the whole file, like anywhere else, with exit code 1 and without a report. Correct the part or remove it.

### Settings, gaps and weights

A row of `mapping[].switches` is **open** when its setting is used (`yes`) or was not read (`unknown`) and at the chosen option its state is not `same`, or its assessment has an impact other than `none` or a `blocksWhen`. So an assessment that contradicts the state `same` needs a gap too. The gaps of a row are those with its resource in `items` and its setting in `switches`. The heaviest of them counts, never their sum; when several lines fit, the strictest one does.

| Open row | Lowest weight |
| --- | --- |
| no assessment, the impact `unknown` or the state `not-assessed` | `redesign` |
| `changes` or `work` | `redesign`; `accept` under the conditions below |
| `blocks`, used | `blocker`; `redesign` when one of the gaps has `restores: true` and a `treatment` |
| `blocks`, or any impact with `blocksWhen`, not read | the same; `redesign` is also enough when the customer declared `criticalFunction: no` (`origin: customer`) |

`accept` needs all of these: the `consent` of the customer in each gap of the row, a used setting, the state `differs` or `absent`, the impact `changes` or `work`, and `blocksWhen: null`.

**`infra` checks the file against itself, not against its catalogue.** The states, the facts and the list of settings are those of the file, and the report says so on its first page and beside the facts. Whether a `treatment` really restores the function is for a person to check: `restores` is a declaration, and the report shows it as one.

**Two parts of a file.** The deterministic part is the report without `switchAssessments`, without the gaps of the origin `manual` or `customer`, and without the sources that only those two parts name. Compare it in one canonical form, not as a range of bytes. Assessments and gaps added by a person leave it as it was.

### Conditions of an option

A condition is a fact of the chosen option that the resource has to fit, for example a fixed size. `met` says whether it does: `yes`, `no` or `unknown`.

- **A condition with `no` or `unknown` needs a gap** with the resource in `items` and the condition in `conditions`.
- **A protection that nobody assessed needs a gap** with the resource in `items` and the parameter in `covers`: `encryption`, `private-network`, `backups` or `high-availability` in the state `not-assessed`. `parameters` that were not assessed at all count as all four. This holds for a resource with an `option` and a rating other than `none`, and not for `alternatives`. Without an `option` the gap `not_compared` stands for it.
- **The heaviest of these gaps is at least `redesign`,** also with `consent` or `restores`. A protection that is `absent` is known, so its gap may be `accept`.

A condition is a `fact`, so it excludes the rating `full` and with it the verdict `feasible`, also when it is met. A resource without a rating that has such a gap gives `feasible_with_changes` when all the others are `full`.

`infra` does not compare the conditions and the profile with its catalogue, and an empty list is no proof that the option fits. A protection in the state `not-applicable` is a statement of the author, which `infra` does not compare with the catalogue either: it excludes `full`, and the first page counts it.

### Profile of an option

`{origin, claim: "assessment", compatibility, migration, operations, scaling, security, durability, availability}`: the chosen option against the AWS service, with the origin `catalog` or `manual`. `null` when the option has none; the report then points at the differences.

- `compatibility`, `migration`, `operations` and `scaling` are `{effect, text, sources}` with *Effect*.
- `security`, `durability` and `availability` are `{effect, differences, sources}` with *ProtectionEffect*. **They have no `gain`.**

### Identifiers that the reader finds

An ARN; 12 digits as the number of an account, also as `1234-5678-9012` or with spaces; a UUID; an e-mail address; the identifier of an AWS resource (any prefix with 17 hex digits; with 8 only a known one, such as `vpc-`, `subnet-`, `sg-`, `i-`, `vol-`, `eni-` or `fs-`); a host of `amazonaws.com`; an IPv4 address.

**It does not find** the names of companies, people, users, buckets, databases and domains, a host outside `amazonaws.com`, an IPv6 address, a phone number or an identifier written in another form, e.g. the number of an account after a word with a digit (`s3logs123456789012`) or in groups of three digits. Read the file before you hand it over.

Three groups of four digits with spaces or `-` between them are always read as the number of an account: write `8080, 8443, 9090`, not `8080 8443 9090`.

## The first page

`infra` computes the first page and never reads it from the file.

- **Verdict**, the first that fits: `not_assessed` when no resource has a rating; `blocked` with a gap `blocker`; `feasible_with_changes` with a rating `partial` or `none`, or a gap `redesign`; `feasible` when **every** resource has `full`, no row of settings is [open](#settings-gaps-and-weights) and no resource has `not_compared`; with one of them `feasible_with_changes`, also with the consent of the customer; `not_assessed` in every other case. It always comes with the number of resources without a rating, the number that is `outside`, the share of `inventory.unassessed`, and the counts of open rows: not read, without an assessed effect, in the state `not-assessed` and with `blocksWhen`, and of resources with `not_compared`; and with the counts of conditions that are not known and not met.
- **Sums** of each side, for each currency and period on its own, without conversion. A sum is `complete` only when every resource has a known amount in one period, and one-off costs have one currency; else it is `partial`, or `unknown` when no amount is known. `inventory.unassessed` is in no sum but that of a whole service. There is no difference between the sides.

## Values

| Value | Form |
| --- | --- |
| text | one line in any language, 1 to 1000 characters; spaces other than the plain one, control, invisible and direction characters and more than 4 combining marks in a row are refused; a character newer than the Unicode version of the Python that runs `infra` is refused too |
| id | 1 to 63 lowercase letters, digits and `-`, not starting with `-`; also the keys of `differences`, `sources`, `switches` and the `options` of a setting |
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
| `switches` | map from an id to a [setting](#settings) |
| `exitPlan`, `testPlan` | sections below, or not assessed |
| `sources` | map from an id to `{title, ref, read, via}`: a text, a [ref](#values), the date of reading and *Via*, which is optional |
| `switchAssessments` | [assessments](#settings) of settings, written by a person; `infra` writes `[]` |

The optional key `analysis` stands beside these fields, see [below](#analysis).

### `meta`

| Field | Value |
| --- | --- |
| `reportId` | id |
| `classification`, `redaction` | `confidential-customer-account-data`, `collected` |
| `mode`, `synthetic` | *Mode*: who filled in the file; `true` for made-up data |
| `priority` | *Priority* of the choice between options |
| `language` | language of the fixed texts of the report: `en` or `pl`; it translates no text of the file |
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

**A row with a `count` above 1.** `attributes` describe **one** resource, so such a row holds only resources with the same attributes. `dataVolume` is the sum of the **whole** row. For example, a row with `count: 3`, `storageGb: 100` and a `sizeGb` of 90 is three databases with a disk of 100 GB each, which hold 90 GB of data together. Three databases with different disks are three rows. 1 GB is 10^9 bytes.

### `mapping`

One row for each resource, also for one without an assessment.

| Field | Value |
| --- | --- |
| `item` | id of the resource |
| `targetService` | text, or `null` when the target has no such service |
| `targetRegion` | region; left out when it is `meta.targetRegion` |
| `option` | id of the option in the catalogue, or `null` when the author mapped without it |
| `optionReason` | `{value, text}` with *OptionReason* and a text or `null` |
| `conditions` | rows `{condition, met, origin, sources}`: the id of a difference and *Met*, see [conditions](#conditions-of-an-option); the origin `catalog` is refused. `[]` when the option has none |
| `profile` | the [profile](#profile-of-an-option) of the option, or `null` |
| `weaker` | *Aspect*: where the option is weaker than the first one; an empty list compares with the first option only, not with AWS |
| `equivalent` | `{status: "assessed", value, origin, claim, sources}` with a *Rating*, or not assessed |
| `supported` | whether `infra` can deploy it, see [below](#support-by-infra) |
| `differences` | ids of `differences` |
| `parameters` | `rows` `{parameter, state, reason, sources}` with *Parameter* and *ParameterState*, or not assessed. **Every parameter stands once.** `not-assessed` and `not-applicable` need a `reason` |
| `alternatives` | `{id, targetService, equivalent, differences, parameters, sources}`: the options that were not chosen |
| `otherTargets` | `{provider, targetService, equivalent, toolScope: "outside"}`: another provider, e.g. `provider-b` |
| `switches` | `{status: "assessed", rows}` with rows `{switch, used, origin, sources}`: a [setting](#settings) and *Used*; or `{status: "not_compared"}` |

### Settings

The facts of a setting of an AWS service stand once in `switches`, whether a resource uses it stands in `mapping`, and what the customer loses in `switchAssessments`.

- **Facts:** `{row, group, name, appliesTo, aspects, awsSources, options, origin}`: the place in the table (1 to 1000), the id of its group, a text, ids of AWS services, *SwitchAspect*, sources of the AWS side, and a map from the id of an option to `{state, basis, difference, caveat, sources}` with *SwitchState*, *SwitchBasis* or `null`, and two texts or `null`. The report shows the option that was chosen.
- **Assessments:** `{switch, gives, options, origin: "manual", claim: "assessment"}`: what the setting gives, and for each option `{option, loses, impact, blocksWhen}`: a text, *Impact*, and the condition under which it blocks the exit, or `null`.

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
| `switches` | ids of the [settings](#settings) the gap is about |
| `conditions` | ids of the [conditions](#conditions-of-an-option) the gap is about |
| `restores` | whether `treatment` restores the function and the control, or `null` when nobody declared it |
| `consent` | `{date, sources}` with at least one source: the customer accepts the gap; or `null` |
| `origin`, `claim`, `sources` | of the row |

### `dataAndState`

| Field | Value |
| --- | --- |
| `stores` | rows `{item, method, verification, downtimeTolerance, pointOfNoReturn}` with *CopyMethod*, *Verification*, a text `{status: "assessed", text, origin, claim, sources}` and the `seq` of a step or `null`; or not assessed |
| `remainsInAws` | rows `{resource, until, origin, sources}`, or not assessed; `until` is `{kind: "date", date}`, `{kind: "after_last_write", days}` or `{kind: "not_assessed", reason}` |

### `cost`

Each field is a list of rows or not assessed. An amount is `{status: "known", amount, currency, basis, origin, claim, sources}` or `{status: "unknown", reason}`, never zero for a missing price. A `monthly` amount also has `period` and `method`: `{status: "known", amount, currency, basis, period, method, origin, claim, sources}` with *Period* and *CostMethod*. There are no sums in the file. [`infra readiness price`](../commands/readiness-price.md) prints the rows of `target` that it has a price for.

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
| `steps` | `{seq, kind, items, executor: "human", pointOfNoReturn, rollback, requires}` with *StepKind*; `requires` holds `step-<seq>` and ids of gaps, so no gap has an id of the form `step-<n>` |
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

### `analysis`

Claims of an AI model about the report, and the record of their review by another model. The key is optional: a report is complete without it. The models are called outside `infra`, which checks this part and shows it in a section of its own. A claim changes no state, gap, verdict or number.

| Field | Value |
| --- | --- |
| `proposal` | `{origin: "model", claims}`; a claim is `{id, item, kind, claim: "assessment", refs, text}` with the kind `loss` or `risk` |
| `review` | `{author, reviewer, checkedWith, rounds, runsStarted, blindList, result, digests, acceptance}` |

- **`refs`** are `{kind: "switch", item, switch}`, `{kind: "condition", item, condition}` or `{kind: "gap", gap}`.
- **Ids** are `claim-<number>`, `combination-<number>` and `note-<number>`. The report numbers its rows itself and shows none of them.
- **`author` and `reviewer`** are `{model, instructionsVersion, instructionsDigest}`. `infra` knows two models, `claude-opus-5-6` and `claude-fable-5-2`, both of the family Claude; it also reads their names with a region, a provider or a date around them. The report shows the name of the table.
- **`checkedWith`** is a released version of `infra` or a whole commit of 40 hex digits; `rounds` is 1 to 3; `runsStarted` and `instructionsVersion` are 1 to 1000.
- **`blindList`** is `{combinations}` with `{id, refs, text}`: what the reviewer found before it saw the claims.
- **`result`** is `{notes, undescribed}`. A note is `{id, claimId, severity, text}` with `minor`, `important` or `blocking`; `undescribed` holds the ids of combinations that no claim describes, as the reviewer says.
- **`digests`** are `{input, proposal, reviewResult, report, blindList}`. `infra` compares all of them but `input`, which it only shows.
- **`acceptance`** is `{by, date, proposal, reviewResult, report}` with the role `report-author` or `customer-operator`, never a name.

A digest is SHA-256 of one line of JSON with sorted keys, lists in the order of the reader and no field that is `null`, with a line feed at its end. `report` is the whole report without `analysis`, also with the assessments and gaps of a person. So finish the report first, with the [prices](../commands/readiness-price.md) and the answers of the customer: **a later change of any value takes the analysis out of the report**, and a new version of this format can do the same before the first release.

The digests find a mistake, not a change on purpose: whoever writes the file can write the digests too. `infra` never writes them into a file. It does not check either whether a label names the customer, so check the labels before a model reads them.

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
| *SwitchState* | `same`, `differs`, `absent`, `not-assessed` |
| *SwitchBasis* | `explicit` (the page says so), `list` (missing from a complete list of the provider) |
| *SwitchAspect* | `availability`, `compatibility`, `cost`, `durability`, `operations`, `scaling`, `security` |
| *Used* | `yes`, `no`, `unknown` |
| *Impact* | `none`, `changes`, `work`, `blocks`, `unknown` |
| *Met* | `yes`, `no`, `unknown` |
| *Effect* | `gain`, `neutral`, `loss` |
| *ProtectionEffect* | `loss`, `neutral`, `unknown` |
| *GapKind* | `no_equivalent`, `capability_difference`, `field_unsupported`, `tool_not_supported_yet`, `data_residency`, `operational`, `contractual`, `not_compared` |
| *Severity* | `blocker`, `redesign`, `accept` |
| *CopyMethod* | `object_copy`, `dump_restore`, `other` |
| *Verification* | `manifest`, `row_counts_checksums` |
| *CostMethod* | `billing`, `list_price` |
| *Period* | `month`, `year` |
| *OneOffKind* | `transfer_out`, `parallel_run`, `labor`, `commitment_exit`, `other` |
| *StepKind* | `preflight`, `build_target`, `snapshot`, `lower_ttl`, `freeze_writes`, `copy`, `dump_restore`, `post_data`, `verify`, `cutover`, `monitor`, `decommission` |
| *TestResult* | `verified`, `not_verified` |
