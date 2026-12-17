# Blueprint `bucket`

Files that stay: current files never expire. A deleted or overwritten file is kept as a previous version, and that version is deleted for good the given number of days later (null: never). Maturity: `beta`. The expansion writes one `spec.yaml` file. From then on it belongs to a person and goes through the usual validation.

## Parameters

| Parameter | Kind | Default | Meaning |
| --- | --- | --- | --- |
| `cloud` | platform | – (required) | platform of the stage: `aws` or `scaleway` |
| `region` | region | – (required) | region of the stage, one of the regions of the platform |
| `owner` | owner | – (required) | the team or role that owns the stage (tag `infra:owner`) |
| `stage` | stage | `files` | identifier of the stage |
| `component` | component | `files` | identifier of the bucket, a part of its name: another one for each bucket of the environment |
| `dataClass` | data class | – (required) | data class of the stage: `internal` or `personal` (personal data, GDPR) |
| `noncurrentExpireAfterDays` | field | – (required) | days after which the previous version of a deleted or overwritten file is deleted for good: 1 to 36500, or `null` for never |

## What it deletes

This blueprint deletes data: a deleted or overwritten file is gone for good after the given number of days. The days count from the deletion or the overwrite. Current files never expire.

With `noncurrentExpireAfterDays=null` nothing is deleted by age. With `dataClass: personal` that means a deleted file with personal data stays as a previous version without end, so take the number of days from your retention rules.

## Fixed values

`versioning: true` and `lifecycle.expireAfterDays: null`. Change them in `spec.yaml` after the expansion.

## Availability

The blueprint works on a platform when the catalogue supports every field of the bucket there: today `aws` and `scaleway`. For `dataClass: personal` the region must be one that the catalogue allows for personal data.

On `scaleway` the rule that deletes only previous versions has not been tested on a real account yet. The expansion and `infra validate` succeed, but Scaleway may still refuse the rule when you apply it. Until you have checked on your own bucket that previous versions are deleted, do not count on it, above all for personal data.

## First bucket

Run the command in the directory of the environment, or add `--project` and `--env` ([context](../../../../docs/commands/blueprint-expand.md#context)). Put `internal` or `personal` (personal data, GDPR) in the place of `<internal-or-personal>`, and a number of days or `null` in the place of `<days-or-null>`: the class decides which rules protect the data and the number when it is deleted, so this page suggests neither.

```text
infra blueprint expand bucket --set cloud=aws --set region=eu-central-1 --set owner=team-data --set dataClass=<internal-or-personal> --set noncurrentExpireAfterDays=<days-or-null>
```

## Next bucket in the same environment

Give the next bucket its own stage and its own component identifier, both at once, and decide the class of data and the number of days again:

```text
infra blueprint expand bucket --set cloud=aws --set region=eu-central-1 --set owner=team-data --set dataClass=<internal-or-personal> --set noncurrentExpireAfterDays=<days-or-null> --set stage=reports --set component=reports
```

The component identifier of another bucket of the environment, also of one from `bucket-scratch`, gives `SPEC-NAME-001`, because the two would have the same name. The identifier of an existing stage gives `BLUEPRINT-STAGE-002`. In both cases nothing is written. Never change the identifier of an existing bucket after the first apply: a changed resource name replaces the bucket (deletes it with its data and creates an empty one).
