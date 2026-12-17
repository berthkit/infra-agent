# Blueprint `bucket-scratch`

Weaker protection of data, for temporary files only: no previous versions, so a deleted or overwritten file cannot be restored, and each file is deleted for good the given number of days after its upload, used or not (null: never). Maturity: `beta`. The expansion writes one `spec.yaml` file. From then on it belongs to a person and goes through the usual validation.

## Parameters

| Parameter | Kind | Default | Meaning |
| --- | --- | --- | --- |
| `cloud` | platform | – (required) | platform of the stage: `aws` or `scaleway` |
| `region` | region | – (required) | region of the stage, one of the regions of the platform |
| `owner` | owner | – (required) | the team or role that owns the stage (tag `infra:owner`) |
| `stage` | stage | `scratch` | identifier of the stage |
| `component` | component | `scratch` | identifier of the bucket, a part of its name: another one for each bucket of the environment |
| `dataClass` | data class | – (required) | data class of the stage: `internal` or `personal` (personal data, GDPR) |
| `expireAfterDays` | field | – (required) | days after the upload of a file after which it is deleted for good, used or not: 1 to 36500, or `null` for never |

## What it deletes

Every file is deleted for good after the given number of days from its upload, also one that is still in use. There are no previous versions, so a file deleted or overwritten by mistake cannot be restored.

Files that are to stay belong in [bucket](../bucket/README.md), also when you need no previous versions. `expireAfterDays=null` turns off only the deletion by age; a deleted or overwritten file still cannot be restored. With `dataClass: personal` it also means that files with personal data stay without end, so take the number of days from your retention rules.

## Fixed values

`versioning: false` and `lifecycle.noncurrentExpireAfterDays: null` (there are no previous versions to delete). Change them in `spec.yaml` after the expansion.

## Availability

The blueprint works on a platform when the catalogue supports every field of the bucket there: today `aws` and `scaleway`. For `dataClass: personal` the region must be one that the catalogue allows for personal data.

## First bucket

Run the command in the directory of the environment, or add `--project` and `--env` ([context](../../../../docs/commands/blueprint-expand.md#context)). Put `internal` or `personal` (personal data, GDPR) in the place of `<internal-or-personal>`, and a number of days or `null` in the place of `<days-or-null>`: the class decides which rules protect the data and the number when it is deleted, so this page suggests neither.

```text
infra blueprint expand bucket-scratch --set cloud=aws --set region=eu-central-1 --set owner=team-data --set dataClass=<internal-or-personal> --set expireAfterDays=<days-or-null>
```

## Next bucket in the same environment

Give the next bucket its own stage and its own component identifier, both at once, and decide the class of data and the number of days again:

```text
infra blueprint expand bucket-scratch --set cloud=aws --set region=eu-central-1 --set owner=team-data --set dataClass=<internal-or-personal> --set expireAfterDays=<days-or-null> --set stage=exports --set component=exports
```

The component identifier of another bucket of the environment, also of one from `bucket`, gives `SPEC-NAME-001`, because the two would have the same name. The identifier of an existing stage gives `BLUEPRINT-STAGE-002`. In both cases nothing is written. Never change the identifier of an existing bucket after the first apply: a changed resource name replaces the bucket (deletes it with its data and creates an empty one).
