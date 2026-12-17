# Blueprint `data`

A private network and a PostgreSQL database with a bucket. Automated backups of the database are deleted after 7 days, and previous versions of files in the bucket are deleted for good after 90 days. Maturity: `beta`. The expansion writes two `spec.yaml` files, one for each of its two stages. From then on they belong to a person and go through the usual validation.

## Contents

| Stage | Component | Type | What it is |
| --- | --- | --- | --- |
| `netStage` (default `net`) | `main` | `network` | the private network of the stage, data class `internal` |
| `dataStage` (default `data`) | `db` | `postgres` | a database in the network `main` of the network stage (`dependsOn`), without a public endpoint |
| `dataStage` | `assets` | `bucket` | a private bucket with versioning |

## Parameters

| Parameter | Kind | Default | Meaning |
| --- | --- | --- | --- |
| `cloud` | platform | – (required) | platform of both stages: `aws` or `scaleway` |
| `region` | region | – (required) | region of both stages, one of the regions of the platform |
| `owner` | owner | – (required) | the team or role that owns both stages (tag `infra:owner`) |
| `netStage` | stage | `net` | identifier of the network stage |
| `dataStage` | stage | `data` | identifier of the stage with the database and the bucket |
| `dataClass` | data class | – (required) | data class of the data stage: `internal` or `personal` (personal data, GDPR) |
| `cidr` | field | `10.0.0.0/20` | private IPv4 block of the network |
| `egress` | field | `none` | the way out to the internet: `none` or `nat` (a gateway with an hourly cost) |
| `postgresVersion` | field | `"17"` | major version of PostgreSQL from the platform catalogue |
| `postgresSize` | field | `small` | compute size of the database: `small` (2 vCPU, at least 8 GB of memory), `medium` (4 vCPU, 16 GB) or `large` (8 vCPU, 32 GB) |
| `postgresHighAvailability` | field | `false` | a standby instance with automatic failover |

The network stage always has the data class `internal`: a network stores no data.

## Fixed values

Values that are not parameters are fixed: `storageGb: 20`, `backup.retentionDays: 7` (the minimum for a production environment, `SPEC-BACKUP-001`), `versioning: true`, `lifecycle.expireAfterDays: null` and `lifecycle.noncurrentExpireAfterDays: 90`. Change them in `spec.yaml` after the expansion.

Two of them delete data: automated backups of the database are deleted after 7 days, and a deleted or overwritten file of the bucket is deleted for good 90 days later.

## Availability

The blueprint works on a platform only when the catalogue supports every component there. Today that is only `aws`. On `scaleway` the catalogue has a module for `bucket`, but `network` and `postgres` are planned for a later version, so the expansion ends with the error `BLUEPRINT-PLATFORM-001`, the list of what is missing and the parameter `cloud`, and writes no files. The region must be a region of the platform, and for `dataClass: personal` one that the catalogue allows for personal data.

## Second expansion in the same environment

The component identifiers (`main`, `db`, `assets`) are fixed, and a resource name is built from the component identifier. So:

- **on the same platform and account** a second expansion gives `SPEC-NAME-001` at the components of both sets, also with new stage identifiers and a disjoint `cidr`. Write the second set by hand: copy the files of the first expansion into new stages and give the components in the new stages other identifiers. Never change component identifiers in existing stages: a changed resource name replaces the resource (deletes it with its data and creates an empty one);
- **on another platform** (e.g. in a migration, next to the source stages) change three parameters at once: `netStage` and `dataStage` (new stage identifiers, because the existing stages stay) and `cidr` (a block disjoint from the network of the first expansion, because networks of stages of one environment cannot overlap on any platform, `SPEC-NETWORK-001`).

The same stage identifier gives `BLUEPRINT-STAGE-002`, and nothing is written ([blueprint-expand.md](../../../../docs/commands/blueprint-expand.md#collision)).

## Note for the future

The data stage has no way out to the internet (`egress: none`). An application in this network will need `egress: nat` or service endpoints in the network.
