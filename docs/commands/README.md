# Commands

The contract of the `infra` command line: commands, exit codes, output and environment variables. The codes of findings are in [codes.md](../codes.md).

```text
infra [--version] [--json] [--help] COMMAND [ARGS]...
```

## Commands

| Command | What it does |
| --- | --- |
| `infra` | the main command ([Global options](#global-options)) |
| [infra doctor](doctor.md) | checks the versions and checksums of the external tools |
| [infra init](init.md) | lays out a client repository (`.gitignore`, `.gitattributes`, README) without overwriting |
| [infra context](context.md) | shows the client, project, environment, stage and profiles of the call; one client per call |
| [infra validate](validate.md) | checks every `spec.yaml` of the project against the rules of the environment and the catalogues, offline |
| [infra render](render.md) | renders the OpenTofu code of one stage into its `generated/`, offline; ends with exit code 2 until this version of `infra` has published modules |
| `infra blueprint` | group: blueprints, ready sets of `spec.yaml` files for new stages. A blueprint is data of the `infra` package, not a file of the client repository; the expanded files belong to you and pass the same validation as files written by hand. Blueprints of this version: `bucket` ([README](../../src/infra/blueprints/bucket/README.md)), `bucket-scratch` ([README](../../src/infra/blueprints/bucket-scratch/README.md)) and `data` ([README](../../src/infra/blueprints/data/README.md)) |
| [infra blueprint expand](blueprint-expand.md) | writes the `spec.yaml` files of new stages of an environment from a blueprint, offline, all or nothing |
| `infra spec` | group: the specification ([spec.yaml](../formats/spec.md)) |
| [infra spec show](spec-show.md) | shows the specification of the bootstrap stages with its `spec_hash`, offline |
| [infra spec schema](spec-schema.md) | prints the JSON schema of `spec.yaml` for an editor, offline |
| `infra log` | group: the decision log ([format](../formats/log.md)) |
| [infra log verify](log-verify.md) | checks the integrity of the project's local decision log queue, with an anchor `(seq, hash)`, offline and without writing. It does not check the log in the bucket of the backend account; that is `infra log verify-bucket` |
| [infra log verify-bucket](log-verify-bucket.md) | checks the decision log of the current stage in the log bucket and the bucket's Object Lock protection; a cloud command, read-only |
| `infra readiness` | group: reports on leaving AWS ([format](../formats/readiness.md)) |
| [infra readiness render](readiness-render.md) | checks `readiness.yaml` and writes its report as one HTML page beside it, offline |
| [infra readiness price](readiness-price.md) | prints the costs of the target for `readiness.yaml` from the public price list of Scaleway; uses the network, without an account |
| `infra tools` | group: the external tools pinned in `tools.lock.yaml` |
| [infra tools install](tools-install.md) | installs the tools of the lock on this host, checked, all or nothing |
| `infra stage` | group without subcommands in this version: stages and their statuses |
| `infra state` | group without subcommands in this version: the guard of the OpenTofu state |

`infra` or a group without a subcommand ends with exit code 1 (`CLI-USAGE-001`, "Missing command.") and its help on stderr; `infra <group> --help` ends with 0. `infra --help` does not list a group without subcommands.

One command of this version is a cloud command: `infra log verify-bucket`. It passes the [account guard](../codes.md#guard-codes) before it does anything; the other commands are local and use no cloud account of the client.

## Global options

| Option | Effect | Exit code |
| --- | --- | --- |
| `--version` | prints `infra <version>` on stdout, always as text | 0 |
| `--json` | one JSON envelope on stdout; works before and after the subcommand ([--json](#--json)) | as the command |
| `--help` | help on stdout, always as text | 0 |

Shell completion is not supported. On Windows `infra` does not expand `~`, `%VAR%` or file patterns in arguments, the same as on Linux; only `--bin-dir` of `infra tools install` expands `~`.

## Exit codes

| Code | Meaning | `status` in `--json` |
| --- | --- | --- |
| 0 | success | `ok` |
| 1 | error: a tool, the environment, the data or a wrong call | `error` |
| 2 | blocked by a guard or a policy | `blocked` |
| 3 | a separate approval is required | `approval_required` |

- With several results the order is 1 > 2 > 3. `findings` has all of them anyway.
- The code follows from `severity`: `error` → 1, `blocked` → 2, `approval_required` → 3. `warning` and `info` do not change it.
- A guard or policy that stops a command gives 2 (or 3 when only an approval is missing). The result also has the warnings and data collected before the block.
- No path ends with a code outside 0–3. Ctrl+C gives 1 too, not 130.
- When the reader closes stdout (for example `infra … | head`), the command ends with 1 without a message, on Windows and Linux. Another error of writing to stdout (for example a full disk) also gives 1, with `CLI-OUTPUT-001` on stderr and without a trace.

## --json

The flag works anywhere before `--`: `infra --json spec` and `infra spec --json` mean the same. Stdout then has exactly one JSON document in UTF-8, with LF, a final newline and sorted keys:

```json
{
  "data": null,
  "exit_code": 1,
  "findings": [
    {
      "code": "CLI-USAGE-001",
      "location": null,
      "message": "Missing command. Try 'infra spec --help' for help.",
      "severity": "error",
      "source": "cli"
    }
  ],
  "schema": "infra.cli/v0",
  "status": "error"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `schema` | `"infra.cli/v0"` | the version of the envelope (see "Versions" below) |
| `status` | `ok`, `error`, `blocked`, `approval_required` | always matches `exit_code` |
| `exit_code` | 0–3 | the exit code of the process |
| `findings` | list | `source`, `severity`, `code` (`AREA-NAME-NNN`), `message`, `location`; the command sets the order (for example the order of the guards) |
| `data` | object or `null` | the result of the command; without `NaN` and `Infinity` |

`location` is `null` or an object with five fields, always present (also as `null`):

| Field | Type | Description |
| --- | --- | --- |
| `path` | text or `null` | a file, relative to the root of the client repository, in POSIX form (`projects/shop/envs/dev/stages/data/spec.yaml`), without `\`, `.` and `..` |
| `line` | number ≥ 1 or `null` | the line in `path` |
| `column` | number ≥ 1 or `null` | the column in `line` |
| `field` | text or `null` | the path of a field in the document, for example `spec.components[1].domain`; a contract only for the files below |
| `address` | text or `null` | the address of an OpenTofu resource, for example `module.db.aws_db_instance.this`, or another place outside a file, such as the key of a log entry |

At least one of `path`, `field` and `address` is set. Texts in results have no control characters, line separators or formatting characters (for example bidi); such characters from arguments and tool output are written as `\uXXXX`.

**Syntax of `location.field`.** It is a contract in findings whose `location.path` ends with the segment `client.yaml`, `project.yaml` or `spec.yaml`, in every command: segments joined by dots, each a field name of the format, an identifier or `<key>` (a key outside the format), with a list index as `[n]` without a dot before it (for example `spec.components[1].domain`, `environments.prod.scaleway`). Do not parse `field` as a field path anywhere else. Outside the contract are: an option or argument of the CLI (`--project`, `--set`, `NAME`), `project_id`, the fields of the AWS guard (the name of a role or profile, `aws profile`, `profile`, the AWS configuration directory), `parameters.<name>` and `stages.<stage>.<field>` in `infra blueprint expand`, and `names.lock.yaml`.

Example of an error with a place in a file and a field of the specification (exit code 1). It comes from a call in the directory `projects/shop/envs/dev` of a copy of the fixture `tests/fixtures/tenancy/valid/s3`, in which the stage `data` has `storageGb: 15`:

```text
infra blueprint expand data --set cloud=aws --set region=eu-west-1 --set owner=team-data --set dataClass=internal --set netStage=net2 --set dataStage=data2 --set cidr=10.0.16.0/20 --json
```

```json
{
  "data": null,
  "exit_code": 1,
  "findings": [
    {
      "code": "SPEC-CATALOG-003",
      "location": {
        "address": null,
        "column": 7,
        "field": "spec.components[0].storageGb",
        "line": 22,
        "path": "projects/shop/envs/dev/stages/data/spec.yaml"
      },
      "message": "Not within the limits of aws: from 20 to 65536 GiB. Use a value within them or another platform for this stage. See docs/catalog.md.",
      "severity": "error",
      "source": "spec"
    },
    {
      "code": "BLUEPRINT-EXISTING-001",
      "location": null,
      "message": "The stages already in this environment do not pass the validation on their own (the findings with their files): fix them first, then expand again. A stage whose dependsOn or reference names a stage this expansion would create counts too: add that entry after the expansion.",
      "severity": "info",
      "source": "blueprint"
    }
  ],
  "schema": "infra.cli/v0",
  "status": "error"
}
```

A test runs this call and compares the result with the example.

**Versions.** Before the first release an incompatible change does not raise `v0`, but each one gets a row in the [register of contract changes](../formats/README.md#register-of-contract-changes), shared by the `--json` envelope and the formats of the client's files. From the first release an incompatible change raises the version. A new field is a compatible change: newer versions of the tool read older data. A consumer that validates the envelope with a schema with `additionalProperties: false` must update the schema after a field is added.

Exceptions and limits:

- `--help` and `--version` always print text, also with `--json`.
- Before `--` every argument equal to exactly `--json` is the flag, also when it was meant as the value of another option. Give such a value after `--`.
- `--json=<value>` turns on the JSON mode but is a usage error (`CLI-USAGE-001` in the envelope), because the flag takes no value.

## Output for people

- Without `--json` the findings go to stderr, one per line: `<Severity>: <message> [<code>] (<place>)`. The result of the command goes to stdout.
- `<place>` is `path[:line[:column]]`, then `field`, then `address`, separated by a space, for example `projects/shop/envs/dev/stages/data/spec.yaml:22:7 spec.components[0].storageGb`. A whole line (from the example above): `Error: Not within the limits of aws: from 20 to 65536 GiB. Use a value within them or another platform for this stage. See docs/catalog.md. [SPEC-CATALOG-003] (projects/shop/envs/dev/stages/data/spec.yaml:22:7 spec.components[0].storageGb)`.
- The text has no colours or frames, is 80 columns wide, and is UTF-8 with LF on every system.
- A trace of an exception appears only with `INFRA_DEBUG=1`, always on stderr (also with `--json`). It has only the file, line and function of each frame and the names of the exception classes with the headers of the chain and groups. It has no exception messages, notes, source lines or local variables, because a message could quote a value from the client's file.
- The paths of the frames are paths of the `infra` installation, so they can contain the name of a system account (for example the home directory); check them before you paste a trace into a public report.

## Environment variables

| Variable | Effect |
| --- | --- |
| `INFRA_DEBUG=1` | a trace with `CLI-INTERNAL-001`: frames and exception classes, without messages ([Output for people](#output-for-people)) |

The profile variables `AWS_PROFILE` and `SCW_PROFILE` are described in [context.md](context.md#aws-profile).

**Variables do not reach external tools.** The tools get only the variables needed to start, log in to a cloud and use the network (`PATH`, home and temporary directories, locale settings, proxy, certificates) and those that `infra` passes explicitly. In particular these do not pass from your shell: `TF_LOG*`, `TF_CLI_ARGS*`, `TF_VAR_*`, `TF_WORKSPACE`, `TF_DATA_DIR`, `TF_REATTACH_PROVIDERS`, `TF_ENCRYPTION`, `TF_CLI_CONFIG_FILE`, `GODEBUG`, `CKV_*`, `BC_*`, `PRISMA_*`, `TFLINT_LOG`. `TF_IN_AUTOMATION=1`, `TF_INPUT=0` and `CHECKPOINT_DISABLE=1` are always set. So `TF_LOG` does not help to diagnose a tool: TRACE logs can contain credentials.

In an AWS stage the list is narrower: the subprocess of the AWS guard, and `tofu` in cloud commands, get it without `SSL_CERT_FILE`, `SSL_CERT_DIR` and the proxy variables, and in addition only `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` with the generated configuration, `AWS_PROFILE=infra` and `AWS_EC2_METADATA_DISABLED=true`. The other `AWS_*` variables of your shell do not reach them ([client.md](../formats/client.md#aws-profile)).

The filter covers variables, not the configuration files of the tools (for example `~/.tofurc`, `%APPDATA%\tofu.rc`). Each check decides about those on its own, in its documentation.
