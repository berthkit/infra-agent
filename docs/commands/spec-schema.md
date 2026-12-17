# infra spec schema

Prints the JSON schema of [spec.yaml](../formats/spec.md), for people and for editors that check YAML files against a schema. It works in any directory, without a cloud and without network, reads no files of the client repository and writes nothing.

```text
infra spec schema [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | schema printed |
| 1 | error: a wrong call, for example an extra argument (`CLI-USAGE-001`), or a failed write to stdout (`CLI-OUTPUT-001`) |

## Result

The text is a contract, unlike the text of the other commands: stdout is exactly the schema, one JSON document in UTF-8 without BOM, with sorted keys, LF and a final newline. So it can go straight to a file.

The `--json` data ([README.md](README.md#--json)) is the same schema in the envelope:

```json
{"schema": {"$defs": {"...": "..."}, "properties": {"...": "..."}, "title": "Stack", "type": "object"}}
```

## Writing the schema to a file

In bash:

```bash
infra spec schema > spec.schema.json
```

In PowerShell write the text with .NET, which gives the same bytes because the schema has only ASCII characters. The `>` of Windows PowerShell 5.1 changes the encoding and the line endings. Do not use `cmd /c`: `cmd` runs a program named `infra` from the current directory first, so it would run an `infra.cmd` from the client repository.

```powershell
[IO.File]::WriteAllText("$PWD\spec.schema.json", ((infra spec schema) -join "`n") + "`n")
```

Do not use the file when the exit code (`$LASTEXITCODE` in PowerShell) is not 0: it is created also when the command fails, empty or incomplete. Write to a new file name: both commands overwrite an existing file, and through a symbolic link in the client repository also a file outside it.

## What the schema does not check

- A file that fits the schema is not a checked specification. The schema has the fields, their types, patterns and limits. It does not have the rules between fields and stages, the rules of the environment or the [catalogue](../catalog.md) of the platform. [`infra validate`](validate.md) checks those.
- The schema describes the installed version of `infra`. Print it again after an update.
