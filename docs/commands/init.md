# infra init

Lays out a client repository: `.gitignore`, `.gitattributes` and `README.md` in the directory `PATH` (default: the current one). It works locally, without a cloud, without network and without calling `git`. It overwrites no file and writes nothing outside `PATH`, not even `~/.aws/config`. It does not create `client.yaml` or `project.yaml`.

```text
infra init [PATH] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | files created or left unchanged; warnings and information do not change the code |
| 1 | error: `PATH` is not a directory (`INIT-TARGET-001`), a directory above has a `client.yaml` (`INIT-NESTED-001`), a path through a link (`INPUT-PATH-001`), a failed write (`INIT-WRITE-001`), an existing `.gitignore` or `.gitattributes` that is unreadable, not UTF-8, larger than 1 MiB or not a regular file (`INPUT-READ-001`); `README.md` is not read, only its existence counts |
| 2 | blocked: the existing `.gitignore` lacks required lines (`INIT-GITIGNORE-001`); nothing was written |

Without `--json` stdout has one line per file (`created .gitignore`, `kept README.md (exists)`, `removed …`) and the findings go to stderr. With `--json` the field `data` has the lists `created`, `skipped` and `removed` (sorted POSIX paths). After a block the lists are empty.

## What it creates

| File | Content |
| --- | --- |
| `.gitignore` | `.terraform/`, `*.tfstate*`, `plan.bin`, `plan.json`, `*.tfplan` |
| `.gitattributes` | `* text=auto eol=lf` |
| `README.md` | the layout of the repository, the next steps, a fragment of `~/.aws/config` to paste; in English |

- `*.tfstate*` and not `*.tfstate`: after the migration of the bootstrap state the full state stays in `terraform.tfstate.backup`. The pattern also covers `.terraform.tfstate.lock.info` and `errored.tfstate`.
- `.terraform.lock.hcl` and `.infra/` stay in git: the provider lock file has hashes for four platforms, and `.infra/pending-log/` is the queue of the decision log.
- The content of the files is fixed: LF, UTF-8, without a date or the version of the tool. Two runs give the same bytes.

## Existing files

`init` first reads and checks, then writes. A block or an error of a check leaves the directory unchanged. A write error (`INIT-WRITE-001`, or `INPUT-PATH-001` during the write) can leave files created before it; the result lists them (`INIT-PARTIAL-001`) together with removed temporary files (`INIT-CLEANUP-001`), and the next `infra init` skips them and adds the missing ones.

| Situation | Result |
| --- | --- |
| a file exists | it stays unchanged, `INIT-EXISTS-001` (`info`); the content of `README.md` is not read |
| `.gitignore` lacks one of the five lines | block `INIT-GITIGNORE-001` with the list of lines to add |
| a `!…` line in `.gitignore` or in a `.gitignore` of a subdirectory | warning `INIT-GITIGNORE-002` with the file and line number, without the text of the line |
| `.gitattributes` without `* text=auto eol=lf` | warning `INIT-GITATTRIBUTES-001` |
| no `client.yaml` | `INIT-CLIENT-001` (`info`) |

The comparison of lines ignores a BOM, `\r` and spaces at the end. Each line must stand alone; an equivalent pattern written differently (for example `**/*.tfstate*`) also blocks. Then add the line in the given form.

## Limits of the check

- **`.gitignore`:** `init` checks that the lines are present, not what the rules of git give. It does not see `.git/info/exclude` or files git already tracks (`.gitignore` does not apply to them; remove them from the index with `git rm --cached`). It only warns about negations. This version has no hard check that state is not in git. The search for `.gitignore` in subdirectories skips `.git` and `.terraform` (git does not read `.gitignore` in an excluded directory), does not follow links, and stops after 10 000 entries or at depth 16 with the warning `INIT-GITIGNORE-003`. It shows at most 20 warnings about negations and one summary.
- **`.gitattributes`:** the check is literal. A later line (for example `* -text`) or `.git/info/attributes` can change the effect, and files stored in git with CRLF keep CRLF until `git add --renormalize .`.
- **Paths:** every read and write goes through the path guard (`INPUT-PATH-001`). Under `PATH` there must be no links, junctions or other reparse points. After opening a file the guard checks that the handle is the file the name points to, and checks the whole path again. On Windows a small window stays between this check and the use of the file (no `openat` and `O_NOFOLLOW`). Only a process with write access to the repository, running at the same time, can use it.
- **Special files:** a file is opened without waiting (`O_NONBLOCK`) and only a regular file is accepted, so a named pipe called `.gitignore` gives `INPUT-READ-001`, and in a subdirectory a warning about an unreadable file, instead of hanging the command. A directory that cannot be listed ends the search with the warning `INIT-GITIGNORE-003`.
- **Parallel runs** of `infra init` in the same directory can give a false `INIT-WRITE-001` or `INPUT-PATH-001`. They lose no data.

## Writing without overwriting

1. The content goes to a temporary file `.<name>.infra-tmp-<16 hex digits>` in the same directory, with `fsync`.
2. The temporary file gets a hard link under the target name. When the name exists (also as a dangling link), `link` fails and the file stays unchanged.
3. The temporary file is always removed. After a hard stop (`kill -9`, a power loss) it stays; the next `init` removes such files older than one hour, only after the checks, and reports it (`INIT-CLEANUP-001`, `removed`).

On a file system without hard links (exFAT, some network shares, a host directory mounted in a container) `init` creates the file directly in "new only" mode and checks the handle before it writes the content. After a write error it removes the file. After a hard stop in this mode a truncated file can stay, which the next `init` takes as existing; remove it and run again. On Windows a race with a planted link in this mode can leave an empty file outside the directory, without content of the tool.

## Next steps

1. Write `client.yaml` as [client.md](../formats/client.md) describes.
2. `git init` and commit. In a repository with history run `git add --renormalize .` once and commit.
3. AWS login: paste the `[sso-session …]` fragment from `README.md` into `~/.aws/config` yourself; the tool does not change the login configuration.

Codes: [INIT](../codes.md#init-codes), [INPUT](../codes.md#input-codes).
