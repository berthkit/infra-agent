# infra context

Shows the context of the call: client, project, environment, stage, and the AWS and Scaleway profiles. It works locally, without a cloud and without network, and writes nothing. The same rules apply to every command that works in a client repository.

```text
infra context [--repo PATH] [--client ID] [--project ID] [--env ID] [--aws-profile NAME] [--scw-profile NAME] [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | context found; the warning `CONTEXT-PROFILE-001` does not change the code |
| 1 | error: no repository, a `client.yaml` above it, a link under the root, a flag that contradicts the directory, a wrong flag, an error in `client.yaml` or `project.yaml` |
| 2 | blocked: `--client` differs from the client of the repository (`CONTEXT-CLIENT-001`) |

With `--json` the field `data` has `client`, `project`, `environment`, `stage` (a missing level is `null`), `profiles.aws` and `profiles.scaleway` (`null` or `{"name", "source"}`, where `source` is `flag` or `AWS_PROFILE`, for Scaleway `flag` or `SCW_PROFILE`). Without `--json` stdout has six lines: `client`, `project`, `environment`, `stage`, `aws profile`, `scaleway profile`; a missing level is `-`. The result contains no absolute paths.

## Repository

One client per call. The repository is the first directory with `client.yaml`, searched upward from the current directory as it was typed:

- Windows: the current directory of the process (keeps junctions);
- Linux and macOS: the shell variable `$PWD` when it points to the same directory as the current directory of the process (keeps links); otherwise the current directory of the process.

`--repo PATH` gives the root directly, without searching upward. A relative path starts at the same current directory; a component `..` is rejected (`CONTEXT-REPO-001`). When the current directory is inside that repository, it gives the levels the same way as without `--repo`, also when the path of the repository is written differently (a junction, a link, an 8.3 name): membership is then decided on resolved paths. A directory outside the repository gives no levels.

These checks end with an error, never with the client of another repository:

- a `client.yaml` above the root, on the typed or the resolved path (`CONTEXT-NESTED-001`), also when a link or junction in repository A leads to the root of repository B;
- a link, a junction or another reparse point between the root and the current directory (`INPUT-PATH-001`); links above the root are allowed;
- a directory on the way from the root written in another letter case or as a short 8.3 name (`CONTEXT-PATH-001`).

**Limit:** on Linux and macOS a process without `$PWD` (an MCP server, an IDE, `subprocess`) sees the directory after links are resolved, so it does not detect links under the root. Such calls should give `--client` or `--repo`.

## Levels

| Current directory (from the root) | Project | Environment | Stage |
| --- | --- | --- | --- |
| the root, `.infra/…` | – | – | – |
| `projects/<p>/…` | `<p>` | – | – |
| `projects/<p>/envs/<e>/…` | `<p>` | `<e>` | – |
| `projects/<p>/envs/<e>/stages/<s>/…` | `<p>` | `<e>` | `<s>` |
| `projects/<p>/bootstrap/…` | `<p>` | – | `bootstrap` |

- `--project` and `--env` only fill a level the directory does not give. A value that contradicts the directory is `CONTEXT-MISMATCH-001`, also `--env` in the `bootstrap` directory (a stage of the project without an environment). `--env` without a project is `CONTEXT-PROJECT-001`.
- The environment must be a key of `environments` in `project.yaml` (`CONTEXT-ENV-001`). The identifier `project` is reserved for resources of the project level: `--env project` is `CONTEXT-ARG-001`, and the directory `envs/project` is `CONTEXT-ENV-001`.
- With a known project the command checks `client.yaml` and `project.yaml` as every read does (`INPUT-*`, `TENANCY-*`). It also reads `project.yaml` of the other projects in `projects/` (an account belongs to one project), so an error in the file of another project gives exit code 1 too ([project.md](../formats/project.md#environments)).
- `--client ID` is a check, not a choice: a client other than `metadata.id` in `client.yaml` gives the block `CONTEXT-CLIENT-001` as the only result, before any check of the project's files. Scripts and an MCP server should always give it.

The tool reads no `INFRA_*` variables for the context and remembers no "current context".

## AWS profile

The profile comes from `--aws-profile`, without the flag from `AWS_PROFILE`. The tool only passes it on; the [account guard](../codes.md#guard-codes) opens and checks the session.

- A variable that is present but empty does not mean "none": `AWS_PROFILE=""` is `CONTEXT-PROFILE-002`, also when the flag is given. The same holds for every other invalid value of `AWS_PROFILE`, because `tofu` or another tool could read the variable differently.
- `AWS_DEFAULT_PROFILE` that is present (also empty) and differs from the chosen profile gives `CONTEXT-PROFILE-001`: botocore reads `AWS_DEFAULT_PROFILE` before `AWS_PROFILE`, and the Go SDK that OpenTofu uses does the opposite. Here it is a warning (exit code 0); commands that call AWS block on it.
- A profile name is not empty, has up to 128 characters, no control or formatting characters, tabs, line breaks, `[` or `]`, and no white space at the start or end. A space inside the name is allowed.

## Scaleway profile

The profile of the Scaleway configuration file comes from `--scw-profile`, without the flag from `SCW_PROFILE`. `active_profile` in the file never chooses it. The rules for the name and for an empty variable are those of the AWS profile (`CONTEXT-PROFILE-002`). Local commands accept the flag and do not use it.

On an environment stage of the EU provider, and on the stage `bootstrap` of a project with `identities.scaleway`, the account guard checks the file and the profile: without an explicit choice it gives `GUARD-PROFILE-001`, and the name `default` means the top level of the file, as in the Scaleway SDK. Rules: [Scaleway profile](../formats/client.md#scaleway-profile). In this version every Scaleway stage ends with `GUARD-INCOMPLETE-001` ([GUARD codes](../codes.md#guard-codes)).

Codes: [CONTEXT](../codes.md#context-codes), [INPUT](../codes.md#input-codes), [TENANCY](../codes.md#tenancy-codes).
