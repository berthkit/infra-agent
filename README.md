# Berthkit

Berthkit is a command line tool, `infra`, for describing cloud infrastructure on AWS and Scaleway. You write a short specification of what you need. The tool checks it, and in later versions turns it into OpenTofu code and an execution package that a person runs. The tool itself never changes cloud resources.

## Status

Berthkit is in development. There is no release yet, and no package on PyPI: run it from a clone of this repository. The file formats (`v0`) and the `--json` output can change in incompatible ways.

What works today:

| Command | What it does |
| --- | --- |
| `infra init` | lays out a client repository |
| `infra context` | shows the client, project, environment, stage and profiles of the current directory |
| `infra validate` | checks every `spec.yaml` of a project |
| `infra blueprint expand` | writes the specifications of new stages from a ready set |
| `infra spec show` | shows the specification of the bootstrap stages, derived from `project.yaml` |
| `infra spec schema` | prints the JSON schema of `spec.yaml`, for an editor |
| `infra log verify` | checks the local copy of the decision log, offline |
| `infra doctor`, `infra tools install` | check and install the pinned external tools |

What does not exist yet: OpenTofu code, modules, policies, plans, the execution package, verification of deployed resources, and the part where a language model writes the specification. The account guards for AWS and Scaleway and the decision log on S3 are in the code, but no command uses them yet.

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.13.x (`pyproject.toml` enforces `>=0.13.7,<0.14`). You do not need to install Python: uv downloads the version in `.python-version` (3.14).
- git.

### Install uv 0.13.7 with a check

Do not run the installer with `irm … | iex` or `curl … | sh`. The PowerShell installer checks no sum, and uv runs `infra` and installs Checkov before `infra` can check anything. Download the release archive and check it in one of two ways before you unpack it.

| System | Archive | sha256 (from `sha256.sum` of release 0.13.7, read 2026-11-12) |
| --- | --- | --- |
| Windows x64 | `uv-x86_64-pc-windows-msvc.zip` | `0cdc5b38fe5a8168ed6a25814f5ba43c21d313dd3187314fccb37b7cec46e021` |
| Linux x64 (also WSL) | `uv-x86_64-unknown-linux-gnu.tar.gz` | `c5221ff41b7892bfc223543883600125f6a47fe845093e0f5bdff4f359196d83` |
| macOS arm64 | `uv-aarch64-apple-darwin.tar.gz` | `81b811b57e4624df7ed3aac148e0359100d9962f3d9dce00aec533dc2e086731` |
| Linux arm64 (read 2026-12-21) | `uv-aarch64-unknown-linux-gnu.tar.gz` | `71279f8d3c67241e807b9d8db872d1bf541579fb9f08b7d1eb1682196d1e57dc` |

- **The sum in the table:** the sums are stored in this repository, so a replaced release does not pass. CI checks the same sums every time it runs uv.
- **The release attestation:** needs `gh` 2.102.0 or newer. The command checks that uv's release workflow built the archive from the branch `main`:

  ```bash
  gh attestation verify <archive> --repo astral-sh/uv --signer-workflow astral-sh/uv/.github/workflows/release.yml --source-ref refs/heads/main
  ```

Windows (PowerShell):

```powershell
$a = "uv-x86_64-pc-windows-msvc.zip"
$sum = "0cdc5b38fe5a8168ed6a25814f5ba43c21d313dd3187314fccb37b7cec46e021"   # from the table
$bin = "$env:USERPROFILE\.local\bin"                # add it to PATH if it is not there
Invoke-WebRequest "https://github.com/astral-sh/uv/releases/download/0.13.7/$a" -OutFile $a
# Check, directory and installation in one statement: with a wrong sum nothing is created.
if ((Get-FileHash $a -Algorithm SHA256).Hash -eq $sum) { New-Item -ItemType Directory -Force $bin | Out-Null; Expand-Archive $a -DestinationPath $bin -Force } else { Write-Error "sha256 mismatch: do not install $a" }
```

Linux and WSL (on macOS use `uv-aarch64-apple-darwin.tar.gz`, its sum from the table, and `shasum -a 256 -c` instead of `sha256sum -c`):

```bash
a=uv-x86_64-unknown-linux-gnu.tar.gz
curl -LO "https://github.com/astral-sh/uv/releases/download/0.13.7/$a"
# One line with &&: with a wrong sum nothing happens; mkdir -p creates ~/.local/bin (add it to PATH).
echo "c5221ff41b7892bfc223543883600125f6a47fe845093e0f5bdff4f359196d83  $a" | sha256sum -c && mkdir -p ~/.local/bin && tar -xzf "$a" && install -m 0755 "${a%.tar.gz}/uv" "${a%.tar.gz}/uvx" ~/.local/bin/
```

Use only `uv`, never `pip`.

## First run

Everything below is offline and needs no cloud account. The example client repository is one of the test fixtures.

Clone the repository first; the commands assume its directory is called `infra-agent`:

```bash
git clone https://github.com/berthkit/infra-agent.git
cd infra-agent
```

```bash
uv sync --locked
cp -r tests/fixtures/tenancy/valid/s3 ../demo
cd ../demo
uv run --locked --project ../infra-agent infra validate --project shop --env dev
uv run --locked --project ../infra-agent infra spec show --project shop
```

The first `--project` is uv's: the directory of this clone. `validate` prints one line with a hash for each valid stage. Break a value in `projects/shop/envs/dev/stages/data/spec.yaml` and run it again to see a finding with its code and place.

For a repository of your own, run `infra init` in an empty directory, then write [`client.yaml`](https://github.com/berthkit/infra-agent/blob/main/docs/formats/client.md) and [`project.yaml`](https://github.com/berthkit/infra-agent/blob/main/docs/formats/project.md).

The external tools (OpenTofu, tflint, Conftest, Infracost and Checkov) are not needed for this. `infra doctor` shows what is installed, and `infra tools install` installs the pinned versions after checking their sums. A [container image](https://github.com/berthkit/infra-agent/blob/main/docker/README.md) has all of them.

## Documentation

- [Commands](https://github.com/berthkit/infra-agent/blob/main/docs/commands/README.md): options, exit codes, `--json`
- [Codes](https://github.com/berthkit/infra-agent/blob/main/docs/codes.md): every finding and what to do about it
- [File formats](https://github.com/berthkit/infra-agent/blob/main/docs/formats/README.md): `client.yaml`, `project.yaml`, `spec.yaml`, the decision log
- [Platform catalogue](https://github.com/berthkit/infra-agent/blob/main/docs/catalog.md): what each platform supports
- [Design](https://github.com/berthkit/infra-agent/blob/main/docs/design.md): the main decisions and what was rejected
- [Contributing](https://github.com/berthkit/infra-agent/blob/main/CONTRIBUTING.md) and [security](https://github.com/berthkit/infra-agent/blob/main/SECURITY.md)

External pull requests are not accepted yet.

## Rights

Copyright © 2026 Jakub Napieraj. All rights reserved. The source is published for transparency. No license is granted yet; an open source license is planned for the first public release.
