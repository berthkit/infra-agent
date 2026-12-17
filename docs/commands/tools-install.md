# infra tools install

Installs on this host the tools of `src/infra/adapters/tools/tools.lock.yaml`: OpenTofu, tflint, the AWS ruleset of tflint, Conftest, Infracost and Checkov. Every download is checked against the lock before anything is put in place. On a mismatch nothing is installed. At the end it runs `infra doctor` for the installed tools.

```bash
uv run --locked infra tools install                 # all tools
uv run --locked infra tools install tofu tflint     # only these
uv run --locked infra tools install --bin-dir ~/bin
uv run --locked infra --json tools install
```

Platforms: `darwin_arm64` (macOS on Apple Silicon), `linux_amd64`, `linux_arm64`, `windows_amd64`. On another platform the command ends with `TOOL-PLATFORM-001`; use the container image ([doctor.md](doctor.md#container-image)).

## What and where

| Tool | Place |
| --- | --- |
| `tofu`, `tflint`, `conftest`, `infracost` | `--bin-dir`, default `~/.local/bin` on every system (on Windows with `.exe`); Infracost under the name `infracost` |
| the AWS ruleset | the plugin directory of tflint: `TFLINT_PLUGIN_DIR` or `~/.tflint.d/plugins` |
| Checkov | an environment in the data directory of `infra`: `$XDG_DATA_HOME/infra/checkov-<version>` (default `~/.local/share/infra/…`), on Windows `%LOCALAPPDATA%\infra\checkov-<version>`. On Linux and macOS also the link `<bin-dir>/checkov`. `infra doctor` looks for Checkov first on PATH, then in this directory |

The command changes neither PATH nor the configuration files of the shell, and needs no administrator rights. When `--bin-dir` is not on PATH, the tools are installed, but the command ends with `TOOL-INSTALL-002` and asks you to add the directory; `doctor` does not run.

## How it works

1. **Preparation.** For every tool from an archive whose installed file does not have the checksum of the lock:
   - download from the release on GitHub (redirects only to GitHub hosts, limit 512 MB);
   - check the sha256 of the archive;
   - take the binary out by its name in the lock, in memory, and check its checksum;
   - write a temporary file next to the target (`.<name>.infra-tmp-…`).

   A tool that already has the checksum of the lock is skipped without a download (`already_ok`). At the end of the preparation comes Checkov: a uv environment built directly in the target directory and checked as in `doctor` (`TOOL-ENV-001`). An environment that already passes this check stays unchanged.
2. **Commit.** Each temporary file replaces the target (`os.replace`: a new file, not an overwrite in place). Old versions of Checkov in the data directory of `infra` are removed.

The first error in the preparation ends the work. The temporary files, the new Checkov environment and the empty directories of this run are removed, and an earlier environment that was set aside comes back. Nothing downloaded is run before its checksum is checked. At most one installation runs at a time (the lock file `.infra-install.lock` in the data directory).

## Checkov and uv

Checkov is installed by uv from PATH, in the version required by `required-version` in `pyproject.toml` (checked with `uv --version`):

```text
uv -q venv <directory> --python 3.14 --managed-python --no-config
uv -q pip install --python <directory> --no-config --require-hashes --only-binary :all: --no-deps -r <the Checkov lock in the infra package>
```

uv runs with a clean environment (`infra` passes no `UV_*` variables), so a company mirror of PyPI set in `UV_INDEX_URL` does not work. `XDG_DATA_HOME` is passed, and a proxy through `HTTPS_PROXY`. On the first installation uv can download a managed Python 3.14 from `releases.astral.sh`.

Hosts the command connects to: `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` (archives), and through uv `pypi.org`, `files.pythonhosted.org` and `releases.astral.sh`.

## Codes

Severity `error` and exit code 1 unless the row says otherwise. After a successful installation the findings of `infra doctor` are added to the result.

| Code | When | What to do |
| --- | --- | --- |
| `TOOL-CHECKSUM-002` | blocked, exit code 2: the downloaded archive or the binary in it has another checksum than the lock, or uv rejected the hash of a Checkov package; nothing was installed | do not retry and do not install by hand: the release or the package may have been replaced. Report it and check the lock with the generator (`--check`, [tools-lock.md](../tools-lock.md)) |
| `TOOL-DOWNLOAD-001` | the download failed: network, HTTP, a redirect outside GitHub, the size limit, a TLS certificate | check the network and `HTTPS_PROXY`; for a certificate error set `SSL_CERT_FILE`; run again |
| `TOOL-INSTALL-001` | a file or directory cannot be written, moved or replaced (permissions, a running file or Checkov on Windows, a data directory that is a file), uv is missing, has a version outside the required range, cannot be started or took longer than 600 s, an error of uv, another installation is running. The message gives the path | close the programs that use the tool, check the permissions of the directory, install uv in the version in the message; run again |
| `TOOL-INSTALL-002` | `--bin-dir` is not on PATH; the tools are installed, `doctor` did not run | the message gives the command for the current shell (`export PATH="<directory>:$PATH"`, in PowerShell `$env:Path = "<directory>;" + $env:Path`); add it to the profile of your shell too and run `infra doctor` |
| `TOOL-INSTALL-003` | warning, every system: the first `checkov` on PATH (the one `doctor` will judge) is outside the data directory of `infra`, for example the shim of `uv tool install` in `~/.local/bin`; on Linux and macOS also a missing link `<bin-dir>/checkov`, because another file is there or the link could not be created. One message per file. The tools are installed and `doctor` runs | if it is an old installation, remove it (for example `uv tool uninstall checkov`; on Windows the message also names `checkov.cmd` next to the shim), then on Linux and macOS run `infra tools install`; you can keep an environment built by hand from the lock, because `doctor` checks exactly that file |
| `TOOL-ENV-001` | blocked, exit code 2: the new Checkov environment differs from the lock; nothing was installed | see [doctor.md](doctor.md#checkov) |
| `TOOL-PLATFORM-001` | a system or architecture outside the lock | use the container image |

## --json

`data`:

| Field | Type | Description |
| --- | --- | --- |
| `platform` | text | the platform of the lock |
| `bin_dir` | text | the directory of the binaries |
| `tools` | list | `name`, `version`, `path`, `action` (`installed` or `already_ok`), sorted by name; empty when the preparation failed |
| `doctor` | list or `null` | as `data.tools` of `infra doctor --json`; `null` when `doctor` did not run (an installation error or `TOOL-INSTALL-002`) |
