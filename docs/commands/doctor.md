# infra doctor

Checks that the external tools are installed in the versions and with the checksums of `src/infra/adapters/tools/tools.lock.yaml`. It works locally and without network, changes nothing and writes no files.

```text
infra doctor [--json]
```

| Exit code | Meaning |
| --- | --- |
| 0 | all tools match the lock |
| 2 | at least one wrong checksum (`TOOL-CHECKSUM-001`), wrong version of Checkov (`TOOL-VERSION-001`) or Checkov environment that does not match the lock (`TOOL-ENV-001`), and no errors |
| 1 | at least one error: a missing tool (`TOOL-MISSING-001`), a file without the read permission (`TOOL-READ-001`), no version in the output of the probe (`TOOL-VERSION-002`), an unsupported platform (`TOOL-PLATFORM-001`) or a failure to run the tool (another `TOOL-…` code) |

Without `--json` stdout has the table `tool  expected  found  status`, and problems go to stderr. With `--json` the field `data` has `infra_version`, `platform` and `tools` (a list of `name`, `expected`, `found`, `path`, `status`, sorted by name). On an unsupported platform `data` is `null`, and the only finding is `TOOL-PLATFORM-001`.

| `status` | Meaning |
| --- | --- |
| `ok` | the checksum matches the lock (checkov: the environment matches the lock and the version matches) |
| `missing` | no file on PATH or in the plugin directory |
| `unreadable` | the file cannot be read, so it has no checksum |
| `wrong_environment` | the `checkov` script or its environment differs from the Checkov lock (`TOOL-ENV-001`) |
| `wrong_version` | the Checkov probe showed another version (only Checkov: a tool from an archive with a wrong checksum is not run) |
| `wrong_checksum` | the checksum does not match the lock; the file is not run, `found` = `null` |
| `no_version` | the checkov probe printed no version |
| `runner_error` | the checkov probe did not work (a `TOOL-…` code of the failed run) |

## How it checks

1. **The checksum first.** The binary on PATH (for the ruleset: the file in the plugin directory of tflint) is hashed with sha256. A matching checksum means the pinned version, so the tool is not run.
2. **A wrong checksum ends the check:** a file that is not the official release is not run, not even with `--version`. `TOOL-CHECKSUM-001` gives the version, the release address, the archive and the checksum to install.
3. The AWS ruleset is never run; only its checksum is checked.
4. Checkov comes from PyPI and has no checksum of its binary, so it is the only tool with a version probe, and the probe runs only after its environment passed the check against the lock ([Checkov](#checkov)). On a mismatch nothing from that environment is run. The probe works in an empty temporary directory, with update checks turned off (`TFLINT_DISABLE_VERSION_CHECK=1`, `INFRACOST_SKIP_UPDATE_CHECK=true`), so configuration files of the client repository and of the home directory have no effect.
5. A problem with one tool does not stop the check of the others.

`doctor` requires exactly the versions in `tools.lock.yaml` (the field `version` of each tool). A client who runs the execution package with their own `tofu` needs at least the line 1.12, in a patch release with opentofu#4811. Older patch releases can lose resources from the state when the first `apply` on a local backend is interrupted (opentofu#4809). The current patch numbers are in [tools-lock.md](../tools-lock.md#minimum-tofu-of-a-client).

## Container image

The simplest way is the image, which has all tools in the versions of `tools.lock.yaml`. It works on `linux/amd64` and `linux/arm64`, also natively on Macs with Apple Silicon:

```bash
docker build -f docker/Dockerfile -t infra-agent .
docker run --rm infra-agent                    # infra doctor, expected exit code 0
```

Hardening, flags and details: [docker/README.md](../../docker/README.md). On a platform outside the lock (`TOOL-PLATFORM-001`) the image is the only way.

## Installing the tools

The simplest: `uv run --locked infra tools install` installs all tools of the lock, checks every download and installs nothing on a mismatch ([tools-install.md](tools-install.md)). The manual steps below describe what the command does, for the case that it cannot be run.

The names of the archives and their checksums (`archive.sha256`) are in `tools.lock.yaml` for every platform. How the lock is made and refreshed (a generator that verifies signatures): [tools-lock.md](../tools-lock.md). The download address is `https://github.com/<repo>/releases/download/<tag>/<archive>`, where `<repo>` and `<tag>` come from the field `release`. Always compare the checksum before you unpack.

### Windows (PowerShell)

```powershell
$bin = "$env:USERPROFILE\.local\bin"   # a directory on PATH
$v = "<version>"                         # tools.tofu.version in tools.lock.yaml
$sum = "<archive.sha256>"                # for windows_amd64 in tools.lock.yaml
$url = "https://github.com/opentofu/opentofu/releases/download/v$v/tofu_${v}_windows_amd64.zip"
Invoke-WebRequest $url -OutFile tofu.zip
# The check, the directory and the installation in one statement: a wrong checksum creates nothing.
if ((Get-FileHash tofu.zip -Algorithm SHA256).Hash -eq $sum) { New-Item -ItemType Directory -Force $bin | Out-Null; Expand-Archive tofu.zip -DestinationPath tofu-unpacked; Copy-Item tofu-unpacked\tofu.exe $bin } else { Write-Error "sha256 mismatch: do not install tofu.zip" }
```

The same for `tflint`, `conftest` and `infracost` (the file `infracost.exe` in the zip).

### Linux, WSL2 and macOS (Apple Silicon)

```bash
bin=~/.local/bin   # a directory on PATH
v=<version>        # tools.tofu.version in tools.lock.yaml
curl -LO "https://github.com/opentofu/opentofu/releases/download/v$v/tofu_${v}_linux_amd64.tar.gz"
# One line with &&: a wrong checksum does nothing; mkdir -p creates the target directory.
echo "<archive.sha256>  tofu_${v}_linux_amd64.tar.gz" | sha256sum -c && mkdir -p "$bin" && tar -xzf "tofu_${v}_linux_amd64.tar.gz" tofu && install -m 0755 tofu "$bin/"
```

On macOS the archive is `tofu_<version>_darwin_arm64.tar.gz`, and `shasum -a 256 -c` checks the checksum. The same for `tflint` (zip, `unzip`) and `conftest`: the check of the checksum, `mkdir -p` and the unpacking always in one line, joined by `&&`. **Infracost:** the binary in the archive is called `infracost-linux-amd64`, `infracost-linux-arm64` or `infracost-darwin-arm64`. Install it under the name `infracost`:

```bash
echo "<archive.sha256>  infracost-linux-amd64.tar.gz" | sha256sum -c && mkdir -p "$bin" && tar -xzf infracost-linux-amd64.tar.gz && install -m 0755 infracost-linux-amd64 "$bin/infracost"
```

### The AWS ruleset of tflint

Unpack `tflint-ruleset-aws_<platform>.zip` (checksum in the lock) to the plugin directory, where `<version>` is `tools.tflint-ruleset-aws.version` in `tools.lock.yaml`:

```text
<plugin directory>/github.com/terraform-linters/tflint-ruleset-aws/<version>/tflint-ruleset-aws(.exe)
```

`<plugin directory>` is `TFLINT_PLUGIN_DIR` if it is set, otherwise `~/.tflint.d/plugins` (on Windows `%USERPROFILE%\.tflint.d\plugins`).

### Checkov

Checkov is installed from PyPI in its own environment, because its dependencies conflict with those of `infra`. The lock with hashes (`checkov.requirements.txt`) is in the `infra` package; the message of `infra doctor` gives its exact path. Installation:

```bash
uv venv ~/.local/share/checkov --python 3.14
uv pip install --python ~/.local/share/checkov --require-hashes --only-binary :all: --no-deps -r <path of the lock from the message>
# on PATH: ~/.local/share/checkov/bin (Windows: ...\checkov\Scripts)
```

`uv tool install` is not supported: it does not enforce hashes, not even with `-c`, and it installs Checkov also when the hash of a wheel in the lock is wrong.

Before `infra` runs anything, it checks the Checkov environment by reading files only:

- the `checkov` script on PATH (after following links) is in `bin` (Windows: `Scripts`) of the environment and in the `RECORD` of Checkov with a matching checksum; `checkov.exe` and `checkov.com` are rejected;
- the first line of the script points to the `python` of the same environment (also the uv launcher `#!/bin/sh`);
- `pyvenv.cfg` has `include-system-site-packages = false` and Python 3.14; on Linux and macOS `bin/python` leads to an interpreter in the directory `home`;
- the installed packages are exactly the pins of the lock for this system (with the markers `sys_platform` and `implementation_name`);
- every file in a `RECORD` is in the environment, is reached by a path without links and has a matching checksum, and `site-packages` has no files outside `RECORD` except `__pycache__/*.pyc`;
- `site-packages` has no link and (on Windows) no junction, not even one that points to a file in `RECORD` or is an entry of it. `infra tools install` builds environments without links.

Every difference is `TOOL-ENV-001` (blocked, exit code 2) with the name of the first file or package that does not match. The check hashes about 9–10 thousand files, so it takes from a few seconds in the image to half a minute on Windows, and up to about 2.5 minutes on the first run after the installation. The result is kept for one run of `infra`.

**What the check does not protect from:** it proves that the environment comes from the lock. It does not protect from someone who can write to the environment or to the base Python: they can change a file together with its line in `RECORD`, hide code in `__pycache__/*.pyc`, and on Windows replace the launcher `python.exe`. The container image protects from this and is the recommended way.

**Another Checkov on PATH.** `doctor` judges the first `checkov` on PATH (`checkov.exe` or `.com` first, then on Windows a file without an extension), and the known location of `infra` only when PATH has none, so it judges the file a person runs by typing `checkov`. The typical case is the shim of `uv tool install checkov` in `~/.local/bin`, the default `--bin-dir` of `infra`. When such a file fails the check and the environment of `infra` in the known location passes, the message of `TOOL-ENV-001` names the file to remove (for example `uv tool uninstall checkov`, on Windows also `checkov.cmd`), and on Linux and macOS also `infra tools install`, which creates the link again.

After the check `infra` runs Checkov with the interpreter of the environment and `-I -m checkov.main` on every system, not the script itself. It does not run `.cmd` files.

The first run of checkov after the installation is slower, because Python compiles the modules: on Windows it took up to 103 s, later runs about 10–25 s. The probe has a timeout of 180 s.

## After the installation

```bash
uv run --locked infra doctor                     # expected exit code 0
INFRA_REAL_TOOLS=1 uv run --locked pytest tests/tools/test_real_tools.py -q
```

The second command runs the real binaries: it checks that they start in the limited environment `infra` gives them, that the probes understand their `--version` output, and on Linux also that the tflint probe starts no plugins from the home directory. It also runs `tofu init` of the generated `backend.tf` and `encryption.tf` in an environment without credentials or network (about 80 s), and the contract test of the reader of `plan.json` (`tests/tools/test_plan_contract.py`, imported by this file; see [plan.json](../plan-json.md)). For `tofu validate` of the generated stage it fetches the AWS provider once from the OpenTofu registry (`tofu providers mirror`, the only run with network), requires the package to be authenticated by its signature and compares the sha256 of the archive with the sum pinned in the tests before any other run uses it; the other runs work without network, with the provider from that mirror. In PowerShell on Windows: `$env:INFRA_REAL_TOOLS = "1"; uv run --locked pytest tests/tools/test_real_tools.py -q; Remove-Item Env:INFRA_REAL_TOOLS`.

**Without network:** disconnect the network and run `infra doctor` again. The result should be the same; the checkov probe shows whether checkov tries to connect. This was checked only in WSL2 (`unshare -rn`), with the same result and time as with network; it was not checked on Windows.

Codes: [TOOL](../codes.md#tool-codes).
