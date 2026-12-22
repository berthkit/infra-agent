# Refreshing tools.lock.yaml

`src/infra/adapters/tools/tools.lock.yaml` pins the versions and sha256 sums of the external tools that `infra doctor` and the container image use. The generator `python -m infra.adapters.tools._lockgen` builds this file from the publishers' releases. Before it trusts an archive, it checks its signatures and attestations. It does the same for the Checkov lock, `src/infra/adapters/tools/checkov.requirements.txt`, and for the pins in `docker/Dockerfile`.

Run it from the root of the repository:

```bash
uv run --locked python -m infra.adapters.tools._lockgen                         # --check: compares, writes nothing
uv run --locked python -m infra.adapters.tools._lockgen --write --set tofu=<version>   # a bump: its own commit
uv run --locked python -m infra.adapters.tools._lockgen --write --refresh-images     # new image digests
```

| Code | Meaning |
| --- | --- |
| 0 | `--check`: the files equal the generator's result; `--write`: the files are written |
| 1 | the generator could not work: network, no `gh`, `gpgv` or `uv`, `gh` older than 2.102.0, a host outside the platforms of the lock (`darwin_arm64`, `linux_amd64`, `linux_arm64`, `windows_amd64`; the generator was not tried on macOS yet), wrong arguments |
| 2 | something was not verified (a signature, an attestation, a sum), or `--check` found a difference |

When something is not verified, no file is written. `--write` is atomic and starts only after every check has passed.

## Requirements

- **`gh` 2.102.0 or newer, logged in** (`gh auth login`). In older versions `gh attestation verify` could be bypassed: `--signer-workflow` was matched only against the beginning of the identity.
- **`gpgv`:** on Linux from the package `gpgv`, on Windows from Git for Windows (`C:\Program Files\Git\usr\bin` in PATH).
- **`uv`:** for the Checkov lock.
- **Network:** the GitHub API, downloads from `github.com` and PyPI, Rekor and TUF of Sigstore.
- **Disk:** about 500 MB in `~/.cache/infra-lockgen` (`--cache` changes the directory). A cached file is used only when it has the sum the API announces.

The generator downloads cosign 3.1.4 itself and checks it twice: with a sum pinned in the code and with the attestation of its release (`gh release verify-asset`).

## What is checked

Every mechanism is required, and there is no flag to skip one. The trust anchors are in `_lockgen/sources.py` and `_lockgen/keys/`, so a change of them is reviewed like code.

| Tool | Checks |
| --- | --- |
| every archive | sha256 of the download = `digest` in the GitHub API = the line in the publisher's file of sums |
| OpenTofu | GPG of `SHA256SUMS` (key `E3E6E43D…9F80` from `get.opentofu.org`); cosign of `SHA256SUMS` with the identity `release.yml@refs/heads/v<major>.<minor>`; every name in `SHA256SUMS` contains the version |
| tflint | cosign of `checksums.txt` with the identity `release.yml@refs/tags/v<version>`; release attestation of every archive |
| AWS ruleset | release attestation of every archive; GPG of `checksums.txt` with the key built into tflint |
| Conftest | SLSA attestation of every archive from the workflow `release.yaml` and the ref `refs/tags/v<version>` |
| Infracost | release attestation of every archive |
| Checkov | sha256 of the wheel = `digests.sha256` of PyPI; PEP 740: repository `bridgecrewio/checkov`, workflow `build.yml` and environment `release` in the signing certificate |
| tini (`docker/Dockerfile`) | address from `TINI` in `sources.py`; GPG of the binary (subkey `595E85A6…A9B7`, primary key `6380DC42…A4E5`); sha256 of the download = the publisher's `.sha256sum` = `ADD --checksum` |
| uv image | SLSA attestation of the digest in the Dockerfile: `astral-sh/uv`, workflow `publish-docker-image.yml`, `refs/heads/main` |
| base and frontend | the index fetched by the pinned digest (sha256 of the content = digest, type index) has `org.opencontainers.image.version` equal to the tag |

- **Why the names matter for tofu:** its cosign identity names a branch, not a tag, so the signed sums of another 1.13.x release would pass too. Only the names of the archives in that file tie the version.
- **An expired key of the ruleset:** the PGP key built into tflint expired on 2023-05-01, and the publisher still signs with it. The generator accepts `EXPKEYSIG` only for that one pinned pair (subkey `1780244F…2FE9`, primary key `2DA7A4B1…FB65`), never a revoked key or an expired signature. The release attestation is required regardless.
- **The environment of Checkov:** `pypi-attestations` 0.0.31 does not check it, so the generator reads the extension `1.3.6.1.4.1.57264.1.23` of the certificate itself.

## Image pins

The generator reads `# syntax`, `ARG PYTHON_IMAGE`, `ARG UV_IMAGE` and the two `ADD --checksum` of tini from `docker/Dockerfile`. Each pin must occur exactly once; every other byte stays as it is.

- **Image digests:** Docker rebuilds official images under the same tag. `--check` then prints `image … stale: registry has sha256:…` without changing the exit code. Only `--write --refresh-images` writes a new digest, and never together with `--set`. A new tag, such as a newer Python, is written into the Dockerfile by a person; `--write --refresh-images` then fetches its index and requires the version to equal the tag. Without `--refresh-images` an old digest with a new tag is exit code 2.
- **Registries:** manifests from `registry-1.docker.io` and `ghcr.io` with an anonymous read-only token, without redirects, up to 1 MB.
- **tini:** for the same version the generator never overwrites the sum in the Dockerfile, because that file is a third, independent source; another sum is exit code 2. To bump tini, change `TINI.version` in `sources.py`, then run `--write`.

The limits of these checks are in [docker/README.md](../docker/README.md).

## The Checkov lock

The generator rebuilds `checkov.requirements.txt` with the command in the header of that file: through `uv --no-config`, with the input on stdin, with the `--exclude-newer` date of the header, and with `checkov.overrides.txt`. It accepts only the markers `sys_platform` and `implementation_name` in the form `== '…'` or `!= '…'`, because `infra doctor` checks the installed packages by those markers.

A new version of Checkov needs a new date:

```bash
uv run --locked python -m infra.adapters.tools._lockgen --write --set checkov=<version> --checkov-exclude-newer YYYY-MM-DD
```

### Override

`checkov.overrides.txt` replaces a dependency that Checkov pins when the publisher has no version with a security fix. Each entry has its reason and the condition for its removal in a comment.

An override is a combination the publisher never tested, so each entry needs a proof that Checkov finds the same things. The proof is `test_checkov_with_the_locked_asteval_matches_the_recorded_results` in `tests/tools/test_real_tools.py`: Checkov from the lock scans `tests/fixtures/checkov/` and its results must equal `expected.json`, recorded before the override. It runs in the job `image`.

Remove an entry when a new version of Checkov pins the fixed dependency, and run `--write` in a commit of its own.

## Minimum tofu of a client

A client who runs an execution package with their own `tofu` needs at least the line 1.12, in the newest patch the tool knows. The minimum patch of each line must contain opentofu#4811: without it an interrupted first `apply` on a local backend loses resources from the state (opentofu#4809, a regression since 1.11.0). These numbers are in no other page.

| Line | Minimum patch | Source |
| --- | --- | --- |
| 1.12 | 1.12.14 | release v1.12.14 with the fix of GHSA-6v8p-grxf-g7q5; has #4811 since 1.12.12 (read 2026-12-17) |
| 1.13 | 1.13.12 | release v1.13.12 with the fix of GHSA-6v8p-grxf-g7q5; has #4811 since 1.13.9 (read 2026-12-17) |

When you bump `tofu`, look at the newest patches of both lines (`gh release list -R opentofu/opentofu`) and update this table in the same commit.

## The provider lock of a stage

`PROVIDER_LOCKS` in `src/infra/domain/render/providers.py` holds the sums that the render writes into `.terraform.lock.hcl` of a stage. The golden file `tests/golden/render/stack/.terraform.lock.hcl` is the output of `tofu providers lock`, not of the render. A maintainer makes it when the version of a provider or of `tofu` changes. An external PR that changes it is not taken unless a maintainer repeats the steps. The version of `hashicorp/aws` must be the one of `providers.lock.hcl` in `infra-modules`.

1. In an empty directory, write a `versions.tf` that requires the provider at `AWS_PROVIDER_VERSION` and nothing else. Put the `tofu` of `tools.lock.yaml` first on `PATH`: the first command must print the `binary` sum of your platform there. Run it without credentials, with an empty home, in an environment that keeps only `PATH`, a temporary directory and `SYSTEMROOT`, which `tofu` needs on Windows. The commands run as written in bash on Linux and in Git Bash on Windows:

   ```bash
   sha256sum "$(command -v tofu)"
   mkdir home tmp && : > home/tofurc
   env -i PATH="$PATH" SYSTEMROOT="$SYSTEMROOT" TEMP="$PWD/tmp" TMP="$PWD/tmp" TMPDIR="$PWD/tmp" \
     HOME="$PWD/home" TF_CLI_CONFIG_FILE="$PWD/home/tofurc" OPENTOFU_ENFORCE_GPG_VALIDATION=true \
     tofu providers lock -platform=linux_amd64 -platform=linux_arm64 -platform=windows_amd64 -platform=darwin_arm64
   sha256sum .terraform.lock.hcl
   ```

   Each platform must be reported `signed`. Without the variable, `tofu` also writes the `h1:` sums of the other platforms, which the registry reports and nobody checked. The test then finds more than four `h1:`.
2. Download `terraform-provider-aws_<version>_SHA256SUMS` and its `.sig` from the release that the registry of OpenTofu names (`opentofu/terraform-provider-aws`, not `releases.hashicorp.com`). Check them with `gpgv` and the key file of `TOFU_KEY` in `src/infra/adapters/tools/_lockgen/sources.py`, which `gpgv` reads only after `gpg --dearmor`. The key in the line `using RSA key` must be the whole fingerprint of that pin, not only the 16 characters of the `signed` line. The set of `zh:` sums of the lock must equal the sums of the file, so `diff` prints nothing. In the same directory, with `AGENT` set to your clone of this repository:

   ```bash
   AGENT=~/infra-agent
   V="$(sed -n 's/^  version *= "\(.*\)"$/\1/p' .terraform.lock.hcl)"
   F="terraform-provider-aws_${V}_SHA256SUMS"
   curl -fsSLO "https://github.com/opentofu/terraform-provider-aws/releases/download/v$V/$F"
   curl -fsSLO "https://github.com/opentofu/terraform-provider-aws/releases/download/v$V/$F.sig"
   gpg --dearmor < "$AGENT/src/infra/adapters/tools/_lockgen/keys/opentofu.asc" > key.gpg
   gpgv --keyring ./key.gpg "$F.sig" "$F"
   diff <(grep -o 'zh:[0-9a-f]*' .terraform.lock.hcl | cut -c4- | sort) <(cut -d' ' -f1 "$F" | sort)
   ```
3. Copy the lock to the golden file. Put its sums into `PROVIDER_LOCKS`, and write the command, the version of `tofu`, the key, the sha256 of the file and the date in the comment above the constant.
4. The reviewer repeats steps 1 and 2 and compares the sha256 of the result with the golden file. Nobody can check a sum by eye, and the tests of a PR bind only the sums of `linux_amd64` and `windows_amd64` to a signed archive ([CONTRIBUTING.md](../CONTRIBUTING.md#what-ci-ok-does-not-protect)).
5. A PR does not run macOS: run it on the branch by hand (`gh workflow run macos-weekly.yml --ref <branch>`) or read the next weekly run. Until CI rebuilds the provider lock itself, the reviewer rebuilds it by hand as in step 4. The first weekly run after the merge confirms `linux_arm64` (`test-weekly`, `image-arm64`).

## In a pull request

A PR that changes anything in `src/infra/adapters/tools/` or `docker/Dockerfile` runs `--check --fail-on-stale` in the job `lockgen`, which `ci-ok` requires. A sum or a repository changed by hand therefore makes the PR red. In other PRs the steps of the job are skipped. `ci.yml` does not start after a merge, so the weekly run checks the lock files on `main`.

Every job `test` also checks offline that the lock names the repositories, archives, binaries and the Checkov wheel that `sources.py` gives. It does not check sums, because that needs the network.

Both checks read `sources.py` from the branch of the PR, so a consistent change of an anchor and the lock passes. Only a person's review protects against that ([CONTRIBUTING.md](../CONTRIBUTING.md#what-ci-ok-does-not-protect)).

## Weekly run

`.github/workflows/weekly.yml` runs `--check --fail-on-stale` every week. `--fail-on-stale` works only with `--check` and gives exit code 2 when the tag of the base image, uv or the frontend points at another digest than the pinned one. The files can still be identical; refresh the image with `--write --refresh-images`.

### Image vulnerability scan

The job `image-scan` builds the amd64 image and scans it with Grype, pinned by the sum of its archive. Grype only writes JSON; `.github/scripts/grype_gate.py` decides.

**The job is red when:**

- there is a High or Critical finding whose library has a fix, without a valid exception;
- an exception has expired or has a wrong format;
- the report is broken or is not about a Debian 13 image;
- Grype hid a finding with a rule from outside the gate;
- the report has a severity or a state of a fix that the gate does not know.

**The report:** the summary of the job has a table of findings with a fix (path in the image, package, version, identifier, exception) and a full table of all matches. The report and both tables are made also when the file of exceptions has wrong or expired entries, so a review sees everything at once. The column of the exception shows `until <date>` for a valid one, `expired <date>` for an expired one and `none` without one. An expired exception covers nothing.

**What to do with a red job:**

1. **A tool of the lock has a newer release with the fix:** bump it (`--write --set <tool>=<version>`, its own commit).
2. **The base image has a new digest:** run `--write --refresh-images`, also in its own commit. A new tag is written into `docker/Dockerfile` by hand.
3. **Nobody has released a fix yet:** add an exception in `.github/grype-ignores.toml`. It names `id`, `package` and `path` exactly as the report does, and a `reason` with the source of the decision. Use the CVE as `id` when the report has one: Grype renames GO- identifiers to GHSA-, and an exception with the old one covers nothing. It has the dates `reviewed` and `expires`, at most 30 days apart.

### Review of the scan exceptions

Exceptions live in two files: `.github/grype-ignores.toml` (the image scan) and `.github/pip-audit-ignores.toml` (Python dependencies). Review both every 4 weeks, at the latest on the earliest `expires` in either file. Nothing warns before that day: from the next day an expired `pip-audit` entry fails `lint` in every PR, and an expired Grype entry fails the next weekly scan. Put the date of the next review in a calendar when the PR is merged.

A review is one PR with one round of review and no task plan:

1. **Base image.** Compare the tag in `ARG PYTHON_IMAGE` with the tags that are still built:

   ```bash
   gh api repos/docker-library/official-images/contents/library/python -H "Accept: application/vnd.github.raw" | grep slim-trixie
   ```

   `lockgen` cannot show a newer tag: it compares only the digest of the pinned one, so a tag that is no longer built stays `current`. Write a new tag by hand, then run `--write --refresh-images`.
2. **Tools with exceptions.** Look for a release that has the fix (`gh release list -R <owner>/<repo>`). Bump with the generator, in its own commit, with the result of `--check` in the PR.
3. **Scan.** Run the weekly workflow on the branch (`gh workflow run weekly.yml --ref <branch>`), or the commands of its `image-scan` job locally. Scan again on the day of the merge if the last scan is older: the vulnerability database changes every day.
4. **Every exception on its own:** remove it, bump the tool, or extend it. To extend it, check that day: the publisher's releases, the issue in `reason`, whether the vulnerability is known to be exploited (CISA KEV), and what `infra` runs the tool for. A new date alone is not a review.
5. **A new High or Critical finding without a fixed release:** a new exception needs an analysis in `reason` of whether `infra` can reach the code, and the explicit decision of a maintainer in the PR. An agent never adds one by itself.
6. **The entry:** the CVE id when the report has one, the id Grype shows in `reason`, one `reviewed` date in the whole Grype file (the day of the checks), `expires` at most 30 days later (`pip-audit` entries: at most 180).
7. **The PR** has a table of the decisions, one row for each exception with the Critical ones marked, and says whether the scan covered the whole image. A maintainer accepts that table before the merge, also when it only extends exceptions: every row accepts a risk. The rules for merging stay the same.
8. **After the merge,** read the next weekly run.

This short path is not enough, and a task with a plan is needed, for:

- any bump of `tofu`;
- a bump of another tool that changes its major or minor version, or code or tests other than the expected versions;
- a bump of a tool that has to pass the evaluations and the tests of the OpenTofu modules, once they exist;
- a change of the gate, of its 30 days or of the trust anchors;
- a merge without a green `ci-ok`;
- a vulnerability that is known to be exploited or that `infra` can reach;
- the first use of `tofu` or Conftest for anything but their version: the exceptions rest on that, so judge each of them again first.

## Tests

```bash
uv run --locked pytest tests/tools/lockgen                                   # offline, also in CI
INFRA_NETWORK_TESTS=1 uv run --locked pytest tests/tools/lockgen/test_network.py   # the real verifiers
```

The offline tests run the real `gpgv` on recorded signatures. On Ubuntu in CI `INFRA_REQUIRE_GPGV=1` turns a missing `gpgv` into a failure instead of a skip. The network test runs every mechanism twice: on a real release, and on a copy with one more byte, which must be rejected.
