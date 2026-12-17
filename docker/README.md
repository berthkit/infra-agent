# Container image of `infra`

The image has `infra` and all external tools in the versions of `src/infra/adapters/tools/tools.lock.yaml`. It runs on `linux/amd64` and `linux/arm64`. On a Mac with an M-series processor Docker Desktop runs the `linux/arm64` variant natively. No image is published yet: build it yourself.

## Build and run

```bash
docker build -f docker/Dockerfile -t infra-agent .
docker run --rm infra-agent                    # infra doctor, expected exit code 0
docker run --rm infra-agent --version
docker run --rm -v "$PWD:/work" infra-agent <command>
```

Recommended hardening, everything works with it:

```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges infra-agent
```

`--read-only` needs a writable `/tmp` (`--tmpfs /tmp`). Without it `doctor` ends with `CLI-INTERNAL-001`.

## What is in the image

| Part | Source | Check |
| --- | --- | --- |
| base `python:3.14.*-slim-trixie` (exact tag in `ARG PYTHON_IMAGE`) | Docker Hub | digest in `ARG PYTHON_IMAGE`; generator: the index behind the digest has the version of the tag (no signature of the publisher) |
| `uv` 0.13.7 (only for the build) | `ghcr.io/astral-sh/uv` | digest in `ARG UV_IMAGE`; generator: SLSA attestation of the workflow `publish-docker-image.yml` on `main` |
| `infra` and its dependencies | a wheel of this repository, dependencies from `uv.lock` | `--require-hashes` |
| tofu, tflint, the AWS ruleset, Conftest, Infracost | archives of GitHub releases | `python -m infra.adapters.tools._fetch`: sums of the archive and of the binary from `tools.lock.yaml` |
| Checkov | PyPI, its own venv `/opt/checkov` | `src/infra/adapters/tools/checkov.requirements.txt`, `--require-hashes`, wheels only |
| tini 0.19.0 (init) | GitHub release | `ADD --checksum`; generator: GPG with a pinned pair of keys and the publisher's `.sha256sum` |

The image runs as the user `10001`. `ENTRYPOINT` is `tini -g -- infra`, and the default command is `doctor`. `TINI_SUBREAPER=1` silences a warning of tini with `docker run --init`. The generator `python -m infra.adapters.tools._lockgen` checks all pins ([docs/tools-lock.md](../docs/tools-lock.md)).

**Limits:**

- **The base and the Dockerfile frontend have no signature of the publisher.** A refreshed digest is as trustworthy as TLS and the Docker Hub account at the moment it was read. So only `--write --refresh-images` changes a digest, in a reviewed commit of its own.
- **The attestation of the uv image** proves where the image was built, not which version of uv it contains. The tag in ghcr.io ties the version at the moment of the refresh.
- **The signature of tini** uses SHA-1, so the publisher's `.sha256sum` file is the second source.

## The target `test`

```bash
docker build -f docker/Dockerfile --target test -t infra-agent-test .
docker run --rm -e INFRA_REAL_TOOLS=1 infra-agent-test    # pytest -q -rs in the container
bash docker/check-interrupt.sh infra-agent                 # docker stop during doctor
```

## Refreshing the Checkov lock

The generator refreshes it together with `tools.lock.yaml`, with a new date for `--exclude-newer`:

```bash
uv run --locked python -m infra.adapters.tools._lockgen --write --set checkov=<version> --checkov-exclude-newer <YYYY-MM-DD>
```

`--check` proves that the lock in the repository can be rebuilt byte for byte. Overrides are described in [docs/tools-lock.md](../docs/tools-lock.md#override). The image installs the lock with `--no-deps`, so the version of an override is installed despite Checkov's own pin.

## Build cache

You never need to clear the cache by hand: the key of each layer covers everything it is made from. Locally every change in `src/` therefore downloads the archives of the tools again.
