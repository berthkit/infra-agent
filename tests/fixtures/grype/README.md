# Grype reports for the tests of the gate

Cut out of real reports of Grype 0.121.3. Grype for Windows came from `grype_0.121.3_windows_amd64.zip` with the sum `3007a5af…900c18` from `grype_0.121.3_checksums.txt`, whose signature `cosign verify-blob` checked. Vulnerability database: v6.1.10, built 2026-11-12T06:20:58Z.

| File | Scan | Command |
| --- | --- | --- |
| `base-image.json` | the base image from the registry, without a Docker daemon | `grype registry:python:3.14.10-slim-trixie@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f -o json=…` |
| `base-image.table.txt` | the same image | `… --only-fixed --fail-on high -o table=…` |
| `binaries.json` | a directory with the `linux_amd64` binaries of tofu 1.13.9, Conftest 0.71.1 and Infracost 0.10.47 | `grype dir:bins -o json=…` |
| `binaries.table.txt` | the same directory | `… --only-fixed --fail-on high -o table=…` |

Differences from the raw reports:

- **`matches`:** only chosen matches are left, with their fields unchanged. Image: `zlib1g`, `python`, `openssl` (type `binary`), `gzip` with an empty `fix.state`, one `wont-fix` (`perl-base`) and one `not-fixed` (`libc-bin`). Binaries: `brotli`, `x/net`, stdlib, `grpc`, `go-jose`, `klauspost`, and two entries each of Medium and Unknown.
- **Tables:** the rows with the same package, version and identifier are left.
- **Data of the author's host:** `descriptor.configuration` is empty, `descriptor.timestamp` has a fixed value and `descriptor.db.status.path` has no local path. The gate does not read these fields.
