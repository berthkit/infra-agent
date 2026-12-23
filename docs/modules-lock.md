# The lock of modules

`src/infra/modules.lock.yaml` names the package of every module this release of infra renders. `infra render` writes the source of a module from it, `oci://ghcr.io/berthkit/infra-modules//<module>?digest=<digest>`, so a stage always gets the exact package the release was checked with. A module without an entry stops the render with `RENDER-SUPPORT-001`.

```yaml
apiVersion: "infra/v0"
kind: "ModulesLock"
repository: "ghcr.io/berthkit/infra-modules"
modules:
  "aws/s3-bucket":
    tag: "aws/s3-bucket/v0.1.0"
    commit: "<40 hex: the commit of the tag>"
    digest: "sha256:<64 hex: the manifest of the package>"
```

The file ships inside the package of infra. Nothing replaces it: no flag, no variable and no file of a client repository. A broken file is a bug of infra, and every render then ends with exit code 1.

## Writing an entry

Only the generator writes the file. Run it from the root of the repository:

```bash
uv run --locked python -m infra.adapters.tools._lockgen.modules                                # --check: compares, writes nothing
uv run --locked python -m infra.adapters.tools._lockgen.modules --write --set aws/s3-bucket/v0.1.0   # a module or its other version: its own commit
```

`--write` without `--set` adds nothing: it verifies every entry again and writes the file in the generator's bytes, for example after an editor changed its line endings.

| Code | Meaning |
| --- | --- |
| 0 | `--check`: every entry verified and the file equals the generator's result; `--write`: the file is written |
| 1 | the generator could not work: network, no `gh`, `gh` older than 2.102.0, not run from the root of the repository, `--set` without `--write` or with something else than the tag of a release |
| 2 | something was not verified, the file is broken, `--check` found a difference, the tag of an entry now names another commit or digest, or the arguments do not parse (an unknown flag, `--check` with `--write`) |

It needs only `gh` 2.102.0 or newer, logged in. An empty lock is checked without `gh` and without the network.

## What is checked

For every entry, in this order, before anything is written and again on every `--check`:

1. the tag has the form `<platform>/<module>/v<major>.<minor>.<patch>`, and the key of the entry is its module;
2. the commit is the one the tag names in the GitHub API of `berthkit/infra-modules` (an annotated tag is followed once, to a commit);
3. the digest is the sha256 of the manifest under the OCI tag (the git tag with `/` as `_`), read anonymously from `ghcr.io`; the registry's `Docker-Content-Digest` must be the same;
4. `gh attestation verify` accepts the build provenance of that digest, signed by `.github/workflows/release.yml` of `berthkit/infra-modules` for exactly that commit and `refs/tags/<tag>`, on a runner hosted by GitHub;
5. the commit is an ancestor of `refs/heads/main` of `berthkit/infra-modules`: `compare` says `ahead` or `identical` and names the commit as the merge base. A signed package of a commit outside `main` is refused.

The repository, the signing workflow and the patterns are constants of the generator (`_lockgen/modules.py`), never values of the file. `gh attestation verify` reads at most 30 attestations of a digest by default; the generator does not change that limit.

## Rules

- One module, one entry. `--write --set <tag>` with another version of a module replaces its entry and prints `<module>: <old tag> -> <new tag>`, with `(downgrade)` for a lower version. The next `infra render` of a stage with that module warns with [`RENDER-MODULES-001`](codes.md#render-codes).
- The same tag with another commit or digest is a moved tag, and the generator refuses it. That helps the maintainer and is not a security limit: a pull request that edits the file by hand skips it. The limits are the attestation, the ancestor of `main` and the review by a person.
- A new entry is its own commit, made with `--write --set <tag>`, and removes the module from `UNPUBLISHED` in `tests/render/test_modules_lock.py`. That test fails while a module of a catalogue has neither an entry nor a place in `UNPUBLISHED`.
- A pull request that changes `src/infra/modules.lock.yaml` or its reader `src/infra/adapters/modules_lock.py` runs the job `lockgen`, which repeats every check above. The weekly run does the same on `main`.
