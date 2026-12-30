# Contributing

**External pull requests are not accepted yet.** The project has no license, so there are no terms for a contribution. Issues are welcome; report vulnerabilities as described in [SECURITY.md](SECURITY.md).

The rest of this page is for maintainers. Code, comments, CLI messages, commits and documentation are in English.

## Changes

- Every change goes through a branch and a pull request to `main`. Nobody pushes to `main` directly.
- One branch is one task. A bump of a tool version and a change of the documentation each have their own commit.
- Exception: the review of the scan exceptions, every 4 weeks, is a PR without a task plan ([docs/tools-lock.md](docs/tools-lock.md#review-of-the-scan-exceptions)).

Run the checks with `--locked`, so the versions come only from `uv.lock`:

```bash
uv sync --locked
uv run --locked pre-commit install
uv run --locked pre-commit run --all-files
uv run --locked ruff check
uv run --locked ruff format --check
uv run --locked mypy
uv run --locked pytest
```

On Windows also run the tests with warnings about the default encoding; every `open()` without `encoding` then fails:

```powershell
$env:PYTHONWARNDEFAULTENCODING = "1"; uv run --locked pytest; Remove-Item Env:PYTHONWARNDEFAULTENCODING
```

Python 3.14 and 3.15 are supported. 3.15 runs in its own environment and without the group `hooks`, because PyYAML has no wheels for it yet. In PowerShell set and remove `$env:UV_PROJECT_ENVIRONMENT` instead, or the next `uv run` rebuilds that environment for 3.14.

```bash
UV_PROJECT_ENVIRONMENT=.venv-3.15 uv run --locked --python 3.15 --no-group hooks pytest
```

Files have LF line endings (`.gitattributes`). Never commit secrets, `plan.bin`, `plan.json` or state files.

Examples and fixtures hold **made-up data only**: labels such as `account-1` in place of identifiers, sources under `example.com`, and never an export of a real account, also not after a redaction.

## What may be public

- Examples and fixtures are synthetic, with labels in the place of identifiers. They are never an export of a real account.
- The scenarios in `evals/` are a public set.
- Descriptions of pull requests and messages of commits hold no name of a client and nothing of a contract.
- A weakness of code that is already public is not described in the repository, a pull request, a commit or a comment before its fix is released. The commit of the fix names the change of behaviour. A weakness somebody reports goes the way of [SECURITY.md](SECURITY.md).

## Merging

1. **Only with a green `ci-ok` on the current commit of the PR.** It is the one check that counts. It is red when any job is red, cancelled, or skipped without an explicit exception (`.github/scripts/ci_ok.py`).
2. **The branch is not behind `main`.** `ci.yml` does not start after a merge, so `ci-ok` has to come from a branch that contains the current `main`. The ruleset enforces it. To check by hand: the result of this command must be `0`; otherwise merge `main` into the branch and wait for a new `ci-ok`:

   ```bash
   gh api repos/<owner>/<repo>/compare/main...<sha> --jq .behind_by
   ```

3. **A merge commit, no squash and no rebase,** of exactly the commit that passed:

   ```bash
   gh pr merge <number> --merge --match-head-commit <sha>
   ```

4. **An exception** is a decision of a maintainer, written down before the merge, and needs at least one green run of the tests on the merged commit.
5. **Fixes after the last review** get another review, or a written decision that they go without one.

`weekly.yml` checks `main` once a week: vulnerabilities, new releases, the whole matrix `test` (Linux, Linux arm64, Windows and macOS, each with Python 3.14 and 3.15) and the arm64 image. Run the whole `ci.yml` on `main` by hand: `gh workflow run ci.yml --ref main`.

## A new command

A command has exactly one mark from `infra.cli.cloud` under `@app.command`: `cloud_command(aws_guard_ports)` when it touches a client's cloud account, or `local_command("<reason>")` otherwise. A cloud command gets its `session` only after the account guard, and needs the context options and an entry in `CONTEXT_COMMANDS`. `tests/cli/test_command_kinds.py` fails for a command with no mark, with two, or with a decorator above `@app.command`. Only `cli/cloud.py` puts the AWS adapters and the guard together. A group without subcommands has `hidden=True`.

## Layers

The package is a modular monolith with ports and adapters. Dependencies go down only: `cli` → `app` and `adapters` → `ports` → `domain`. `app` and `adapters` never import each other, and `domain` does no I/O.

- **`import-linter` contracts** in `pyproject.toml` hold the layers and keep processes, network, the system, the clock, randomness and cloud SDKs out of `domain/`. `tests/test_layers.py` runs them; by hand: `uv run --locked lint-imports --no-cache`.
- **ruff rules only for `src/infra/domain/`** forbid file access, reading the clock, random UUIDs and `print`.

Do not add exceptions (`ignore_imports`, `# noqa` in `domain/`, `per-file-ignores`): they mean that the boundary is in the wrong place. The test holds an exact copy of the contracts, so a change of them is visible in a review. `__import__` and `input()` in `domain/` are not detected by either mechanism; look for them in a review.

## Lock files and trust anchors

Only the generator writes these files ([docs/tools-lock.md](docs/tools-lock.md)), never a person:

- `src/infra/adapters/tools/tools.lock.yaml`
- `src/infra/adapters/tools/checkov.requirements.txt`
- the pins in `docker/Dockerfile` (image digests and the download of tini)
- `src/infra/modules.lock.yaml`, the lock of modules ([docs/modules-lock.md](docs/modules-lock.md)), read by `src/infra/adapters/modules_lock.py`

`src/infra/adapters/tools/checkov.overrides.txt` is an input of the generator: a person edits it, with a reason and a condition for removal in a comment, then refreshes the Checkov lock.

A bump is its own commit made with `--write`, and the result of `--check` (`identical`) goes into the description of the PR. The trust anchors in `src/infra/adapters/tools/_lockgen/` (`sources.py`, `keys/`, `verify.py`) change in a separate commit that names the source of the new value and the date it was read.

A module gets into the lock of modules by its own commit, made with `python -m infra.adapters.tools._lockgen.modules --write --set <tag>` after the release of the module, and the same commit removes it from `UNPUBLISHED` in `tests/render/test_modules_lock.py`. The same command changes the version of a module that has an entry. The generator refuses a moved tag, the same tag with another commit or digest, but that only helps the maintainer: a hand edit of the file skips it. The limits are the attestation, the ancestor of `main` and the review by a person.

A PR that changes anything in `src/infra/adapters/tools/`, `docker/Dockerfile` or the lock of modules and its reader runs the job `lockgen`, which rebuilds the lock files from the publishers' releases and verifies every package of a module again. When a publisher moved the tag of a base image, `lockgen` is red through no fault of the author: add a commit made with `--write --refresh-images`.

## macOS

macOS does not run in a pull request and is not part of `ci-ok`, because GitHub did not always assign a macOS runner and that blocked merges. `macos-weekly.yml` runs `test (macos-26, 3.14)` (macOS 26, arm64) every Monday and by hand, with the steps of the job `test` of `ci.yml`: the checks, the full `pytest`, `infra tools install`, `doctor` and the tests with the real tools. `weekly.yml` runs macOS with Python 3.14 and 3.15 in its whole matrix.

- **A red weekly run on macOS is a red `main`:** fix it before the next merge.
- **A run that ended `cancelled` without a runner** proves nothing: start it again with `gh workflow run macos-weekly.yml --ref main`.
- **A PR that changes code dependent on the operating system:** a maintainer can run the tests on macOS before the merge with `gh workflow run macos-weekly.yml --ref <branch>`.
- **The steps have three copies:** `test` in `ci.yml`, `test-weekly` in `weekly.yml` and `test-macos` in `macos-weekly.yml`. Change all three together, `timeout-minutes` too; `tests/ci/test_workflow.py` fails when they differ.

The lists of paths are `LOCK_*` and `PLATFORM_*` in `.github/scripts/changes.py`. A new file that depends on the operating system outside those paths fails `test_os_dependent_files_count_as_platform`; add its directory to the list.

When a job of `ci.yml` gets no runner, it ends `cancelled` and `ci-ok` says `test cancelled: cancelled or got no runner: run it again`. Run the failed jobs again. A cell stopped by `timeout-minutes` may be reported as `cancelled` too, and a new run will not help: when its log shows the steps ran until the limit, raise `timeout-minutes`. Never change `ci.yml` or `ci_ok.py` in the blocked PR to get past it. When no runner comes for more than a day, only a maintainer's decision written in the task's `plan.md` allows the merge without a green `ci-ok`. After such a merge run `gh workflow run ci.yml --ref main`, or wait for the next weekly run.

## What `ci-ok` does not protect

The workflows and the scripts of the gate come from the branch of the PR, so a PR can change them to make the gate green. A person reviews these changes before the merge, and for an external PR also before approving its run:

- **`.github/`,** above all `ci.yml`, `ci_ok.py` and `changes.py`: they decide what runs and what counts as green.
- **`src/infra/adapters/tools/_lockgen/`:** a PR that changes a trust anchor and the lock file together passes every check of the lock.
- **The loaders of the lock files with their tests:** a PR that changes both can make the tool read another file.
- **`src/infra/modules.lock.yaml`, `src/infra/adapters/modules_lock.py` and `src/infra/cli/render.py`:** the lock of modules, its reader and the one place that chooses the lock of a render decide which code of a module a stage gets.
- **`src/infra/adapters/scaleway/http.py`, `src/infra/adapters/price_list.py`, `src/infra/cli/cloud.py`, `src/infra/domain/guard/scw_required.py`, `src/infra/domain/guard/scw_identity.py` and `tests/app/test_guard_boundary.py`:** they decide with which client and which secret the tool connects to Scaleway, and the test holds that boundary. A PR can change the test together with the files it protects. `scw_identity.py` is the closed list of requests the guard may send: a new one with a wide pattern of its path could read anything the key can read, and that test does not check the list.
- **`src/infra/adapters/tools/tofu.py`, `src/infra/adapters/tools/runner.py` and `tests/tools/test_tofu_boundary.py`:** the closed list of commands of `tofu`, the environment of every external tool and the configuration `tofu` gets keep `infra` from changing the cloud itself. A PR that adds a command to the list or changes the configuration together with its test passes every check.
- **`src/infra/domain/render/providers.py` and every golden `.terraform.lock.hcl`:** the sums of a provider lock belong to no platform, so one swapped sum admits another archive on every platform, and a PR that changes the constant and its golden file together passes every check. The reviewer makes the lock again as described in [docs/tools-lock.md](docs/tools-lock.md#the-provider-lock-of-a-stage) and compares its sha256.
- **`src/infra/catalog/*.yaml`, `src/infra/domain/catalog/models.py`, `src/infra/adapters/catalog/__init__.py`, `src/infra/domain/catalog/parse.py` and `tests/catalog/test_switches.py`:** the facts clients base a decision on, their model and their reader. The model refuses every key that is not a fact, and a PR can change it together with the test that holds this.
- **`src/infra/domain/readiness/switches.py`, `src/infra/report/texts.pl.yaml`, `src/infra/report/texts.en.yaml` and `tests/readiness/test_readiness_switches.py`:** the rules of gaps, weights and the verdict of a readiness report, and the sentences that say what it did not check. A PR can change a rule together with the test that holds it.
- **The analysis by AI in a readiness report:** in `src/infra/domain/readiness/` its shape and digests (`analysis.py`) and the split from the report (`check.py`), its rules (`analysis_rules.py`) with the table of models (`model_names.py`) and the signs and words of a text (`model_text.py`), and the page (`view.py`, `analysis_view.py`, `html.py`); also `src/infra/app/readiness_render.py`, which passes the checked part to the page, `src/infra/report/readiness.html.j2` and `tests/readiness/test_readiness_analysis.py`. They decide which text of an AI model a report shows, with which sentences beside it, and that it is escaped. A PR can loosen a check together with its test.
- **`.gitleaks.toml` and `.gitleaksignore`:** they change what the secret scan reports. A comment `gitleaks:allow` silences nothing; only an entry in `.gitleaksignore` with its commit and reason does.
- **`src/infra/domain/render/shape.py` and `src/infra/domain/render/generated.py`:** they decide which code a render may write into `generated/`. A PR that widens a pattern of the grammar or the list of forbidden tokens together with a template passes every test of the render.

The job `test` installs the tools of the PR's lock file in parallel with `lockgen`, so a binary that was not verified yet can run on the runner. There are no secrets there, and the token can only read.

## Branch protection

`main` has a ruleset:

- a pull request before a merge, with the required check `ci-ok` from GitHub Actions on a branch that is up to date with `main`;
- no bypass, also for administrators;
- approval of every workflow run of an external contributor.

A required review comes with a second maintainer, because GitHub does not let people approve their own PR.
