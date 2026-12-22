"""The files ``infra init`` writes in a client repository, and checks of existing ones.

Plan Z1.2.2. The contents are constants: LF, UTF-8, no timestamps and no tool version,
so two runs give the same bytes on every system (invariant 11).
"""

from dataclasses import dataclass
from pathlib import PurePosixPath

GITIGNORE = PurePosixPath(".gitignore")
GITATTRIBUTES = PurePosixPath(".gitattributes")
README = PurePosixPath("README.md")

# ADR-006 asks for *.tfstate*, not *.tfstate: a migrated bootstrap leaves the full state
# in terraform.tfstate.backup (research Z1.2.2, F7-F11). .terraform.lock.hcl and .infra/
# stay in git (F14, F15).
REQUIRED_IGNORE_PATTERNS = (".terraform/", "*.tfstate*", "plan.bin", "plan.json", "*.tfplan")
LF_ATTRIBUTES = "* text=auto eol=lf"
# Git does not read a .gitignore inside a directory it ignores, and .git is not content
# (plan review Z1.2.2 r2, N2).
SKIPPED_DIRECTORIES = frozenset({".git", ".terraform"})

GITIGNORE_TEXT = """\
# Written by infra init. Keep these lines: infra init checks for them.
# OpenTofu working directories with providers and modules.
.terraform/
# Local state, its backups and lock files; errored.tfstate after a failed write.
*.tfstate*
# Plans: infra keeps them outside the repository; these lines catch manual runs.
plan.bin
plan.json
*.tfplan
"""

GITATTRIBUTES_TEXT = """\
# Written by infra init: LF in the repository and in every checkout, so the
# hashes of rendered files are the same on every system.
* text=auto eol=lf
"""

README_TEXT = """\
# Client infrastructure repository

This repository holds the specification of a client's infrastructure. Today the `infra`
tool checks it. Later versions will render OpenTofu code and execution packages from it,
for a person to run. The tool never changes cloud resources.

## Layout

Files marked with * come with later versions of `infra`.

```text
client.yaml                      the client: id, clouds, accounts, regions, login
projects/<project>/
  project.yaml                   the project: environments and people's roles
  bootstrap/                   * the stage that creates the state backend
  envs/<environment>/stages/<stage>/
    spec.yaml                    what the stage should contain
    stage.yaml                 * status of the stage
    approvals.yaml             * requests for approvals; a request approves nothing
    generated/                 * rendered OpenTofu code; do not edit
    package/<hash>/            * execution package for a person
.infra/                        * tool data kept in git: state registry, decision log queue
```

`infra init` created `.gitignore`, `.gitattributes` and this file. It never overwrites
an existing file and never writes outside this directory.

## Next steps

1. Write `client.yaml` as described in the `client.yaml` format of the infra
   documentation (`docs/formats/client.md`).
2. Put the directory under git: `git init`, then commit. In a repository that already
   has commits, run `git add --renormalize .` once and commit, so files committed with
   CRLF get LF.
3. Files that git already tracks are not affected by `.gitignore`. If a state file
   (`*.tfstate*`) was ever committed, remove it with `git rm --cached <file>` and treat
   the state as exposed.

## AWS login (IAM Identity Center)

`infra` does not write your AWS configuration: `~/.aws/config` is shared by all your
clients. Add a session and a profile yourself, with the values from `client.yaml`:

```ini
[sso-session <session-name>]
sso_start_url = <start_url from client.yaml>
sso_region = <region from client.yaml>

[profile <profile-name>]
sso_session = <session-name>
sso_account_id = <account id>
sso_role_name = <role name>
```
"""

FILES: tuple[tuple[PurePosixPath, str], ...] = (
    (GITIGNORE, GITIGNORE_TEXT),
    (GITATTRIBUTES, GITATTRIBUTES_TEXT),
    (README, README_TEXT),
)

# Plan Z1.2.2, N1: at most this many findings about negations, then one summary.
MAX_NEGATION_FINDINGS = 20


@dataclass(frozen=True)
class NestedIgnore:
    """A .gitignore below the root: its path (None when the name breaks the path rules,
    so it cannot be shown) and its text (None when it cannot be read)."""

    path: PurePosixPath | None
    text: str | None


@dataclass(frozen=True)
class IgnoreScan:
    """The .gitignore files found below the root; ``complete`` is false after a limit."""

    files: tuple[NestedIgnore, ...]
    complete: bool


def _lines(text: str) -> list[str]:
    # Git drops trailing spaces unless escaped; a BOM or CRLF from an editor is not part
    # of a pattern either.
    return [line.rstrip("\r").rstrip(" ") for line in text.removeprefix("﻿").split("\n")]


def missing_ignore_patterns(text: str) -> list[str]:
    """The required patterns that have no line of their own in ``text``, in fixed order."""
    present = set(_lines(text))
    return [pattern for pattern in REQUIRED_IGNORE_PATTERNS if pattern not in present]


def negation_lines(text: str) -> list[int]:
    """Line numbers (from 1) of lines that re-include files (``!pattern``)."""
    return [number for number, line in enumerate(_lines(text), 1) if line.startswith("!")]


def has_lf_attributes(text: str) -> bool:
    """Whether a line says ``* text=auto eol=lf``; a literal check (plan Z1.2.2, U12)."""
    wanted = LF_ATTRIBUTES.split()
    return any(line.split() == wanted for line in _lines(text))
