"""No real cloud subprocess in the tests (plan Z1.11.7i, D9; plan Z1.2.4, D18).

The AWS guard and the decision log start ``python -I -m infra.adapters.aws.worker`` with
``infra.adapters.tools.runner.run_tool``, which builds every process with ``runner._Tree``
looked up at the call. tests/conftest.py replaces ``_Tree`` for the whole session with a
subclass that refuses an argv naming the worker module before any process exists, on every
way there: ``main([...])`` without ``app=``, ``build_app()`` without ``cloud=``, the module's
``app``, a spy that passes a call on to the real runner, a new adapter. One layer, not also a
replacement of ``run_tool`` in the adapters. Only ``tests/adapters/aws/real_worker.py`` lifts
it, for one run after the checks of D18 (F4).

A refusal is recorded before ``CloudFuseError`` is raised, so the test fails also when the
code under test swallows it (``main()`` turns it into ``CLI-INTERNAL-001``): the hooks of
conftest.py read ``ATTEMPTS`` like the network guard's. The marker ``network`` lifts only the
network guard.

The session also runs with an empty home directory and without ``AWS_*``, ``SCW_*`` and
``XDG_CONFIG_HOME`` (F1): neither this process nor a CLI subprocess finds the developer's
AWS or Scaleway configuration, whatever environment a test gives it.
"""

import os
import shutil
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Final

import pytest

from infra.adapters.aws import identity
from infra.adapters.tools import runner

MESSAGE: Final = (
    "tests must not start the real cloud subprocess (STS, S3): give the command stand-in "
    "ports with build_app(cloud=...), or run the subprocess through "
    "tests/adapters/aws/real_worker.py (plan Z1.2.4, D18; plan Z1.11.7i, D9)"
)
# The one name the scan of D18 lets through in this file (F2, test_real_worker.py).
WORKER_MODULE: Final = identity.MODULE
CLEARED: Final = ("AWS_", "SCW_")
ATTEMPTS: list[str] = []


class CloudFuseError(RuntimeError):
    """A test reached the start of the real cloud subprocess. No ``OSError`` (``run_tool``
    turns it into ``TOOL-START-001``), no ``Failed`` and no ``Blocked`` (F4)."""


def names_the_worker(cmd: Sequence[object]) -> bool:
    return any(str(part) in (WORKER_MODULE, f"{WORKER_MODULE}.__main__") for part in cmd)


class Fuse:
    """The replaced ``runner._Tree`` and the empty home directory of the session."""

    def __init__(self) -> None:
        self._patch: pytest.MonkeyPatch | None = None
        self._lifted = 0
        self.home: Path | None = None
        self.tflint_plugins = Path.home() / ".tflint.d" / "plugins"  # real home: before install()

    @property
    def active(self) -> bool:
        return self._patch is not None and self._lifted == 0

    def install(self) -> None:
        if self._patch is not None:
            return
        patch = pytest.MonkeyPatch()
        self.home = Path(tempfile.mkdtemp(prefix="infra-tests-home-"))
        for name in list(os.environ):
            if name.upper().startswith(CLEARED) or name.upper() == "XDG_CONFIG_HOME":
                patch.delenv(name)
        for name in ("HOME", "USERPROFILE"):
            patch.setenv(name, str(self.home))
        patch.setattr(runner, "_Tree", _FusedTree)
        self._patch = patch

    def remove(self) -> None:
        if self._patch is not None:
            self._patch.undo()
            self._patch = None
        if self.home is not None:
            shutil.rmtree(self.home, ignore_errors=True)
            self.home = None

    @contextmanager
    def lifted(self) -> Iterator[None]:
        """Only for real_worker.py: one run after its checks (F4)."""
        self._lifted += 1
        try:
            yield
        finally:
            self._lifted -= 1


FUSE = Fuse()


class _FusedTree(runner._Tree):  # looked up by run_tool at each call
    def __init__(self, cmd: Sequence[str], **popen_kwargs: Any) -> None:
        if FUSE.active and names_the_worker(cmd):
            attempt = f"{WORKER_MODULE} with {Path(str(cmd[-1])).name}"
            ATTEMPTS.append(attempt)
            raise CloudFuseError(f"{MESSAGE}; attempted: {attempt}")
        super().__init__(cmd, **popen_kwargs)


def take_attempts() -> list[str]:
    """The attempts recorded since the last call, and forget them."""
    taken = list(ATTEMPTS)
    ATTEMPTS.clear()
    return taken


def swallowed_message(attempts: list[str], during: str = "the test") -> str:
    listed = "\n".join(f"  {attempt}" for attempt in attempts)
    return (
        f"{MESSAGE}\nThe code under test caught the error, but it tried during {during}:\n{listed}"
    )


@contextmanager
def expected_refusal() -> Iterator[None]:
    """For the fuse's own proofs: a refusal inside, raised or swallowed, is not reported."""
    before = len(ATTEMPTS)
    with suppress(CloudFuseError):
        yield
    assert len(ATTEMPTS) > before, "the cloud fuse refused nothing"
    del ATTEMPTS[before:]
