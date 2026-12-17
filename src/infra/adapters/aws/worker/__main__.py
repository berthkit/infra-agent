"""Entry point of the guard's subprocess: ``python -I -m infra.adapters.aws.worker <request>``.

An unexpected exception ends with exit code 1 and only its type on stderr: its text or a
traceback could hold a session name, and the parent never shows stderr anyway (U12, S4).
"""

import sys


def _entry() -> int:
    try:
        from infra.adapters.aws.worker.logic import main

        return main(sys.argv[1:], sys.stdout.buffer)
    except BaseException as exc:
        sys.stderr.write(type(exc).__name__ + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(_entry())
