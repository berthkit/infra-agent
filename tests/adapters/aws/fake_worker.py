"""A stand-in for the guard's subprocess (B26, B36b). Usage: fake_worker.py <scenario> ...

Scenarios:
    env REPORT        write the environment, working directory and stdin to REPORT as JSON
    bad-utf8          write a byte that is not UTF-8
    unknown-pair      a valid answer with a pair outside the table of D28
    stderr-exit       write a session name to stderr and exit 1
    sleep SECONDS     sleep, then answer
    big               write 1 MiB + 1 byte
    ok                a valid answer
"""

import json
import os
import sys
import time
from pathlib import Path

OK = {"credentials": {"access_key_prefix": "ASIA", "method": "custom-process"}}


def main(argv: list[str]) -> int:
    scenario, args = argv[0], argv[1:]
    out = sys.stdout.buffer
    if scenario == "env":
        report = {
            "env": dict(os.environ),
            "cwd": str(Path.cwd()),
            "stdin": len(sys.stdin.buffer.read()),
        }
        Path(args[0]).write_text(json.dumps(report), encoding="utf-8")
        out.write(json.dumps(OK).encode())
    elif scenario == "bad-utf8":
        out.write(b'{"credentials": null, "x": "\xff"}')
    elif scenario == "unknown-pair":
        out.write(json.dumps({"error_step": "role", "error": "sso-token-missing"}).encode())
    elif scenario == "stderr-exit":
        sys.stderr.write("botocore error for assumed-role/infra-plan/jan.kowalski\n")
        return 1
    elif scenario == "sleep":
        time.sleep(float(args[0]))
        out.write(json.dumps(OK).encode())
    elif scenario == "big":
        out.write(b" " * ((1 << 20) + 1))
    elif scenario == "ok":
        out.write(json.dumps(OK).encode())
    else:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
