"""A fake credential_process helper for the guard tests. Usage: helper_process.py <scenario> ...

Scenarios (credentials are fake values, never real keys):
    ok SECONDS [COUNT]   print credentials that expire in SECONDS; append a line to COUNT
    fail                 write a session name to stderr and exit 1
    sleep SECONDS        sleep, then print credentials
    expired              print credentials that expired a minute ago
    no-tz                print an Expiration without a time zone
    bad-json             print text that is not JSON
    no-version           print credentials without Version
    sentinel MARKER      create MARKER, then print credentials
    stdin REPORT         write to REPORT how many bytes stdin gave, then exit 1
    tree DIR DEPTH       start a copy with DEPTH - 1, sleep 3 s, then create DIR/marker-DEPTH
    flood                write 2 MiB to stdout, then sleep 60 s

ok, sleep and sentinel print usable credentials. Run by the real subprocess (its working
directory is the generated one, with request.json there or, for the log mode, in a run's
directory ``log-*``, plan Z1.11.7g), they first leave ISSUED there: the proof for
real_worker.py that the subprocess got past the helper and would go on to the network (plan
Z1.2.4, D18). Elsewhere (the tests in the pytest process) they leave nothing.
"""

import datetime
import json
import subprocess
import sys
import time
from pathlib import Path

# The same names as real_worker.ISSUED and identity.REQUEST_FILE (test_real_worker.py): this
# script runs with -I and the standard library only.
ISSUED = "helper-issued"
REQUEST_FILE = "request.json"


def _credentials(seconds: float | None, *, tz: bool = True, version: int | None = 1) -> str:
    data: dict[str, object] = {
        "AccessKeyId": "ASIAEXAMPLEEXAMPLE00",
        "SecretAccessKey": "fake-secret-for-tests",
        "SessionToken": "fake-token-for-tests",
    }
    if version is not None:
        data["Version"] = version
    if seconds is not None:
        when = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=seconds)
        data["Expiration"] = when.isoformat() if tz else when.replace(tzinfo=None).isoformat()
    return json.dumps(data)


def _issue(seconds: float) -> None:
    """Print usable credentials; in the real subprocess's directory, leave ISSUED first."""
    if Path(REQUEST_FILE).is_file() or any(Path().glob(f"log-*/{REQUEST_FILE}")):
        with Path(ISSUED).open("a", encoding="utf-8") as marker:
            marker.write("issued\n")
    print(_credentials(seconds))


def main(argv: list[str]) -> int:
    scenario, args = argv[0], argv[1:]
    if scenario == "ok":
        if len(args) > 1:
            with Path(args[1]).open("a", encoding="utf-8") as count:
                count.write("call\n")
        _issue(float(args[0]))
    elif scenario == "fail":
        sys.stderr.write("AccessDenied for assumed-role/infra-plan/jan.kowalski\n")
        return 1
    elif scenario == "sleep":
        time.sleep(float(args[0]))
        _issue(3600)
    elif scenario == "expired":
        print(_credentials(-60))
    elif scenario == "no-tz":
        print(_credentials(3600, tz=False))
    elif scenario == "bad-json":
        print("not json")
    elif scenario == "no-version":
        print(_credentials(3600, version=None))
    elif scenario == "sentinel":
        Path(args[0]).write_text("called\n", encoding="utf-8")
        _issue(3600)
    elif scenario == "stdin":
        Path(args[0]).write_text(str(len(sys.stdin.buffer.read())), encoding="utf-8")
        return 1
    elif scenario == "tree":
        directory, depth = Path(args[0]), int(args[1])
        if depth > 0:
            subprocess.Popen(
                [sys.executable, "-I", __file__, "tree", str(directory), str(depth - 1)]
            )
        time.sleep(3)
        (directory / f"marker-{depth}").write_text("alive\n", encoding="utf-8")
    elif scenario == "flood":
        sys.stdout.buffer.write(b"x" * (2 << 20))
        sys.stdout.buffer.flush()
        time.sleep(60)
    else:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
