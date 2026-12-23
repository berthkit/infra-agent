"""A stand-in for ``tofu``. Usage: fake_tofu.py <plan.json> <tofu arguments...>.

The plan has the answer of each command by its first word: ``code``, ``stdout``, ``stderr``
and ``sleep`` (seconds). Every start appends a line to ``<plan.json>.log``: the arguments, the
working directory and its files, the environment and the configuration of the command line.
"""

import json
import os
import sys
import time
from pathlib import Path


def main(plan: Path, args: list[str]) -> int:
    answer = json.loads(plan.read_text(encoding="utf-8")).get(args[0], {})
    seen = {
        "args": args,
        "cwd": str(Path.cwd()),
        "files": sorted(path.name for path in Path.cwd().iterdir()),
        "env": dict(os.environ),
        "config": Path(os.environ["TF_CLI_CONFIG_FILE"]).read_bytes().decode("ascii"),
    }
    with plan.with_name(plan.name + ".log").open("a", encoding="utf-8") as log:
        log.write(json.dumps(seen) + "\n")
    time.sleep(answer.get("sleep", 0))
    sys.stdout.buffer.write(answer.get("stdout", "").encode())
    sys.stderr.buffer.write(answer.get("stderr", "").encode())
    return int(answer.get("code", 0))


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2:]))
