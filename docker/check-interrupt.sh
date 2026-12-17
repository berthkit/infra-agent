#!/usr/bin/env bash
# Proof 4 of plan Z1.1.6a: `docker stop` while `infra doctor` runs the Checkov probe
# ends with exit code 1 and CLI-INTERRUPTED-001 on stderr. Usage: check-interrupt.sh IMAGE
set -euo pipefail

image="${1:?usage: check-interrupt.sh IMAGE}"
cid="$(docker run -d "$image" doctor)"
cleanup() { docker rm -f "$cid" >/dev/null 2>&1 || true; }
trap cleanup EXIT

probe_running() { docker top "$cid" -eo pid,args 2>/dev/null | grep -q 'checkov'; }

found=no
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$cid")" != "true" ]; then
        echo "error: the container ended before the Checkov probe started" >&2
        exit 1
    fi
    if probe_running; then
        found=yes
        break
    fi
    sleep 0.2
done
if [ "$found" != yes ]; then
    echo "error: no Checkov probe within 60 s" >&2
    exit 1
fi

docker stop -t 10 "$cid" >/dev/null
code="$(docker wait "$cid")"
stderr="$(docker logs "$cid" 2>&1 >/dev/null)"
if [ "$code" != 1 ]; then
    echo "error: exit code $code, expected 1" >&2
    exit 1
fi
if ! grep -q 'CLI-INTERRUPTED-001' <<<"$stderr"; then
    echo "error: CLI-INTERRUPTED-001 not on stderr: $stderr" >&2
    exit 1
fi
echo "ok: docker stop during the Checkov probe -> exit 1, CLI-INTERRUPTED-001"
