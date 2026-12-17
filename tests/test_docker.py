"""The container image definition stays pinned and consistent (plan Z1.1.6a).

Text checks of docker/Dockerfile, .dockerignore and
src/infra/adapters/tools/checkov.requirements.txt; building the image is the CI job `image`.
"""

import importlib.resources
import re
import tomllib
from pathlib import Path

from infra.adapters.tools.lock import load_lock

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "docker" / "Dockerfile"
# The installed package's lock: the image's test stage has no src/ (Z1.1.9a).
CHECKOV_LOCK = Path(
    str(importlib.resources.files("infra.adapters.tools") / "checkov.requirements.txt")
)
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
ARCHES = ("amd64", "arm64")


def _lines() -> list[str]:
    return DOCKERFILE.read_text(encoding="utf-8").splitlines()


def _global_args() -> dict[str, str]:
    args: dict[str, str] = {}
    for line in _lines():
        if line.startswith("FROM "):
            break
        if match := re.fullmatch(r"ARG (\w+)=(\S+)", line):
            args[match[1]] = match[2]
    return args


def _stages() -> list[tuple[str, str | None]]:
    """(image, stage name) of every FROM line, with global ARG defaults expanded."""
    args = _global_args()
    stages = []
    for line in _lines():
        if match := re.fullmatch(r"FROM (\S+)(?: AS (\S+))?", line):
            image = re.sub(r"\$\{(\w+)\}", lambda m: args.get(m[1], m[0]), match[1])
            stages.append((image, match[2]))
    return stages


def test_frontend_is_pinned_by_digest() -> None:
    first = _lines()[0]
    assert first.startswith("# syntax=docker/dockerfile:")
    assert DIGEST.search(first)


def test_every_external_image_is_pinned_by_digest() -> None:
    stages = _stages()
    names = {name for _, name in stages if name}
    for image, _ in stages:
        if image in names or image == "scratch":
            continue
        if "${TARGETARCH}" in image:
            for arch in ARCHES:  # FROM tini-${TARGETARCH} must name a stage for each arch
                assert image.replace("${TARGETARCH}", arch) in names
            continue
        assert DIGEST.search(image), image


def _stage(name: str) -> str:
    """The lines of one named stage, up to the next FROM."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    return text.split(f" AS {name}\n", 1)[1].split("\nFROM ", 1)[0]


def test_runtime_image_runs_as_a_user_under_tini() -> None:
    image_stage = _stage("image")
    assert "\nUSER 10001\n" in image_stage
    assert 'ENTRYPOINT ["/usr/local/bin/tini", "-g", "--", "infra"]' in image_stage
    assert "TINI_SUBREAPER=1" in image_stage
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert text.rstrip().endswith("FROM image")  # the default target is the runtime image


def test_test_stage_replaces_the_infra_entrypoint() -> None:
    # Without its own ENTRYPOINT the test image would run `infra pytest ...`.
    test_stage = _stage("test")
    assert 'ENTRYPOINT ["/usr/local/bin/tini", "-g", "--"]\n' in test_stage
    assert "\nUSER 10001\n" in test_stage


def test_test_stage_skips_only_the_ci_tests() -> None:
    # .github/ is not in the build context, so tests/ci runs in the test job instead
    # (plan Z1.1.8, P6a). Any other skipped path would hide tests from the image.
    (cmd,) = [line for line in _stage("test").splitlines() if line.startswith("CMD ")]
    ignored = re.findall(r'"--ignore[^"]*"', cmd)
    assert ignored == ['"--ignore=tests/ci"']
    assert "--deselect" not in cmd
    assert '"-k"' not in cmd


def test_version_label_matches_the_project_version() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    image_stage = _stage("image")
    assert f"\nARG VERSION={project['version']}\n" in image_stage
    assert 'org.opencontainers.image.version="${VERSION}"' in image_stage


def test_no_stage_copies_the_whole_context() -> None:
    for line in _lines():
        assert not re.match(r"(COPY|ADD)\s+(--\S+\s+)*\.\s", line), line


def test_dockerignore_is_an_allow_list() -> None:
    lines = [
        line
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    assert lines[0] == "*"
    assert "!src" in lines
    assert not any(line.startswith("!.venv") or line == "!." for line in lines)


def _pins() -> dict[str, list[str]]:
    """name==version -> hashes, from the hash-pinned Checkov lock."""
    pins: dict[str, list[str]] = {}
    current = ""
    for line in CHECKOV_LOCK.read_text(encoding="utf-8").splitlines():
        if match := re.match(r"([A-Za-z0-9._-]+==\S+)", line):
            current = match[1]
            pins[current] = []
        elif match := re.search(r"--hash=sha256:([0-9a-f]{64})", line):
            pins[current].append(match[1])
    return pins


def test_checkov_lock_pins_the_locked_wheel_with_hashes() -> None:
    entry = load_lock().tools["checkov"]
    assert entry.wheel is not None
    pins = _pins()
    hashes = pins[f"checkov=={entry.version}"]
    assert entry.wheel.sha256 in hashes  # the lock also lists the sdist hash
    assert all(pins.values()), "every pin needs --hash"


def test_checkov_lock_header_records_a_reproducible_command() -> None:
    header = CHECKOV_LOCK.read_text(encoding="utf-8").splitlines()[1]
    assert "uv pip compile -" in header
    assert re.search(r"--exclude-newer \d{4}-\d{2}-\d{2}(\s|$)", header)
    assert "--generate-hashes" in header
    assert "--only-binary :all:" in header
    assert not re.search(r"[A-Za-z]:[\\/]|\s/", header), "no absolute paths in the header"
