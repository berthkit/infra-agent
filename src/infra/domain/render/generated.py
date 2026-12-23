"""The files of ``generated/`` of a stage, checked before the render gives them away (ADR-045
point 2; plan Z1.5.9a, D3).

The templates and the modules are code of infra, but an installation can be changed and a
pattern of a template can be widened by mistake. So every file is checked once more, by
rules that never come from the files: the names equal ``GENERATED_FILES``; each file that
OpenTofu loads as code or as a lock is in the grammar of its name (``shape_problems``); each
``.tf`` file passes the list of forbidden tokens, which does not depend on the grammar
(``forbidden_problems``); the file of inputs is a JSON object with a key for each variable
of ``variables.tf`` and no other one (ADR-045 point 1); ``names.lock.yaml`` and
``modules.yaml`` read back without findings; and the modules and digests of ``modules.yaml``
are those of the sources in ``main.tf``. No other file holds the tag and the commit, so
nothing here compares them: they come from the same package as the digest
(``module_packages``). Any problem is ``RENDER-CODE-001`` and nothing is given: the message
names a file of ``GENERATED_FILES`` and a line, never the text of the line or another name.
"""

import json
import re
from collections.abc import Mapping
from typing import Final

from infra.domain.naming import LOCK_PATH, read_names_lock
from infra.domain.render.mapping.stage import SOURCE
from infra.domain.render.modules import MODULES_FILE, MODULES_PATH, read_stage_modules
from infra.domain.render.providers import PROVIDER_LOCK_FILE
from infra.domain.render.shape import forbidden_problems, shape_problems
from infra.domain.render.stack import INPUTS_FILE
from infra.domain.results import Failed, Finding

__all__ = ["CODE", "GENERATED_FILES", "LOCK_FILE", "generated_files"]

CODE: Final = "RENDER-CODE-001"
LOCK_FILE: Final = LOCK_PATH.rsplit("/", 1)[1]
# Every file a render writes into generated/ of a stage; Z1.5.3b adds the files of the EU
# and of remote_state.tf.
GENERATED_FILES: Final = frozenset(
    {
        PROVIDER_LOCK_FILE,
        "backend.tf",
        "encryption.tf",
        INPUTS_FILE,
        "main.tf",
        MODULES_FILE,
        LOCK_FILE,
        "outputs.tf",
        "providers.tf",
        "variables.tf",
        "versions.tf",
    }
)
_ADVICE: Final = (
    " Nothing of the stage was rendered: the code infra rendered is outside its own checks, "
    "which can mean a changed installation. Reinstall infra from a release and do not run "
    "tofu on files of this installation. See docs/codes.md."
)
# The label of a block variable, in quotes or bare: also a form the grammar refuses.
_VARIABLE: Final = re.compile(r'\s*variable\b\s*(?:"([^"]*)"|([A-Za-z_][\w-]*))')
# The module and the digest of a source, read from the text apart from what wrote it.
_PACKAGE: Final = re.compile(r'^\s*source\s*=\s*"oci://[^"]*//([^"?]*)\?digest=([^"]*)"', re.M)


class _Duplicate(ValueError):
    pass


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise _Duplicate
    return dict(pairs)


def _inputs(texts: Mapping[str, str]) -> list[str]:
    """The problems of the file of inputs and of its keys against ``variables.tf``."""
    text = texts[INPUTS_FILE]
    try:
        text.encode("utf-8")
        data = json.loads(text, object_pairs_hook=_unique)
    except ValueError:  # also UnicodeEncodeError
        data = None
    if not isinstance(data, dict) or "\r" in text or not text.endswith("\n"):
        return [f"{INPUTS_FILE}: not a JSON object with unique keys, a CR or no LF at the end"]
    variables = texts.get("variables.tf", "")
    found = (_VARIABLE.match(line) for line in variables.split("\n"))
    names = {m.group(1) if m.group(1) is not None else m.group(2) for m in found if m}
    if names != set(data):
        return [f"{INPUTS_FILE}: its keys are not the variables of variables.tf"]
    return []


def _modules(texts: Mapping[str, str], modules: bytes) -> list[str]:
    """The problems of the manifest of modules and of its entries against ``main.tf``."""
    read = read_stage_modules(modules, MODULES_PATH)
    if isinstance(read, Finding):
        return [f"{MODULES_FILE}: it does not read back as a manifest of infra"]
    main = texts.get("main.tf")
    recorded = {(module, version.digest) for module, version in read.modules.items()}
    if type(main) is str and set(_PACKAGE.findall(main)) != recorded:
        return [f"{MODULES_FILE}: its modules are not the packages of main.tf"]
    return []


def _problems(texts: Mapping[str, str], lock: bytes, modules: bytes) -> list[str]:
    expected = GENERATED_FILES - {LOCK_FILE, MODULES_FILE}
    problems = [f"{name}: missing" for name in sorted(expected - set(texts))]
    if set(texts) - expected:  # never repeated: the name is not one of infra
        problems.append("a file that is not one of the files of infra")
    for name in sorted(expected & set(texts)):
        text = texts[name]
        if type(text) is not str:
            problems.append(f"{name}: not text")
            continue
        if name != INPUTS_FILE:  # every other file is code or a lock: it needs a grammar
            problems.extend(shape_problems(name, text))
        if name.endswith(".tf"):
            problems.extend(
                f"{name}:{n}: a forbidden token, block, function or type"
                for n in forbidden_problems(name, text)
            )
    if INPUTS_FILE in texts and type(texts[INPUTS_FILE]) is str:
        problems.extend(_inputs(texts))
    read, found = read_names_lock(lock, LOCK_PATH)
    if read is None or found:
        problems.append(f"{LOCK_FILE}: it does not read back as a lock of infra")
    return problems + _modules(texts, modules)


def generated_files(texts: Mapping[str, str], lock: bytes, modules: bytes) -> dict[str, bytes]:
    """The bytes of every file of ``GENERATED_FILES`` by name, sorted: ``texts`` encoded in
    UTF-8, ``lock`` as ``names.lock.yaml`` and ``modules`` as ``modules.yaml``, when all of them
    pass the check of the product.

    Raises ``Failed`` with ``RENDER-CODE-001`` for each problem, without a value."""
    problems = _problems(texts, lock, modules)
    if problems:
        raise Failed(
            *(
                Finding(source=SOURCE, severity="error", code=CODE, message=problem + _ADVICE)
                for problem in dict.fromkeys(problems)
            )
        )
    files = {name: text.encode("utf-8") for name, text in texts.items()}
    files |= {LOCK_FILE: lock, MODULES_FILE: modules}
    return {name: files[name] for name in sorted(files)}
