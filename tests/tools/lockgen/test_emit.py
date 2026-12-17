"""The lockfile is emitted byte for byte from the model (plan Z1.1.6b, P3, proof 1)."""

from importlib import resources

from infra.adapters.tools._lockgen.emit import HEADER, dump_lock
from infra.adapters.tools.lock import ToolsLock, load_lock, parse_lock


def _shipped() -> bytes:
    return resources.files("infra.adapters.tools").joinpath("tools.lock.yaml").read_bytes()


def test_dump_reproduces_the_shipped_lock() -> None:
    assert dump_lock(load_lock()) == _shipped()


def test_dump_does_not_depend_on_input_order() -> None:
    lock = load_lock()
    data = lock.model_dump(by_alias=True, exclude_none=True)
    tools = {}
    for name in reversed(list(data["tools"])):
        entry = data["tools"][name]
        if "platforms" in entry:
            entry["platforms"] = dict(reversed(list(entry["platforms"].items())))
        tools[name] = entry
    data["tools"] = tools
    shuffled = ToolsLock.model_validate(data)
    assert list(shuffled.tools) != list(lock.tools)
    assert dump_lock(shuffled) == _shipped()


def test_dump_parses_back_and_uses_lf_only() -> None:
    lock = load_lock()
    text = dump_lock(lock)
    assert parse_lock(text.decode("utf-8")) == lock
    assert b"\r" not in text
    assert text.startswith(HEADER.encode("utf-8"))
    assert text.endswith(b'"\n')
