"""Names of environment variables as the guards of both platforms compare them (plan
Z1.2.5j, J11, W-J3).

One implementation for the rules of an AWS stage (``aws_env``) and of a Scaleway stage
(``scw_env``): on Windows the names are compared without case (U16), elsewhere as they are.
Names come from the environment, so they are untrusted text and go into messages only
through ``sanitize_text``; values are only read here, never put into a message.
"""

from collections.abc import Iterable, Mapping

from infra.domain.results import sanitize_text


def key(name: str, windows: bool) -> str:
    # Windows environment names are case-insensitive (U16).
    return name.upper() if windows else name


def present(environ: Mapping[str, str], names: Iterable[str], windows: bool) -> list[str]:
    wanted = {key(name, windows) for name in names}
    return sorted(name for name in environ if key(name, windows) in wanted)


def with_prefix(environ: Mapping[str, str], prefixes: Iterable[str], windows: bool) -> list[str]:
    starts = tuple(key(prefix, windows) for prefix in prefixes)
    return sorted(name for name in environ if key(name, windows).startswith(starts))


def listed(names: Iterable[str]) -> str:
    # Names come from the environment: untrusted text, escaped before a message (impl-rv r1).
    return ", ".join(sanitize_text(name) for name in names)


def value(environ: Mapping[str, str], name: str, windows: bool) -> str | None:
    for candidate, found in environ.items():
        if key(candidate, windows) == key(name, windows):
            return found
    return None
