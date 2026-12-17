"""The outputs of each type of component: the names a reference may point at (plan Z1.3.3, D3).

ADR-002: a reference reads only an output from the catalogue of its component's type, and
these outputs are the module's contract. The names are neutral: one set for every
platform (invariant 6), and the platform's form of each output is the renderer's mapping
(Z1.5.2). A platform that cannot give an output in its meaning here says so in the
catalogue's axis of support (Z1.3.4, ADR-038); it never gets another name.

``privateNetwork`` is the private network of the stage: a resource attached to it gets a
private address and no public endpoint. On AWS the renderer maps it to the VPC and its
private subnets, at the EU provider to the Private Network; it is a value whose form
depends on the platform, not one identifier.

An output never carries the value of a secret: ``terraform_remote_state`` ignores
``sensitive`` (research Z1.3.3, F12). Adding an output is a compatible change; removing or
renaming one breaks the stages that read it.

``postgres`` and ``bucket`` have no outputs yet: they come with their first reader
(``env``, Z1.3.3c) as a compatible change.
"""

from collections.abc import Mapping
from types import MappingProxyType

PRIVATE_NETWORK = "privateNetwork"

OUTPUTS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "network": frozenset({PRIVATE_NETWORK}),
        "postgres": frozenset(),
        "bucket": frozenset(),
    }
)

__all__ = ["OUTPUTS", "PRIVATE_NETWORK"]
