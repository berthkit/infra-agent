"""The catalogue of outputs and the fields that take references (plan Z1.3.3, D3, D4).

Review r1 of the plan, conditions 7 and 12: the outputs are keyed by the types of the
union, their names are valid outputs of a reference and never look like a credential,
``REF_FIELDS`` matches the fields of type ``Ref`` both ways, and both are immutable.
"""

from collections.abc import Iterator
from typing import Any, get_args

import pytest
from pydantic import BaseModel

from infra.domain.catalog.outputs import OUTPUTS, PRIVATE_NETWORK
from infra.domain.spec.components import Bucket, Network, Postgres
from infra.domain.spec.refs import REF_FIELDS, Ref, RefField
from infra.domain.tenancy.secrets import is_secret_key

COMPONENTS: tuple[type[BaseModel], ...] = (Network, Postgres, Bucket)


def _tag(model: type[BaseModel]) -> str:
    (tag,) = get_args(model.model_fields["type"].annotation)
    return str(tag)


def test_the_outputs_have_every_type_of_component() -> None:
    assert set(OUTPUTS) == {_tag(model) for model in COMPONENTS}


def test_the_outputs_in_z1_3_3() -> None:
    """D3: one output of the network; postgres and bucket have none until Z1.3.3c."""
    assert dict(OUTPUTS) == {
        "network": frozenset({PRIVATE_NETWORK}),
        "postgres": frozenset(),
        "bucket": frozenset(),
    }
    assert PRIVATE_NETWORK == "privateNetwork"


@pytest.mark.parametrize("output", sorted(name for names in OUTPUTS.values() for name in names))
def test_an_output_is_a_valid_output_of_a_reference(output: str) -> None:
    for text in (f"component.main.{output}", f"stage.net.main.{output}"):
        assert Ref.model_validate({"ref": text}).ref == text


@pytest.mark.parametrize("output", sorted(name for names in OUTPUTS.values() for name in names))
def test_no_output_looks_like_a_credential(output: str) -> None:
    """F12: terraform_remote_state ignores sensitive, so no output may carry a secret."""
    assert not is_secret_key(output)


def test_the_credential_check_sees_names_of_later_outputs() -> None:
    """Z1.3.3c must not name an output like these (review r1, F24)."""
    assert all(is_secret_key(name) for name in ("connectionString", "masterUserSecret"))


def _ref_fields(model: type[BaseModel], here: tuple[str, ...] = ()) -> Iterator[str]:
    for name, info in model.model_fields.items():
        step = (*here, info.alias or name)
        annotation: Any = info.annotation
        if annotation is Ref:
            yield ".".join(step)
        elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield from _ref_fields(annotation, step)


def test_ref_fields_match_the_models() -> None:
    """D4: every field of type Ref has an entry, and every entry names such a field."""
    in_models = {(_tag(model), name) for model in COMPONENTS for name in _ref_fields(model)}
    assert in_models == set(REF_FIELDS)
    assert in_models == {("postgres", "network")}


@pytest.mark.parametrize("key", sorted(REF_FIELDS))
def test_every_accepted_output_is_in_the_catalogue(key: tuple[str, str]) -> None:
    field = REF_FIELDS[key]
    assert field.accepts
    for kind, output in field.accepts:
        assert output in OUTPUTS[kind]


def test_the_network_of_postgres() -> None:
    field = REF_FIELDS["postgres", "network"]
    assert field == RefField(
        sources=frozenset({"component", "stage"}),
        accepts=frozenset({("network", "privateNetwork")}),
        same_place=True,
    )
    assert field.takes("network") == (
        "network takes privateNetwork of a network component in this stage "
        "(component.<component>.<output>) or a stage in dependsOn "
        "(stage.<stage>.<component>.<output>)."
    )


def test_the_catalogue_and_the_fields_are_immutable() -> None:
    """Condition 7: constants, not state."""
    with pytest.raises(TypeError):
        OUTPUTS["queue"] = frozenset()  # type: ignore[index]
    with pytest.raises(TypeError):
        REF_FIELDS["bucket", "network"] = REF_FIELDS["postgres", "network"]  # type: ignore[index]
    assert all(isinstance(names, frozenset) for names in OUTPUTS.values())
