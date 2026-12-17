"""The canonical form and spec_hash (plan Z1.3.1, D9; review r1, condition 7).

The form and the hash of the example in docs/formats/spec.md are literals here, the hash
computed outside this code (``printf … | sha256sum``), so a change of the form fails this
test; tests/spec/test_docs.py ties the page's example to the same literals.
"""

from typing import Annotated

import pytest
from pydantic import BaseModel, ConfigDict, Field

from infra.domain.spec.canonical import canonical_json, spec_hash
from infra.domain.spec.models import Stack
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, TEXT, check, edit, load

# The data stage of the fixture repository, the example of the page (plan Z1.3.2): the
# explicit null of lifecycle.expireAfterDays stays in the form (review r1, condition 6), and
# so does the reference of the database to its network (plan Z1.3.3, condition 3).
EXAMPLE_FORM = (
    '{"apiVersion":"infra/v0","kind":"Stack","metadata":{"client":"acme","environment":"dev",'
    '"owner":"platform-team","project":"shop","stage":"data"},"spec":{"cloud":"aws",'
    '"components":[{"backup":{"retentionDays":7},"highAvailability":false,"name":"db",'
    '"network":{"ref":"stage.net.main.privateNetwork"},'
    '"size":"small","storageGb":20,"type":"postgres","version":"16"},{"lifecycle":'
    '{"expireAfterDays":null,"noncurrentExpireAfterDays":90},"name":"assets","type":"bucket",'
    '"versioning":true}],"dataClass":"personal","dependsOn":["net"],"region":"eu-west-1"}}\n'
)
EXAMPLE_HASH = "506946eacfa88984a59118ce90b401937553675d5a1e3eda2342adfafcfbc3a2"
EXAMPLE_SHOWN = DATA_SHOWN
EXAMPLE_TEXT = DATA_TEXT


def _example() -> Stack:
    stack, findings, _ = check(EXAMPLE_TEXT, EXAMPLE_SHOWN)
    assert findings == []
    assert stack is not None
    return stack


def test_the_documented_example_has_a_fixed_form_and_hash() -> None:
    stack = _example()
    assert canonical_json(stack) == EXAMPLE_FORM
    assert spec_hash(stack) == EXAMPLE_HASH


def test_the_hash_is_64_lowercase_hex_digits() -> None:
    digest = spec_hash(load())
    assert len(digest) == 64
    assert set(digest) <= set("0123456789abcdef")


SAME = {
    "comments": edit(("spec:\n", "spec:  # the network\n"), ("  stage:", "  # a stage\n  stage:")),
    "key order": edit(
        ('  cloud: "aws"\n  region: "eu-west-1"\n', '  region: "eu-west-1"\n  cloud: "aws"\n')
    ),
    "quoting": edit(('"platform-team"', "platform-team"), ('"internal"', "'internal'")),
    "explicit default": TEXT + "  dependsOn: []\n",
    "flow style": (
        'apiVersion: "infra/v0"\nkind: "Stack"\n'
        'metadata: {client: "acme", project: "shop", environment: "dev", stage: "net",\n'
        '  owner: "platform-team"}\n'
        'spec: {cloud: "aws", region: "eu-west-1", dataClass: "internal",\n'
        '  components: [{type: "network", name: "main", cidr: "10.0.0.0/20", egress: "nat"}]}\n'
    ),
}


@pytest.mark.parametrize("case", sorted(SAME))
def test_the_hash_ignores_how_the_file_is_written(case: str) -> None:
    assert spec_hash(load(SAME[case])) == spec_hash(load())


@pytest.mark.parametrize(
    "change",
    [
        ('"platform-team"', '"network-team"'),
        ('"internal"', '"personal"'),
        ('"eu-west-1"', '"eu-central-1"'),
    ],
)
def test_the_hash_follows_every_value(change: tuple[str, str]) -> None:
    assert spec_hash(load(edit(change))) != spec_hash(load())


def test_the_order_of_depends_on_counts() -> None:
    one = load(TEXT + '  dependsOn: ["db", "dns"]\n')
    two = load(TEXT + '  dependsOn: ["dns", "db"]\n')
    assert spec_hash(one) != spec_hash(two)


def test_the_order_of_components_counts() -> None:
    """Plan Z1.3.2, D14: the list as written, like dependsOn."""
    one = load(DATA_TEXT, DATA_SHOWN)
    data = one.model_dump(by_alias=True)
    data["spec"]["components"] = list(reversed(data["spec"]["components"]))
    two = Stack.model_validate(data)
    assert spec_hash(one) != spec_hash(two)


@pytest.mark.parametrize(
    "change",
    [
        ("storageGb: 20", "storageGb: 25"),
        ("expireAfterDays: null", "expireAfterDays: 365"),
        ("highAvailability: false", "highAvailability: true"),
        ('name: "db"', 'name: "main"'),
        ("stage.net.main.privateNetwork", "stage.net.other.privateNetwork"),
    ],
)
def test_the_hash_follows_every_value_of_a_component(change: tuple[str, str]) -> None:
    changed = load(edit(change, text=DATA_TEXT), DATA_SHOWN)
    assert spec_hash(changed) != spec_hash(load(DATA_TEXT, DATA_SHOWN))


# Stand-ins for a later version of a model: the same data with new optional fields, a
# nested model left at its default and a field from a default_factory.
class _Inner(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    level: int = 1


class _Old(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    name: str


class _New(_Old):
    budget: int | None = None
    retention_days: Annotated[int, Field(alias="retentionDays")] = 30
    inner: _Inner = _Inner()
    tags: tuple[str, ...] = Field(default_factory=tuple)
    labels: dict[str, str] = Field(default_factory=dict)


def test_a_new_optional_field_keeps_the_hash() -> None:
    old = _Old.model_validate({"name": "app"})
    new = _New.model_validate({"name": "app"})
    assert canonical_json(new) == canonical_json(old) == '{"name":"app"}\n'
    assert spec_hash(new) == spec_hash(old)


def test_a_value_other_than_the_default_changes_the_hash() -> None:
    old = _Old.model_validate({"name": "app"})
    for data in ({"budget": 5}, {"retentionDays": 7}, {"inner": {"level": 2}}, {"tags": ["x"]}):
        new = _New.model_validate({"name": "app", **data})
        assert spec_hash(new) != spec_hash(old), data


def test_text_is_utf8_not_escaped() -> None:
    assert canonical_json(_Old.model_validate({"name": "zażółć"})) == '{"name":"zażółć"}\n'
