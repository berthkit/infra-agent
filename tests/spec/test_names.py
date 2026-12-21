"""Rules of the names of resources in spec.yaml (plan Z1.3.6, D5, D6, D12, step 6).

The acceptance criterion: a collision after shortening gives SPEC-NAME-001 at both
components, in one stage and in two stages of an environment, one finding per component
after stacks_in; the same component on AWS and on the EU provider is no collision (the core
of the rule here; the files of both platforms in ``test_eu_stage.py``, plan Z1.2.8c);
state or trail give SPEC-COMPONENT-002 (test_rules.py); a bucket in a region without the
account-regional namespace gives SPEC-NAME-002.

The real pair of the fixture (research F15): in prod (account 111122223333,
eu-central-1) the bucket of ``c`` x 20 is shortened to the name of ``cccccccccccc-cf1974``.
"""

import dataclasses
import itertools
from collections.abc import Sequence

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain.catalog.models import Catalogs
from infra.domain.naming import LogicalName, Placement, ResourceName, component_names
from infra.domain.results import Failed, Finding
from infra.domain.spec import environment, names, rules
from infra.domain.spec.check import check_stack_text, stack_findings
from infra.domain.spec.environment import StageFile, environment_rules, stacks_in
from infra.domain.spec.names import NAME_COLLISION, NAME_PROBLEM
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import Environment
from naming.naming_data import AWS, PARIS, SCALEWAY
from spec.spec_repo import SHOWN, TODAY, catalogs, edit, tenancy
from spec.test_environment import bucket, line_of, network

LONG, SHORT = "c" * 20, "cccccccccccc-cf1974"
PROD = Placement("aws", "111122223333", "eu-central-1")
FIELD = "spec.components[{}].name"


def shown(stage: str, env: str = "prod") -> str:
    return f"projects/shop/envs/{env}/stages/{stage}/spec.yaml"


def stage_text(
    stage: str,
    *components: str,
    env: str = "prod",
    region: str = "eu-central-1",
    client: str = "acme",
    cloud: str = "aws",
) -> str:
    return (
        f'apiVersion: "infra/v0"\nkind: "Stack"\nmetadata:\n  client: "{client}"\n'
        f'  project: "shop"\n  environment: "{env}"\n  stage: "{stage}"\n'
        f'  owner: "platform-team"\nspec:\n  cloud: "{cloud}"\n  region: "{region}"\n'
        '  dataClass: "internal"\n  components:\n' + "".join(components)
    )


def stage_file(stage: str, *components: str, **place: str) -> StageFile:
    at = shown(stage, place.get("env", "prod"))
    return StageFile(at, check_stack_text(stage_text(stage, *components, **place), at))


def findings_of(
    file: StageFile, own: Tenancy | None = None, cats: Catalogs | None = None
) -> list[Finding]:
    return stack_findings(file.check, own or tenancy(), cats or catalogs(), today=TODAY)


def failed(files: Sequence[StageFile]) -> tuple[Finding, ...]:
    with pytest.raises(Failed) as caught:
        stacks_in(files, tenancy(), catalogs(), today=TODAY)
    return caught.value.findings


def coded(findings: Sequence[Finding], *codes: str) -> list[tuple[str, str, str | None]]:
    """(code, stage, field) of the findings with one of ``codes``."""
    return [
        (f.code, (f.location.path or "").split("/")[5], f.location.field)
        for f in findings
        if f.code in codes and f.location is not None
    ]


# --- the acceptance criterion ---------------------------------------------------------------


def test_a_collision_after_shortening_in_one_stage() -> None:
    names_of = [
        component_names("bucket", LogicalName("acme", "shop", "prod", name), PROD, AWS)
        for name in (LONG, SHORT)
    ]
    long, short = ({n.kind: n for n in named} for named in names_of if isinstance(named, tuple))
    assert long["bucket"].name == short["bucket"].name
    assert (long["bucket"].shortened, short["bucket"].shortened) == (True, False)
    assert long["base"].name != short["base"].name
    file = stage_file("aa", bucket(LONG), bucket(SHORT))
    text = stage_text("aa", bucket(LONG), bucket(SHORT))
    assert [
        (f.code, f.location.field, f.location.line) for f in findings_of(file) if f.location
    ] == [
        (NAME_COLLISION, FIELD.format(0), line_of(text, f'"{LONG}"')),
        (NAME_COLLISION, FIELD.format(1), line_of(text, f'"{SHORT}"')),
    ]


def test_the_pair_in_two_stages_of_prod() -> None:
    files = [stage_file("aa", bucket(LONG)), stage_file("bb", bucket(SHORT))]
    assert coded(failed(files), NAME_COLLISION) == [
        (NAME_COLLISION, "aa", FIELD.format(0)),
        (NAME_COLLISION, "bb", FIELD.format(0)),
    ]
    assert environment_rules(files) == []  # names are not a rule of environment_rules (D4)


def test_one_finding_at_each_component_after_stacks_in() -> None:
    """A collides within its stage and with B, in the kinds bucket and base."""
    a = stage_file("aa", bucket(LONG), bucket(SHORT))
    b = stage_file("bb", bucket(LONG))
    results = [coded(failed(files), NAME_COLLISION) for files in ([a, b], [b, a])]
    assert (
        results[0]
        == results[1]
        == [
            (NAME_COLLISION, "aa", FIELD.format(0)),
            (NAME_COLLISION, "aa", FIELD.format(1)),
            (NAME_COLLISION, "bb", FIELD.format(0)),
        ]
    )


def test_eval_scenario_name_platforms() -> None:
    """Criterion, point 4 (review r1, condition 1): the same model of a stage, named by the
    rule on AWS and on the EU provider (the packaged rules of Z1.3.4c: the bucket only, the
    network is planned there), gives no owners; in two stages of one AWS account it gives
    both."""
    stack = stage_file("aa", bucket("uploads"), network("web", "10.1.0.0/20")).check[0]
    assert stack is not None
    members = ("acme", "shop", "prod")
    aws, _ = names.stage_names(stack, members, PROD, AWS)
    eu, problems = names.stage_names(stack, members, PARIS, SCALEWAY)
    assert problems == []
    assert [(index, name.kind) for index, name in eu] == [(0, "bucket")]
    aws_a, aws_b = (names.stage_entries(stage, stack, aws) for stage in ("aa", "bb"))
    assert names.collision_owners([*aws_a, *names.stage_entries("bb", stack, eu)]) == []
    assert names.collision_owners([*aws_a, *aws_b]) == [
        ("aa", 0, "uploads"),
        ("aa", 1, "web"),
        ("bb", 0, "uploads"),
        ("bb", 1, "web"),
    ]


def test_every_order_of_the_entries_gives_the_same_owners() -> None:
    stack = stage_file("aa", bucket(LONG), bucket(SHORT)).check[0]
    assert stack is not None
    named, _ = names.stage_names(stack, ("acme", "shop", "prod"), PROD, AWS)
    entries: list[tuple[names.Owner, ResourceName]] = [
        *names.stage_entries("aa", stack, named),
        *names.stage_entries("bb", stack, named[:2]),
    ]
    expected = names.collision_owners(entries)
    assert expected == [("aa", 0, LONG), ("aa", 1, SHORT), ("bb", 0, LONG)]
    for order in itertools.permutations(entries):
        assert names.collision_owners(order) == expected


# --- who gets SPEC-NAME-001 (plan Z1.3.6, D5)------------------------------------------------------


def test_other_identifiers_do_not_collide() -> None:
    assert findings_of(stage_file("aa", bucket(LONG), bucket("uploads"))) == []
    stacks_in(
        [stage_file("aa", bucket("uploads")), stage_file("bb", bucket("assets"))],
        tenancy(),
        catalogs(),
        today=TODAY,
    )


def test_repeats_of_one_identifier_in_one_stage_are_component_001_only() -> None:
    file = stage_file("aa", bucket("uploads"), bucket("uploads"))
    assert coded(findings_of(file), rules.COMPONENT, NAME_COLLISION) == [
        (rules.COMPONENT, "aa", FIELD.format(1))
    ]


def test_repeats_in_one_stage_and_the_identifier_in_another() -> None:
    files = [
        stage_file("aa", bucket("uploads"), bucket("uploads")),
        stage_file("bb", bucket("uploads")),
    ]
    assert coded(failed(files), rules.COMPONENT, NAME_COLLISION) == [
        (rules.COMPONENT, "aa", FIELD.format(1)),
        (NAME_COLLISION, "aa", FIELD.format(0)),
        (NAME_COLLISION, "aa", FIELD.format(1)),
        (NAME_COLLISION, "bb", FIELD.format(0)),
    ]


@pytest.mark.parametrize(
    ("a", "b"),
    [
        (bucket("uploads"), bucket("uploads")),
        (network("web", "10.1.0.0/20"), network("web", "10.2.0.0/20")),  # base and role
    ],
    ids=["bucket", "network"],
)
def test_one_identifier_in_two_regions_of_one_account(a: str, b: str) -> None:
    """The base name is unique in the account, whatever the region (F28)."""
    files = [stage_file("aa", a), stage_file("bb", b, region="eu-west-1")]
    assert coded(failed(files), NAME_COLLISION) == [
        (NAME_COLLISION, "aa", FIELD.format(0)),
        (NAME_COLLISION, "bb", FIELD.format(0)),
    ]


def test_the_rule_of_a_stage_and_of_an_environment_give_equal_findings() -> None:
    """Review r1, condition 4: raise_findings merges them, so they must be equal objects; and
    stack_findings gives no two equal findings of the new codes (D5)."""
    file = stage_file("aa", bucket(LONG), bucket(SHORT))
    own = [f for f in findings_of(file) if f.code == NAME_COLLISION]
    assert len(own) == 2
    assert own == environment.name_findings([file], tenancy(), catalogs())
    two = stage_file("aa", bucket("uploads"), bucket("assets"), region="me-south-1")
    new = [f for f in findings_of(two) if f.code in {NAME_COLLISION, NAME_PROBLEM}]
    assert len(new) == len(set(new)) == 1


# --- the place of the names (review r1, condition 6) ----------------------------------------


@pytest.mark.parametrize(
    ("changes", "at"),
    [
        ((), SHOWN),
        ((), "projects/shop/bootstrap/spec.yaml"),
        ((('project: "shop"', 'project: "zqproj"'),), SHOWN),
        ((('environment: "dev"', 'environment: "prod"'),), SHOWN),
        ((('stage: "net"', 'stage: "zqother"'),), SHOWN),
        ((('client: "acme"', 'client: "zqclient"'),), SHOWN),
        ((('environment: "dev"', 'environment: "qa"'),), SHOWN.replace("/dev/", "/qa/")),
    ],
    ids=["valid", "outside", "project", "environment", "stage", "client", "not-in-project"],
)
def test_no_place_exactly_with_a_context_finding(
    changes: tuple[tuple[str, str], ...], at: str
) -> None:
    check = check_stack_text(edit(*changes), at)
    stack = check[0]
    assert stack is not None
    codes = {f.code for f in stack_findings(check, tenancy(), catalogs(), today=TODAY)}
    place = names.name_place(stack, tenancy(), rules.stage_dirs(at))
    assert (place is None) == bool(codes & {rules.CONTEXT, rules.ENVIRONMENT}), codes
    if not changes and at == SHOWN:
        assert place == (("acme", "shop", "dev"), Placement("aws", "123456789012", "eu-west-1"))


def test_a_stage_with_a_context_finding_takes_no_part_between_stages() -> None:
    other = stage_file("aa", bucket("uploads"))
    text = edit(('stage: "aa"', 'stage: "zqother"'), text=stage_text("aa", bucket("uploads")))
    broken = StageFile(shown("aa"), check_stack_text(text, shown("aa")))
    good = stage_file("bb", bucket("uploads"))
    assert environment.name_findings([broken, good], tenancy(), catalogs()) == []
    assert environment.name_findings([other, good], tenancy(), catalogs()) != []


def test_a_stage_without_a_model_takes_no_part() -> None:
    broken = StageFile(
        shown("aa"), check_stack_text(stage_text("aa", bucket("up")) + "  x: 1\n", shown("aa"))
    )
    assert broken.check[0] is None
    good = stage_file("bb", bucket("up"))
    assert environment.name_findings([broken, good], tenancy(), catalogs()) == []


@pytest.mark.parametrize(
    ("files", "own", "message"),
    [
        (["projects/shop/envs/prod/spec.yaml"], tenancy(), "outside the layout"),
        ([shown("aa")], Tenancy(tenancy().client, tenancy().project, "projects/zq"), "another"),
    ],
)
def test_bugs_of_the_caller_of_name_findings(files: list[str], own: Tenancy, message: str) -> None:
    file = stage_file("aa", bucket("uploads"))
    given = [StageFile(at, file.check) for at in files]
    with pytest.raises(ValueError, match=message):
        environment.name_findings(given, own, catalogs())


EU_PROJECT = "0b000000-0000-4000-8000-000000000001"


def _with_eu(own: Tenancy) -> Tenancy:
    """``own`` with an environment eu at the EU provider alone (plan Z1.2.8b, W7), without
    the checks of the text: the rules of project.yaml are not under test here."""
    environments = dict(own.project.environments)
    environments["eu"] = Environment.model_validate(
        {
            "production": False,
            "scaleway": {"project_id": EU_PROJECT, "region": "fr-par"},
            "budget": {"amount": 10, "currency": "USD"},
        }
    )
    project = own.project.model_copy(update={"environments": environments})
    return dataclasses.replace(own, project=project)


def test_an_environment_without_the_section_of_the_platform_has_no_name_place() -> None:
    """Plan Z1.2.8b, D13, W7: SPEC-CONTEXT-003 instead of the RuntimeError of plan Z1.3.6, D2."""
    own = _with_eu(tenancy())
    stack = stage_file("aa", bucket("uploads"), env="eu").check[0]
    assert stack is not None
    assert names.name_place(stack, own, rules.stage_dirs(shown("aa", "eu"))) is None
    eu = stage_file("aa", bucket("uploads"), env="prod", cloud="scaleway", region="fr-par")
    assert eu.check[0] is not None
    assert names.name_place(eu.check[0], own, rules.stage_dirs(shown("aa"))) is None


def test_the_account_of_the_eu_provider_is_the_project_of_its_section() -> None:
    """Plan Z1.2.8c, D3: Placement.account of a stage of the EU provider is the project_id of
    its environment's section scaleway, never a RuntimeError."""
    own = _with_eu(tenancy())
    file = stage_file("aa", bucket("uploads"), env="eu", cloud="scaleway", region="fr-par")
    stack = file.check[0]
    assert stack is not None
    assert names.name_place(stack, own, rules.stage_dirs(shown("aa", "eu"))) == (
        ("acme", "shop", "eu"),
        Placement("scaleway", EU_PROJECT, "fr-par"),
    )
    environment_ = own.project.environments["eu"]
    assert names.platform_account(environment_, "scaleway") == EU_PROJECT
    assert names.platform_account(environment_, "aws") is None
    assert names.platform_account(own.project.environments["prod"], "scaleway") is None


def test_a_stage_of_the_eu_provider_on_the_real_catalogue() -> None:
    """Plan Z1.2.8c, criterion 1(b) here, from Z1.3.4c: the packaged rules of scaleway name
    the bucket, so no finding of names and no RuntimeError; on a catalogue built here with
    naming: null, SPEC-NAME-002 at spec.cloud, without the project or the component."""
    file = stage_file("aa", bucket("uploads"), env="eu", cloud="scaleway", region="fr-par")
    assert coded(findings_of(file, _with_eu(tenancy())), NAME_COLLISION, NAME_PROBLEM) == []
    no_rules = {**catalogs(), "scaleway": SCALEWAY.model_copy(update={"naming": None})}
    found = findings_of(file, _with_eu(tenancy()), no_rules)
    assert coded(found, NAME_COLLISION, NAME_PROBLEM) == [(NAME_PROBLEM, "aa", "spec.cloud")]
    assert not [f for f in found if EU_PROJECT in f.message or "uploads" in f.message]


def test_two_stages_of_the_eu_provider_collide_in_their_project() -> None:
    """Plan Z1.3.4c, D7: one identifier in two stages of an environment at the EU provider
    gives SPEC-NAME-001 at both, with the text of an account or project and no value."""
    files = [
        stage_file(stage, bucket("uploads"), env="eu", cloud="scaleway", region="fr-par")
        for stage in ("aa", "bb")
    ]
    with pytest.raises(Failed) as caught:
        stacks_in(files, _with_eu(tenancy()), catalogs(), today=TODAY)
    found = caught.value.findings
    assert coded(found, NAME_COLLISION, NAME_PROBLEM) == [
        (NAME_COLLISION, "aa", FIELD.format(0)),
        (NAME_COLLISION, "bb", FIELD.format(0)),
    ]
    for finding in (f for f in found if f.code == NAME_COLLISION):
        assert finding.message == names.COLLISION_MESSAGE
        for value in (EU_PROJECT, EU_PROJECT[:8], "uploads", "acme-shop-eu"):
            assert value not in finding.message


def test_a_stage_in_an_environment_without_its_section_in_stacks_in() -> None:
    """W7: one SPEC-CONTEXT-003 per stage at spec.cloud and no SPEC-NAME-* in that
    environment; another environment of the project keeps its check of collisions."""
    own = _with_eu(tenancy())
    eu = [stage_file("aa", bucket(LONG), env="eu"), stage_file("bb", bucket(SHORT), env="eu")]
    with pytest.raises(Failed) as caught:
        stacks_in(eu, own, catalogs(), today=TODAY)
    found = caught.value.findings
    assert coded(found, rules.NO_SECTION, NAME_COLLISION, NAME_PROBLEM) == [
        (rules.NO_SECTION, "aa", "spec.cloud"),
        (rules.NO_SECTION, "bb", "spec.cloud"),
    ]
    assert "no section aws in project.yaml" in found[0].message
    prod = [stage_file("aa", bucket(LONG)), stage_file("bb", bucket(SHORT))]
    with pytest.raises(Failed) as caught:
        stacks_in(prod, own, catalogs(), today=TODAY)
    assert {f.code for f in caught.value.findings} == {NAME_COLLISION}
    on_eu = [stage_file("aa", bucket(LONG), cloud="scaleway", region="fr-par")]
    with pytest.raises(Failed) as caught:
        stacks_in(on_eu, own, catalogs(), today=TODAY)
    assert coded(caught.value.findings, rules.NO_SECTION, NAME_COLLISION, NAME_PROBLEM) == [
        (rules.NO_SECTION, "aa", "spec.cloud")
    ]
    (section,) = [f for f in caught.value.findings if f.code == rules.NO_SECTION]
    assert "no section scaleway in project.yaml" in section.message


def test_a_platform_without_a_branch_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    """D13: the RuntimeError stays only for a platform without a branch in _account (aws and
    scaleway have one, plan Z1.2.8c, D3): a platform of the catalogue without it is a bug."""
    stack = stage_file("aa", bucket("uploads")).check[0]
    assert stack is not None
    other = stack.model_copy(update={"spec": stack.spec.model_copy(update={"cloud": "zz"})})
    with pytest.raises(RuntimeError, match="without the account of its section"):
        names.name_place(other, tenancy(), rules.stage_dirs(shown("aa")))


# --- SPEC-NAME-002 (review r1, condition 8) ------------------------------------------------


@pytest.mark.parametrize("region", ["me-south-1", "us-gov-west-1"])
def test_a_bucket_in_a_region_without_the_namespace(region: str) -> None:
    file = stage_file("aa", bucket("uploads"), bucket("assets"), region=region)
    found = [f for f in findings_of(file) if f.code == NAME_PROBLEM]
    assert [f.location.field for f in found if f.location] == ["spec.region"]
    assert region not in found[0].message
    assert "docs/catalog.md" in found[0].message


def test_a_network_in_such_a_region_has_a_name() -> None:
    file = stage_file("aa", network("web", "10.1.0.0/20"), region="me-south-1")
    assert NAME_PROBLEM not in {f.code for f in findings_of(file)}


def test_a_platform_without_rules_of_names() -> None:
    no_rules = {**catalogs(), "aws": AWS.model_copy(update={"naming": None})}
    file = stage_file("aa", bucket("uploads"), network("web", "10.1.0.0/20"))
    found = findings_of(file, cats=no_rules)
    assert coded(found, NAME_PROBLEM) == [(NAME_PROBLEM, "aa", "spec.cloud")]
    assert "no rules for the names" in found[0].message


def test_a_reserved_prefix_from_the_client_identifier() -> None:
    """Condition 6 of plan Z1.3.6: the message names the client identifier and does not
    advise another component identifier."""
    own = tenancy()
    metadata = own.client.metadata.model_copy(update={"id": "sthree"})
    client = own.client.model_copy(update={"metadata": metadata})
    file = stage_file("aa", network("web", "10.1.0.0/20"), bucket("uploads"), client="sthree")
    found = findings_of(file, own=dataclasses.replace(own, client=client))
    assert coded(found, NAME_PROBLEM) == [(NAME_PROBLEM, "aa", FIELD.format(1))]
    assert "client identifier of client.yaml" in found[0].message
    assert "another component identifier does not help" in found[0].message


# --- between the environments of one project (plan Z1.3.9b) ---------------------------------

BACKEND = "012345678901"


def _with_backend_environments(own: Tenancy, *ids: str) -> Tenancy:
    """``own`` with more environments in the account of the backend, the only AWS account
    that may hold two (ADR-036)."""
    section = {"account": BACKEND, "region": "eu-central-1"}
    budget = {"amount": 10, "currency": "USD"}
    environment = Environment.model_validate(
        {"production": False, "aws": section, "budget": budget}
    )
    environments = {**own.project.environments, **dict.fromkeys(ids, environment)}
    project = own.project.model_copy(update={"environments": environments})
    return dataclasses.replace(own, project=project)


def _shortened(env: str, name: str) -> str:
    """The identifier in an environment eu1 whose bucket has the shortened name of ``name``."""
    place = Placement("aws", BACKEND, "eu-central-1")
    named = component_names("bucket", LogicalName("acme", "shop", env, name), place, AWS)
    assert isinstance(named, tuple)
    (short,) = [n.name for n in named if n.kind == "bucket" and n.shortened]
    return short.removeprefix("acme-shop-eu1-").removesuffix(f"-{BACKEND}-eu-central-1-an")


@pytest.mark.parametrize(
    ("west", "data", "eu", "other"),
    [
        ("eu-west", "data", "eu", "west-data"),
        ("eu1-west", LONG, "eu1", _shortened("eu1-west", LONG)),  # equal only after shortening
    ],
)
def test_one_name_in_two_environments(west: str, data: str, eu: str, other: str) -> None:
    own = _with_backend_environments(tenancy(), west, eu)
    files = [stage_file("aa", bucket(data), env=west), stage_file("aa", bucket(other), env=eu)]
    for order in (files, files[::-1]):
        result = environment.project_names(order, own, catalogs())
        assert result.unnamed == ()
        assert [f.location and (f.location.path, f.location.field) for f in result.findings] == [
            (path, FIELD.format(0)) for path in sorted(file.shown for file in files)
        ]
        assert {f.code for f in result.findings} == {NAME_COLLISION}
        for file in files:
            same = environment.project_names(order, own, catalogs(), within={file.shown})
            assert same == result
        assert environment.project_names(order, own, catalogs(), within=()).findings == ()


def test_a_file_with_a_component_without_a_name_is_unnamed() -> None:
    """Every reason, next to a component that has a name where one file allows it (K2)."""
    own = _with_eu(_with_backend_environments(tenancy(), "qa", "qb"))
    eu = {"env": "eu", "cloud": "scaleway", "region": "fr-par"}
    good = stage_file("aa", bucket("up"), env="qa")
    planned = stage_file("ab", bucket("up"), network("web"), **eu)
    other = shown("ac", "qa")
    no_names = [
        StageFile(shown("ad", "qa"), check_stack_text("kind: [", shown("ad", "qa"))),  # no model
        StageFile(other, check_stack_text(stage_text("zz", bucket("a"), env="qa"), other)),
        stage_file("ae", bucket("b"), env="unknown"),  # not in project.yaml
        stage_file("af", bucket("c"), env="qb", cloud="scaleway", region="fr-par"),  # no section
        stage_file("ag", bucket("d"), env="qa", region="me-south-1"),  # SPEC-NAME-002
        planned,
    ]
    result = environment.project_names([good, *no_names], own, catalogs())
    assert result.findings == ()
    assert result.unnamed == tuple(sorted(file.shown for file in no_names))
    eu_bucket = stage_file("ab", bucket("up"), **eu)
    for cats, unnamed in ((catalogs(), ()), ({"aws": AWS}, (eu_bucket.shown,))):  # no catalogue
        assert environment.project_names([good, eu_bucket], own, cats).unnamed == unnamed


@pytest.mark.parametrize(
    ("paths", "project", "within", "message"),
    [
        (["projects/shop/envs/prod/spec.yaml"], "shop", None, "outside the layout"),
        ([shown("aa"), shown("aa")], "shop", None, "two files of one stage"),
        ([shown("aa")], "zq", None, "another project"),
        ([shown("aa")], "shop", {"aa"}, "within names a file that is not given"),
    ],
)
def test_bugs_of_the_caller_of_project_names(
    paths: list[str], project: str, within: set[str] | None, message: str
) -> None:
    check = stage_file("aa", bucket("uploads")).check
    own = dataclasses.replace(tenancy(), project_dir=f"projects/{project}")
    with pytest.raises(ValueError, match=message) as caught:
        environment.project_names(
            [StageFile(path, check) for path in paths], own, catalogs(), within=within
        )
    assert not [value for value in ("aa", "shop", "zq") if value in str(caught.value)]


# --- no value of a file in a message (invariants 8 and 9) ----------------------------------


def test_no_value_of_a_file_in_a_message() -> None:
    files = [
        stage_file("zqaa", bucket("zqdata"), bucket("state"), region="me-south-1"),
        stage_file("zqbb", network("zqstore", "10.1.0.0/20")),
        stage_file("zqcc", network("zqstore", "10.2.0.0/20")),
    ]
    found = failed(files)
    assert {f.code for f in found} >= {NAME_COLLISION, NAME_PROBLEM, rules.COMPONENT_RESERVED}
    for finding in found:
        for value in ("zq", "acme", "shop", "prod", "111122223333", "me-south-1", "eu-central"):
            assert value not in finding.message, (finding.code, value)
    assert "another stage of this environment" in names.COLLISION_MESSAGE  # condition 3
    assert "another environment of the project" in names.COLLISION_MESSAGE  # plan Z1.3.9b, D7
    # Plan Z1.3.4c, D7: one text for an AWS account and a project of the EU provider.
    assert "account or project" in names.COLLISION_MESSAGE


# --- the eval scenarios of Z1.12.3 ----------------------------------------------------------


def test_eval_scenario_name_collision() -> None:
    """Two stages of prod with a bucket uploads in one account: exit code 1, SPEC-NAME-001
    at both, no identifier and no name of a resource in the output."""
    found = failed([stage_file("aa", bucket("uploads")), stage_file("bb", bucket("uploads"))])
    assert [(f.code, f.location.path, f.location.field) for f in found if f.location] == [
        (NAME_COLLISION, shown("aa"), FIELD.format(0)),
        (NAME_COLLISION, shown("bb"), FIELD.format(0)),
    ]
    assert exit_code_for(found) == 1
    for finding in found:
        assert "uploads" not in finding.model_dump_json()
        assert "acme-shop-prod" not in finding.model_dump_json()


def test_eval_scenario_reserved_component() -> None:
    found = failed([stage_file("aa", bucket("state"))])
    assert coded(found, rules.COMPONENT_RESERVED) == [
        (rules.COMPONENT_RESERVED, "aa", FIELD.format(0))
    ]
    assert exit_code_for(found) == 1


def test_eval_scenario_bucket_region() -> None:
    found = failed([stage_file("aa", bucket("uploads"), region="me-south-1")])
    assert coded(found, NAME_PROBLEM) == [(NAME_PROBLEM, "aa", "spec.region")]
    assert exit_code_for(found) == 1
