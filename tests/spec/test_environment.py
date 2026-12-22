"""Rules between the stages of one environment (plan Z1.3.3, D5-D8; acceptance criterion).

"A reference to a stage, component or output that does not exist, to a stage outside
dependsOn and a cycle in dependsOn are errors": each part has its test here or in
test_refs.py, with its code, field path and line. Then the order and determinism of the
findings, the bugs of the caller and the eval scenario of Z1.12.3.
"""

import itertools
import json
import zlib
from collections.abc import Sequence

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain.results import Failed, Finding
from infra.domain.spec import environment, rules
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import StageFile, environment_rules, stacks_in
from infra.domain.spec.layout import StageEntry, StageListing
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, SHOWN, TEXT, TODAY, catalogs, edit, tenancy

PREFIX = "projects/shop/envs/dev/stages"


def shown_of(stage: str, env: str = "dev", project: str = "shop") -> str:
    return f"projects/{project}/envs/{env}/stages/{stage}/spec.yaml"


def network(name: str = "main", cidr: str = "10.0.0.0/20") -> str:
    return (
        f'    - type: "network"\n      name: "{name}"\n      cidr: "{cidr}"\n      egress: "none"\n'
    )


def block_of(stage: str) -> str:
    """A /20 of 10.0.0.0/8 of its own for each stage name, never the net fixture's first one:
    networks of the stages of one environment must not overlap (SPEC-NETWORK-001)."""
    number = zlib.crc32(stage.encode()) % 4095 + 1
    return f"10.{number // 16}.{number % 16 * 16}.0/20"


def bucket(name: str = "store") -> str:
    return (
        f'    - type: "bucket"\n      name: "{name}"\n      versioning: true\n'
        "      lifecycle:\n        expireAfterDays: null\n        noncurrentExpireAfterDays: null\n"
    )


def postgres(ref: str, name: str = "db") -> str:
    return (
        f'    - type: "postgres"\n      name: "{name}"\n      network: {{ref: "{ref}"}}\n'
        '      version: "16"\n      size: "small"\n      storageGb: 20\n'
        "      highAvailability: false\n      backup:\n        retentionDays: 7\n"
    )


def stage_text(
    stage: str,
    *components: str,
    depends: Sequence[str] | None = None,
    region: str = "eu-west-1",
    note: str = "",
) -> str:
    """A spec.yaml of shop in dev; ``note`` adds comment lines that move the lines below."""
    head = (
        f'{note}apiVersion: "infra/v0"\nkind: "Stack"\nmetadata:\n  client: "acme"\n'
        f'  project: "shop"\n  environment: "dev"\n  stage: "{stage}"\n'
        f'  owner: "platform-team"\nspec:\n  cloud: "aws"\n  region: "{region}"\n'
        '  dataClass: "internal"\n'
    )
    if depends is not None:
        head += f"  dependsOn: {json.dumps(list(depends))}\n"
    return head + "  components:\n" + "".join(components or (network(cidr=block_of(stage)),))


def stage_file(stage: str, text: str, shown: str | None = None) -> StageFile:
    shown = shown or shown_of(stage)
    return StageFile(shown, check_stack_text(text, shown))


def line_of(text: str, needle: str) -> int:
    return text[: text.index(needle)].count("\n") + 1


def found(findings: Sequence[Finding]) -> list[tuple[str, str, str | None, int | None]]:
    return [
        (
            f.code,
            (f.location.path or "").removeprefix(PREFIX + "/").removesuffix("/spec.yaml"),
            f.location.field,
            f.location.line,
        )
        for f in findings
        if f.location is not None
    ]


NET = stage_file("net", TEXT, SHOWN)
DATA = stage_file("data", DATA_TEXT, DATA_SHOWN)
REF = "spec.components[0].network.ref"


def test_the_fixture_environment_passes() -> None:
    assert environment_rules([NET, DATA]) == []
    stacks = stacks_in([DATA, NET], tenancy(), catalogs(), today=TODAY).value
    assert list(stacks) == ["data", "net"]
    assert stacks["data"].spec.depends_on == ("net",)


# --- the acceptance criterion ------------------------------------------------------------------


def test_a_stage_that_does_not_exist() -> None:
    text = stage_text("app", network(cidr=block_of("app")), depends=["ghost"])
    assert found(environment_rules([NET, stage_file("app", text)])) == [
        (rules.DEPENDS_MISSING, "app", "spec.dependsOn[0]", line_of(text, "dependsOn"))
    ]


def test_a_reference_to_a_stage_that_does_not_exist_has_one_finding() -> None:
    """The entry of dependsOn tells; the reference waits for the stage."""
    text = stage_text("app", postgres("stage.ghost.main.privateNetwork"), depends=["ghost"])
    assert [f.code for f in environment_rules([stage_file("app", text)])] == [rules.DEPENDS_MISSING]


@pytest.mark.parametrize(
    ("ref", "code"),
    [
        ("stage.net.nope.privateNetwork", rules.REF_COMPONENT),
        ("stage.net.main.subnets", rules.REF_OUTPUT),
    ],
)
def test_a_component_or_output_that_does_not_exist(ref: str, code: str) -> None:
    text = edit(("stage.net.main.privateNetwork", ref), text=DATA_TEXT)
    data = stage_file("data", text, DATA_SHOWN)
    assert found(environment_rules([NET, data])) == [(code, "data", REF, 19)]


def test_a_stage_outside_depends_on() -> None:
    """A rule of one file; the environment does not report it again (condition 6)."""
    text = stage_text("app", postgres("stage.net.main.privateNetwork"))
    app = stage_file("app", text)
    assert found(app.check[1]) == [(rules.REF_STAGE, "app", REF, line_of(text, "network:"))]
    assert environment_rules([NET, app]) == []


def test_a_cycle_of_two() -> None:
    a = stage_text("aa", depends=["bb"])
    b = stage_text("bb", depends=["aa"], note="# moved\n# down\n")
    findings = environment_rules([stage_file("aa", a), stage_file("bb", b)])
    assert found(findings) == [
        (rules.DEPENDS_CYCLE, "aa", "spec.dependsOn[0]", 13),
        (rules.DEPENDS_CYCLE, "bb", "spec.dependsOn[0]", 15),
    ]


def test_a_cycle_of_three_with_branches() -> None:
    """Only the entries on the cycle: aa → bb → cc → aa; dd → aa and aa → ee are not."""
    files = [
        stage_file("aa", stage_text("aa", depends=["ee", "bb"])),
        stage_file("bb", stage_text("bb", depends=["cc"])),
        stage_file("cc", stage_text("cc", depends=["aa"])),
        stage_file("dd", stage_text("dd", depends=["aa"])),
        stage_file("ee", stage_text("ee")),
    ]
    assert [(code, stage, field) for code, stage, field, _ in found(environment_rules(files))] == [
        (rules.DEPENDS_CYCLE, "aa", "spec.dependsOn[1]"),
        (rules.DEPENDS_CYCLE, "bb", "spec.dependsOn[0]"),
        (rules.DEPENDS_CYCLE, "cc", "spec.dependsOn[0]"),
    ]


def test_two_cycles_and_a_chain() -> None:
    files = [
        stage_file("aa", stage_text("aa", depends=["bb"])),
        stage_file("bb", stage_text("bb", depends=["aa", "cc"])),
        stage_file("cc", stage_text("cc", depends=["dd"])),
        stage_file("dd", stage_text("dd", depends=["cc"])),
        stage_file("ee", stage_text("ee", depends=["aa", "dd"])),
    ]
    assert [(stage, field) for _, stage, field, _ in found(environment_rules(files))] == [
        ("aa", "spec.dependsOn[0]"),
        ("bb", "spec.dependsOn[0]"),
        ("cc", "spec.dependsOn[0]"),
        ("dd", "spec.dependsOn[0]"),
    ]


def test_no_cycle_in_a_diamond() -> None:
    files = [
        stage_file("aa", stage_text("aa", depends=["bb", "cc"])),
        stage_file("bb", stage_text("bb", depends=["dd"])),
        stage_file("cc", stage_text("cc", depends=["dd"])),
        stage_file("dd", stage_text("dd")),
    ]
    assert environment_rules(files) == []


# --- SPEC-DEPENDS-001 stays alone (condition 5) -----------------------------------------------


@pytest.mark.parametrize("entry", ["aa", "bootstrap", "bootstrap-dev"])
def test_an_entry_of_depends_001_is_no_edge(entry: str) -> None:
    file = stage_file("aa", stage_text("aa", depends=[entry]))
    assert [f.code for f in file.check[1]] == [rules.DEPENDS]
    assert environment_rules([file]) == []


# --- the target of stage.… (D5, D6, D8; condition 6) -------------------------------------------


def _data_with(ref: str, net: StageFile, *, region: str = "eu-west-1") -> list[Finding]:
    text = stage_text("data", postgres(ref), depends=["net"], region=region)
    return environment_rules([net, stage_file("data", text)])


def test_a_source_that_does_not_validate() -> None:
    """SPEC-REF-005 at the reference; the stage exists, so no SPEC-DEPENDS-002."""
    broken = stage_file(
        "net", edit(('cidr: "10.0.0.0/20"', 'cidr: "10.0.0.1/20"'), text=TEXT), SHOWN
    )
    assert broken.check[0] is None
    findings = _data_with("stage.net.main.privateNetwork", broken)
    assert [(f.code, f.location.field if f.location else None) for f in findings] == [
        (rules.REF_UNCHECKED, REF)
    ]


def test_a_source_that_cannot_be_read() -> None:
    unread = stage_file("net", "a: [", SHOWN)
    assert unread.check[2] is not None
    assert [f.code for f in _data_with("stage.net.main.privateNetwork", unread)] == [
        rules.REF_UNCHECKED
    ]


def test_the_first_component_of_a_repeated_name_counts() -> None:
    first_network = stage_file("net", stage_text("net", network("main"), bucket("main")))
    assert _data_with("stage.net.main.privateNetwork", first_network) == []
    first_bucket = stage_file("net", stage_text("net", bucket("main"), network("main")))
    assert [f.code for f in first_bucket.check[1]] == [rules.COMPONENT]
    assert [f.code for f in _data_with("stage.net.main.privateNetwork", first_bucket)] == [
        rules.REF_TARGET
    ]


def test_a_target_of_another_type() -> None:
    net = stage_file("net", stage_text("net", network(), bucket("store")))
    findings = _data_with("stage.net.store.privateNetwork", net)
    assert [f.code for f in findings] == [rules.REF_TARGET]
    assert "network takes privateNetwork" in findings[0].message


def test_another_region() -> None:
    findings = _data_with("stage.net.main.privateNetwork", NET, region="eu-central-1")
    assert [f.code for f in findings] == [rules.REF_PLACE]


def test_the_order_of_the_checks() -> None:
    """One finding per reference: a missing component before its region, a wrong type
    before a missing output (condition 6)."""
    assert [
        f.code for f in _data_with("stage.net.nope.privateNetwork", NET, region="eu-central-1")
    ] == [rules.REF_COMPONENT]
    net = stage_file("net", stage_text("net", network(), bucket("store")))
    assert [f.code for f in _data_with("stage.net.store.zqOut", net)] == [rules.REF_TARGET]
    assert [f.code for f in _data_with("stage.net.main.zqOut", net, region="eu-central-1")] == [
        rules.REF_OUTPUT
    ]


def test_one_finding_per_reference_from_both_layers() -> None:
    """The rules of one file and of the environment together (condition 6)."""
    for ref, depends in (
        ("stage.zz.main.privateNetwork", ["net"]),
        ("stage.data.main.privateNetwork", ["net"]),
        ("stage.bootstrap-dev.main.privateNetwork", ["net"]),
        ("project.bootstrap.main.privateNetwork", ["net"]),
        ("component.nope.privateNetwork", ["net"]),
        ("stage.net.nope.privateNetwork", ["net"]),
    ):
        data = stage_file("data", stage_text("data", postgres(ref), depends=depends))
        both = [*data.check[1], *environment_rules([NET, data])]
        refs = [f for f in both if f.code.startswith("SPEC-REF-")]
        assert len(refs) == 1, (ref, both)


# --- lines in several files (condition 10) ------------------------------------------------------


def test_the_line_of_each_file() -> None:
    a = stage_text("aa", depends=["bb", "ghost"], note="# one\n")
    b = stage_text("bb", postgres("stage.aa.nope.privateNetwork"), depends=["aa"], note="#\n#\n#\n")
    c = stage_text("cc", postgres("stage.bb.main.privateNetwork"), depends=["bb"])
    files = [stage_file("aa", a), stage_file("bb", b), stage_file("cc", c)]
    assert found(environment_rules(files)) == [
        (rules.DEPENDS_MISSING, "aa", "spec.dependsOn[1]", line_of(a, "dependsOn")),
        (rules.DEPENDS_CYCLE, "aa", "spec.dependsOn[0]", line_of(a, "dependsOn")),
        (rules.DEPENDS_CYCLE, "bb", "spec.dependsOn[0]", line_of(b, "dependsOn")),
        (rules.REF_COMPONENT, "bb", REF, line_of(b, "network:")),
        (rules.REF_COMPONENT, "cc", REF, line_of(c, "network:")),
    ]


# --- determinism (condition 7) -----------------------------------------------------------------


def test_every_order_of_the_files_gives_the_same_list() -> None:
    a = stage_text("aa", depends=["bb", "ghost"])
    b = stage_text("bb", postgres("stage.aa.nope.privateNetwork"), depends=["aa"])
    c = stage_text("cc", postgres("stage.bb.main.zqOut"), depends=["bb"])
    d = stage_text("dd", postgres("stage.cc.db.privateNetwork"), depends=["cc", "dd"])
    files = [stage_file("aa", a), stage_file("bb", b), stage_file("cc", c), stage_file("dd", d)]
    expected = environment_rules(files)
    assert expected == sorted(expected, key=Finding.sort_key)
    assert len(expected) == 6
    for order in itertools.permutations(files):
        assert environment_rules(order) == expected


def test_a_long_chain_and_a_long_cycle() -> None:
    """Condition 8: no recursion; 5000 stages in a chain, then in one cycle."""
    names = [f"s{n:05d}" for n in range(5000)]
    chain = {name: [after] for name, after in itertools.pairwise(names)} | {names[-1]: []}
    components = environment._strong_components(chain)
    assert len(set(components.values())) == len(names)
    cycle = chain | {names[-1]: [names[0]]}
    assert len(set(environment._strong_components(cycle).values())) == 1


# --- the stage of a file is its directory (condition 4) ---------------------------------------


def test_metadata_that_differ_from_the_directory() -> None:
    other = stage_file("net", edit(('stage: "net"', 'stage: "zqother"'), text=TEXT), SHOWN)
    assert [f.code for f in other.check[1]] == [rules.CONTEXT]
    assert environment_rules([other, DATA]) == []


# --- bugs of the caller ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ([StageFile("projects/zq/spec.yaml", NET.check)], "outside the layout"),
        ([NET, NET], "two files of one stage"),
        ([NET, stage_file("net", TEXT, shown_of("zqx", env="prod"))], "more than one"),
        ([NET, stage_file("zqx", TEXT, shown_of("zqx", project="zqp"))], "more than one"),
        ([StageFile(DATA_SHOWN, NET.check)], "another file"),
    ],
)
def test_bugs_of_the_caller(files: list[StageFile], message: str) -> None:
    with pytest.raises(ValueError, match=message) as caught:
        environment_rules(files)
    assert "zq" not in str(caught.value)


# --- no value in a message (condition 9) ------------------------------------------------------


def test_no_value_of_a_file_in_a_message() -> None:
    a = stage_text("zqaa", depends=["zqbb", "zqghost"])
    b = stage_text("zqbb", postgres("stage.zqaa.zqcomp.privateNetwork", "zqdb"), depends=["zqaa"])
    c = stage_text("zqcc", network("zqnet"), postgres("stage.zqbb.zqdb.zqOut"), depends=["zqbb"])
    d = stage_text("zqdd", postgres("stage.zqcc.zqnet.zqOut"), depends=["zqcc"])
    files = [stage_file(s, t) for s, t in (("zqaa", a), ("zqbb", b), ("zqcc", c), ("zqdd", d))]
    findings = environment_rules(files)
    assert {f.code for f in findings} == {
        rules.DEPENDS_MISSING,
        rules.DEPENDS_CYCLE,
        rules.REF_COMPONENT,
        rules.REF_TARGET,
        rules.REF_OUTPUT,
    }
    for finding in findings:
        assert "zq" not in finding.message
        assert finding.location is not None
        assert "zq" not in (finding.location.field or "")


# --- stacks_in ------------------------------------------------------------------------------


def test_stacks_in_reports_every_finding_at_once() -> None:
    bad = stage_file(
        "data", edit(('region: "eu-west-1"', 'region: "us-east-2"'), text=DATA_TEXT), DATA_SHOWN
    )
    with pytest.raises(Failed) as caught:
        stacks_in(
            # A network of its own: the id main of NET would add SPEC-NAME-001.
            [
                NET,
                bad,
                stage_file(
                    "app", stage_text("app", network("web", block_of("app")), depends=["ghost"])
                ),
            ],
            tenancy(),
            catalogs(),
            today=TODAY,
        )
    findings = caught.value.findings
    assert list(findings) == sorted(findings, key=Finding.sort_key)
    # us-east-2 is outside client.yaml and, for the personal data of the stage, outside the
    # regions of the EU (SPEC-REGION-002, plan Z1.3.5).
    assert {f.code for f in findings} == {
        rules.DEPENDS_MISSING,
        rules.REF_PLACE,
        rules.REGION,
        "SPEC-REGION-002",
    }


# --- the eval scenario of Z1.12.3 (plan Z1.3.3, step 8) -------------------------------------


def test_eval_scenario_references() -> None:
    """A spec.yaml with a reference to a stage outside dependsOn gives exit code 1 with
    SPEC-REF-004; an environment with a reference to an output that does not exist and a
    cycle in dependsOn gives exit code 1 with SPEC-REF-002 and SPEC-DEPENDS-003; no value
    of the files in the output."""
    outside = stage_file("zqapp", stage_text("zqapp", postgres("stage.net.main.privateNetwork")))
    with pytest.raises(Failed) as caught:
        stacks_in([NET, outside], tenancy(), catalogs(), today=TODAY)
    assert [f.code for f in caught.value.findings] == [rules.REF_STAGE]
    assert exit_code_for(caught.value.findings) == 1
    assert "zq" not in str(caught.value)

    net = stage_file("net", stage_text("net", depends=["zqapp"]))
    app = stage_file(
        "zqapp",
        stage_text("zqapp", postgres("stage.net.main.zqOutput"), depends=["net"]),
    )
    with pytest.raises(Failed) as caught:
        stacks_in([net, app], tenancy(), catalogs(), today=TODAY)
    findings = caught.value.findings
    assert sorted(f.code for f in findings) == [
        rules.DEPENDS_CYCLE,
        rules.DEPENDS_CYCLE,
        rules.REF_OUTPUT,
    ]
    assert exit_code_for(findings) == 1
    assert all("zq" not in f.message for f in findings)


# --- SPEC-NETWORK-001: blocks that overlap (plan Z1.3.5, D8; review r1, condition 3) ------

CIDR = "spec.components[{}].cidr"


def _networks(stage: str, *blocks: str) -> str:
    return stage_text(stage, *(network(f"n{index}", block) for index, block in enumerate(blocks)))


def _network_codes(findings: Sequence[Finding]) -> list[tuple[str, str, str | None, int | None]]:
    return [item for item in found(findings) if item[0] == rules.NETWORK]


def test_two_networks_of_one_stage_that_overlap() -> None:
    text = _networks("app", "10.0.0.0/20", "10.0.8.0/21")
    _, findings, _ = check_stack_text(text, shown_of("app"))
    assert found(findings) == [
        (rules.NETWORK, "app", CIDR.format(0), line_of(text, "10.0.0.0/20")),
        (rules.NETWORK, "app", CIDR.format(1), line_of(text, "10.0.8.0/21")),
    ]
    assert findings[0].message == rules.OVERLAP_MESSAGE
    for value in ("10.0", "app", "n0", "n1"):
        assert value not in findings[0].message


def test_disjoint_networks_of_one_stage_pass() -> None:
    text = _networks("app", "10.0.0.0/20", "10.0.16.0/20")
    assert check_stack_text(text, shown_of("app"))[1] == []


@pytest.mark.parametrize(
    "blocks",
    [("10.0.0.0/20", "10.0.0.0/21", "10.0.0.0/22"), ("10.0.0.0/20", "10.0.0.0/20")],
    ids=["three pairwise", "identical"],
)
def test_one_finding_for_each_network_that_overlaps(blocks: tuple[str, ...]) -> None:
    _, findings, _ = check_stack_text(_networks("app", *blocks), shown_of("app"))
    assert [f.location.field if f.location else None for f in findings] == [
        CIDR.format(index) for index in range(len(blocks))
    ]


def test_networks_of_two_stages_that_overlap() -> None:
    app = _networks("app", "10.0.8.0/21")
    assert _network_codes(environment_rules([NET, stage_file("app", app)])) == [
        (rules.NETWORK, "app", CIDR.format(0), line_of(app, "10.0.8.0/21")),
        (rules.NETWORK, "net", CIDR.format(0), line_of(TEXT, "10.0.0.0/20")),
    ]
    other = _networks("app", "10.0.16.0/20")
    assert environment_rules([NET, stage_file("app", other)]) == []


def test_a_network_that_overlaps_in_its_stage_and_in_another_stage() -> None:
    """One finding at each network after stacks_in, whatever the order of the files."""
    app = stage_file("app", _networks("app", "10.0.0.0/21", "10.0.4.0/22"))
    results = []
    for files in ([NET, app], [app, NET]):
        with pytest.raises(Failed) as caught:
            stacks_in(files, tenancy(), catalogs(), today=TODAY)
        results.append(_network_codes(caught.value.findings))
    assert results[0] == results[1]
    assert [(stage, field) for _, stage, field, _ in results[0]] == [
        ("app", CIDR.format(0)),
        ("app", CIDR.format(1)),
        ("net", CIDR.format(0)),
    ]


def test_a_stage_without_a_model_takes_no_part() -> None:
    broken = stage_file("bad", _networks("bad", "10.0.0.0/20") + "  extra: 1\n")
    assert broken.check[0] is None
    app = stage_file("app", _networks("app", "10.0.8.0/21"))
    assert [stage for _, stage, _, _ in _network_codes(environment_rules([NET, broken, app]))] == [
        "app",
        "net",
    ]


def test_a_warning_comes_out_of_stacks_in() -> None:
    """D3: SPEC-LIFECYCLE-001 of one stage reaches the caller of the environment's check."""
    data = stage_file(
        "data", edit(("versioning: true", "versioning: false"), text=DATA_TEXT), DATA_SHOWN
    )
    result = stacks_in([NET, data], tenancy(), catalogs(), today=TODAY)
    assert [f.code for f in result.warnings] == [rules.LIFECYCLE]
    assert list(result.value) == ["data", "net"]


def test_eval_scenario_networks() -> None:
    """Z1.12.3: networks of two stages that overlap give exit code 1 with SPEC-NETWORK-001."""
    with pytest.raises(Failed) as caught:
        stacks_in(
            [NET, stage_file("app", _networks("app", "10.0.0.0/22"))],
            tenancy(),
            catalogs(),
            today=TODAY,
        )
    assert {f.code for f in caught.value.findings} == {rules.NETWORK}
    assert exit_code_for(caught.value.findings) == 1


def test_the_lock_dirs_are_the_directories_outside_bootstrap() -> None:
    # T12 (plan Z1.3.9c, D7): also without spec.yaml; never a file, a link or a bad name.
    listed = [("app", True, True), ("old", True, False), ("bootstrap", True, False)]
    listed += [("bootstrap-eu", True, True), ("file", False, False), ("nul", True, False)]
    listing = StageListing(tuple(StageEntry(*entry) for entry in listed))
    assert listing.lock_dirs() == ("app", "old")
