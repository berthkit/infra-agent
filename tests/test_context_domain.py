"""Context rules without IO: hits and misses (plan Z1.2.3, D3, D4, D6, D7, U3, U7, U10)."""

import pytest

from infra.domain.context import (
    AwsProfile,
    Context,
    ContextRequest,
    DirLevels,
    ScwProfile,
    argument_findings,
    choose_profile,
    choose_scw_profile,
    client_finding,
    environment_finding,
    levels_from_parts,
    merge_levels,
)
from infra.domain.results import Failed


@pytest.mark.parametrize(
    ("parts", "levels"),
    [
        ((), DirLevels()),
        ((".infra", "log"), DirLevels()),
        (("projects",), DirLevels()),
        (("projects", "shop"), DirLevels(project="shop")),
        (("projects", "shop", "envs"), DirLevels(project="shop")),
        (("projects", "shop", "envs", "dev"), DirLevels("shop", "dev")),
        (("projects", "shop", "envs", "dev", "stages"), DirLevels("shop", "dev")),
        (("projects", "shop", "envs", "dev", "stages", "net"), DirLevels("shop", "dev", "net")),
        (
            ("projects", "shop", "envs", "dev", "stages", "net", "generated"),
            DirLevels("shop", "dev", "net"),
        ),
        (("projects", "shop", "bootstrap"), DirLevels(project="shop", stage="bootstrap")),
        (("projects", "shop", "other"), DirLevels(project="shop")),
    ],
)
def test_levels_from_parts(parts: tuple[str, ...], levels: DirLevels) -> None:
    assert levels_from_parts(parts) == levels


def test_flags_fill_missing_levels() -> None:
    merged = merge_levels(DirLevels(), ContextRequest(project="shop", environment="dev"))
    assert merged == DirLevels("shop", "dev")
    merged = merge_levels(DirLevels(project="shop"), ContextRequest(environment="dev"))
    assert merged == DirLevels("shop", "dev")


def test_the_same_value_as_the_directory_is_fine() -> None:
    levels = DirLevels("shop", "dev", "net")
    assert merge_levels(levels, ContextRequest(project="shop", environment="dev")) == levels


@pytest.mark.parametrize(
    ("levels", "request_", "code"),
    [
        (DirLevels(project="shop"), ContextRequest(project="blog"), "CONTEXT-MISMATCH-001"),
        (DirLevels("shop", "dev"), ContextRequest(environment="prod"), "CONTEXT-MISMATCH-001"),
        (DirLevels(), ContextRequest(environment="dev"), "CONTEXT-PROJECT-001"),
        (
            DirLevels(project="shop", stage="bootstrap"),
            ContextRequest(environment="dev"),
            "CONTEXT-MISMATCH-001",
        ),
    ],
)
def test_contradictions_fail(levels: DirLevels, request_: ContextRequest, code: str) -> None:
    with pytest.raises(Failed) as caught:
        merge_levels(levels, request_)
    assert [f.code for f in caught.value.findings] == [code]


def test_client_assertion() -> None:
    assert client_finding(ContextRequest(), "acme") is None
    assert client_finding(ContextRequest(client="acme"), "acme") is None
    block = client_finding(ContextRequest(client="globex-secretish"), "acme")
    assert block is not None
    assert (block.code, block.severity) == ("CONTEXT-CLIENT-001", "blocked")
    assert "globex" not in block.message
    assert "acme" not in block.message


@pytest.mark.parametrize(
    ("request_", "codes"),
    [
        (ContextRequest(client="Acme"), ["CONTEXT-ARG-001"]),
        (ContextRequest(project="../x"), ["CONTEXT-ARG-001"]),
        (ContextRequest(environment="con"), ["CONTEXT-ARG-001"]),
        (ContextRequest(aws_profile_flag=""), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_env=""), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a", aws_profile_env=""), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="x" * 129), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a\x1bb"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a\tb"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a[b"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a‮b"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag=" "), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_env=" a"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a\u00a0"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(aws_profile_flag="a", aws_profile_env="b\tc"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(client="acme", project="shop", environment="dev"), []),
        (ContextRequest(aws_profile_flag="my profile"), []),
        (ContextRequest(aws_profile_flag="x" * 128), []),
        (ContextRequest(aws_profile_env="acme-dev.plan@x+y_z"), []),
        # Plan Z1.2.5a, D4: the Scaleway profile name has the same rules.
        (ContextRequest(scw_profile_flag=""), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(scw_profile_env=""), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(scw_profile_flag="a", scw_profile_env="b\nc"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(scw_profile_flag="a\x1bb"), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(scw_profile_flag="x" * 129), ["CONTEXT-PROFILE-002"]),
        (ContextRequest(scw_profile_flag="default"), []),
        (ContextRequest(scw_profile_env="infra-plan-shop"), []),
    ],
)
def test_argument_findings(request_: ContextRequest, codes: list[str]) -> None:
    found = argument_findings(request_)
    assert [f.code for f in found] == codes
    for finding in found:
        assert "\x1b" not in finding.message
        assert "Acme" not in finding.message


@pytest.mark.parametrize(
    ("request_", "profile", "warned"),
    [
        (ContextRequest(), None, False),
        (ContextRequest(aws_profile_env="b"), AwsProfile("b", "AWS_PROFILE"), False),
        (ContextRequest(aws_profile_flag="a"), AwsProfile("a", "flag"), False),
        (ContextRequest(aws_profile_flag="a", aws_profile_env="b"), AwsProfile("a", "flag"), False),
        (
            ContextRequest(aws_profile_env="a", aws_default_profile_env="a"),
            AwsProfile("a", "AWS_PROFILE"),
            False,
        ),
        (
            ContextRequest(aws_profile_env="a", aws_default_profile_env="b"),
            AwsProfile("a", "AWS_PROFILE"),
            True,
        ),
        (
            ContextRequest(aws_profile_env="a", aws_default_profile_env=""),
            AwsProfile("a", "AWS_PROFILE"),
            True,
        ),
        (ContextRequest(aws_default_profile_env="b"), None, True),
        (ContextRequest(aws_default_profile_env=""), None, True),
    ],
)
def test_choose_profile(request_: ContextRequest, profile: AwsProfile | None, warned: bool) -> None:
    chosen, found = choose_profile(request_)
    assert chosen == profile
    assert [(f.code, f.severity) for f in found] == (
        [("CONTEXT-PROFILE-001", "warning")] if warned else []
    )


def test_environment_must_be_in_the_project() -> None:
    assert environment_finding("dev", frozenset({"dev", "prod"})) is None
    missing = environment_finding("qa", frozenset({"dev"}))
    assert missing is not None
    assert missing.code == "CONTEXT-ENV-001"


def test_the_reserved_environment_project() -> None:
    """Plan Z1.3.6, D7; review r1, condition 12: --env project is CONTEXT-ARG-001, and a
    directory envs/project the existing CONTEXT-ENV-001 with the reservation in its text."""
    found = argument_findings(ContextRequest(project="project", environment="project"))
    assert [(f.code, f.location and f.location.field) for f in found] == [
        ("CONTEXT-ARG-001", "--env")
    ]
    assert "reserved for the resources of the project level" in found[0].message
    for passes in ("projects", "project-a", "prod"):
        assert argument_findings(ContextRequest(environment=passes)) == []
    directory = environment_finding("project", frozenset({"dev", "project"}))
    assert directory is not None
    assert directory.code == "CONTEXT-ENV-001"
    assert "'project' stands for the resources of the project level" in directory.message
    # Review r1, remark 10: another invalid name keeps the message of a missing key.
    invalid = environment_finding("Dev", frozenset({"dev"}))
    assert invalid is not None
    assert invalid.code == "CONTEXT-ENV-001"
    assert "reserved" not in invalid.message
    assert "not a key of environments" in invalid.message


def test_a_scaleway_profile_name_is_named_in_the_message() -> None:
    (found,) = argument_findings(ContextRequest(scw_profile_env=" a"))
    assert found.location is not None
    assert found.location.field == "SCW_PROFILE"
    assert found.message.startswith("The Scaleway profile name from SCW_PROFILE ")


@pytest.mark.parametrize(
    ("request_", "profile"),
    [
        (ContextRequest(), None),
        (ContextRequest(scw_profile_env="b"), ScwProfile("b", "SCW_PROFILE")),
        (ContextRequest(scw_profile_flag="a"), ScwProfile("a", "flag")),
        (ContextRequest(scw_profile_flag="a", scw_profile_env="b"), ScwProfile("a", "flag")),
        # The AWS variables never choose the Scaleway profile.
        (ContextRequest(aws_profile_flag="a", aws_profile_env="b"), None),
    ],
)
def test_choose_scw_profile(request_: ContextRequest, profile: ScwProfile | None) -> None:
    assert choose_scw_profile(request_) == profile


def test_both_profiles_in_the_data_and_the_text() -> None:
    context = Context(
        "acme", "shop", "eu", None, AwsProfile("dev", "flag"), ScwProfile("plan", "SCW_PROFILE")
    )
    assert context.data()["profiles"] == {
        "aws": {"name": "dev", "source": "flag"},
        "scaleway": {"name": "plan", "source": "SCW_PROFILE"},
    }
    assert context.text().splitlines()[4:] == [
        "aws profile dev (flag)",
        "scaleway profile plan (SCW_PROFILE)",
    ]
    bare = Context("acme", None, None, None, None)
    assert bare.data()["profiles"] == {"aws": None, "scaleway": None}
    assert bare.text().splitlines()[-1] == "scaleway profile -"
