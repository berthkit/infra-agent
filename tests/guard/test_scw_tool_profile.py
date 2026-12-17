"""The generated Scaleway profile for tofu (plan Z1.2.5i, D3; ADR-029 A2b).

The round trip is the proof: the text goes back through ``check_profile``, the guard's own
rules for the user's file, and must give the very profile it was made from. A hit of those
rules on the same text with one field more or less keeps the round trip from passing on
rules that accept anything.
"""

from dataclasses import replace

import pytest

from infra.domain.context import ScwProfile
from infra.domain.guard.scw_profile import FIELDS, IsolatedScwProfile, check_profile
from infra.domain.guard.scw_tool_profile import TOOL_PROFILE, tool_config
from infra.domain.yaml_input import parse
from scw_guard_fixtures import (
    ACCESS_KEY,
    ORGANIZATION,
    PROJECT,
    SECRET_KEY,
    TOOL_PROFILE_OF_PLAN,
    scw_tenancy,
)

FULL = TOOL_PROFILE_OF_PLAN
PROFILES = [
    pytest.param(FULL, id="region-and-zone"),
    pytest.param(replace(FULL, zone=None), id="region"),
    pytest.param(replace(FULL, region=None), id="zone"),
    pytest.param(replace(FULL, region=None, zone=None), id="neither"),
]
CHOSEN = ScwProfile(TOOL_PROFILE, "SCW_PROFILE")


@pytest.mark.parametrize("profile", PROFILES)
def test_the_text_passes_the_guards_own_rules_and_gives_the_same_profile(
    profile: IsolatedScwProfile,
) -> None:
    config = tool_config(profile)
    assert config.profile == TOOL_PROFILE == "infra"
    check = check_profile(config.text.encode("ascii"), CHOSEN, scw_tenancy(), "eu")
    assert (check.findings, check.profile) == ((), profile)


@pytest.mark.parametrize("profile", PROFILES)
def test_only_the_fields_of_a2b_under_the_one_profile(profile: IsolatedScwProfile) -> None:
    top = parse(tool_config(profile).text, "f").data
    # D3: nothing at the top level for MergeProfiles to add, and no active_profile.
    assert isinstance(top, dict) and list(top) == ["profiles"]
    assert list(top["profiles"]) == [TOOL_PROFILE]
    fields = top["profiles"][TOOL_PROFILE]
    optional = {"default_region": profile.region, "default_zone": profile.zone}
    assert set(fields) == set(FIELDS) - {name for name, value in optional.items() if value is None}


def test_the_text_is_fixed() -> None:
    expected = (
        "profiles:\n"
        "  infra:\n"
        f'    access_key: "{ACCESS_KEY}"\n'
        f'    secret_key: "{SECRET_KEY}"\n'
        f'    default_organization_id: "{ORGANIZATION}"\n'
        f'    default_project_id: "{PROJECT}"\n'
        '    default_region: "fr-par"\n'
        '    default_zone: "fr-par-1"\n'
    )
    assert tool_config(FULL).text == tool_config(replace(FULL)).text == expected
    assert expected.isascii() and "\r" not in expected


def test_the_round_trip_fails_on_another_text() -> None:
    text = tool_config(FULL).text
    for changed, code in (
        (text + '    api_url: "https://x.invalid"\n', "GUARD-PROFILE-007"),
        (text.replace(f'    default_project_id: "{PROJECT}"\n', ""), "GUARD-PROFILE-009"),
        (text.replace("  infra:", "  other:"), "GUARD-PROFILE-001"),
    ):
        check = check_profile(changed.encode("ascii"), CHOSEN, scw_tenancy(), "eu")
        assert [finding.code for finding in check.findings] == [code]


def test_the_repr_holds_neither_key() -> None:
    # W-I7.
    shown = repr(tool_config(FULL))
    assert TOOL_PROFILE in shown
    assert SECRET_KEY not in shown and ACCESS_KEY not in shown
