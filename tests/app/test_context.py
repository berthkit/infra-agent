"""``resolve_context`` on a test double of ``RepoContext`` (plan Z1.2.3, D6, D8, U9, U13)."""

from dataclasses import dataclass, field

import pytest

from infra.app.context import resolve_context
from infra.domain.context import ContextRequest
from infra.domain.results import Blocked, Failed, Finding
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import Client, Project

CLIENT = Client.model_validate(
    {
        "apiVersion": "infra/v0",
        "kind": "Client",
        "metadata": {"id": "acme"},
        "clouds": {
            "aws": {
                "accounts": ["012345678901"],
                "regions": ["eu-central-1"],
                "login": {"method": "local"},
            }
        },
    }
)
PROJECT = Project.model_validate(
    {
        "apiVersion": "infra/v0",
        "kind": "Project",
        "metadata": {"id": "shop", "owner": "platform-team"},
        "backend": {
            "type": "s3",
            "account": "012345678901",
            "region": "eu-central-1",
            "budget": {"amount": 50, "currency": "USD"},
        },
        "environments": {
            "dev": {
                "production": False,
                "aws": {"account": "012345678901", "region": "eu-central-1"},
                "budget": {"amount": 300, "currency": "USD"},
            }
        },
    }
)


@dataclass
class FakeRepo:
    parts: tuple[str, ...] = ()
    broken_project: bool = False
    calls: list[str] = field(default_factory=list)

    def rel_parts(self) -> tuple[str, ...]:
        return self.parts

    def client(self) -> Client:
        self.calls.append("client")
        return CLIENT

    def tenancy(self, project_id: str) -> Tenancy:
        self.calls.append(f"tenancy:{project_id}")
        if self.broken_project:
            raise Failed(
                Finding(source="tenancy", severity="error", code="INPUT-READ-001", message="x")
            )
        return Tenancy(CLIENT, PROJECT, f"projects/{project_id}")


def test_the_root_gives_the_client_only() -> None:
    repo = FakeRepo()
    context, warnings = resolve_context(ContextRequest(), repo)
    assert (context.client, context.project, context.environment) == ("acme", None, None)
    assert warnings == []
    assert repo.calls == ["client"]  # no project, so no project.yaml


def test_a_stage_directory() -> None:
    repo = FakeRepo(("projects", "shop", "envs", "dev", "stages", "net"))
    context, _ = resolve_context(ContextRequest(), repo)
    assert context.data() == {
        "client": "acme",
        "project": "shop",
        "environment": "dev",
        "stage": "net",
        "profiles": {"aws": None, "scaleway": None},
    }


def test_the_client_assertion_comes_before_the_project() -> None:
    # U13: a foreign repository gives one block, nothing about its files.
    repo = FakeRepo(broken_project=True)
    request = ContextRequest(client="globex", project="shop")
    with pytest.raises(Blocked) as caught:
        resolve_context(request, repo)
    assert [f.code for f in caught.value.findings] == ["CONTEXT-CLIENT-001"]
    assert repo.calls == ["client"]


def test_an_unknown_environment() -> None:
    with pytest.raises(Failed) as caught:
        resolve_context(ContextRequest(project="shop", environment="qa"), FakeRepo())
    assert [f.code for f in caught.value.findings] == ["CONTEXT-ENV-001"]


def test_bad_flags_stop_before_any_read() -> None:
    repo = FakeRepo()
    with pytest.raises(Failed) as caught:
        resolve_context(ContextRequest(project="Shop"), repo)
    assert [f.code for f in caught.value.findings] == ["CONTEXT-ARG-001"]
    assert repo.calls == []


def test_a_profile_conflict_is_a_warning() -> None:
    request = ContextRequest(aws_profile_env="a", aws_default_profile_env="b")
    context, warnings = resolve_context(request, FakeRepo())
    assert context.aws_profile is not None
    assert [w.code for w in warnings] == ["CONTEXT-PROFILE-001"]


def test_the_scaleway_profile_is_resolved() -> None:
    request = ContextRequest(scw_profile_flag="a", scw_profile_env="b")
    context, warnings = resolve_context(request, FakeRepo())
    assert context.data()["profiles"] == {"aws": None, "scaleway": {"name": "a", "source": "flag"}}
    assert warnings == []
