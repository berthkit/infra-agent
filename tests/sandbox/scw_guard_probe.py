"""A manual probe of the Scaleway guard's reads on a sandbox key (plan Z1.2.5b, W-B12; plan
Z1.2.5n, W-N17; plan Z1.2.5q).

Run by a human with a plan key of at most one hour, never in CI (pytest does not collect it).
It takes the path of ``ScalewayAccountGuard`` without its AWS part: the rules on the
environment, the profile, ``online_key_identity``, ``online_org_projects``,
``online_iam_policies`` and ``online_audit_alerts``, and ends before the organization is read
when anything was found. It calls nothing in AWS, changes nothing at Scaleway (GET only) and
does not count ``GUARD-INCOMPLETE-001``.

It prints the findings and numbers: projects, pages, the bytes of the largest page, whether
both anchors are on the list, and the groups, policies, policies with their rules read, rules
and custom alerts, to compare with the owner's console. Never a name or an identifier of an
answer, the key or the path of the configuration file. The exit code is that of the findings.

    uv run python tests/sandbox/scw_guard_probe.py --repo <client repository> \\
        --project <id> --env <id> --scw-profile <profile>
"""

import argparse
import os
import sys
from pathlib import Path

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.adapters.scaleway.files import ScwConfigReader
from infra.adapters.scaleway.http import ScwHttpApi
from infra.app.scw_guard import online_key_identity
from infra.app.scw_organization import (
    online_audit_alerts,
    online_iam_policies,
    online_org_projects,
)
from infra.cli.exit_codes import exit_code_for
from infra.domain.context import ScwProfile
from infra.domain.guard.scw_alerts import AlertRulesPage
from infra.domain.guard.scw_env import config_paths, scw_env_findings
from infra.domain.guard.scw_identity import ScwRequest, ScwResponse
from infra.domain.guard.scw_lists import ReadCounter, ends_reads
from infra.domain.guard.scw_organization import ProjectsPage
from infra.domain.guard.scw_policies import GroupsPage, PoliciesPage, RulesPage
from infra.domain.guard.scw_profile import IsolatedScwProfile, check_profile, choose_file
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy


class RecordingApi:
    """``ScwHttpApi`` that keeps the pages of the lists for counting."""

    def __init__(self) -> None:
        self._api = ScwHttpApi()
        self.pages: dict[str, list[bytes]] = {}

    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        answer = self._api.get(request, secret)
        if isinstance(answer, ScwResponse) and answer.status == 200:
            self.pages.setdefault(request.operation, []).append(answer.body)
        return answer


def _profile(args: argparse.Namespace, tenancy: Tenancy) -> IsolatedScwProfile | list[Finding]:
    windows = sys.platform == "win32"
    found = scw_env_findings(os.environ, windows)
    paths = config_paths(os.environ, windows)
    if isinstance(paths, Finding):
        return found or [paths]
    if found:
        return found
    files = ScwConfigReader(windows)
    fallback = None if paths.fallback is None else files.read_config(paths.fallback)
    data = choose_file(files.read_config(paths.primary), fallback)
    if isinstance(data, Finding):
        return [data]
    checked = check_profile(data, ScwProfile(args.scw_profile, "flag"), tenancy, args.env)
    return list(checked.findings) if checked.profile is None else checked.profile


def _print_numbers(pages: list[bytes], profile: IsolatedScwProfile) -> None:
    try:
        seen = {p.id for page in pages for p in ProjectsPage.model_validate_json(page).projects}
    except ValueError:  # of pydantic, with the value: only the fact is printed
        print("  a page is outside the model")
        return
    print(f"  projects:             {len(seen)}")
    print(f"  pages:                {len(pages)}")
    print(f"  largest page (bytes): {max(map(len, pages), default=0)}")
    print(f"  default project:      {profile.organization_id in seen}")
    print(f"  environment project:  {profile.project_id in seen}")


def _print_lists(pages: dict[str, list[bytes]]) -> None:
    models: dict[str, type[GroupsPage | PoliciesPage | RulesPage | AlertRulesPage]] = {
        "ListGroups": GroupsPage,
        "ListPolicies": PoliciesPage,
        "ListRules": RulesPage,
        "ListCustomAlertRules": AlertRulesPage,
    }
    for operation, model in models.items():
        read = pages.get(operation, [])
        try:
            objects = sum(len(model.model_validate_json(page).entries()) for page in read)
        except ValueError:  # of pydantic, with the value: only the fact is printed
            print(f"  {operation}: a page is outside the model")
            continue
        print(f"  {operation}: {objects} object(s) in {len(read)} request(s)")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, required=True)
    for name in ("--project", "--env", "--scw-profile"):
        parser.add_argument(name, required=True)
    args = parser.parse_args(argv)

    tenancy = load_tenancy(RepoRoot.resolve(args.repo), args.project)
    api = RecordingApi()
    profile = _profile(args, tenancy)
    if isinstance(profile, list):
        found = profile
    else:
        identity = online_key_identity(api, profile, tenancy)
        found = list(identity.findings)
        if not found:
            counter = ReadCounter()
            projects = online_org_projects(api, profile, tenancy, counter)
            found = list(projects)
            print("organization (ListProjects):")
            _print_numbers(api.pages.get("ListProjects", []), profile)
            if identity.application_id is not None and not ends_reads(projects):
                policies = online_iam_policies(
                    api, profile, tenancy, counter, identity.application_id
                )
                found += policies
                if not ends_reads(policies):
                    found += online_audit_alerts(api, profile, tenancy, counter)
                print("policies (one request of ListRules for each policy read) and alerts:")
                _print_lists(api.pages)
            print(f"requests for the organization: {counter.used}")
    print("findings:")
    for finding in found:
        place = "" if finding.location is None else finding.location.field
        print(f"  {finding.severity:<18} {finding.code}  {place}  {finding.message}")
    if not found:
        print("  none")
    return int(exit_code_for(found))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
