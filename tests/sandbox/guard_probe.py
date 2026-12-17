"""A manual probe of the AWS guard on a sandbox profile (plan Z1.2.4, U14, H5, V3; Z1.2.4c).

Run by a human after M0.4, never in CI (pytest does not collect it). It runs the guard
through ``check_aws_account``, the same path as ``guard_aws`` (impl-rv Z1.2.4c r1, note 5),
with the real subprocess and the allow-listed environment, and prints what the guard saw:
the generated ``config`` (it holds no secrets, H9), the method, the expiry and the ``Date``
of STS, the role's path and the findings. The facts come from a source that only records
the subprocess's answer. It never prints a credential or the session name, and it starts
no tofu.

    uv run python tests/sandbox/guard_probe.py --repo <client repository> --project <id> \\
        (--env <id> | --stage bootstrap) --aws-profile <profile> [--bootstrap]

``--bootstrap`` plans in the bootstrap exception with ``bootstrap_admins`` of project.yaml
(only for this probe; Z1.5.8 decides when the exception applies).
"""

import argparse
import os
import sys
from pathlib import Path

from infra.adapters.aws.files import TempConfigStore, UserFilesReader
from infra.adapters.aws.identity import WorkerIdentitySource
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.app.guard import check_aws_account, offline_aws_check
from infra.cli.exit_codes import exit_code_for
from infra.domain.context import AwsProfile, Context
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest
from infra.domain.guard.aws_rules import BootstrapException
from infra.domain.results import Finding
from infra.ports.aws_identity import IsolatedPaths


class RecordingSource:
    """``WorkerIdentitySource`` that keeps the subprocess's answer for printing."""

    def __init__(self) -> None:
        self._source = WorkerIdentitySource()
        self.answer: IdentityFacts | Finding | None = None

    def probe(self, paths: IsolatedPaths, request: IdentityRequest) -> IdentityFacts | Finding:
        self.answer = self._source.probe(paths, request)
        return self.answer


def _print_findings(findings: tuple[Finding, ...] | list[Finding]) -> None:
    for finding in findings:
        print(f"  {finding.severity:<18} {finding.code}  {finding.message}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--project", required=True)
    stage = parser.add_mutually_exclusive_group(required=True)
    stage.add_argument("--env")
    stage.add_argument("--stage", choices=["bootstrap"])
    parser.add_argument("--aws-profile", required=True)
    parser.add_argument("--bootstrap", action="store_true")
    args = parser.parse_args(argv)

    tenancy = load_tenancy(RepoRoot.resolve(args.repo), args.project)
    context = Context(
        client=tenancy.client.metadata.id,
        project=args.project,
        environment=args.env,
        stage=args.stage,
        aws_profile=AwsProfile(args.aws_profile, "flag"),
    )
    windows = sys.platform == "win32"
    files = UserFilesReader(windows)
    # Only to print the generated config; check_aws_account runs the offline phase itself.
    offline = offline_aws_check(context, tenancy, os.environ, files, windows)
    if offline.isolated is not None:
        print("generated config:")
        print(offline.isolated.config_text)
    identities = tenancy.project.identities.aws
    bootstrap = (
        BootstrapException(identities.bootstrap_admins if identities else ())
        if args.bootstrap
        else None
    )
    source = RecordingSource()
    result = check_aws_account(
        context,
        tenancy,
        os.environ,
        files,
        TempConfigStore(),
        source,
        bootstrap,
        windows=windows,
    )
    facts = source.answer
    print("subprocess:")
    if facts is None:
        print("  not started (a finding of the offline phase)")
    elif isinstance(facts, Finding):
        _print_findings([facts])
    else:
        credentials, caller, role = facts.credentials, facts.caller, facts.role
        if credentials is not None:
            print(f"  method:        {credentials.method}")
            print(f"  key prefix:    {credentials.access_key_prefix}")
            print(f"  expiry:        {credentials.expiry}")
        if caller is not None:
            print(f"  STS Date:      {caller.response_time}")
            print(f"  caller:        {caller.kind} {caller.role_name} in {caller.account}")
        if role is not None:
            print(f"  role path:     {role.path}{role.name}")
        print(f"  role skipped:  {facts.role_skipped}")
        if facts.error is not None:
            print(f"  error:         {facts.error_step} / {facts.error}")
    print("guard (check_aws_account):")
    _print_findings(result.findings)
    print(f"  data: {result.data}")
    return int(exit_code_for(result.findings))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
