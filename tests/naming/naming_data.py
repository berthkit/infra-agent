"""Shared data of the tests of names: the catalogues, places and an oracle of AWS rules.

The oracle restates the rules of AWS from the research (Z1.3.6, F3-F6, F9, F10) on its own,
not from the catalogue under test: a wrong catalogue entry fails here.
"""

import re

from infra.adapters.catalog import load_catalogs
from infra.domain.naming import LogicalName, Placement, ResourceName

AWS = load_catalogs()["aws"]
SCALEWAY = load_catalogs()["scaleway"]
# Projects of fixtures, never of a sandbox (ADR-050): the second starts otherwise, so its
# suffix of the project differs (plan Z1.3.4c, D1).
EU_PROJECT = "0b000000-0000-4000-8000-000000000001"
OTHER_PROJECT = "0c000000-0000-4000-8000-000000000001"
PARIS = Placement("scaleway", EU_PROJECT, "fr-par")
ACCOUNT = "123456789012"
FRANKFURT = Placement("aws", ACCOUNT, "eu-central-1")  # a logical part of 34 for buckets
TOKYO = Placement("aws", ACCOUNT, "ap-northeast-1")  # 14 characters: 32 for buckets
LIMITS = {"base": 63, "bucket": 63, "database": 63, "role": 64}
RESERVED_PREFIXES = ("xn--", "sthree-", "amzn-s3-demo-")
RESERVED_SUFFIXES = ("-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3")


def logical(client: str, project: str, environment: str, component: str) -> LogicalName:
    return LogicalName(client, project, environment, component)


def aws_problems(named: ResourceName, placement: Placement) -> list[str]:
    """What breaks a rule of AWS for the kind of ``named``; empty when the name is valid."""
    name, kind = named.name, named.kind
    problems: list[str] = []
    if not 1 <= len(name) <= LIMITS[kind]:
        problems.append("length")
    if not re.fullmatch(r"[a-z0-9-]+", name):
        problems.append("alphabet")
    if "--" in name or name.endswith("-"):
        problems.append("hyphens")
    if kind == "database" and not name[0].isalpha():
        problems.append("first letter")
    if kind == "bucket":
        if name.startswith(RESERVED_PREFIXES) or name.endswith(RESERVED_SUFFIXES):
            problems.append("reserved")
        # The expression of the provider for the account-regional namespace, for any account
        # and region (F3, F4; terraform-provider-aws v6.74.0, internal/types), and the tail of
        # the bucket's own place.
        provider = r"[a-z0-9-.]+-\d{12}-(?:[a-z]{2,4}(?:-[a-z]+)+-\d{1,2})-an"
        regional = re.fullmatch(provider, name, re.ASCII) is not None
        own = name.endswith(f"-{placement.account}-{placement.region}-an")
        if named.namespace == "account-regional" and not (regional and own):
            problems.append("namespace")
        if named.namespace == "global" and regional:
            problems.append("namespace")
    return problems
