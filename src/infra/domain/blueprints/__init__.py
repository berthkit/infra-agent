"""Blueprints: templates of the specs of stages (ADR-026, ADR-033; plan Z1.3.10e).

``models.py``: the model of ``blueprint.yaml`` and ``parse_blueprint``; ``problems.py``:
``blueprint_problems``; ``params.py``: the parameters and their domains (``resolve``, the
codes of parameters); ``availability.py``: the gaps of each stage on its platform and their
findings; ``expand.py``: the expansion into the bytes of spec.yaml files. The files are data
of the package (``src/infra/blueprints/<name>/``), read by ``infra.adapters.blueprints``;
``command.py``: the rules of ``infra blueprint expand`` that need no file (Z1.3.10c). No I/O
here (ADR-028).
"""

from infra.domain.blueprints.availability import Gap, gap_findings, gaps
from infra.domain.blueprints.expand import (
    HEADER,
    ExpandedStage,
    Expansion,
    Target,
    expand,
    moved_findings,
)
from infra.domain.blueprints.models import Blueprint, Parameter, ParamValue, parse_blueprint
from infra.domain.blueprints.params import resolve
from infra.domain.blueprints.problems import blueprint_problems

__all__ = [
    "HEADER",
    "Blueprint",
    "ExpandedStage",
    "Expansion",
    "Gap",
    "ParamValue",
    "Parameter",
    "Target",
    "blueprint_problems",
    "expand",
    "gap_findings",
    "gaps",
    "moved_findings",
    "parse_blueprint",
    "resolve",
]
