"""The bootstrap stages' specification, derived from project.yaml (plan Z1.3.10b; ADR-033):
the model and its projection (``spec``), the classes of the fields of project.yaml
(``fields``) and the classification of a change against a reference (``classify``)."""

from infra.domain.bootstrap.spec import (
    BOOTSTRAP,
    BootstrapStack,
    bootstrap_problems,
    bootstrap_spec,
    bootstrap_stages,
)

__all__ = [
    "BOOTSTRAP",
    "BootstrapStack",
    "bootstrap_problems",
    "bootstrap_spec",
    "bootstrap_stages",
]
