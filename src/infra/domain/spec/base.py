"""The base of every model of spec.yaml.

Its own module so that ``models.py`` and ``components.py`` share it without importing each
other (review r1 of plan Z1.3.2, condition 1).
"""

from pydantic import BaseModel, ConfigDict


class _SpecModel(BaseModel):
    # allow_inf_nan=False: 1e400 in YAML is inf, which the canonical form cannot hold; it
    # is a finding of the check, not an exception in spec_hash (plan Z1.3.1, D13). Models
    # of components (Z1.3.2) inherit it.
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)
