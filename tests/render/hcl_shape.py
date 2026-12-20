"""The grammar of the lines of the files of a stage, in the product since plan Z1.5.9a (D3):
the tests and ``isolated_tofu`` keep importing it from here."""

from infra.domain.render.shape import GRAMMAR, shape_problems

__all__ = ["GRAMMAR", "shape_problems"]
