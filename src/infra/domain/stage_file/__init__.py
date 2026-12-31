"""``stage.yaml``, the readable view of the decision log in the directory of a stage (ADR-013;
plan Z1.11.1b): the model, its bytes and the strict reader. A package of its own, because its
model needs the types of ``infra.domain.log``, which imports ``infra.domain.stage``."""

from infra.domain.stage_file.model import (
    DEPENDS_MAX,
    HEADER,
    HISTORY_MAX,
    STAGE_FILE,
    HistoryItem,
    StageFile,
    history_item,
    stage_file,
    stage_file_bytes,
)
from infra.domain.stage_file.reader import LINES_MAX, read_stage_file

__all__ = [
    "DEPENDS_MAX",
    "HEADER",
    "HISTORY_MAX",
    "LINES_MAX",
    "STAGE_FILE",
    "HistoryItem",
    "StageFile",
    "history_item",
    "read_stage_file",
    "stage_file",
    "stage_file_bytes",
]
