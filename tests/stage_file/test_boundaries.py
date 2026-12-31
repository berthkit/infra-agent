"""The direction of the imports (plan Z1.11.1b, D4, T10): ``stage.yaml`` is a view of the
log, so neither the log nor the statuses of a stage know about it."""

import grimp


def test_the_log_and_the_stage_never_import_the_file() -> None:
    graph = grimp.build_graph("infra", cache_dir=None)
    file = "infra.domain.stage_file"
    for package in ("infra.domain.log", "infra.domain.stage"):
        assert not graph.chain_exists(package, file, as_packages=True), package
        assert graph.chain_exists(file, package, as_packages=True), package
