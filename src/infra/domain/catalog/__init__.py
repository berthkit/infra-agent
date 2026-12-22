"""The catalogue of what each type of component offers (ADR-002, ADR-038).

``outputs.py``: the outputs of each type, one set for every platform (Z1.3.3). From Z1.3.4
the axis ``supported`` of each platform: the models of a catalogue file (``models.py``),
its parsing (``parse.py``) and the neutral sizes of compute (``sizes.py``). The files
themselves are data of the package (``src/infra/catalog/``), read by the adapter
``infra.adapters.catalog``. From Z1.3.3b the lists of the types each module may use, by
mode (section ``modules`` of a file), the types no module may ever use and the list of
the stage file (``allowed_types.py``), and the one document of these lists for the
policies (``policy_data.py``). From Z2.7b.1 the axis ``equivalent``: what a platform offers
in the place of an AWS service (section ``equivalents``), which validation never reads.

The package imports nothing from ``infra.domain.spec``: the spec depends on the
catalogue, never the other way round (review r1 of plan Z1.3.3, condition 2). Whether a
catalogue assesses exactly the fields of the spec is ``infra.domain.spec.platform``.
"""
