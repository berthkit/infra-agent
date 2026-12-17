"""The guard's subprocess (plan Z1.2.4, D15): the only place of infra with botocore.

Nothing in infra imports this package; ``infra.adapters.aws.identity`` runs it with
``python -I -m``. This file stays empty so that importing the package loads no botocore.
"""
