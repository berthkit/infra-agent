"""Domain layer (ADR-028): rules and models without I/O.

No file system, processes, network, environment variables or clock: code here gets data
and returns data. Determinism (ADR-020) depends on this layer.
"""
