"""Generator of tools.lock.yaml (plan Z1.1.6b).

``python -m infra.adapters.tools._lockgen`` rebuilds the lockfile from the publishers'
releases and verifies every archive before trusting it: sums from three sources
(the downloaded bytes, the GitHub API ``digest`` and the publisher's checksum
file), plus each tool's signatures and attestations (GPG, cosign, GitHub
attestations, PEP 740). Verification is fail-closed and has no skip flag.

The default mode, ``--check``, writes nothing: it compares the result with
tools.lock.yaml and src/infra/adapters/tools/checkov.requirements.txt. ``--write`` replaces them
atomically, only after every check passed. See docs/tools-lock.md.
"""
