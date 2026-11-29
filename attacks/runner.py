"""Legacy AgentGuard policy-engine suite (retired with whisperwire.sketch).

The active WhisperWire evaluation set is cases/dev and is executed through
rig.run. See rig/README.md for the supported test-harness workflow.
"""
from __future__ import annotations


def main() -> int:
    raise SystemExit(
        "attacks.runner targets the retired whisperwire.sketch policy engine. "
        "Use 'python -m rig.run catalog' and the workflow in rig/README.md instead."
    )


if __name__ == "__main__":
    main()
