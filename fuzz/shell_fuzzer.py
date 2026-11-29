"""Legacy shell-policy fuzzer (retired with whisperwire.sketch).

The current proxy test harness evaluates MCP and HTTP/JSON cases. Shell-command
fuzzing is not part of that proxy contract. See rig/README.md.
"""
from __future__ import annotations


def main() -> int:
    raise SystemExit(
        "fuzz.shell_fuzzer targets the retired whisperwire.sketch shell policy. "
        "It is not applicable to the current MCP/HTTP proxy; see rig/README.md."
    )


if __name__ == "__main__":
    main()
