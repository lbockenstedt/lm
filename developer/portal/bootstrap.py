"""Issue a one-time Developer portal enrollment proof from the VM console."""

from __future__ import annotations

import argparse
import os
import sys

from .setup_server import SetupError, issue_enrollment_proof


def main(argv: list[str] | None = None) -> int:
    """Create a short-lived proof and print it once to the trusted terminal."""
    parser = argparse.ArgumentParser(
        description="Issue a one-time first-admin enrollment proof for the Developer portal"
    )
    parser.add_argument("--state-file", default=os.environ.get("LM_DEV_PORTAL_STATE_FILE"))
    args = parser.parse_args(argv)
    if not args.state_file:
        parser.error("--state-file or LM_DEV_PORTAL_STATE_FILE is required")
    try:
        proof = issue_enrollment_proof(args.state_file)
    except SetupError as exc:
        parser.error(str(exc))
    print("One-time enrollment proof (expires in 15 minutes; do not share or paste into chat):")
    print(proof)
    return 0


if __name__ == "__main__":
    sys.exit(main())
