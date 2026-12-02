"""Detect this machine's hardware fingerprint and print it.

Prints exactly one line on success, `<fingerprint hex> <source label>`, and nothing else, so the
output of several SDKs on one machine can be compared with `diff`. When no source is usable it
prints the reason for every source that was tried to stderr and exits with status 1.

The namespace is the Tamga account UUID, taken from the first argument or `TAMGA_ACCOUNT_ID`.

Run:
    python examples/detect_fingerprint.py 018f2f3a-0000-7000-8000-000000000001
"""

from __future__ import annotations

import os
import sys

from tamga.fingerprint import DetectError, NoUsableSourceError, detect


def main() -> int:
    account = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TAMGA_ACCOUNT_ID", "")
    try:
        found = detect(account)
    except NoUsableSourceError as error:
        print(error, file=sys.stderr)
        return 1
    except DetectError as error:
        print(error, file=sys.stderr)
        return 2
    print(f"{found.value} {found.source.value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
