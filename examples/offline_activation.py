"""Offline (air-gapped) activation: request, carry, import, verify at every start.

The device never talks to the Tamga API. It prints a request (a QR-sized text and a page URL),
the customer opens that page on a connected machine, signs in and downloads a ``.tamga`` bundle,
and carries it back. From then on the application verifies the installed bundle at every start.

The licence key is read from the environment or, with ``TAMGA_LICENSE_KEY`` unset, from stdin,
never from a command-line argument (it would land in the shell history and the process list).

Run:
    TAMGA_ACCOUNT_ID=... TAMGA_PRODUCT_ID=... TAMGA_PAGE_BASE_URL=https://console.example.com \
        TAMGA_ML_DSA_87_PUBLIC_KEY_B64=... python examples/offline_activation.py [bundle.tamga]
"""

from __future__ import annotations

import base64
import getpass
import os
import sys
from pathlib import Path

from tamga.checkout import SigningKeySet
from tamga.fingerprint import detect
from tamga.offline import (
    ClockRollback,
    OfflineActivator,
    OfflineBundleRevoked,
    OfflineConfig,
    OfflineError,
    OfflineState,
    RequestKind,
    StateTampered,
)


def build_activator() -> OfflineActivator:
    license_key = os.environ.get("TAMGA_LICENSE_KEY") or getpass.getpass("Licence key: ")
    # Compiled into the build in a real application: never fetched from the server at run time.
    public_key = base64.b64decode(os.environ["TAMGA_ML_DSA_87_PUBLIC_KEY_B64"])
    return OfflineActivator(
        OfflineConfig(
            account_id=os.environ["TAMGA_ACCOUNT_ID"],
            product_id=os.environ["TAMGA_PRODUCT_ID"],
            license_key=license_key,
            fingerprint=detect(account_id=os.environ["TAMGA_ACCOUNT_ID"]),
            trusted_keys=SigningKeySet.from_public_keys(
                [base64.b64encode(public_key).decode()],
                # Keys the account rotated out: refused at import, accepted once installed.
                retired=[
                    k for k in os.environ.get("TAMGA_RETIRED_PUBLIC_KEYS_B64", "").split(",") if k
                ],
            ),
            page_base_url=os.environ.get("TAMGA_PAGE_BASE_URL"),
        )
    )


def main() -> int:
    activator = build_activator()
    try:
        try:
            if activator.status().state is OfflineState.INSTALLED:
                verified = activator.verify_installed()
                print(f"Licensed until {verified.bundle.exp or 'never'} ({verified.bundle.jti})")
                return 0
        except (StateTampered, OfflineBundleRevoked):
            # Neither status() nor verify_installed() repairs a damaged record or a bundle that
            # was deactivated here; a new activation does (the server adopts the same machine).
            print("The local state is damaged or was deactivated: activating again.")
        if len(sys.argv) > 1:
            verified = activator.import_bundle(Path(sys.argv[1]).read_text(encoding="utf-8"))
            print(f"Activated; licensed until {verified.bundle.exp or 'never'}")
            return 0
        # Safe to call again after a restart: the same request comes back.
        request = activator.create_request(RequestKind.ACTIVATE)
        Path(request.file_name).write_bytes(request.file_bytes)
        print("Open this page on a connected machine and download the .tamga bundle:")
        print(request.url or request.text)
        print(f"(or upload {request.file_name}); then run again with the bundle's path.")
        return 2
    except ClockRollback as exc:
        print(f"The system clock looks wrong ({exc}). Import a renewal bundle to recover.")
        return 1
    except OfflineError as exc:
        print(f"Offline activation failed: {exc.code}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
