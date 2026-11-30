"""Create a machine, then validate the license, and keep the seat only if it is VALID.

`activate_machine` validates right after creating the machine and rolls the machine back on
**any** verdict other than VALID — a suspended or expired license, a licence of another product,
a missing entitlement, a limit. A seat is therefore only ever held by a licence that passed.

- A limit refused at creation (`422 MACHINE_LIMIT_EXCEEDED` and friends) created no row, so there
  is nothing to roll back; one refused at validation had its row deleted first. Both raise
  `MachineOverLimitError` with the equivalent `ValidationCode` and a `rolled_back` flag.
- Every other rejection raises `ActivationRejected`. If the delete itself failed it carries
  `rollback_error` and `machine_id`: that machine STILL HOLDS A SEAT and must be deleted.

The client is pinned to this application's product (`TamgaConfig.product_id`), so a licence of
another product on the same account is rejected even by a server that ignores `scope`.

`memory` and `disk`, if reported, are in **megabytes**.

Run:
    TAMGA_ACCOUNT_ID=... TAMGA_HOST=api.tamga.sh TAMGA_LICENSE_ID=... TAMGA_PRODUCT_ID=... \
        TAMGA_MACHINE_FINGERPRINT=... python examples/machine_activation_flow.py
"""

from __future__ import annotations

import os
import platform
from uuid import UUID

from tamga import MachineOverLimitError, TamgaClient, TamgaConfig
from tamga.errors import ActivationRejected


def main() -> None:
    account_id = os.environ["TAMGA_ACCOUNT_ID"]
    host = os.environ.get("TAMGA_HOST", "api.tamga.sh")
    license_id = UUID(os.environ["TAMGA_LICENSE_ID"])
    fingerprint = os.environ["TAMGA_MACHINE_FINGERPRINT"]
    product_id = UUID(os.environ["TAMGA_PRODUCT_ID"])

    config = TamgaConfig(account_id=account_id, host=host, product_id=product_id)
    with TamgaClient(config) as client:
        try:
            machine = client.machines.activate_machine(
                license_id,
                fingerprint,
                name=platform.node(),
                platform=platform.system(),
                cores=os.cpu_count(),
            )
        except MachineOverLimitError as exc:
            # activate_machine has already cleaned up whatever needed cleaning
            # up: it deletes the machine row when the create succeeded and only
            # validation rejected it, and skips the delete when the create
            # itself was refused. No manual cleanup here either way.
            #
            # MachineOverLimitError subclasses both TamgaError and ValueError,
            # so `except TamgaError:` and a legacy `except ValueError:` both
            # still catch this — but naming it directly is what gives you
            # `.validation_code` and `.rolled_back`.
            print("Activation rejected:", exc.validation_code.value)
            print("  a machine row was created and rolled back:", exc.rolled_back)
            return
        except ActivationRejected as exc:
            # Suspended, expired, wrong product/policy, missing entitlement...
            print("Activation rejected:", exc.code, "-", exc.detail)
            if exc.rollback_error is not None:
                print("  ROLLBACK FAILED; delete machine", exc.machine_id, "manually")
            return

        print("Machine activated:", machine.id, machine.heartbeat_status)


if __name__ == "__main__":
    main()
