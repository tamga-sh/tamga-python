"""Validate a license by key, and by ID with a scope, pinned to your product.

The client is pinned to this application's product (`TamgaConfig.product_id`), which is merged
into every validation's `scope.product` and checked against the reply client-side. One account
can run several products, so without it a licence of another product validates here.

Run:
    TAMGA_ACCOUNT_ID=... TAMGA_HOST=api.tamga.sh TAMGA_LICENSE_KEY=... TAMGA_PRODUCT_ID=... \
        python examples/validate_license.py
"""

from __future__ import annotations

import os
from uuid import UUID

from tamga import TamgaClient, TamgaConfig
from tamga.models.license import LicenseScope


def main() -> None:
    account_id = os.environ["TAMGA_ACCOUNT_ID"]
    host = os.environ.get("TAMGA_HOST", "api.tamga.sh")
    license_key = os.environ["TAMGA_LICENSE_KEY"]
    product_id = UUID(os.environ["TAMGA_PRODUCT_ID"])

    config = TamgaConfig(account_id=account_id, host=host, product_id=product_id)
    with TamgaClient(config) as client:
        # 1. Validate by key. The pinned product goes out as `scope.product`, and a licence of
        #    another product comes back valid=False with PRODUCT_SCOPE_MISMATCH.
        result = client.licenses.validate_by_key(license_key)
        print("validate_by_key:", result.meta.code, result.meta.detail)

        if result.license is None:
            return

        # 2. Validate by ID with a scope. Six fields are enforced:
        #    product/policy/user/environment, plus entitlements (codes,
        #    case-insensitive) and fingerprint (matches any machine on the
        #    license — this is the anti-key-sharing check). `version` and
        #    `checksum` are deprecated and never sent: the server rejects the
        #    whole call with 422 SCOPE_NOT_SUPPORTED if either is present.
        scope = LicenseScope(entitlements=["export"])  # the pinned product is merged in
        scoped_result = client.licenses.validate_by_id(
            result.license.id, scope=scope, skip_touch=True
        )
        print("validate_by_id:", scoped_result.meta.code, scoped_result.meta.detail)

        # 3. Quick-validate — a lightweight GET, flat JSON response, no
        #    embedded license resource. Note the server skips the
        #    `last_validated_at` write if the request carries an `Origin`
        #    header (this SDK never sends one, but a proxy might), and the
        #    response looks identical either way. It takes no scope and returns no
        #    licence data, so the product pin cannot be asserted on it.
        quick_result = client.licenses.quick_validate(result.license.id)
        print("quick_validate:", quick_result.meta.code, quick_result.meta.valid)


if __name__ == "__main__":
    main()
