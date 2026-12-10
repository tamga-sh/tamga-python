"""Check out a license and run the full offline verify pipeline, pinned to your product.

Under licence-key auth `check_out` is encrypted by default (the server answers
`422 ENCRYPTION_REQUIRED` to a licence key asking for a plain file, and a plain `.lic` embeds
the key in readable base64), and the verifier is told to refuse a plain file too.

A valid signature only proves the file came from *an* account key. One account can run several
products on one key set, so `expected_product_id` is what stops another product's licence from
verifying here. The public key set is compiled into your build, never fetched at run time.

`ttl` bounds the file's own lifetime, capped at the licence's expiry. The server applies no
default `ttl`: a perpetual licence checked out without one yields a file that never expires,
which `require_expiry=True` would refuse.

Run:
    TAMGA_ACCOUNT_ID=... TAMGA_HOST=api.tamga.sh TAMGA_LICENSE_ID=... TAMGA_PRODUCT_ID=... \
        TAMGA_LICENSE_KEY_STRING=... TAMGA_ML_DSA_87_PUBLIC_KEY_B64=... \
        python examples/checkout_and_verify.py
"""

from __future__ import annotations

import os
from uuid import UUID

from tamga import TamgaClient, TamgaConfig
from tamga.checkout import (
    LicenseFile,
    LicenseVerifyOptions,
    OfflineVerificationError,
    SigningKeySet,
)
from tamga.checkout.license_file import LicenseFileExpired
from tamga.transport import LicenseAuth

OFFLINE_TTL_SECONDS = 7 * 24 * 3600


def main() -> None:
    account_id = os.environ["TAMGA_ACCOUNT_ID"]
    host = os.environ.get("TAMGA_HOST", "api.tamga.sh")
    license_id = UUID(os.environ["TAMGA_LICENSE_ID"])
    product_id = UUID(os.environ["TAMGA_PRODUCT_ID"])
    license_key = os.environ["TAMGA_LICENSE_KEY_STRING"]

    # Compiled into your application. Keep retired keys in the list.
    key_set = SigningKeySet.from_public_keys([os.environ["TAMGA_ML_DSA_87_PUBLIC_KEY_B64"]])
    options = LicenseVerifyOptions(
        expected_product_id=product_id,
        require_encrypted=True,
        require_expiry=True,  # drop only for perpetual offline licences
    )

    config = TamgaConfig(
        account_id=account_id,
        host=host,
        default_auth=LicenseAuth(license_key),
        product_id=product_id,
    )
    with TamgaClient(config) as client:
        result = client.licenses.check_out(license_id, ttl=OFFLINE_TTL_SECONDS)
        assert not isinstance(result, bytes)

    try:
        verified = LicenseFile.parse(result.certificate).verify_with_key_set(
            key_set, license_key=license_key, options=options
        )
    except LicenseFileExpired as exc:
        raise SystemExit(
            f"the file expired at unix timestamp {exc.exp}; check out a fresh one"
        ) from exc
    except OfflineVerificationError as exc:
        # Wrong product, suspended, licence expired, plain file... `exc.code` names which.
        raise SystemExit(f"license file refused: {exc.code}") from exc

    license_ = verified.license
    print("Verified license", license_.id, "product", license_.product_id)
    print("  max machines:", license_.max_machines, "entitlements:", license_.entitlements)
    # `result.expiry` sits outside the signature and is advisory only; the enforced
    # copy is the signed `exp` claim, already checked by verify_with_key_set.


if __name__ == "__main__":
    main()
