"""Offline proof v2: challenge with a fresh nonce online, verify the proof later or elsewhere.

`generate_offline_proof` needs a privileged token (a licence key gets 403), so it runs in your
backend. The proof it returns is Ed25519-signed and bound to:

- the time it was issued (`iat`), so `max_age` can refuse an old one;
- the licence, its policy and its product, and the licence's `suspended` flag;
- a `dataset` YOU chose. Send a fresh random nonce each time and require it back, so a captured
  proof cannot be replayed to answer a new challenge. A static dataset such as
  `{"checked_at": "startup"}` makes every proof replayable.

The verifier's key set is compiled into the verifying application (never fetched at run time).
The older v1x0 proof (`proof.verify(rsa_key)`) has no time or licence binding and is deprecated.

Run:
    TAMGA_ACCOUNT_ID=... TAMGA_HOST=api.tamga.sh TAMGA_MACHINE_ID=... TAMGA_FINGERPRINT=... \
        TAMGA_PRODUCT_ID=... TAMGA_TOKEN=tok-... TAMGA_ED25519_PUBLIC_KEY_B64=... \
        python examples/offline_proof.py
"""

from __future__ import annotations

import os
import secrets
import time
from uuid import UUID

from tamga import TamgaClient, TamgaConfig
from tamga.checkout import SigningKeySet
from tamga.proof import verify_offline_proof_v2
from tamga.transport import BearerAuth

MAX_PROOF_AGE_SECONDS = 300


def main() -> None:
    account_id = os.environ["TAMGA_ACCOUNT_ID"]
    host = os.environ.get("TAMGA_HOST", "api.tamga.sh")
    machine_id = UUID(os.environ["TAMGA_MACHINE_ID"])
    fingerprint = os.environ["TAMGA_FINGERPRINT"]
    product_id = UUID(os.environ["TAMGA_PRODUCT_ID"])

    # Compiled into the verifying application; keep retired keys in the list.
    key_set = SigningKeySet.from_public_keys([os.environ["TAMGA_ED25519_PUBLIC_KEY_B64"]])

    config = TamgaConfig(
        account_id=account_id, host=host, default_auth=BearerAuth(os.environ["TAMGA_TOKEN"])
    )
    with TamgaClient(config) as client:
        challenge = {"nonce": secrets.token_urlsafe(24)}
        proof = client.machines.generate_offline_proof(machine_id, dataset=challenge)

    if proof.proof_v2 is None:
        raise SystemExit("this server predates proof v2; refusing the unbound v1x0 proof")

    # Verification needs no network access.
    verified = verify_offline_proof_v2(
        proof.proof_v2,
        key_set,
        account_id=UUID(account_id),
        machine_id=machine_id,
        fingerprint=fingerprint,
        max_age=MAX_PROOF_AGE_SECONDS,
        product_id=product_id,
        dataset=challenge,
        now=int(time.time()),
    )
    print("Proof verified, issued at", verified.iat, "under key", verified.kid)


if __name__ == "__main__":
    main()
