"""``SigningKeySet`` — the trusted keys an offline file is allowed to have been signed by.

**What a set adds over one key.** An account can rotate its signing key, and a
``.lic`` or machine file signed before the rotation is still authentic. Against
the single current key it fails; against the set of keys the account has held it
verifies, and the result names the key it verified under (``key.is_retired``
marks a file issued before the last rotation).

**A file no trusted key verifies is reported as a signature failure, always.**
The file's ``kid`` claim lives inside the signed (and possibly encrypted)
payload, so when nothing verifies it is unauthenticated input. Decrypting or
parsing it to pick a friendlier error ("signed by a key you do not hold") would
let an attacker choose the verdict and would run the payload decoders on
attacker-controlled bytes. :func:`_resolve_signing_key` therefore never reads
it: the error is ``cryptography.exceptions.InvalidSignature``, and its message
lists the ``kid`` of every key that was tried, so an operator can compare them
with the account's published keys and spot a stale build.

**Trust anchor: keys compiled into the build.** A key set fetched at runtime is
only trustworthy in a backend the vendor controls. An application installed on a
customer's machine or site must verify only against public keys compiled into
its build, and must **never merge fetched keys into that set**: merging lets a
rogue host, a TLS-intercepting proxy or an edited config inject the attacker's
own key and sign any licence. Rotation is handled by shipping the new public key
in a release *before* rotating, and keeping retired keys in the set. Do not
treat "pinned in the binary" and "fetched from ``/signing-keys``" as equivalent
options for a client app; only the first is one.

**Where the keys come from.** ``GET /v1/accounts/{account_id}/signing-keys``
publishes an account's whole key history, retired keys included
(``list_signing_keys.rs``) — reachable through
``TamgaClient.accounts.signing_key_set()`` for vendor backends and build tooling.
That route needs ``account.read``, which ``Role::LicenseToken`` does not hold
(``shared/authz/mod.rs:241-267``), so a client authenticating with a license key
gets ``403`` — and that client is precisely the one doing offline verification.
:meth:`SigningKeySet.from_public_keys` therefore takes public keys directly: pin
them into the binary at build time, from a build step that used a privileged
token.

**An empty set is not a healthy steady state.** Every account publishes its
active ML-DSA-87 key from creation, so the endpoint never answers ``{"data": []}``
for a current server; an empty result means a server that predates API 0.6.0
or a key set that was never filled in. Pin the account's
published key with ``SigningKey.ml_dsa_87(...)`` (see ``TamgaClient.accounts``), and
verification works before and after any rotation.

**Order of operations.** Every candidate key is tried against the signature
and nothing inside ``enc`` is touched until one of them passes, the rule the
rest of this package is built on (see ``tamga.checkout.machine_file``'s module
docstring: "never decode attacker-controlled bytes before authenticating
them"). The cost is at most one ML-DSA-87 verification per key the account has
ever held, which is well under a millisecond each.

**ML-DSA-87 only.** Every key the server publishes is an ML-DSA-87 key and every
file it signs (licence files, machine files, offline proofs, signed responses) is
signed with the account's one active key, so every ``kid`` names its signing key.
Public keys are SubjectPublicKeyInfo DER (base64 on the wire), and a key that is
not an ML-DSA-87 SPKI is never selected.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator

from cryptography.exceptions import InvalidSignature

from tamga.models.signing_key import (
    ACTIVE_STATUS,
    ML_DSA_87_PUBLIC_KEY_LENGTH,
    RETIRED_STATUS,
    SigningKey,
)


class SigningKeyError(ValueError):
    """Base class for every key-set selection failure.

    Subclasses ``ValueError`` deliberately. Both ``verify()`` methods in this
    package document ``ValueError`` as the catch-all for a file that cannot be
    accepted, and a caller written as the documented
    ``except (ValueError, LicenseFileExpired):`` must keep catching every
    rejection the new entry points can produce. A bare ``KeyError`` or
    ``AttributeError`` escaping that contract has been a review finding in this
    repo before.
    """


class NoUsableSigningKeyError(SigningKeyError):
    """The key set held nothing that could verify anything.

    It was empty, every entry was for another algorithm, or none of them decoded
    as base64 of an ML-DSA-87 SubjectPublicKeyInfo. Raised **before** any signature check,
    so it says nothing about the file — only about the set.

    An empty set means the keys were never filled in, or a server that predates
    API 0.6.0 (which publishes every account's key from creation). Pin the
    account's published key rather than treating it as a failure.

    Attributes:
        available: The ``kid`` of every key that was present but unusable, in
            the order supplied.
    """

    def __init__(self, available: Iterable[str]) -> None:
        """Initialize with the ids of the present-but-unusable keys."""
        self.available: tuple[str, ...] = tuple(available)
        detail = (
            "the key set was empty"
            if not self.available
            else f"none of {list(self.available)} is a usable ML-DSA-87 key"
        )
        super().__init__(f"no usable ML-DSA-87 signing key was supplied ({detail})")


class SigningKeySet:
    """The trusted keys an offline file is allowed to have been signed by.

    Build one from the account's published set with
    ``TamgaClient.accounts.signing_key_set()``, from
    :meth:`from_public_keys` for keys pinned by hand, or directly from
    ``SigningKey`` values. Then pass it to
    ``LicenseFile.verify_with_key_set`` or ``MachineFile.verify_with_key_set``.

    Iterable and sized; iteration yields every key supplied, usable or not, in
    the order given.
    """

    __slots__ = ("_keys",)

    def __init__(self, keys: Iterable[SigningKey] = ()) -> None:
        """Build a set from any iterable of keys.

        Lenient by design — see :meth:`from_public_keys` for the strict
        counterpart and why the two differ. Nothing is validated here: an entry
        for another algorithm, or one whose ``public_key`` does not
        decode, is kept and simply never selected. This input is typically the
        server's whole key history, and one unusable row must not strand every
        file the account has already signed.

        Args:
            keys: The keys to trust, in any order.
        """
        self._keys: tuple[SigningKey, ...] = tuple(keys)

    @classmethod
    def from_public_keys(
        cls, public_keys: Iterable[str], *, retired: Iterable[str] = ()
    ) -> SigningKeySet:
        """Build a set from public keys the caller holds, deriving each ``kid`` locally.

        **This is the trust anchor for an installed application**: pass keys
        compiled into the build, keep the retired ones (as ``retired``), and never
        merge keys fetched at runtime into the result (a rogue host or a
        TLS-intercepting proxy could inject its own). No network access, and no
        need to be told each key's id, since the id is a pure function of the
        key. Keys in ``public_keys`` are marked ``ACTIVE_STATUS`` and keys in
        ``retired`` are marked ``RETIRED_STATUS``. File verification does not read
        the status; offline *activation* does: a bundle being imported must be
        signed by an active key, while one already installed is accepted from any
        key, so a rotation shipped in a later release cannot brick a device.

        **Strict, unlike the constructor**, and for the opposite reason: a key
        pinned into an application binary or a config file is hand-entered, so a
        typo must fail loudly at startup rather than silently produce a set that
        fails every genuine file as a bad signature.

        Args:
            public_keys: Standard base64 of the 2614-byte SPKI DER, exactly as
                the server publishes each key. These are the current keys.
            retired: The same form, for keys the account has since rotated out.

        Returns:
            The key set: ``public_keys`` first, then ``retired``.

        Raises:
            ValueError: If any entry is not base64 of an ML-DSA-87 SPKI.
                Reported with the offending entry's index, since the value
                itself may be long and near-identical to its neighbours.
        """
        keys = [
            cls._strict_key(public_key, index, "signing key", ACTIVE_STATUS)
            for index, public_key in enumerate(public_keys)
        ]
        keys.extend(
            cls._strict_key(public_key, index, "retired signing key", RETIRED_STATUS)
            for index, public_key in enumerate(retired)
        )
        return cls(keys)

    @staticmethod
    def _strict_key(public_key: str, index: int, label: str, status: str) -> SigningKey:
        key = SigningKey.ml_dsa_87(public_key, status=status)
        if key.public_key_bytes is None:
            raise ValueError(
                f"{label} at index {index} is not standard base64 of a "
                f"{ML_DSA_87_PUBLIC_KEY_LENGTH}-byte ML-DSA-87 SubjectPublicKeyInfo, so it "
                "cannot be an ML-DSA-87 public key"
            )
        return key

    @property
    def keys(self) -> tuple[SigningKey, ...]:
        """Every key supplied, usable or not, in the order given."""
        return self._keys

    @property
    def kids(self) -> tuple[str, ...]:
        """The published ``kid`` of every key supplied."""
        return tuple(key.kid for key in self._keys)

    @property
    def usable_keys(self) -> tuple[SigningKey, ...]:
        """The keys that could actually verify an ML-DSA-87 signature.

        Filters out entries for another algorithm and entries whose
        ``public_key`` is not an ML-DSA-87 SPKI. Compare ``len`` against
        ``len(self)`` to detect that something was dropped.
        """
        return tuple(
            key for key in self._keys if key.is_ml_dsa_87 and key.public_key_bytes is not None
        )

    @property
    def inconsistent_keys(self) -> tuple[SigningKey, ...]:
        """Keys whose published ``kid`` disagrees with the one derived from the key.

        Always empty against a correct server: the resource ``id`` the endpoint
        serves *is* the ``kid``, computed from the same public key it publishes
        alongside it. Non-empty means the server labelled a key inconsistently,
        which is worth reporting upstream and is not something a client can fix.
        Selection tolerates it either way — it matches on the published id **or**
        the computed one, so a mislabelled key cannot turn a file legitimately
        signed with it into a reported forgery.
        """
        return tuple(key for key in self._keys if not key.kid_is_self_consistent)

    def find(self, kid: str) -> SigningKey | None:
        """The key this set holds under ``kid``, if any.

        Matches the published ``kid`` or the locally computed one — see
        :attr:`inconsistent_keys`. Exact and case-sensitive: the server emits
        lowercase hex on both sides, in the resource ``id`` and in the file's
        claim alike.

        Args:
            kid: The key id to look up.

        Returns:
            The key, or ``None``.
        """
        if not kid:
            return None
        for key in self._keys:
            if kid in (key.kid, key.computed_kid):
                return key
        return None

    def __iter__(self) -> Iterator[SigningKey]:
        """Iterate every key supplied, in the order given."""
        return iter(self._keys)

    def __len__(self) -> int:
        """The number of keys supplied, usable or not."""
        return len(self._keys)

    def __eq__(self, other: object) -> bool:
        """Compare by the keys held, in order."""
        if not isinstance(other, SigningKeySet):
            return NotImplemented
        return self._keys == other._keys

    def __hash__(self) -> int:
        """Hash by the keys held, in order."""
        return hash(self._keys)

    def __repr__(self) -> str:
        """Show the ids held, never the key material."""
        return f"SigningKeySet(kids={list(self.kids)})"


def _resolve_signing_key(
    key_set: SigningKeySet,
    verify: Callable[[bytes], bool],
) -> tuple[SigningKey, bytes]:
    """Pick the key an offline file was actually signed with, out of a trusted set.

    Args:
        key_set: The keys the caller trusts, in any order.
        verify: Runs the file's signature check against one candidate's decoded
            public key. Must not raise: ``alg``/scheme validation belongs before
            this call, not once per key.

    Returns:
        ``(key, public_key_bytes)`` — the key that verified and its already-decoded
        public key, so the caller does not have to re-narrow an ``Optional`` that
        ``usable_keys`` has already excluded.

    Raises:
        NoUsableSigningKeyError: If the set holds no usable ML-DSA-87 key.
        cryptography.exceptions.InvalidSignature: If no key in the set verifies
            the signature. The message lists the ``kid`` of every key tried; the
            file's own unauthenticated ``kid`` claim is never read.
    """
    candidates = key_set.usable_keys
    if not candidates:
        raise NoUsableSigningKeyError(key_set.kids)

    for candidate in candidates:
        public_key_bytes = candidate.public_key_bytes
        # The `is not None` is type narrowing, not a check: `usable_keys` has
        # already excluded that case. It is written as a plain `if` rather than an
        # `assert` because `python -O` strips asserts, and nothing on a
        # verification path may depend on one.
        if public_key_bytes is not None and verify(public_key_bytes):
            return candidate, public_key_bytes

    tried = [candidate.kid for candidate in candidates]
    raise InvalidSignature(
        f"signature verification failed against every key in the set (tried: {tried})"
    )
