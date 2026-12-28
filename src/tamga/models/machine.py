"""Machine, component, and process resource models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID


class HeartbeatStatus(str, Enum):
    """Machine heartbeat state machine.

    Transitions: ``NOT_STARTED`` (never pinged) -> ``ALIVE`` (pinged within
    window) -> ``DEAD`` (window elapsed) -> ``RESURRECTED`` (a new ping
    arrived after a death event was already recorded).

    The window is the license policy's ``heartbeat_duration``, falling back to
    600 seconds only when that column is unset — it is not a fixed constant, so
    a ping interval sized against 600s is unsafe under a shorter policy.

    **Where ``DEAD`` can and cannot come from.** Whether a response can report
    it depends on whether the server built that response off a *write* it just
    performed or off a *read* of the stored row.

    Never from these — each one writes the timestamp the status is then derived
    from, so the verdict is a foregone conclusion:

    - ``machines.ping_heartbeat`` sets ``last_heartbeat_at = NOW()`` and reads
      the status back off that same timestamp, so the age is ~0 → ``ALIVE`` or
      ``RESURRECTED``.
    - ``machines.reset_heartbeat`` nulls the timestamp → ``NOT_STARTED``.
    - ``machines.create`` never sets it → ``NOT_STARTED``.
    - License validation is a separate resource with its own ``ValidationCode.HEARTBEAT_DEAD``
      member — since the API patch it *is* emitted, by the fingerprint scope under
      ``policy.require_heartbeat``, but that is a validation result's ``meta.code``, not this
      field on a machine resource.

    **Genuinely, from machine checkout.** ``machines.check_out`` resolves the
    machine by id — a read of a row nobody just touched, with the policy joined
    — so the ``heartbeat_status`` embedded in the signed machine-file payload is
    a real staleness verdict and can be ``DEAD``. This SDK surfaces it:
    ``tamga.checkout.machine_file.MachineFile.verify`` parses the field and
    returns it on the ``MachineResource`` it hands back. That is the path to
    read if you want to know a machine's true heartbeat state today, and it is
    why this member exists — it is live, not merely forward-compatible.

    (``machines.generate_offline_proof`` resolves the machine the same way, so
    the status is on the wire there too, but that method returns only a
    ``tamga.proof.ProofResult`` and does not surface the machine.)

    **Genuinely, from a machine read.** ``TamgaClient.machines.get`` and
    ``TamgaClient.machines.list`` are plain reads of the stored row with the
    policy joined, so both report it truthfully as well — and unlike checkout
    they need no signature verification to get at it.

    ``machines.update`` (``PATCH``) is the awkward middle case: it writes, but
    never to ``last_heartbeat_at``, so it *can* answer ``DEAD``. Its query does
    not join the policy, though, so it judges staleness against the 600s
    fallback rather than the policy's window. Read the machine back with
    ``get`` when the verdict matters.

    Whatever the source, ``DEAD`` means only "the last ping is older than the
    window" — never "the row was deleted". The culling worker skips any policy
    with ``require_heartbeat: false``, which is the default, so under a default
    policy nothing is culled and a machine past its window keeps its row and its
    seat indefinitely; the ping is an unconditional ``last_heartbeat_at`` write
    that revives it. A ``404`` on the ping is the only signal that the row is
    genuinely gone. So a ``DEAD`` reading is information, never a reason to stop
    heartbeating — see ``tamga.client.HeartbeatScheduler``, which stops on no
    status at all. Cull/resurrection behavior, where enabled, is described by
    ``HeartbeatCullStrategy`` and ``HeartbeatResurrectionStrategy`` in
    ``tamga.models.policy``.
    """

    NOT_STARTED = "NOT_STARTED"
    ALIVE = "ALIVE"
    DEAD = "DEAD"
    RESURRECTED = "RESURRECTED"


class FingerprintStrength(str, Enum):
    """How the server rates a machine's fingerprint.

    How far the fingerprint can be trusted to identify the hardware. Read from
    ``MachineResource.fingerprint_strength`` and
    ``PolicyResource.fingerprint_min_strength``, and accepted by
    ``machines.list(fingerprint_strengths=...)``. The wire spelling is upper case.

    This is **not** ``tamga.fingerprint.hardware.Strength``: that one is the lower-case
    label this SDK *claims* in ``metadata.fingerprint`` when it activates. The server
    ignores the claim and rates the machine from the source label alone, in the
    spelling below, so a patched client cannot talk its way up.

    **Lenient decode.** Any other wire value becomes a member of this enum whose
    ``name`` is ``"UNKNOWN"`` and whose ``value`` is the raw string, so a level the
    server adds later never makes a whole machine or policy undecodable. Test
    ``is_known`` rather than ``is``, because every unrecognised string is its own
    object. There is deliberately no ordering: whether a machine is below its
    policy's minimum is the server's verdict
    (``MachineResource.fingerprint_below_minimum``), and a client-side
    re-derivation would have to guess where an unknown level ranks.
    """

    HARDWARE = "HARDWARE"
    """Read from firmware or the boot disk.

    The sources are ``smbios-system-uuid``, ``smbios-serial``, ``platform-uuid`` and
    ``boot-disk-serial``.
    """

    HARDWARE_WEAK = "HARDWARE_WEAK"
    """Real hardware, but easy to change (``permanent-mac``)."""

    OS_INSTALL = "OS_INSTALL"
    """An id the operating system generated at install time (``os-machine-id``).

    It survives neither a reinstall nor a cloned disk.
    """

    INSTALLATION = "INSTALLATION"
    """An installation identity (``tamga-install-v1``); ranks like ``OS_INSTALL``."""

    CUSTOM = "CUSTOM"
    """A fingerprint the vendor chose. The server can say nothing about it."""

    UNREPORTED = "UNREPORTED"
    """No provenance was reported, or the machine predates it.

    Also what a response that lacks the attribute decodes to.
    """

    @classmethod
    def _missing_(cls, value: object) -> FingerprintStrength | None:
        """Keep an unrecognised wire string instead of raising."""
        if not isinstance(value, str):
            return None
        pseudo = str.__new__(cls, value)
        pseudo._name_ = "UNKNOWN"
        pseudo._value_ = value
        return pseudo

    @property
    def is_known(self) -> bool:
        """``False`` for a level this SDK version does not model."""
        return self._name_ != "UNKNOWN"


def parse_fingerprint_strength(raw: object) -> FingerprintStrength:
    """Decode a wire ``fingerprint_strength``; absent or ``null`` is ``UNREPORTED``."""
    if raw is None:
        return FingerprintStrength.UNREPORTED
    return FingerprintStrength(raw)


def parse_optional_fingerprint_strength(raw: object) -> FingerprintStrength | None:
    """Decode a wire ``fingerprint_min_strength``; absent or ``null`` is ``None``."""
    if raw is None:
        return None
    return FingerprintStrength(raw)


@dataclass(frozen=True)
class MachineResource:
    """A machine activated against a license.

    A machine out of a verified ``.mach`` file always carries ``license_id`` and
    ``policy_id`` (the server signs them); online responses may omit them.

    Attributes:
        id: Resource UUID.
        fingerprint: Unique within the policy's machine-uniqueness scope —
            per license by default, but a policy may widen that to per policy
            or per account.
        name: Optional display name.
        ip: Optional IP address.
        hostname: Optional hostname.
        platform: Optional platform string.
        cores: Optional core count.
        memory: Optional memory, in **megabytes** — not bytes. The server
            sums this column across the license's machines and checks it
            against the policy limit, so reporting bytes inflates the total by
            ~1e6 and trips ``MEMORY_LIMIT_EXCEEDED`` on the next activation.
        disk: Optional disk, in **megabytes** — same caveat as ``memory``.
        metadata: Arbitrary caller-supplied metadata.
        heartbeat_status: Current heartbeat state; see ``HeartbeatStatus``.
        last_heartbeat_at: When the machine last pinged, if ever. The only
            client-side basis for a liveness decision that does not re-derive
            ``heartbeat_status``.
        next_heartbeat_at: Server's own estimate of the next ping deadline.
            Computed against the policy's window on the routes whose query joins
            ``policies`` — ``machines.get``, ``machines.list``, check-out and
            offline-proof — and against the 600s fallback on the ones that do
            not: ``create``, ``ping_heartbeat``, ``reset_heartbeat`` and
            ``update``. Two responses for the same machine seconds apart can
            therefore disagree, and nothing on the wire says which kind you are
            holding. Do not size a ping interval from it; read the policy and
            use ``tamga.client.heartbeat_interval_for_policy``.
        last_check_out_at: When a machine file was last checked out.
        created: Creation timestamp.
        updated: Last-update timestamp.
        license_id: The owning licence.
        policy_id: The governing policy.
        owner_id: The owning user, if any.
        group_id: The owning group, if any.
        environment_id: The environment, if any.
        raw: The whole verified payload (``{"data": ..., "meta": ...}``) when
            this machine came out of a verified ``.mach`` file, else ``None``.
        fingerprint_scheme: How the fingerprint was derived (``"tamga-hw-v1"`` for
            ``tamga.fingerprint.hardware.detect``, ``"custom"`` for one the vendor
            chose), or ``None`` when the activation reported nothing. A
            self-description by the client, not something the server verified.
        fingerprint_source: Which hardware source produced it (``"boot-disk-serial"``,
            ``"smbios-system-uuid"``, ``"permanent-mac"``, ...) when the scheme is
            ``tamga-hw-v1`` and the label is one the server knows, else ``None``.
        fingerprint_strength: How the **server** rates the fingerprint, derived from
            ``fingerprint_source`` and never from what the client claims. See
            ``FingerprintStrength``. ``UNREPORTED`` on a machine created before the
            server tracked provenance and on a response (or signed ``.mach`` file) from
            a server that predates it.
        fingerprint_below_minimum: ``True`` when ``fingerprint_strength`` ranks below the
            policy's ``fingerprint_min_strength`` *as it is now*, so editing the policy
            re-flags machines created under the old minimum. ``False`` when the policy
            sets none. A flag only: the server never refuses an activation over it.

    The four ``fingerprint_*`` attributes sit after ``raw`` so that positional
    construction of this dataclass keeps its 1.x argument order.
    """

    id: UUID
    fingerprint: str
    name: str | None = None
    ip: str | None = None
    hostname: str | None = None
    platform: str | None = None
    cores: int | None = None
    memory: int | None = None
    disk: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    heartbeat_status: HeartbeatStatus = HeartbeatStatus.NOT_STARTED
    last_heartbeat_at: datetime | None = None
    next_heartbeat_at: datetime | None = None
    last_check_out_at: datetime | None = None
    created: datetime | None = None
    updated: datetime | None = None
    license_id: UUID | None = None
    policy_id: UUID | None = None
    owner_id: UUID | None = None
    group_id: UUID | None = None
    environment_id: UUID | None = None
    raw: dict[str, Any] | None = field(default=None, repr=False, compare=False)
    fingerprint_scheme: str | None = None
    fingerprint_source: str | None = None
    fingerprint_strength: FingerprintStrength = FingerprintStrength.UNREPORTED
    fingerprint_below_minimum: bool = False
    #: ``"NONE"``, ``"SUSPECTED"`` or ``"CONFIRMED"``: whether the server suspects
    #: the installation was copied. ``"NONE"`` from a server that predates it.
    clone_status: str = "NONE"
    #: When the server first suspected or confirmed a copy.
    clone_detected_at: datetime | None = None
    #: How often a heartbeat sequence value was presented twice.
    sequence_duplicate_count: int = 0


@dataclass(frozen=True)
class ComponentResource:
    """A component belonging to a machine.

    Attributes:
        id: Resource UUID.
        machine_id: Owning machine UUID.
        fingerprint: Unique per ``(account_id, machine_id, fingerprint)``.
        name: Required display name.
        metadata: Arbitrary caller-supplied metadata.
        created: Creation timestamp.
        updated: Last-update timestamp.
    """

    id: UUID
    machine_id: UUID
    fingerprint: str
    name: str
    metadata: dict[str, Any] = field(default_factory=dict)
    created: datetime | None = None
    updated: datetime | None = None


@dataclass(frozen=True)
class ProcessResource:
    """A monitored process belonging to a machine.

    Attributes:
        id: Resource UUID.
        machine_id: Owning machine UUID.
        pid: Process ID. **Typed as a string on the wire, not an integer** —
            mirror the server's typing exactly; do not silently coerce int
            input to str at the call boundary (see ``processes.create``).
        metadata: Arbitrary caller-supplied metadata.
        last_heartbeat_at: When the process last pinged. Always present on
            the wire — a process is ``ALIVE`` from creation.
        created: Creation timestamp.
        updated: Last-update timestamp.

    Note:
        Unlike machines (which start ``NOT_STARTED``), processes start
        ``ALIVE`` immediately at creation — the heartbeat timestamp is set
        then. The process heartbeat window is a hardcoded **30 seconds**
        (much shorter than the machine window) with no resurrection
        grace period.
    """

    id: UUID
    machine_id: UUID
    pid: str
    metadata: dict[str, Any] = field(default_factory=dict)
    last_heartbeat_at: datetime | None = None
    created: datetime | None = None
    updated: datetime | None = None


@dataclass(frozen=True)
class MachineFileResource:
    """The JSON:API ``machine-files`` resource returned by the ``POST`` checkout variant.

    Mirrors ``tamga.models.license.LicenseFileResource`` field-for-field —
    the server's ``machine_file_response`` serializer emits the identical
    shape (``certificate``/``algorithm``/``includes``/``ttl``/``expiry``/
    ``issued``), just wrapping a machine-file certificate instead of a
    license-file one.

    Wire-casing note: this resource's attributes carry ``rename_all =
    "camelCase"`` server-side, like ``releases`` — but unlike ``releases`` it
    makes no difference here, because every field is a single word. Should a
    multi-word field ever be added to it, it will arrive camelCased. Do not
    "correct" the existing six to snake_case, and do not assume the next one is
    snake_case by analogy with ``machines``/``licenses``/``policies``, which are.

    Attributes:
        certificate: The full machine-file PEM-style wrapper string. Parse
            and verify it with ``tamga.checkout.machine_file.MachineFile``,
            with the account's public key.
        algorithm: Exactly ``"base64+ml-dsa-87"`` or
            ``"aes-256-gcm+ml-dsa-87"`` — see
            ``tamga.checkout.machine_file.VALID_ALGORITHMS``.
        includes: Always ``[]`` today, same caveat as license checkout.
        ttl: TTL in seconds, as requested. Echoed outside the signature; the
            enforced copy is the signed ``exp`` claim.
        expiry: Computed expiry timestamp, same caveat as ``ttl``.
        issued: Issuance timestamp.
    """

    certificate: str = field(repr=False)
    algorithm: str
    includes: list[Any]
    ttl: int | None
    expiry: str | None
    issued: str
