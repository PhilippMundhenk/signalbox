"""Reads every device on an interval, merges the network and records findings."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import weakref
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from signalbox.adapters import Adapter, AdapterConfig, AdapterContext
from signalbox.adapters.ssh import sha256_hex, ssh_fingerprint
from signalbox.annotate import apply as apply_annotations
from signalbox.config import Config
from signalbox.ddns_resolve import apply as apply_resolved
from signalbox.ddns_resolve import hostnames, resolve_names
from signalbox.desired import DesiredError, DesiredState, apply_declared, drift_rules
from signalbox.foreign import attach as attach_foreign
from signalbox.merge import merge
from signalbox.model import (
    PRIVILEGE_RANK,
    AccountPrivilege,
    Device,
    DeviceStatus,
    Link,
    Network,
    ReadError,
    Snapshot,
    Source,
    SshHostKeyChange,
)
from signalbox.rules import Finding, Rule, Severity, evaluate, found
from signalbox.secrets import SecretError
from signalbox.sightings import MAC_HOLD, History
from signalbox.store import DeviceRecord, Store, StoreError
from signalbox.traces import attach as attach_traces

log = logging.getLogger(__name__)

#: Hook for derived links (topology discovery); receives the network without derived links.
LinkSource = Callable[[Network], Iterable[Link]]


async def watch_loop(period: float = 1.0, threshold: float = 0.25) -> None:
    """Log a warning whenever the event loop was kept from running for longer than
    ``threshold`` seconds (#564): while it is blocked, no request is answered and device reads
    run into their timeouts, so the log should say so."""
    loop = asyncio.get_running_loop()
    while True:
        start = loop.time()
        await asyncio.sleep(period)
        late = loop.time() - start - period
        if late > threshold:
            log.warning("the event loop was blocked for %.0f ms", late * 1000)


@dataclass
class Runner:
    store: Store
    adapters: Mapping[str, type[Adapter]]
    rules: list[Rule]
    config: Config
    link_sources: list[LinkSource] = field(default_factory=list)
    #: Loads the desired state (None: nothing declared); its drift rules join the checks.
    desired_source: Callable[[], DesiredState | None] | None = None
    #: Called after every evaluation (MQTT export, UI push).
    listeners: list[Callable[[Network, list[Finding]], None]] = field(default_factory=list)
    #: Called once after every observation round (not after every evaluation): notifications.
    round_listeners: list[Callable[[Network, list[Finding]], None]] = field(default_factory=list)
    #: Extra context values per device id (the demo points the switch adapters at simulators).
    context_extra: dict[str, dict[str, Any]] = field(default_factory=dict)
    _wake: asyncio.Event = field(default_factory=asyncio.Event)
    _stop: asyncio.Event = field(default_factory=asyncio.Event)
    last_run: datetime | None = None
    #: ``ddns.resolve`` (#450): name -> the IPv4 addresses it resolved to in the last round.
    ddns_resolved: dict[str, list[Any]] = field(default_factory=dict)
    # The merged network and network() are computed once per change, not per request (#564):
    # (key, valid until, result); the key holds the store's revision.
    _cache_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _merged_cache: tuple[Any, datetime | None, Network] | None = field(default=None, repr=False)
    _network_cache: tuple[Network, Any, Network] | None = field(default=None, repr=False)
    # one read of a device at a time (#564), per event loop: a box that answers one request at
    # a time (TR-064) is not asked twice at once by the round and a "Test connection"
    _device_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = (
        field(default_factory=weakref.WeakKeyDictionary, repr=False)
    )

    # one device -------------------------------------------------------------------------

    def _failed(self, rec: DeviceRecord, status: DeviceStatus, message: str) -> Snapshot:
        now = datetime.now(UTC)
        device = Device(
            id=rec.id,
            site_id=rec.site_id,
            name=rec.name,
            role=rec.role,
            adapter=rec.adapter,
            source=Source(adapter=rec.adapter, device_id=rec.id),
            observed_at=now,
        )
        error = ReadError(device_id=rec.id, capability="system", message=message)
        return Snapshot(device=device, observed_at=now, status=status, errors=[error])

    async def observe_device(self, rec: DeviceRecord) -> Snapshot:
        """Read one device and store the snapshot. Never raises for device or setup problems.

        The database work runs in a worker thread (#564): the store's lock may be held by a web
        request, and the event loop must keep serving the other reads meanwhile."""
        cls = self.adapters.get(rec.adapter)
        presented: str | None = None
        read = False
        if cls is None:
            snap = self._failed(
                rec, DeviceStatus.UNREACHABLE, f"adapter {rec.adapter!r} is not installed"
            )
        else:
            try:
                cfg = await asyncio.to_thread(
                    self.store.adapter_config, rec.id, cls.manifest.config
                )
            except (StoreError, SecretError, ValueError) as exc:
                snap = self._failed(rec, DeviceStatus.AUTH_FAILED, f"settings unusable: {exc}")
            else:
                snap, presented = await self.read_device(rec, cfg)
                read = True
        snap = await asyncio.to_thread(self._store_observed, rec, snap, presented, read)
        log.info("%s: %s", rec.id, snap.status.value)
        return snap

    def _store_observed(
        self, rec: DeviceRecord, snap: Snapshot, presented: str | None, read: bool
    ) -> Snapshot:
        """Complete a read snapshot from the inventory and store it (in a worker thread)."""
        if read:
            if presented != rec.pending_fingerprint:
                self.store.set_pending_fingerprint(rec.id, presented)
            if snap.status is DeviceStatus.UNTRUSTED and presented:
                self._note_read_host_key(rec, presented)
        snap = self._with_certificate_history(rec, snap)
        snap = self._with_write_login(rec, snap)
        snap = self._with_signalbox_backup(rec, snap)
        self.store.save_snapshot(snap)
        return snap

    def _note_read_host_key(self, rec: DeviceRecord, presented: str) -> None:
        """A read over SSH (Linux, EdgeOS) pins the confirmed host key as hex SHA-256: when that
        pin is the confirmed SSH host key and the device presents another key, it is the same
        change a setup or Fix it would see (#526)."""
        pin = self.store.ssh_host_keys(rec.id).pin
        if pin is None or sha256_hex(pin.fingerprint) != (rec.pinned_fingerprint or "").lower():
            return
        fingerprint = ssh_fingerprint(presented)
        if fingerprint is not None:
            self.store.note_ssh_host_key_change(rec.id, fingerprint, None, "read")

    @staticmethod
    def _with_write_login(rec: DeviceRecord, snap: Snapshot) -> Snapshot:
        """A device that may receive changes needs a login that may write (#175): a read-only
        one is not enough then, so ``account.signalbox-privileged`` compares with ``write``."""
        need = snap.device.signalbox_account_needed
        if (
            not rec.allow_writes
            or need is None
            or PRIVILEGE_RANK[need] >= PRIVILEGE_RANK[AccountPrivilege.WRITE]
        ):
            return snap
        device = snap.device.model_copy(update={"signalbox_account_needed": AccountPrivilege.WRITE})
        return snap.model_copy(update={"device": device})

    def _with_signalbox_backup(self, rec: DeviceRecord, snap: Snapshot) -> Snapshot:
        """``Device.signalbox_backup_newest`` (#181): when Signalbox took its newest backup of
        this device (taken before a deployment), so rules can tell a device with no backup
        anywhere from one that only keeps none itself."""
        backups = self.store.backups(rec.id)
        if not backups:
            return snap
        device = snap.device.model_copy(
            update={"signalbox_backup_newest": max(b.taken_at for b in backups)}
        )
        return snap.model_copy(update={"device": device})

    def _with_certificate_history(self, rec: DeviceRecord, snap: Snapshot) -> Snapshot:
        """Complete ``Device.certificate`` from the inventory (#174): since when the certificate
        is pinned, and, while the device presents another one than the pinned (a renewal),
        the pinned one it replaced, kept from the previous snapshot."""
        cert = snap.device.certificate
        if cert is None:
            return snap
        update: dict[str, Any] = {}
        if cert.trusted:
            update["pinned_since"] = rec.pinned_since
        elif rec.pinned_fingerprint:
            old = self.store.snapshot(rec.id)
            before = old.device.certificate if old else None
            if before is not None and before.trusted:
                update["previous_fingerprint_sha256"] = before.fingerprint_sha256
                update["previous_not_after"] = before.not_after
            elif before is not None and before.fingerprint_sha256 == cert.fingerprint_sha256:
                update["previous_fingerprint_sha256"] = before.previous_fingerprint_sha256
                update["previous_not_after"] = before.previous_not_after
        device = snap.device.model_copy(update={"certificate": cert.model_copy(update=update)})
        return snap.model_copy(update={"device": device})

    async def read_device(
        self, rec: DeviceRecord, cfg: AdapterConfig
    ) -> tuple[Snapshot, str | None]:
        """Read a device with the given settings; stores nothing.

        Returns the snapshot and the certificate fingerprint the device presented (if any).
        Never raises for device problems. The adapter must be installed.
        """
        ctx = AdapterContext(
            site_id=rec.site_id,
            device_id=rec.id,
            device_name=rec.name,
            role=rec.role,
            config=cfg,
            pinned_fingerprint=rec.pinned_fingerprint,
            timeout=float(
                self.context_extra.get(rec.id, {}).get(
                    "timeout", self.config.observe.timeout_seconds
                )
            ),
            extra=self.context_extra.get(rec.id, {}),
        )
        adapter = self.adapters[rec.adapter](ctx)
        async with self._device_lock(rec.id):
            try:
                snap = await adapter.observe()
            except Exception as exc:  # a broken adapter must be visible, not fatal
                log.exception("adapter %s failed on %s", rec.adapter, rec.id)
                snap = self._failed(
                    rec, DeviceStatus.UNREACHABLE, f"adapter error: {type(exc).__name__}: {exc}"
                )
            finally:
                await adapter.close()
        return snap, adapter.presented_fingerprint

    def _device_lock(self, device_id: str) -> asyncio.Lock:
        """The lock that lets one read of ``device_id`` run at a time on this event loop."""
        locks = self._device_locks.setdefault(asyncio.get_running_loop(), {})
        return locks.setdefault(device_id, asyncio.Lock())

    # everything -------------------------------------------------------------------------

    def network(self) -> Network:
        """The merged network with derived links, the purposes the desired state declares,
        the user's annotations and acknowledgements (declared and stored, #186), while
        ``traces.enabled`` is on the path traces (#253), and the DHCP servers and routers seen
        answering (#184; the probe's answers only while ``probes.enabled`` is on)."""
        state = self._declared()
        merged = self._merged()
        resolved = (
            frozenset((k, tuple(v)) for k, v in self.ddns_resolved.items())
            if self.config.ddns.resolve
            else None
        )
        key = (
            self.store.revision,
            state,
            resolved,
            self.config.traces.enabled,
            self.config.probes.enabled,
        )
        cached = self._network_cache
        if cached is not None and cached[0] is merged and cached[1] == key:
            return cached[2]
        net = self._network(merged, state)
        self._network_cache = (merged, key, net)
        return net

    def _network(self, merged: Network, state: DesiredState | None) -> Network:
        net = apply_declared(merged, state)
        net = apply_annotations(net, state, self.store.annotations(), self.store.acknowledgements())
        if self.config.ddns.resolve:  # names resolved in the last round (#450): only while on
            net = apply_resolved(net, self.ddns_resolved)
        if self.config.traces.enabled:  # path traces (#253): only while the feature is on
            net = attach_traces(net, self.store.traces())
        # answering DHCP servers and routers (#184): the devices' sightings always, the
        # probe's answers only while probes are on
        probed = self.store.foreign_servers() if self.config.probes.enabled else []
        net = attach_foreign(net, probed)
        return self._with_ssh_host_key_changes(net)

    def _with_ssh_host_key_changes(self, net: Network) -> Network:
        """``Device.ssh_host_key_change`` from the store (#526): a device that presented another
        SSH host key than the confirmed one, until it is re-trusted or forgotten."""
        changes = self.store.ssh_host_key_changes()
        if not changes:
            return net
        devices = []
        for dev in net.devices:
            keys = changes.get(dev.id)
            if keys is not None and keys.pin is not None and keys.changed is not None:
                change = SshHostKeyChange(
                    pinned=keys.pin.fingerprint,
                    pinned_since=keys.pin.confirmed_at,
                    presented=keys.changed.fingerprint,
                    seen_at=keys.changed.seen_at,
                )
                dev = dev.model_copy(update={"ssh_host_key_change": change})
            devices.append(dev)
        return net.model_copy(update={"devices": devices})

    def _declared(self) -> DesiredState | None:
        if self.desired_source is None:
            return None
        try:
            return self.desired_source()
        except DesiredError:
            return None  # reported by active_rules() as desired.invalid

    def _merged(self) -> Network:
        """The merged network with derived links, computed once per change of the store (#564)
        and while no held MAC sighting ages out; callers must not change it (models are frozen).
        """
        key = (self.store.revision, tuple(self.link_sources))
        with self._cache_lock:  # requests that arrive together wait for one computation
            cached = self._merged_cache
            now = datetime.now(UTC)
            if cached is not None and cached[0] == key and (cached[1] is None or now <= cached[1]):
                return cached[2]
            net, held = self._merge_now(now)
            # the earliest held sighting drops out MAC_HOLD after it was last seen
            until = min(h.last_seen for h in held) + MAC_HOLD if held else None
            self._merged_cache = (key, until, net)
            return net

    def _merge_now(self, now: datetime) -> tuple[Network, list[Any]]:
        enabled = {d.id for d in self.store.devices() if d.enabled}
        snaps = [s for s in self.store.snapshots() if s.device.id in enabled]
        manual = self.store.links()
        declared = {d.id: d.hosted_on for d in self.store.devices() if d.hosted_on}
        net = merge(self.store.sites(), snaps, manual, declared)
        # earlier rounds' sightings keep links from flipping as ARP entries age out (#378)
        held = self.store.held_sightings(now - MAC_HOLD)
        seen = net.model_copy(update={"held_sightings": held}) if held else net
        derived: dict[str, Link] = {}
        manual_pairs = {frozenset((link.a, link.b)) for link in manual}
        for source in self.link_sources:
            for link in source(seen):
                if frozenset((link.a, link.b)) not in manual_pairs:
                    derived.setdefault(link.id, link)
        if not derived:
            return net, held
        return merge(self.store.sites(), snaps, [*manual, *derived.values()], declared), held

    def active_rules(self) -> list[Rule]:
        """Built-in and plugin rules, plus drift rules when a desired state is declared."""
        rules = list(self.rules)
        if self.desired_source is None:
            return rules
        try:
            state = self.desired_source()
        except DesiredError as exc:
            message = str(exc)
            rules.append(
                Rule(
                    "desired.invalid",
                    "Desired state cannot be read",
                    Severity.ERROR,
                    "The desired-state files have an error, so drift cannot be checked.",
                    lambda net: [found(message, [], fix="Correct the file under Desired state.")],
                )
            )
            return rules
        if state is not None:
            rules += drift_rules(state, self.store.get_secret)
        return rules

    def history(self, now: datetime | None = None) -> History:
        """The observation history (read-only) as of ``now``."""
        return self.store.history(now or datetime.now(UTC), self.config.history.days)

    def evaluate(self, record: bool = False) -> tuple[Network, list[Finding]]:
        """Check the network. ``record``: this is a new observation round, add it to the history."""
        net = self.network()
        now = datetime.now(UTC)
        if record:
            self.store.record_history(net, now)
            self.store.prune_history(now - timedelta(days=self.config.history.days))
        findings = evaluate(net, self.active_rules(), self.config.rules, self.history(now))
        self.store.record_findings(findings, now)
        self.store.prune_resolved(now - timedelta(days=30))
        # exporters and MQTT never get account names (#175): they are for the device page;
        # nor the neighbours' networks (#169): other people's SSIDs and BSSIDs
        shared = net.without_account_names().without_neighbour_networks()
        if not self.config.exports.identity:  # serial numbers and base MACs (#427)
            shared = shared.without_identity()
        for listener in self.listeners:
            try:
                listener(shared, findings)
            except Exception:
                log.exception("listener failed")
        return net, findings

    async def observe_all(self) -> tuple[Network, list[Finding]]:
        sem = asyncio.Semaphore(self.config.observe.concurrency)

        async def one(rec: DeviceRecord) -> None:
            async with sem:
                await self.observe_device(rec)

        await asyncio.gather(*(one(r) for r in self.store.devices() if r.enabled))
        self.last_run = datetime.now(UTC)
        if self.config.ddns.resolve:
            names = hostnames(await asyncio.to_thread(self._merged))
            self.ddns_resolved = await resolve_names(names, self.config.ddns.timeout_seconds)
        else:
            self.ddns_resolved = {}
        # merging and the checks take a while on a large network: not on the event loop (#564)
        net, findings = await asyncio.to_thread(self.evaluate, True)
        for listener in self.round_listeners:
            try:
                listener(net, findings)
            except Exception:
                log.exception("round listener failed")
        return net, findings

    # loop -------------------------------------------------------------------------------

    def trigger(self) -> None:
        """Read all devices now instead of waiting for the interval."""
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    async def run_forever(self) -> None:
        while not self._stop.is_set():
            # cleared before the round: a trigger that arrives during it starts the next one
            self._wake.clear()
            try:
                await self.observe_all()
            except Exception:
                log.exception("observation round failed")
            if self._stop.is_set():
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), self.config.observe.interval_seconds)
