"""The server keeps answering while devices are read (#564): the merged network is computed once
per change, not per request; the round's checks and the store's work run off the event loop;
one read of a device at a time; and merging a large network stays roughly linear."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import signalbox.runner as runner_mod
from factories import SITE, acknowledgement, annotation, device, port, snapshot
from signalbox import fdb
from signalbox.adapters import Observation
from signalbox.config import Config, ObserveConfig
from signalbox.desired import DesiredState
from signalbox.model import (
    Client,
    DeviceRole,
    EvidenceSource,
    FdbEntry,
    Link,
    LinkOrigin,
    MacSighting,
    Network,
    PortRole,
    Snapshot,
    fdb_id,
    port_id,
)
from signalbox.rules import Finding, Result, Severity, found, rule
from signalbox.runner import Runner, watch_loop
from signalbox.secrets import load_vault
from signalbox.service import build
from signalbox.sightings import MAC_HOLD
from signalbox.store import Store
from signalbox.topology import discovered_links
from signalbox.web.app import create_app
from test_runner import Dev, add, per_device

PW = "correct-horse-battery"


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    s = Store(tmp_path / "db.sqlite", load_vault(tmp_path, env={}))
    s.put_site(SITE)
    yield s
    s.close()


def make_runner(store: Store, **kw: Any) -> Runner:
    cfg = Config(observe=ObserveConfig(interval_seconds=10, concurrency=4))
    kw.setdefault("rules", [per_device])
    return Runner(store=store, adapters={"dev": Dev, "slow": Slow}, config=cfg, **kw)


# --- a slow device ---------------------------------------------------------------------------


class Slow(Dev):
    """Answers its interface read only when ``release`` is set; counts reads in progress."""

    manifest = Dev.manifest.model_copy(update={"id": "slow"})
    release = threading.Event()
    running: dict[str, int] = {}
    most: dict[str, int] = {}
    started = threading.Event()

    async def read_interfaces(self) -> Observation:
        d = self.context.device_id
        Slow.running[d] = Slow.running.get(d, 0) + 1
        Slow.most[d] = max(Slow.most.get(d, 0), Slow.running[d])
        Slow.started.set()
        try:
            while not Slow.release.is_set():
                await asyncio.sleep(0.01)
            return await super().read_interfaces()
        finally:
            Slow.running[d] -= 1


@pytest.fixture(autouse=True)
def _slow_reset() -> Iterator[None]:
    Slow.release = threading.Event()
    Slow.started = threading.Event()
    Slow.running, Slow.most = {}, {}
    yield
    Slow.release.set()


def test_api_answers_while_a_slow_device_read_runs(tmp_path: Path) -> None:
    """A "Test connection" that waits for a slow device must not hold up other requests."""
    svc = build(
        tmp_path,
        env={"SIGNALBOX_AUTH_PASSWORD": PW},
        adapters={"dev": Dev, "slow": Slow},
        rules=[per_device],
        link_sources=[],
    )
    svc.store.put_site(SITE)
    add(svc.store, "gw")
    add(svc.store, "box", adapter="slow")
    try:
        with TestClient(create_app(svc, run_background=False)) as client:
            assert client.post("/api/login", json={"password": PW}).status_code == 200
            answer: dict[str, Any] = {}

            def test_box() -> None:
                answer["test"] = client.post("/api/devices/box/test").json()

            worker = threading.Thread(target=test_box)
            worker.start()
            assert Slow.started.wait(5), "the slow read did not start"
            for path in ("/api/devices", "/api/network", "/api/topology", "/api/health"):
                start = time.monotonic()
                r = client.get(path)
                assert r.status_code == 200, path
                assert time.monotonic() - start < 2, f"{path} waited for the slow read"
            assert worker.is_alive(), "the slow read ended early: nothing was tested"
            Slow.release.set()
            worker.join(10)
            assert answer["test"]["status"] == "ok"
    finally:
        svc.close()


async def test_one_read_of_a_device_at_a_time(store: Store) -> None:
    """The round and a "Test connection" never ask the same device at once (a FRITZ!Box
    answers one TR-064 request at a time); different devices are still read in parallel."""
    add(store, "box", adapter="slow")
    add(store, "other", adapter="slow")
    r = make_runner(store)
    box, other = store.device("box"), store.device("other")
    assert box is not None and other is not None
    reads = [
        asyncio.create_task(r.observe_device(box)),
        asyncio.create_task(r.observe_device(box)),
        asyncio.create_task(r.observe_device(other)),
    ]
    for _ in range(200):
        if Slow.running.get("box") and Slow.running.get("other"):
            break
        await asyncio.sleep(0.01)
    assert Slow.running == {"box": 1, "other": 1}
    Slow.release.set()
    snaps = await asyncio.gather(*reads)
    assert [s.status.value for s in snaps] == ["ok", "ok", "ok"]
    assert Slow.most == {"box": 1, "other": 1}


async def test_round_checks_run_off_the_event_loop(store: Store) -> None:
    loop_thread = threading.get_ident()
    threads: list[int] = []

    @rule("test.thread", "Thread", Severity.INFO, "x")
    def where(net: Network) -> Iterator[Result]:
        threads.append(threading.get_ident())
        yield found("x", [])

    add(store, "gw")
    r = make_runner(store, rules=[where])
    _, findings = await r.observe_all()
    assert [f.rule_id for f in findings] == ["test.thread"]
    assert threads and loop_thread not in threads


async def test_watch_loop_reports_a_blocked_loop(caplog: pytest.LogCaptureFixture) -> None:
    task = asyncio.create_task(watch_loop(period=0.01, threshold=0.05))
    await asyncio.sleep(0.02)
    time.sleep(0.2)  # blocks the loop on purpose
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert "the event loop was blocked for" in caplog.text


# --- the cache -------------------------------------------------------------------------------


def test_network_is_computed_once_per_change(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    add(store, "gw")
    store.save_snapshot(snapshot(device("gw", adapter="dev"), ports=[port("gw", "lan")]))
    calls = 0
    original = Runner._merge_now

    def counted(self: Runner, now: datetime) -> Any:
        nonlocal calls
        calls += 1
        return original(self, now)

    monkeypatch.setattr(Runner, "_merge_now", counted)
    r = make_runner(store)
    first = r.network()
    assert r.network() is first and r._merged() is r._merged()
    assert calls == 1
    store.record_findings([], datetime.now(UTC))  # derived from the network: no change
    store.prune_resolved(datetime.now(UTC))
    assert r.network() is first and calls == 1
    store.put_link(Link(id="m", a="gw/port/lan", b="sw/port/1", origin=LinkOrigin.MANUAL))
    assert [link.id for link in r.network().links] == ["m"] and calls == 2


def test_cache_follows_every_input(store: Store) -> None:
    add(store, "gw")
    store.save_snapshot(snapshot(device("gw", adapter="dev"), ports=[port("gw", "lan")]))
    state: list[DesiredState | None] = [None]
    r = make_runner(store, desired_source=lambda: state[0])
    assert [d.id for d in r.network().devices] == ["gw"]

    # a new reading
    store.save_snapshot(
        snapshot(device("gw", adapter="dev", model="X2"), ports=[port("gw", "lan")])
    )
    assert r.network().device("gw").model == "X2"  # type: ignore[union-attr]
    # annotations and acknowledgements
    store.put_annotation(annotation("gw", label="Router"))
    assert [a.label for a in r.network().annotations] == ["Router"]
    store.put_acknowledgement(acknowledgement("test.per-device", "gw"))
    assert [a.rule_id for a in r.network().acknowledgements] == ["test.per-device"]
    store.delete_annotation("gw")
    assert r.network().annotations == []
    # the desired state (read from files: compared, not trusted to be the same)
    state[0] = DesiredState.model_validate(
        {"sites": {"home": {"annotations": [{"target": "gw", "label": "Edge"}]}}}
    )
    assert [a.label for a in r.network().annotations] == ["Edge"]
    state[0] = None
    assert r.network().annotations == []
    # the switches of the features
    object.__setattr__(r.config.ddns, "resolve", True)
    r.ddns_resolved = {"gw.example": []}
    on = r.network()
    r.ddns_resolved = {}
    assert r.network() is not on
    object.__setattr__(r.config.ddns, "resolve", False)
    for feature in (r.config.traces, r.config.probes):
        before = r.network()
        object.__setattr__(feature, "enabled", not feature.enabled)
        assert r.network() is not before
    # a disabled device leaves the network
    add(store, "gw", enabled=False)
    assert r.network().devices == []


def test_held_sightings_age_out_of_the_cache(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """The network changes when the oldest held MAC sighting is older than MAC_HOLD, even
    without a write to the store."""
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    clock = [now]

    class Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Clock:
            return clock[0]  # type: ignore[return-value]

    monkeypatch.setattr(runner_mod, "datetime", Clock)
    old = MacSighting(
        port_id="gw/port/lan",
        mac="02:00:00:00:00:01",
        source=EvidenceSource.FDB,
        last_seen=now - MAC_HOLD + timedelta(minutes=5),
    )
    asked: list[datetime] = []

    def held(since: datetime) -> list[MacSighting]:
        asked.append(since)
        return [old] if old.last_seen >= since else []

    monkeypatch.setattr(store, "held_sightings", held)
    seen: list[int] = []

    def source(net: Network) -> list[Link]:
        seen.append(len(net.held_sightings))
        return []

    r = make_runner(store, link_sources=[source])
    r.network()
    clock[0] = now + timedelta(minutes=4)
    r.network()
    assert seen == [1]  # still held: cached
    clock[0] = now + timedelta(minutes=6)
    r.network()
    assert seen == [1, 0]  # aged out: merged again


def test_snapshot_statuses_match_the_snapshots(store: Store) -> None:
    add(store, "gw")
    add(store, "ap")
    store.save_snapshot(snapshot(device("gw", adapter="dev")))
    store.save_snapshot(
        Snapshot.model_validate(
            {**snapshot(device("ap", adapter="dev")).model_dump(), "status": "unreachable"}
        )
    )
    store.save_snapshot(snapshot(device("gone", adapter="dev")))  # no device record
    assert (
        store.snapshot_statuses()
        == {s.device.id: s.status.value for s in store.snapshots()}
        == {"ap": "unreachable", "gw": "ok"}
    )


# --- a large network -------------------------------------------------------------------------


def mac(i: int) -> str:
    return f"02:00:{i // 65536:02x}:{(i // 256) % 256:02x}:{i % 256:02x}:01"


def big_network(store: Store, clients: int, switches: int = 4) -> None:
    """A gateway, a chain of switches (uplink port 1, downlink port 2, clients on 3-8) and
    ``clients`` clients spread over them; every switch reports its whole MAC table."""
    names = ["gw", *(f"sw{k}" for k in range(1, switches + 1))]
    own = {name: f"02:ff:00:00:{k:02x}:01" for k, name in enumerate(names)}
    home = {i: 1 + i % switches for i in range(clients)}  # the switch a client is on

    def entry(dev: str, port_name: str, address: str) -> FdbEntry:
        return FdbEntry(
            id=fdb_id(dev, port_name, address, None),
            device_id=dev,
            port_id=port_id(dev, port_name),
            mac=address,
        )

    snaps = []
    gw_fdb = [entry("gw", "lan1", own[n]) for n in names[1:]]
    gw_fdb += [entry("gw", "lan1", mac(i)) for i in range(clients)]
    gw_clients = [
        Client(
            id=f"gw/client/{mac(i)}",
            mac=mac(i),
            addresses=[f"192.0.2.{10 + i % 200}"],
            hostname=f"host-{i}",
            seen_on="gw/port/lan1",
        )
        for i in range(clients)
    ]
    snaps.append(
        snapshot(
            device("gw", DeviceRole.GATEWAY, adapter="dev"),
            ports=[port("gw", "lan1", mac=own["gw"], role=PortRole.JACK)],
            fdb=gw_fdb,
            clients=gw_clients,
        )
    )
    for k in range(1, switches + 1):
        sw = f"sw{k}"
        ports = [port(sw, str(p), mac=own[sw] if p == 1 else None) for p in range(1, 9)]
        table = [entry(sw, "1", own[n]) for n in names[:k]]  # upstream
        table += [entry(sw, "2", own[n]) for n in names[k + 1 :]]  # downstream
        for i in range(clients):
            here = home[i]
            where = str(3 + i % 6) if here == k else ("1" if here < k else "2")
            table.append(entry(sw, where, mac(i)))
        snaps.append(snapshot(device(sw, DeviceRole.SWITCH, adapter="dev"), ports=ports, fdb=table))
    for snap in snaps:
        add(store, snap.device.id)
        store.save_snapshot(snap)


def cold(r: Runner) -> float:
    best = float("inf")
    for _ in range(2):
        r._merged_cache = r._network_cache = None
        start = time.perf_counter()
        r.network()
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize("clients", [800])
def test_a_large_network_merges_in_roughly_linear_time(tmp_path: Path, clients: int) -> None:
    """Performance guard: hundreds of clients behind a chain of switches. Generous bounds that
    only an O(n^2) step (or worse) breaks; the second call comes from the cache."""
    small_store = Store(tmp_path / "small.sqlite", load_vault(tmp_path, env={}))
    big_store = Store(tmp_path / "big.sqlite", load_vault(tmp_path, env={}))
    try:
        for s, n in ((small_store, clients // 4), (big_store, clients)):
            s.put_site(SITE)
            big_network(s, n)
        small = make_runner(small_store, link_sources=[discovered_links])
        big = make_runner(big_store, link_sources=[discovered_links])
        net = big.network()
        assert len(net.clients) == clients and len(net.fdb) > 4 * clients
        assert {link.origin for link in net.links} == {LinkOrigin.MAC}
        assert len(net.links) == 4  # gw - sw1 - sw2 - sw3 - sw4
        start = time.perf_counter()
        assert big.network() is net
        assert time.perf_counter() - start < 0.5
        t_small, t_big = cold(small), cold(big)
        assert t_big < 60
        assert t_big < 10 * t_small + 0.5, (t_small, t_big)  # linear: about 4x
        start = time.perf_counter()
        fdb.adjacencies(net)
        assert time.perf_counter() - start < 30
    finally:
        small_store.close()
        big_store.close()


def test_listeners_of_a_cached_network_see_the_same_findings(store: Store) -> None:
    add(store, "gw")
    store.save_snapshot(snapshot(device("gw", adapter="dev")))
    got: list[list[Finding]] = []
    r = make_runner(store, listeners=[lambda net, f: got.append(f)])
    _, first = r.evaluate()
    _, again = r.evaluate()
    assert [f.id for f in first] == [f.id for f in again] == [f.id for f in got[0]]
