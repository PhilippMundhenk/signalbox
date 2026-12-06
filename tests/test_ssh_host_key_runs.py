"""The SSH host key is pinned after every run that met it (#562, ADR 0031): also after a run
that stopped at its plan check or the login, through *Fix all*, a single *Fix it* and the setup
of a stored device. The next plan says "known" with the date and needs no trust; a changed key
on a later run gives the changed-key warning. Against the simulated OpenWrt and Linux (SSH)."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from factories import SITE
from signalbox.adapters.linux import LinuxAdapter, LinuxConfig
from signalbox.hostkeys import met_another_key, state
from signalbox.model import DeviceRole
from signalbox.service import Services, build
from signalbox.sim.linux import ROOT_PASSWORD as LINUX_ROOT
from signalbox.sim.linux import LinuxSim
from signalbox.sim.linux import serve_ssh_in_thread as serve_linux
from signalbox.sim.openwrt_ssh import ROOT_PASSWORD, OpenWrtSsh, serve_ssh_in_thread
from signalbox.store import DeviceRecord, SshHostKeys
from signalbox.web.app import create_app as web_app
from test_setup_api import PW
from test_setup_api import device as device
from test_setup_api import http as http
from test_setup_api import https_url as https_url
from test_setup_api import ssh as ssh
from test_setup_api import tls as tls
from test_ssh_host_keys import client as client
from test_ssh_host_keys import identity, set_up, stored
from test_ssh_host_keys import services as services

DEVICE = "access-point"
ACCESS = ["packages", "acl", "login", "restart"]
WAYS = ["fix-all", "fix-it", "setup"]
ACTION = {"fix-all": "fix:access", "fix-it": "fix:access", "setup": "setup"}


def wait_run(client: TestClient, run: str) -> dict[str, Any]:
    for _ in range(300):
        view: dict[str, Any] = client.get(f"/api/fixes/jobs/{run}").json()
        if view["state"] == "finished":
            return view
        time.sleep(0.1)
    raise AssertionError("the run did not finish")


def fix_body(port: int, trust: str | None, secret: str | None, remedy: str = "access") -> Any:
    admin: dict[str, Any] = {"user": "root", "port": port}
    if secret is not None:
        admin["secret"] = secret
    return {"remedy": remedy, "admin": admin, "trust": trust, "plan_ids": ACCESS}


def plan(way: str, client: TestClient, url: str, port: int) -> dict[str, Any]:
    """The identity a run starts with, as the UI fetches it (no password)."""
    if way == "setup":
        res = client.post("/api/devices/setup", json=identity(stored(url, port)))
    else:
        res = client.post(f"/api/devices/{DEVICE}/fix", json=fix_body(port, None, None))
    assert res.status_code == 200, res.text
    shown: dict[str, Any] = res.json()["host_key"]
    return shown


def run(
    way: str, client: TestClient, url: str, port: int, trust: str, secret: str, ids: list[str]
) -> tuple[int, dict[str, Any]]:
    """One run with the confirmed key; the answer (Fix all: the job's item)."""
    if way == "fix-all":
        item = {"device_id": DEVICE, "body": fix_body(port, trust, secret)}
        started = client.post("/api/fixes/jobs", json={"items": [item]})
        if started.status_code != 202:
            return started.status_code, started.json()
        view = wait_run(client, started.json()["id"])
        return 200, view["items"][0]
    if way == "fix-it":
        res = client.post(f"/api/devices/{DEVICE}/fix/apply", json=fix_body(port, trust, secret))
    else:
        payload = stored(url, port, trust=trust, secret=secret, plan_ids=ids)
        res = client.post("/api/devices/setup/apply", json=payload)
    return res.status_code, res.json()


def setup_ids(client: TestClient, url: str, port: int, trust: str) -> list[str]:
    res = client.post("/api/devices/setup", json=stored(url, port, trust=trust))
    assert res.status_code == 200 and res.json()["trusted"], res.text
    return [s["id"] for s in res.json()["steps"]]


@pytest.mark.parametrize("way", WAYS)
def test_a_run_that_stopped_early_still_pins_and_later_runs_need_no_trust(
    way: str,
    client: TestClient,
    services: Services,
    ssh: tuple[int, str],
    https_url: str,
    device: OpenWrtSsh,
) -> None:
    port, fingerprint = ssh
    set_up(client, https_url, port, fingerprint)
    # a device stored before its key was kept (set up before #526, or forgotten)
    assert services.store.forget_ssh_host_key(DEVICE)
    ids = setup_ids(client, https_url, port, fingerprint)
    first = plan(way, client, https_url, port)
    assert first == {
        "kind": "ssh",
        "state": "new",
        "fingerprint": fingerprint,
        "device_stored": True,
        "offered": [],
    }

    # the run stops at its plan check: the device refuses the admin login (#562)
    device.root_password = "changed-elsewhere"
    status, answer = run(way, client, https_url, port, fingerprint, ROOT_PASSWORD, ids)
    assert answer.get("state") == "failed" or status == 422, answer
    pin = services.store.ssh_host_keys(DEVICE).pin
    assert pin is not None and pin.fingerprint == fingerprint
    assert pin.action == ACTION[way] and pin.algorithm == "ssh-ed25519"

    # the second and third run: known, with the date, and they run with it
    device.root_password = ROOT_PASSWORD
    for _ in range(2):
        again = plan(way, client, https_url, port)
        assert again["state"] == "known", again
        assert again["confirmed_at"] == pin.confirmed_at.isoformat()
        assert "device_stored" not in again
        status, answer = run(way, client, https_url, port, fingerprint, ROOT_PASSWORD, ids)
        assert status == 200 and (answer.get("ok") or answer.get("state") == "done"), answer
    assert services.store.ssh_host_keys(DEVICE).pin == pin

    # the device is reinstalled: a new key is the changed-key warning, the run is refused
    with serve_ssh_in_thread(device) as (port2, fingerprint2):
        assert fingerprint2 != fingerprint
        changed = plan(way, client, https_url, port2)
        assert changed["state"] == "changed"
        assert changed["pinned"] == fingerprint and changed["fingerprint"] == fingerprint2
        device.passwords.clear()
        status, answer = run(way, client, https_url, port2, fingerprint2, ROOT_PASSWORD, ids)
        assert status == 409 and answer["error"] == "host_key_changed", answer
        assert device.passwords == []  # no password went to the new key
    assert services.store.ssh_host_keys(DEVICE).pin == pin


@pytest.mark.parametrize("way", ["fix-all", "fix-it"])
def test_a_run_that_reached_the_device_pins_on_the_first_trust(
    way: str,
    client: TestClient,
    services: Services,
    ssh: tuple[int, str],
    https_url: str,
) -> None:
    port, fingerprint = ssh
    set_up(client, https_url, port, fingerprint)
    services.store.forget_ssh_host_key(DEVICE)
    status, answer = run(way, client, https_url, port, fingerprint, ROOT_PASSWORD, [])
    assert status == 200 and (answer.get("ok") or answer.get("state") == "done"), answer
    pin = services.store.ssh_host_keys(DEVICE).pin
    assert pin is not None and pin.fingerprint == fingerprint and pin.action == "fix:access"
    assert plan(way, client, https_url, port)["state"] == "known"


def test_a_key_the_device_did_not_present_is_not_pinned(
    client: TestClient, services: Services, ssh: tuple[int, str], https_url: str
) -> None:
    port, fingerprint = ssh
    set_up(client, https_url, port, fingerprint)
    services.store.forget_ssh_host_key(DEVICE)
    other = "SHA256:" + "C" * 43
    status, answer = run("fix-it", client, https_url, port, other, ROOT_PASSWORD, [])
    assert status == 409 and answer["error"] == "untrusted", answer
    assert services.store.ssh_host_keys(DEVICE).pin is None


def test_the_answers_of_a_run_that_met_another_key() -> None:
    assert met_another_key(JSONResponse({"error": "untrusted"}, status_code=409))
    assert met_another_key(JSONResponse({"error": "host_key_changed"}, status_code=409))
    assert not met_another_key(JSONResponse({"error": "plan_changed"}, status_code=409))
    assert not met_another_key(JSONResponse({"error": "untrusted"}, status_code=422))
    assert not met_another_key(JSONResponse(["untrusted"], status_code=409))
    assert not met_another_key({"ok": False, "steps": []})
    assert not met_another_key(None)
    bad = JSONResponse({}, status_code=409)
    bad.body = b"not json"
    assert not met_another_key(bad)


def test_new_key_of_a_stored_device_says_so() -> None:
    key = "SHA256:" + "D" * 43
    assert state(SshHostKeys(), key) == {"kind": "ssh", "state": "new", "fingerprint": key}
    assert state(SshHostKeys(), key, stored=True) == {
        "kind": "ssh",
        "state": "new",
        "fingerprint": key,
        "device_stored": True,
    }


# Linux over SSH: the same path, through Fix all ---------------------------------------------


@pytest.fixture
def linux_services(tmp_path: Path) -> Iterator[Services]:
    svc = build(
        tmp_path,
        env={"SIGNALBOX_AUTH_PASSWORD": PW},
        adapters={"linux": LinuxAdapter},
        rules=[],
        link_sources=[],
    )
    svc.store.put_site(SITE)
    yield svc
    svc.close()


def test_linux_fix_all_pins_after_a_refused_login_and_warns_on_a_new_key(
    linux_services: Services,
) -> None:
    box = LinuxSim()
    store = linux_services.store
    with (
        serve_linux(box) as (port, fingerprint),
        TestClient(web_app(linux_services, run_background=False)) as client,
    ):
        assert client.post("/api/login", json={"password": PW}).status_code == 200
        store.put_device(
            DeviceRecord(
                id="gw", site_id="home", name="Gateway", role=DeviceRole.GATEWAY, adapter="linux"
            ),
            {"host": "127.0.0.1", "port": port, "username": "signalbox", "password": "x"},
            LinuxConfig,
        )

        def identity_of(at: int) -> dict[str, Any]:
            res = client.post(
                "/api/devices/gw/fix",
                json={"remedy": "nftables", "admin": {"user": "root", "port": at}},
            )
            assert res.status_code == 200, res.text
            shown: dict[str, Any] = res.json()["host_key"]
            return shown

        def fix_all(at: int, trust: str, secret: str) -> tuple[int, dict[str, Any]]:
            item = {
                "device_id": "gw",
                "body": {
                    "remedy": "nftables",
                    "admin": {"user": "root", "secret": secret, "port": at},
                    "trust": trust,
                    "plan_ids": ["install-nftables", "sudoers"],
                },
            }
            started = client.post("/api/fixes/jobs", json={"items": [item]})
            if started.status_code != 202:
                return started.status_code, started.json()
            return 200, wait_run(client, started.json()["id"])["items"][0]

        first = identity_of(port)
        assert first["state"] == "new" and first["device_stored"] is True
        status, item = fix_all(port, fingerprint, "wrong-password")
        assert status == 200 and item["state"] == "failed", item
        assert item["problem"]["code"] == "auth_failed"
        pin = store.ssh_host_keys("gw").pin
        assert pin is not None and pin.fingerprint == fingerprint and pin.action == "fix:nftables"
        for _ in range(2):
            again = identity_of(port)
            assert again["state"] == "known"
            assert again["confirmed_at"] == pin.confirmed_at.isoformat()
            status, item = fix_all(port, fingerprint, LINUX_ROOT)
            assert status == 200 and item["state"] in ("done", "failed"), item
            assert item.get("problem") is None or item["problem"]["code"] != "untrusted"

    # the same device answers with a new key: the warning, and Fix all refuses it
    with (
        serve_linux(box) as (port2, fingerprint2),
        TestClient(web_app(linux_services, run_background=False)) as client,
    ):
        assert client.post("/api/login", json={"password": PW}).status_code == 200
        res = client.post(
            "/api/devices/gw/fix",
            json={"remedy": "nftables", "admin": {"user": "root", "port": port2}},
        )
        shown = res.json()["host_key"]
        assert shown["state"] == "changed" and shown["fingerprint"] == fingerprint2
        item = {
            "device_id": "gw",
            "body": {
                "remedy": "nftables",
                "admin": {"user": "root", "secret": LINUX_ROOT, "port": port2},
                "trust": fingerprint2,
            },
        }
        refused = client.post("/api/fixes/jobs", json={"items": [item]})
        assert refused.status_code == 409 and refused.json()["error"] == "host_key_changed"
    assert store.ssh_host_keys("gw").pin == pin
