"""Dialogs that poll a job keep what the user opened (#561): "What is sent" stays open across
polls (Fix all and "Set up automatically"; the single Fix it makes one request and does not
poll), Fix all says that it reads the device again before the summary, and the summary names
each problem that is left. The jobs are answered by a stub so the run lasts as many polls as
the test needs; everything before them (identity, login) is real. CI only."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import expect

from signalbox.adapters.openwrt import OpenWrtAdapter
from signalbox.sim.openwrt import OpenWrtSim, create_app
from signalbox.sim.openwrt_ssh import LLDP_PACKAGES, ROOT_PASSWORD, OpenWrtSsh, serve_ssh_in_thread
from signalbox.sim.server import self_signed_certificate, serve

from .conftest import LiveServer, add_site, api

pytestmark = pytest.mark.e2e

POLLS = 3
SENT = "opkg update && opkg install lldpd"


@pytest.fixture
def server(tmp_path: Path) -> Iterator[LiveServer]:
    srv = LiveServer(tmp_path / "data", adapters={"openwrt": OpenWrtAdapter})
    yield srv
    srv.stop()


@pytest.fixture
def router(tmp_path: Path) -> Iterator[tuple[str, int, str, OpenWrtSsh]]:
    tls = self_signed_certificate(tmp_path / "tls")
    http = OpenWrtSim()
    device = OpenWrtSsh(http=http, certificate=tls.cert.read_bytes())
    with serve(create_app(http), tls=tls) as url, serve_ssh_in_thread(device) as (port, key):
        yield url, port, key, device


class Job:
    """Answers the job endpoints; every poll gets a different body (so the UI redraws)."""

    def __init__(self, app: Any, post_url: str, get_url: str, view: Callable[[str, int], Any]):
        self.polls = 0
        self.phase = "steps"
        self._view = view

        def start(route: Any) -> None:
            if route.request.method == "POST":
                route.fulfill(status=202, content_type="application/json", body='{"id": "stub"}')
            else:
                route.fallback()

        def poll(route: Any) -> None:
            self.polls += 1
            body = json.dumps(self._view(self.phase, self.polls))
            route.fulfill(status=200, content_type="application/json", body=body)

        app.route(post_url, start)
        app.route(get_url, poll)

    def after(self, app: Any, polls: int) -> None:
        """Let at least this many more polls happen."""
        goal = self.polls + polls
        for _ in range(200):
            if self.polls >= goal:
                return
            app.wait_for_timeout(50)
        raise AssertionError("the job was not polled")


def step(sid: str, state: str) -> dict[str, Any]:
    return {
        "id": sid,
        "title": f"Step {sid}",
        "state": state,
        "message": None,
        "detail": SENT,
        "params": {},
    }


def fix_view(phase: str, poll: int) -> dict[str, Any]:
    item: dict[str, Any] = {
        "device_id": "router-one",
        "name": "Router one",
        "remedy": "lldp",
        "title": "Install lldpd",
        "state": "running",
        "steps": [step("a", "done"), step("b", "running")],
        "current": "b",
        "problem": None,
        "reading": None,
        "rereading": False,
        "poll": poll,
    }
    if phase in ("reading", "finished"):
        item["steps"] = [step("a", "done"), step("b", "done")]
        item["current"] = None
        item["rereading"] = phase == "reading"
    if phase == "finished":
        item["state"] = "done"
        item["reading"] = {
            "status": "partial",
            "problems": 2,
            "errors": [
                {
                    "capability": "lldp",
                    "message": "The LLDP neighbours could not be read",
                    "fix": "Start the lldpd service on the router.",
                    "remedy": "lldp",
                    "related": True,
                },
                {
                    "capability": "wireless",
                    "message": "The Wi-Fi clients could not be read",
                    "fix": None,
                    "remedy": None,
                    "related": False,
                },
            ],
        }
    return {
        "id": "stub",
        "state": "finished" if phase == "finished" else "running",
        "items": [item],
        "done": 0,
        "failed": 0,
    }


def set_up(app: Any, r: tuple[str, int, str, OpenWrtSsh]) -> None:
    url, port, key, device = r
    body = {
        "device": {
            "name": "Router one",
            "site_id": "home",
            "role": "ap",
            "adapter": "openwrt",
            "allow_writes": False,
            "config": {"url": url, "username": "signalbox", "password": ""},
        },
        "admin": {"user": "root", "secret": ROOT_PASSWORD, "port": port},
        "trust": key,
    }
    assert api(app, "POST", "/devices/setup/apply", body)["ok"]
    device.installed -= LLDP_PACKAGES
    device.lldpd_running = False
    assert device.http is not None
    device.http.lldpd = False


def test_fix_all_keeps_what_is_sent_open_reads_again_and_lists_what_is_left(
    app: Any, router: tuple[str, int, str, OpenWrtSsh]
) -> None:
    add_site(app)
    set_up(app, router)
    assert api(app, "POST", "/devices/router-one/test")["status"] == "ok"
    job = Job(app, "**/api/fixes/jobs", "**/api/fixes/jobs/*", fix_view)

    app.goto(app.server.url + "/#/fixes")
    app.get_by_test_id("fix-select").first.check()
    app.get_by_test_id("fixes-run").click()
    dialog = app.get_by_test_id("fixes-dialog")
    dialog.get_by_test_id("fixes-port").fill(str(router[1]))
    dialog.get_by_test_id("fixes-continue").click()
    dialog.get_by_test_id("fixes-trust").click()
    dialog.get_by_test_id("fixes-admin-secret").fill(ROOT_PASSWORD)
    dialog.get_by_test_id("fixes-apply").click()

    # "What is sent" of the first step stays open over at least three polls
    first = dialog.locator("[data-step=a]").get_by_test_id("step-sent")
    expect(first).to_be_visible()
    first.locator("summary").click()
    expect(first).to_have_attribute("open", "")
    expect(first.locator("pre")).to_have_text(SENT)
    job.after(app, POLLS)
    expect(first).to_have_attribute("open", "")
    # the other step's box was not opened by that, and closing one stays closed
    second = dialog.locator("[data-step=b]").get_by_test_id("step-sent")
    expect(second).not_to_have_attribute("open", "")
    job.after(app, POLLS)
    expect(first).to_have_attribute("open", "")
    first.locator("summary").click()
    job.after(app, POLLS)
    expect(first).not_to_have_attribute("open", "")

    # every step is done: the device is read again, and the dialog says so
    job.phase = "reading"
    reading = dialog.get_by_test_id("fixes-rereading")
    expect(reading).to_contain_text("Reading Router one again to check the result")
    expect(dialog.get_by_test_id("fixes-summary")).to_have_count(0)
    expect(dialog.get_by_test_id("fixes-close")).to_have_count(0)

    # the summary names each problem that is left
    job.phase = "finished"
    expect(dialog.get_by_test_id("fixes-summary")).to_be_visible()
    expect(dialog.get_by_test_id("fixes-rereading")).to_have_count(0)
    left = dialog.get_by_test_id("fixes-remaining-item")
    expect(left).to_have_count(2)
    expect(left.nth(0)).to_contain_text("The LLDP neighbours could not be read")
    expect(left.nth(0)).to_contain_text("Start the lldpd service on the router.")
    expect(left.nth(0)).to_have_attribute("data-related", "true")
    expect(left.nth(1)).to_contain_text("The Wi-Fi clients could not be read")
    expect(left.nth(1)).to_contain_text("Not related to the fix that was just run")
    expect(left.nth(1)).to_contain_text("No fix is available")
    expect(dialog.get_by_test_id("fixes-run-reading")).to_contain_text("2 read problems left")
    expect(dialog.get_by_test_id("fixes-device-link")).to_have_attribute(
        "href", "#/device/router-one"
    )
    expect(dialog.get_by_test_id("fixes-close")).to_be_visible()


def setup_view(phase: str, poll: int) -> dict[str, Any]:
    steps = [step("a", "done"), step("b", "running")]
    done = phase == "finished"
    return {
        "id": "stub",
        "state": "finished" if done else "running",
        "current": None if done else "b",
        "steps": steps,
        "status": 200 if done else None,
        "result": {"ok": True, "steps": [], "poll": poll} if done else None,
    }


def test_setup_keeps_what_is_sent_open_across_polls(
    app: Any, router: tuple[str, int, str, OpenWrtSsh]
) -> None:
    url, port, _key, _device = router
    add_site(app)
    job = Job(app, "**/api/devices/setup/jobs", "**/api/devices/setup/jobs/*", setup_view)
    app.goto(app.server.url + "/#/devices/new")
    app.get_by_test_id("device-name").fill("Access point")
    app.get_by_test_id("cfg-url").fill(url)
    app.get_by_test_id("auto-setup").locator("summary").click()
    app.get_by_test_id("setup-admin-port").fill(str(port))
    app.get_by_test_id("setup-plan").click()
    app.get_by_test_id("setup-continue").click()
    app.get_by_test_id("setup-trust").click()
    app.get_by_test_id("setup-admin-secret").fill(ROOT_PASSWORD)
    app.get_by_test_id("setup-apply").click()

    box = app.get_by_test_id("setup-progress").locator("[data-step=a]").get_by_test_id("step-sent")
    expect(box).to_be_visible()
    box.locator("summary").click()
    expect(box).to_have_attribute("open", "")
    job.after(app, POLLS)
    expect(box).to_have_attribute("open", "")
    job.after(app, POLLS)
    expect(box).to_have_attribute("open", "")
    job.phase = "finished"
    expect(app.get_by_test_id("setup-outcome")).to_be_visible()
