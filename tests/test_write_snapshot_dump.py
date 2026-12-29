"""Write tools must not read the running-config inside the write session.

Like save_config before its fix, the pre-write snapshot and the interface
block of storm_control_set / rate_limit_set read ``show current
running-config`` synchronously. An applying write (dry_run=false) is not
wrapped in the call budget, so a slow dump outlived the caller while the
worker thread kept the SSH session and the session lock.

The running-config now comes from the same background dump as
config_read: a slow dump answers ``Pending:`` and nothing is sent; the next
call picks up the dump and writes. FakeSwitch only; no live device.
"""

from __future__ import annotations

import json
import time

import pytest

from lgs_switch_mcp import server
from lgs_switch_mcp import writetools as w
from lgs_switch_mcp.connection import call_deadline
from lgs_switch_mcp.server import snmp_view_create
from tests.fakes import RUNNING_CONFIG, FakeSwitch, install
from tests.test_v032_retest import _slow

RUNNING = "show current running-config"
AFTER = RUNNING_CONFIG.replace(
    "storm-control broadcast level 1000", "storm-control broadcast level 2000"
)


def _dumps(switch: FakeSwitch) -> int:
    return switch.shows.count(RUNNING)


def test_applying_write_pending_then_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWITCH_PRE_WRITE_SNAPSHOT", "required")
    switch = install(monkeypatch, FakeSwitch({RUNNING: _slow(RUNNING_CONFIG, 1.0)}))
    started = time.monotonic()
    with call_deadline(2.5):  # waits 0.5 s (2 s answer margin)
        first = w.port_security_set("0/3", 4, dry_run=False)
    elapsed = time.monotonic() - started
    assert first.startswith("Pending: running-config dump still in progress"), first
    assert elapsed < 2.0
    assert switch.config_sets == []

    time.sleep(1.2)
    with call_deadline(5):
        result = json.loads(w.port_security_set("0/3", 4, dry_run=False))
    assert result["sent"] is True
    assert switch.config_sets == [["interface gigabitethernet 0/3", "port-security 4"]]
    assert result["snapshot"]["path"].endswith("_running_pre-port_security_set.cfg")
    assert _dumps(switch) == 1  # the picked-up dump, no second dump in the write session


def test_applying_write_snapshot_off_skips_dump(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWITCH_PRE_WRITE_SNAPSHOT", "off")
    dumped: list[str] = []

    def _dump() -> str:
        dumped.append("dump")
        time.sleep(5)
        return RUNNING_CONFIG

    switch = install(monkeypatch, FakeSwitch({RUNNING: _dump}))
    started = time.monotonic()
    result = json.loads(w.port_security_set("0/3", 4, dry_run=False))
    assert time.monotonic() - started < 1.0
    assert dumped == []
    assert result["sent"] is True
    assert result["snapshot"] == {"skipped": "SWITCH_PRE_WRITE_SNAPSHOT=off"}
    assert switch.config_sets


def test_storm_control_slow_dump_after_change_is_a_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reads: list[int] = []

    def _second_dump_is_slow() -> str:
        reads.append(1)
        if len(reads) == 1:
            return RUNNING_CONFIG
        time.sleep(5.0)
        return AFTER

    switch = install(monkeypatch, FakeSwitch({RUNNING: _second_dump_is_slow}))
    started = time.monotonic()
    with call_deadline(2.5):
        result = json.loads(w.storm_control_set("0/3", "broadcast", 2000, dry_run=False))
    assert time.monotonic() - started < 2.0
    assert result["sent"] is True
    assert switch.config_sets
    assert result["interface_config_before"].splitlines()[0] == "interface gigabitethernet 0/3"
    assert result["interface_config_after"] is None
    assert any("Interface config after the change not ready" in x for x in result["warnings"])


def test_storm_control_dry_run_slow_dump_answers_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switch = install(monkeypatch, FakeSwitch({RUNNING: _slow(RUNNING_CONFIG, 5.0)}))
    with call_deadline(2.5):
        result = w.storm_control_set("0/3", "broadcast", 2000)
    assert result.startswith("Pending: running-config dump still in progress"), result
    assert switch.config_sets == []


def test_snmp_write_pending_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_snmp import (
        ACCESS_SHOW_RW,
        READBACK_SNMP_ACCESS,
        READBACK_SNMP_VIEW,
        VIEW_SHOW_RESTRICTED,
    )

    monkeypatch.setenv("SWITCH_SNMP_WRITE_ENABLED", "1")
    monkeypatch.setenv("SWITCH_PRE_WRITE_SNAPSHOT", "required")
    switch = install(
        monkeypatch,
        FakeSwitch(
            {
                RUNNING: _slow(RUNNING_CONFIG, 5.0),
                READBACK_SNMP_ACCESS: ACCESS_SHOW_RW,
                READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED,
            }
        ),
    )
    with call_deadline(2.5):
        result = snmp_view_create("ifmib", "interfaces", dry_run=False)
    assert result.startswith("Pending: running-config dump still in progress"), result
    assert switch.config_sets == []


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("snmp_view_create", {"view_name": "ha_read", "subtree": "interfaces"}),
        ("snmp_write_view_create", {"view_name": "ha_write", "subtree": "ifalias"}),
        ("snmp_community_create", {"view_name": "ha_read", "access": "ro"}),
        ("snmp_community_remove", {"name": "other"}),
        ("snmp_user_remove", {"name": "other"}),
    ],
)
def test_invalid_args_start_no_dump(
    monkeypatch: pytest.MonkeyPatch, tool: str, arguments: dict[str, str]
) -> None:
    monkeypatch.setenv("SWITCH_SNMP_WRITE_ENABLED", "1")
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "FakeComm42")
    monkeypatch.setenv("SWITCH_PRE_WRITE_SNAPSHOT", "required")
    switch = install(monkeypatch, FakeSwitch({RUNNING: RUNNING_CONFIG}))
    result = getattr(server, tool)(**arguments, dry_run=False)
    assert result.startswith("Rejected:"), result
    assert _dumps(switch) == 0
    assert switch.config_sets == []
