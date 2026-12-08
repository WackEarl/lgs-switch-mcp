"""Write pipeline shared by the configuration tools.

Every write tool builds a ``WritePlan`` and hands it to ``execute``:

* ``dry_run=True`` (the tool default): one session reads the current state
  (the plan's read-back commands), nothing is sent. The result lists the
  exact CLI lines, the current state and the expected state.
* ``dry_run=False``: in one session the current state is read, a masked
  running-config snapshot is stored (``SWITCH_PRE_WRITE_SNAPSHOT``), the
  stages are sent with ``%`` as error pattern (netmiko stops at the first
  failing line), the state is read back and a before/after diff is
  returned.

Nothing here saves to startup-config.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from lgs_switch_mcp import configstore
from lgs_switch_mcp.commands import CONFIG_SHOW, STARTUP_UNAVAILABLE
from lgs_switch_mcp.connection import (
    CONFIG_ERROR_PATTERN,
    SwitchConnectionError,
    _send_config,
    run_in_session,
    send_paged,
    send_paged_redacted,
)
from lgs_switch_mcp.errors import wrap_transport_error
from lgs_switch_mcp.redaction import redact_device_text
from lgs_switch_mcp.tables import interface_config_block
from lgs_switch_mcp.validation import (
    ValidationError,
    config_output_is_error,
    redact_secrets,
)

SNAPSHOT_MODES = ("required", "best-effort", "off")
NOT_SAVED = "Not saved to startup-config. Use save_config to persist."
_CONFIG_BEFORE_KEY = "_config_before"


def snapshot_mode() -> str:
    """SWITCH_PRE_WRITE_SNAPSHOT: required (default) | best-effort | off."""
    raw = (os.environ.get("SWITCH_PRE_WRITE_SNAPSHOT") or "required").strip().lower()
    if raw not in SNAPSHOT_MODES:
        raise ValidationError(
            "SWITCH_PRE_WRITE_SNAPSHOT must be one of: " + ", ".join(SNAPSHOT_MODES) + "."
        )
    return raw


@dataclass
class Stage:
    """Commands sent together. ``exec_mode`` stages go to privileged exec
    one by one; config stages go through send_config_set. ``guard`` runs
    right before the stage on the open session and may raise
    ValidationError to stop (earlier stages stay applied and are reported)."""

    commands: list[str]
    exec_mode: bool = False
    guard: Callable[[Any], None] | None = None


@dataclass
class WritePlan:
    tool: str
    stages: list[Stage]
    readbacks: list[str] = field(default_factory=list)
    expected: str = ""
    warnings: list[str] = field(default_factory=list)
    # Port whose interface block from running-config is shown as before/after.
    config_block_port: str | None = None
    # Take the pre-write snapshot (config changes). Off for exec-only tools.
    snapshot: bool = True
    after_write: Callable[[], None] | None = None
    # Re-detect the CLI prompt after sending (set switch-name changes it).
    refresh_prompt: bool = False

    @property
    def commands(self) -> list[str]:
        return [command for stage in self.stages for command in stage.commands]


class ConfigUnavailableError(SwitchConnectionError):
    """The device has no CLI command for this config source (startup)."""


def read_config(conn: Any, source: str = "running") -> str:
    """Read the running-config on an open session, masked.

    ``startup`` raises ConfigUnavailableError without sending anything (the
    LGS CLI has no show command for it). Raises SwitchConnectionError when
    the device rejects ``show current running-config``."""
    source = configstore.validate_source(source)
    if source not in CONFIG_SHOW:
        raise ConfigUnavailableError(STARTUP_UNAVAILABLE)
    command = CONFIG_SHOW[source]
    try:
        raw = send_paged(conn, command)
    except SwitchConnectionError:
        raise
    except Exception as exc:  # noqa: BLE001 - converted and redacted
        raise wrap_transport_error(exc) from None
    masked = redact_device_text(raw)
    if not masked.strip() or _looks_rejected(masked):
        first = masked.strip().splitlines()[0] if masked.strip() else "(empty output)"
        raise SwitchConnectionError(f"{command} is not available on this device: {first}")
    return masked


# Only the first lines are checked: a config dump may contain "error"
# (descriptions, errdisable), but a rejected command answers at once.
_REJECTED_RE = re.compile(
    r"^\s*%|invalid input|unrecognized command|incomplete command|unknown command",
    re.IGNORECASE,
)


def _looks_rejected(text: str) -> bool:
    head = [line for line in text.splitlines() if line.strip()][:3]
    return any(_REJECTED_RE.search(line) for line in head)


def _read_states(conn: Any, readbacks: list[str]) -> dict[str, str]:
    states: dict[str, str] = {}
    for command in readbacks:
        try:
            states[command] = send_paged_redacted(conn, command)
        except SwitchConnectionError as exc:
            states[command] = f"[read failed: {redact_secrets(str(exc))}]"
        except Exception as exc:  # noqa: BLE001
            states[command] = f"[read failed: {redact_secrets(str(wrap_transport_error(exc)))}]"
    return states


def _block(config: str | None, port: str) -> str | None:
    if config is None:
        return None
    return "\n".join(interface_config_block(config, port))


def _send_exec(conn: Any, command: str) -> str:
    try:
        text = send_paged(conn, command)
    except SwitchConnectionError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise wrap_transport_error(exc) from None
    masked = redact_device_text(text)
    if config_output_is_error(masked, commands=[command]):
        raise SwitchConnectionError(f"Device rejected {command!r}:\n{masked}")
    return masked


@dataclass
class PreWriteDump:
    """Masked running-config read before a write, from the background dump.

    ``config`` is None when the dump failed; ``error`` then says why."""

    config: str | None
    error: str | None = None


def take_snapshot(
    conn: Any, tool: str, *, prefetched: PreWriteDump | None = None
) -> dict[str, Any]:
    """Store a masked running-config snapshot per SWITCH_PRE_WRITE_SNAPSHOT.

    ``required``: failure raises (the write is refused before anything is
    sent). ``best-effort``: failure is reported. ``off``: skipped.
    ``prefetched`` is the running-config from the background dump; without
    it the running-config is read on ``conn``."""
    mode = snapshot_mode()
    if mode == "off":
        return {"skipped": "SWITCH_PRE_WRITE_SNAPSHOT=off"}
    try:
        if prefetched is None:
            masked = read_config(conn, "running")
        elif prefetched.config is None:
            raise SwitchConnectionError(prefetched.error or "running-config unavailable")
        else:
            masked = prefetched.config
        stored = configstore.store_backup(masked, "running", tag=f"pre-{tool}")
    except (SwitchConnectionError, OSError, ValidationError) as exc:
        message = redact_secrets(str(exc))
        if mode == "required":
            raise SwitchConnectionError(
                "Pre-write snapshot failed, nothing was sent: "
                f"{message} (set SWITCH_PRE_WRITE_SNAPSHOT=best-effort to "
                "write without a snapshot)."
            ) from None
        return {"failed": message}
    stored.pop("diff", None)
    stored["config"] = masked
    return stored


def _needs_pre_write_dump(plan: WritePlan, dry_run: bool) -> bool:
    """True when execute would read the running-config before sending."""
    if plan.config_block_port is not None:
        return True  # interface block before the change (also in a dry run)
    return not dry_run and plan.snapshot and snapshot_mode() != "off"


def _background_running_config() -> str:
    """Masked running-config from the background dump (config_read path).

    Uses the call budget even when the caller has none (applying writes),
    like the snapshot phase of save_config. Raises
    configdump.ConfigDumpPending when the dump is not finished in time."""
    from lgs_switch_mcp import configdump, connection  # circular at module level

    if connection.remaining_budget() is None:
        with connection.call_deadline():
            return configdump.running_config().config
    return configdump.running_config().config


def pre_write_dump(plan: WritePlan, *, dry_run: bool) -> PreWriteDump | None:
    """Running-config for a write, via the background dump of config_read.

    ``show current running-config`` is too slow to run inside the write
    session: it outlives the caller's request timeout, and an applying
    write (dry_run=false) is not wrapped in the call budget. A client abort
    then leaves the worker thread and the SSH session running.

    Returns None when the plan needs no running-config. Raises
    configdump.ConfigDumpPending when the dump is not finished within the
    call budget; nothing has been sent then."""
    if not _needs_pre_write_dump(plan, dry_run):
        return None
    from lgs_switch_mcp import configdump  # circular at module level

    try:
        return PreWriteDump(_background_running_config())
    except configdump.ConfigDumpPending:
        raise
    except SwitchConnectionError as exc:
        return PreWriteDump(None, redact_secrets(str(exc)))


def execute(
    plan: WritePlan, *, dry_run: bool, prefetched: PreWriteDump | None = None
) -> str:
    """Run the plan (see module docstring). Returns a JSON document.

    ``prefetched`` is the running-config read beforehand with
    ``pre_write_dump``. Without it, a plan that needs the running-config
    gets it from the background dump here, before the write session opens.

    Raises ValidationError / SwitchConnectionError /
    configdump.ConfigDumpPending; messages are redacted.
    """
    if prefetched is None:
        prefetched = pre_write_dump(plan, dry_run=dry_run)

    def _running_before() -> tuple[str | None, str | None]:
        if prefetched is None:
            return None, None
        return prefetched.config, prefetched.error

    def _run(conn: Any) -> dict[str, Any]:
        before = _read_states(conn, plan.readbacks)
        config_before: str | None = None
        warnings = list(plan.warnings)
        result: dict[str, Any] = {"tool": plan.tool, "dry_run": dry_run}
        if dry_run:
            if plan.config_block_port is not None:
                config_before, error = _running_before()
                if config_before is None and error is not None:
                    warnings.append(f"Current interface config unavailable: {error}")
            result.update(
                sent=False,
                commands=plan.commands,
                current=before,
                expected=plan.expected,
            )
            if plan.config_block_port is not None:
                result["current_interface_config"] = _block(config_before, plan.config_block_port)
            result["warnings"] = warnings
            result["note"] = "Dry run: nothing was sent. Call again with dry_run=false to apply."
            return result

        snapshot: dict[str, Any] = {"skipped": "not a configuration change"}
        if plan.snapshot:
            snapshot = take_snapshot(conn, plan.tool, prefetched=prefetched)
            config_before = snapshot.pop("config", None)
        if plan.config_block_port is not None and config_before is None:
            config_before, error = _running_before()
            if config_before is None and error is not None:
                warnings.append(f"Interface config before the change unavailable: {error}")

        sent: list[str] = []
        outputs: list[str] = []
        try:
            for stage in plan.stages:
                if stage.guard is not None:
                    stage.guard(conn)
                if stage.exec_mode:
                    for command in stage.commands:
                        outputs.append(_send_exec(conn, command))
                        sent.append(command)
                else:
                    outputs.append(
                        _send_config(conn, stage.commands, error_pattern=CONFIG_ERROR_PATTERN)
                    )
                    sent.extend(stage.commands)
        except (ValidationError, SwitchConnectionError) as exc:
            if not sent:
                raise
            # Partial: report what was applied.
            raise SwitchConnectionError(
                f"Stopped after sending {sent!r}: {redact_secrets(str(exc))} "
                "The commands above are applied (not saved). Check the state "
                "before retrying."
            ) from None

        if plan.refresh_prompt:
            try:
                conn.set_base_prompt()
            except Exception as exc:  # noqa: BLE001 - reported, read-back may fail
                warnings.append(f"Prompt re-detection failed: {redact_secrets(str(exc))}")
        after = _read_states(conn, plan.readbacks)
        result.update(sent=True, commands=sent, snapshot=snapshot)
        result["device_output"] = "\n".join(o for o in outputs if o.strip())
        result["before"] = before
        result["after"] = after
        result["diff"] = {
            command: configstore.unified_diff(
                before.get(command, ""), after.get(command, ""),
                before_label="before", after_label="after",
            )
            for command in plan.readbacks
        }
        result["expected"] = plan.expected
        result["warnings"] = warnings
        result["note"] = NOT_SAVED
        result[_CONFIG_BEFORE_KEY] = config_before
        return result

    data = run_in_session(_run, enable_session_log=False)
    config_before = data.pop(_CONFIG_BEFORE_KEY, None)
    if not dry_run and plan.after_write is not None:
        plan.after_write()
    if plan.config_block_port is not None and not dry_run and data.get("sent"):
        # The interface block after the change needs a fresh running-config.
        # It is read through the background dump after the write session is
        # closed, so a slow dump cannot hold the session or the lock. The
        # change is already sent: a slow dump is only a warning here.
        from lgs_switch_mcp import configdump  # circular at module level

        warnings = data["warnings"]
        config_after: str | None = None
        try:
            config_after = _background_running_config()
        except configdump.ConfigDumpPending as exc:
            warnings.append(
                f"Interface config after the change not ready: {exc} "
                "The change itself was sent; use config_read to see the running-config."
            )
        except SwitchConnectionError as exc:
            warnings.append(f"Interface config after the change unavailable: {exc}")
        block_before = _block(config_before, plan.config_block_port)
        block_after = _block(config_after, plan.config_block_port)
        data["interface_config_before"] = block_before
        data["interface_config_after"] = block_after
        if block_before is not None and block_after is not None:
            data["diff"]["interface config"] = configstore.unified_diff(
                block_before, block_after, before_label="before", after_label="after"
            )
    return json.dumps(data, indent=2, ensure_ascii=False)


__all__ = [
    "NOT_SAVED",
    "SNAPSHOT_MODES",
    "ConfigUnavailableError",
    "Stage",
    "WritePlan",
    "execute",
    "read_config",
    "snapshot_mode",
    "take_snapshot",
]
