from __future__ import annotations

import json
import re as _re
from typing import Any
from unittest.mock import patch

import pytest
from netmiko.exceptions import ConfigInvalidException

from lgs_switch_mcp.connection import (
    SwitchConnectionError,
    redact_session_log_file,
    redact_show_output,
)
from lgs_switch_mcp.snmp_cli import (
    READBACK_SNMP_ACCESS,
    READBACK_SNMP_COMMUNITY,
    READBACK_SNMP_GROUP,
    READBACK_SNMP_USER,
    READBACK_SNMP_VIEW,
    assert_configured_community_ready,
    build_community_create_commands,
    build_community_remove_commands,
    build_user_remove_commands,
    build_view_create_commands,
    build_write_view_commands,
    canonical_oid,
    case_variant_view_names,
    format_sent_commands,
    group_name_for_view,
    mask_is_exact,
    normalize_subtree,
    normalize_write_subtree,
    oid_arcs,
    oid_within,
    parse_snmp_access,
    parse_snmp_community,
    parse_snmp_group,
    parse_snmp_user,
    parse_snmp_viewtree,
    redact_community_listing,
    resolve_removable_community_name,
    security_name_for_view,
    user_present,
    view_entry_problem,
    view_is_restricted,
    view_is_write_safe,
)
from lgs_switch_mcp.validation import (
    ValidationError,
    redact_secrets,
    validate_community_remove_name,
    validate_snmp_access,
    validate_snmp_community_secret,
    validate_snmp_name,
    validate_user_remove_name,
)

# Dummy test secret only. Never a real community.
SECRET = "HaIfMibComm9x"


COMMUNITY_SHOW = """
Community Index: public
Community Name: public
Security Name: none
Context Name:
Storage Type: volatile
Row Status: active
------------------------------
Community Index: ifmib
Community Name: HaIfMibComm9x
Security Name: ifmibsec
Context Name:
Storage Type: nonVolatile
Row Status: active
------------------------------
Community Index: private
Community Name: private
Security Name: none
Storage Type: volatile
Row Status: active
"""

VIEW_SHOW_RESTRICTED = """
View Name: iso
Subtree OID: 1
Subtree Mask:
View Type: included
Storage Type: nonVolatile
Row Status: active
------------------------------
View Name: ifmib
Subtree OID: 1.3.6.1.2.1.2
Subtree Mask:
View Type: included
Storage Type: nonVolatile
Row Status: active
------------------------------
View Name: ifmib
Subtree OID: 1.3.6.1.2.1.31
Subtree Mask:
View Type: included
Storage Type: nonVolatile
Row Status: active
------------------------------
View Name: ifmibw
Subtree OID: 1.3.6.1.2.1.2.2.1.7
Subtree Mask:
View Type: included
Storage Type: nonVolatile
Row Status: active
"""

VIEW_SHOW_WITH_POE = VIEW_SHOW_RESTRICTED + """
------------------------------
View Name: ifmib
Subtree OID: 1.3.6.1.2.1.105
Subtree Mask:
View Type: included
Storage Type: nonVolatile
Row Status: active
"""

GROUP_SHOW = """
Security Model: v2c
Security Name: ifmibsec
Group Name: ifmibgrp
Storage Type: nonVolatile
Row Status: active
------------------------------
Security Model: v1
Security Name: none
Group Name: iso
Row Status: active
"""

ACCESS_SHOW_RW = """
Group Name: ifmibgrp
Security Model: v2c
Read View: ifmib
Write View: ifmibw
Notify View: none
Storage Type: nonVolatile
Row Status: active
"""

ACCESS_SHOW_ISO_WRITE = """
Group Name: ifmibgrp
Security Model: v2c
Read View: ifmib
Write View: iso
Notify View: none
"""

# Layouts as the LGS328PC prints them (dummy engine ID).
USER_SHOW = """
Engine ID               : 0000000000000000000000
User                    : noAuthUser
Authentication Protocol : None
Privacy Protocol        : None
Storage Type            : Non-volatile
Row Status              : Active
------------------------------
Engine ID               : 0000000000000000000000
User                    : templateMD5
Authentication Protocol : MD5
Privacy Protocol        : None
Storage Type            : Non-volatile
Row Status              : Active
------------------------------
"""

REAL_GROUP_SHOW = """
Security Model : v1
Security Name  : noAuthUser
Group Name     : iso
Storage Type   : Non-volatile
Row Status     : Active
------------------------------
Security Model : v3
Security Name  : none
Group Name     : snmp
Storage Type   : Non-volatile
Row Status     : NotInService
------------------------------
"""


@pytest.fixture(autouse=True)
def enable_snmp_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWITCH_SNMP_WRITE_ENABLED", "1")




@pytest.fixture
def community_env(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", SECRET)
    return SECRET


def test_validate_snmp_name_accepts_and_rejects() -> None:
    assert validate_snmp_name("ifmib", what="view name") == "ifmib"
    assert validate_snmp_name("Ha-View-1", what="view name") == "Ha-View-1"
    with pytest.raises(ValidationError, match="Invalid SNMP view name"):
        validate_snmp_name("1bad", what="view name")
    with pytest.raises(ValidationError, match="Invalid SNMP view name"):
        validate_snmp_name("has.dot", what="view name")
    with pytest.raises(ValidationError, match="Invalid SNMP view name"):
        validate_snmp_name("name with space", what="view name")
    with pytest.raises(ValidationError, match="reserved"):
        validate_snmp_name("iso", what="view name")
    with pytest.raises(ValidationError, match="reserved"):
        validate_snmp_name("DefaultSuper", what="view name")
    # 29 characters exceed the 28-character view name limit.
    with pytest.raises(ValidationError, match="Invalid SNMP view name"):
        validate_snmp_name("a" + "b" * 28, what="view name")


def test_validate_snmp_access() -> None:
    assert validate_snmp_access("RO") == "ro"
    assert validate_snmp_access("rw") == "rw"
    with pytest.raises(ValidationError, match="ro"):
        validate_snmp_access("admin")


def test_community_secret_validation_never_echoes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SWITCH_SNMP_COMMUNITY", raising=False)
    with pytest.raises(ValidationError, match="not set") as missing:
        validate_snmp_community_secret()
    assert "SWITCH_SNMP_COMMUNITY is not set" in str(missing.value)

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "public")
    with pytest.raises(ValidationError, match="must not be a default") as pub:
        validate_snmp_community_secret()
    assert "public or private" in str(pub.value)

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "PRIVATE")
    with pytest.raises(ValidationError, match="must not be a default"):
        validate_snmp_community_secret()

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "short")
    with pytest.raises(ValidationError, match="invalid") as short:
        validate_snmp_community_secret()
    assert "short" not in str(short.value)

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "has space!!")
    with pytest.raises(ValidationError, match="invalid") as bad:
        validate_snmp_community_secret()
    assert "has space" not in str(bad.value)
    assert "The value is not shown" in str(bad.value)

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "Ha.If-Mib.Comm9")
    with pytest.raises(ValidationError, match="invalid") as dotted:
        validate_snmp_community_secret()
    assert "Ha.If" not in str(dotted.value)

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "A" * 33)
    with pytest.raises(ValidationError, match="invalid"):
        validate_snmp_community_secret()

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "Abcdefg1")
    assert validate_snmp_community_secret() == "Abcdefg1"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "A" * 32)
    assert validate_snmp_community_secret() == "A" * 32

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", SECRET)
    assert validate_snmp_community_secret() == SECRET


def test_remove_name_allowlist_and_configured_guard(community_env: str) -> None:
    assert validate_community_remove_name("PUBLIC", SECRET) == "public"
    assert validate_community_remove_name("private", SECRET) == "private"
    with pytest.raises(ValidationError, match="not on the removal allowlist"):
        validate_community_remove_name("guest", SECRET)
    with pytest.raises(ValidationError, match="configured SWITCH_SNMP_COMMUNITY"):
        validate_community_remove_name(SECRET, SECRET)
    with pytest.raises(ValidationError, match="configured SWITCH_SNMP_COMMUNITY"):
        validate_community_remove_name(SECRET.lower(), SECRET)
    # Error must not contain the secret.
    with pytest.raises(ValidationError) as exc:
        validate_community_remove_name(SECRET, SECRET)
    assert SECRET not in str(exc.value)


def test_user_remove_allowlist() -> None:
    assert validate_user_remove_name("noAuthUser") == "noAuthUser"
    assert validate_user_remove_name("noauthuser") == "noAuthUser"
    with pytest.raises(ValidationError, match="not on the removal allowlist"):
        validate_user_remove_name("admin")
    with pytest.raises(ValidationError, match="not on the removal allowlist"):
        validate_user_remove_name("templateMD5")


def test_normalize_subtree_allowlist() -> None:
    assert normalize_subtree("interfaces") == "1.3.6.1.2.1.2"
    assert normalize_subtree("ifmib") == "1.3.6.1.2.1.31"
    assert normalize_subtree("1.3.6.1.2.1.105") == "1.3.6.1.2.1.105"
    assert normalize_subtree("power-ethernet") == "1.3.6.1.2.1.105"
    with pytest.raises(ValidationError, match="allowlist"):
        normalize_subtree("1.3.6.1.2.1.1")
    with pytest.raises(ValidationError, match="allowlist"):
        normalize_subtree("1.3.6.1.2.1.2.2.1.7")
    with pytest.raises(ValidationError, match="allowlist"):
        normalize_subtree("1")


def test_command_builders_and_redacted_listing(community_env: str) -> None:
    view_cmds = build_view_create_commands("ifmib", "1.3.6.1.2.1.2")
    assert view_cmds == ["snmp view ifmib 1.3.6.1.2.1.2 included"]
    cmds = build_community_create_commands("ifmib", "rw", SECRET, "ifmibw")
    assert cmds[0] == "snmp user ifmibsec"
    assert cmds[1] == "snmp group ifmibgrp user ifmibsec security-model v2c"
    assert cmds[2] == "snmp access ifmibgrp v2c read ifmib write ifmibw notify none"
    assert cmds[3] == f"snmp community name {SECRET} security ifmibsec"
    assert build_community_create_commands(
        "ifmib", "rw", SECRET, "ifmibw", create_user=False
    ) == cmds[1:]
    # Security name is derived, not the secret.
    assert security_name_for_view("ifmib") == "ifmibsec"
    assert group_name_for_view("ifmib") == "ifmibgrp"
    assert SECRET not in cmds[0]
    assert SECRET not in cmds[1]
    assert SECRET not in cmds[2]
    listing = format_sent_commands(cmds)
    assert SECRET not in listing
    assert "[REDACTED]" in listing
    assert "snmp community name [REDACTED] security ifmibsec" in listing
    ro = build_community_create_commands("ifmib", "ro", SECRET)
    assert "write none" in ro[2]
    assert build_community_remove_commands("public") == ["no snmp community name public"]
    assert build_user_remove_commands("noAuthUser") == ["no snmp user noAuthUser"]


def test_redact_secrets_uses_redacted_token(community_env: str) -> None:
    text = f"community {SECRET} and password dummy-password-not-real"
    out = redact_secrets(text)
    assert SECRET not in out
    assert "dummy-password-not-real" not in out
    assert "[REDACTED]" in out
    assert "***" in out


def test_redact_community_listing_hides_all_names(community_env: str) -> None:
    out = redact_community_listing(COMMUNITY_SHOW)
    assert SECRET not in out
    assert "Community Name: [REDACTED]" in out
    assert "Community Name: public" not in out
    assert "Community Name: private" not in out
    # Security name is not the secret and may remain.
    assert "ifmibsec" in out


def test_redact_show_output_for_community_command(community_env: str) -> None:
    out = redact_show_output("show snmp community", COMMUNITY_SHOW)
    assert SECRET not in out
    assert "[REDACTED]" in out
    # Other shows still redact the env value.
    other = redact_show_output("show snmp group", f"User Name: {SECRET}")
    assert SECRET not in other
    assert "[REDACTED]" in other


def test_redact_in_exception_message(community_env: str) -> None:
    err = SwitchConnectionError(
        redact_secrets(f"Device rejected:\nsnmp community name {SECRET} security ifmibsec")
    )
    assert SECRET not in str(err)
    assert "[REDACTED]" in str(err)


def test_audit_redacts_community(audit_log, community_env: str) -> None:
    from lgs_switch_mcp.audit import write_audit

    write_audit(
        tool="snmp_community_create",
        params={"note": f"leaked {SECRET}"},
        allowed=True,
        result=f"echo {SECRET}",
    )
    body = audit_log.read_text(encoding="utf-8")
    assert SECRET not in body
    assert "[REDACTED]" in body
    record = json.loads(body.splitlines()[-1])
    assert record["params"]["note"] == "leaked [REDACTED]"
    assert record["result"] == "echo [REDACTED]"


def test_session_log_redaction_does_not_clobber_unrelated_index(
    tmp_path, community_env: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "session.log"
    path.write_text(
        "Port Index: 1\nGi0/1 up, line protocol is up\n"
        f"snmp community name {SECRET} security ifmibsec\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SWITCH_SESSION_LOG", str(path))
    redact_session_log_file()
    body = path.read_text(encoding="utf-8")
    assert SECRET not in body
    assert "Port Index: 1" in body
    assert "Gi0/1" in body
    assert "[REDACTED]" in body


def test_session_log_is_redacted_after_write(
    tmp_path, community_env: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "session.log"
    path.write_text(
        f"LGS328PC(config)# snmp community name {SECRET} security ifmibsec\n"
        "Community Name: public\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SWITCH_SESSION_LOG", str(path))
    redact_session_log_file()
    body = path.read_text(encoding="utf-8")
    assert SECRET not in body
    assert "[REDACTED]" in body
    assert (path.stat().st_mode & 0o777) == 0o600


def test_parsers_read_iss_blocks() -> None:
    communities = parse_snmp_community(COMMUNITY_SHOW)
    assert [item.name for item in communities] == ["public", SECRET, "private"]
    assert communities[1].security_name == "ifmibsec"
    views = parse_snmp_viewtree(VIEW_SHOW_RESTRICTED)
    assert [(item.name, item.oid) for item in views if item.name == "ifmib"] == [
        ("ifmib", "1.3.6.1.2.1.2"),
        ("ifmib", "1.3.6.1.2.1.31"),
    ]
    groups = parse_snmp_group(GROUP_SHOW)
    assert groups[0].group == "ifmibgrp"
    assert groups[0].user == "ifmibsec"
    access = parse_snmp_access(ACCESS_SHOW_RW)
    assert access[0].read_view == "ifmib"
    assert access[0].write_view == "ifmibw"
    users = parse_snmp_user(USER_SHOW)
    assert user_present(USER_SHOW, "noAuthUser")
    assert not user_present(USER_SHOW, "admin")
    assert {item.name for item in users} == {"noAuthUser", "templateMD5"}


def test_view_is_restricted() -> None:
    views = parse_snmp_viewtree(VIEW_SHOW_RESTRICTED)
    ok, note = view_is_restricted(views, "ifmib")
    assert ok
    assert "1.3.6.1.2.1.2" in note
    ok, note = view_is_restricted(views, "iso")
    assert not ok
    assert "broad subtree" in note
    ok, note = view_is_restricted(parse_snmp_viewtree(VIEW_SHOW_WITH_POE), "ifmib")
    assert ok
    assert "1.3.6.1.2.1.105" in note


def test_configured_community_ready_success(community_env: str) -> None:
    status = assert_configured_community_ready(
        community_output=COMMUNITY_SHOW,
        group_output=GROUP_SHOW,
        access_output=ACCESS_SHOW_RW,
        view_output=VIEW_SHOW_RESTRICTED,
        community=SECRET,
    )
    assert SECRET not in status
    assert "ifmibgrp" in status
    assert "allow-listed" in status


def test_refuse_remove_when_community_missing(community_env: str) -> None:
    only_defaults = """
Community Index: public
Community Name: public
Security Name: none
------------------------------
"""
    with pytest.raises(ValidationError, match="not present") as exc:
        assert_configured_community_ready(
            community_output=only_defaults,
            group_output=GROUP_SHOW,
            access_output=ACCESS_SHOW_RW,
            view_output=VIEW_SHOW_RESTRICTED,
            community=SECRET,
        )
    assert SECRET not in str(exc.value)


def test_refuse_remove_when_write_view_is_iso(community_env: str) -> None:
    with pytest.raises(ValidationError, match="not allowed in a write view") as exc:
        assert_configured_community_ready(
            community_output=COMMUNITY_SHOW,
            group_output=GROUP_SHOW,
            access_output=ACCESS_SHOW_ISO_WRITE,
            view_output=VIEW_SHOW_RESTRICTED,
            community=SECRET,
        )
    assert SECRET not in str(exc.value)


def test_refuse_when_community_listing_unparseable(community_env: str) -> None:
    with pytest.raises(ValidationError, match="Could not parse"):
        assert_configured_community_ready(
            community_output="garbage without keys",
            group_output=GROUP_SHOW,
            access_output=ACCESS_SHOW_RW,
            view_output=VIEW_SHOW_RESTRICTED,
            community=SECRET,
        )


def test_resolve_removable_uses_device_spelling(community_env: str) -> None:
    listing = """
Community Index: PUBLIC
Community Name: PUBLIC
Security Name: none
------------------------------
Community Index: ifmib
Community Name: HaIfMibComm9x
Security Name: ifmibsec
"""
    entries = parse_snmp_community(listing)
    assert resolve_removable_community_name("public", entries, SECRET) == "PUBLIC"
    with pytest.raises(ValidationError, match="configured"):
        resolve_removable_community_name(SECRET, entries, SECRET)


def _fake_snmp_session(
    shows: dict[str, str] | Any, sent_log: list[list[str]]
) -> Any:
    """run_in_session stand-in: canned show output, records config sets."""

    def exec_cmd(_conn: Any, command: str) -> str:
        return shows(command) if callable(shows) else shows[command]

    def send(_conn: Any, commands: list[str], **_kwargs: Any) -> str:
        sent_log.append(list(commands))
        return "ok"

    def fake_session(callback: Any, **_kwargs: Any) -> str:
        with (
            patch("lgs_switch_mcp.server._snmp_exec", side_effect=exec_cmd),
            patch("lgs_switch_mcp.server._send_config", side_effect=send),
        ):
            return callback(object())

    return fake_session


def test_snmp_view_create_tool() -> None:
    from lgs_switch_mcp.server import snmp_view_create

    sent: list[list[str]] = []
    session = _fake_snmp_session(
        {READBACK_SNMP_ACCESS: ACCESS_SHOW_RW, READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        sent,
    )
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_view_create("ifmib", "interfaces", dry_run=False)
    assert sent == [["snmp view ifmib 1.3.6.1.2.1.2 included"]]
    assert "--- show snmp viewtree ---" in result
    assert "Read-back check: view ifmib includes 1.3.6.1.2.1.2" in result
    assert "Not live-confirmed" in result or "not live-confirmed" in result.lower()


def test_snmp_view_create_rejects_bad_oid() -> None:
    from lgs_switch_mcp.server import snmp_view_create

    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_view_create("ifmib", "1.3.6.1.2.1.1", dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "allowlist" in result


def test_snmp_community_create_and_redaction(community_env: str) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    shows = {
        READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED,
        READBACK_SNMP_USER: USER_SHOW,
        READBACK_SNMP_COMMUNITY: COMMUNITY_SHOW,
        READBACK_SNMP_GROUP: GROUP_SHOW,
        READBACK_SNMP_ACCESS: ACCESS_SHOW_RW,
    }

    def fake_session(callback: Any, **_kwargs: Any) -> str:
        class Conn:
            pass

        with (
            patch(
                "lgs_switch_mcp.server._snmp_exec",
                side_effect=lambda conn, command: shows[command],
            ),
            patch("lgs_switch_mcp.server._send_config", return_value="ok") as sent,
        ):
            result = callback(Conn())
            assert sent.call_count == 4
            sent_cmds = [c for call in sent.call_args_list for c in call.args[1]]
            assert sent_cmds[-1] == f"snmp community name {SECRET} security ifmibsec"
        return result

    with patch("lgs_switch_mcp.server.run_in_session", side_effect=fake_session):
        result = snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
    assert SECRET not in result
    assert "[REDACTED]" in result
    assert "snmp community name [REDACTED] security ifmibsec" in result
    assert "Read-back check:" in result
    assert "ifmibgrp" in result


def test_snmp_community_create_requires_env(monkeypatch: pytest.MonkeyPatch) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    monkeypatch.delenv("SWITCH_SNMP_COMMUNITY", raising=False)
    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_community_create("ifmib", "rw", dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "SWITCH_SNMP_COMMUNITY is not set" in result


def test_snmp_community_create_refuses_missing_view(community_env: str) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    def fake_session(callback: Any, **_kwargs: Any) -> str:
        with (
            patch(
                "lgs_switch_mcp.server._snmp_exec",
                return_value=VIEW_SHOW_RESTRICTED,
            ),
            patch("lgs_switch_mcp.server._send_config") as sent,
        ):
            try:
                return callback(object())
            finally:
                sent.assert_not_called()

    with patch("lgs_switch_mcp.server.run_in_session", side_effect=fake_session):
        result = snmp_community_create("missingview", "ro", dry_run=False)
    assert result.startswith("Rejected:")
    assert "was not found" in result


def test_snmp_community_remove_happy_path(community_env: str) -> None:
    from lgs_switch_mcp.server import snmp_community_remove

    after = """
Community Index: ifmib
Community Name: HaIfMibComm9x
Security Name: ifmibsec
------------------------------
Community Index: private
Community Name: private
Security Name: none
"""
    calls: list[str] = []

    def exec_cmd(_conn: Any, command: str) -> str:
        calls.append(command)
        if command == READBACK_SNMP_COMMUNITY:
            return after if calls.count(command) > 1 else COMMUNITY_SHOW
        if command == READBACK_SNMP_GROUP:
            return GROUP_SHOW
        if command == READBACK_SNMP_ACCESS:
            return ACCESS_SHOW_RW
        if command == READBACK_SNMP_VIEW:
            return VIEW_SHOW_RESTRICTED
        raise AssertionError(command)

    def fake_session(callback: Any, **_kwargs: Any) -> str:
        with (
            patch("lgs_switch_mcp.server._snmp_exec", side_effect=exec_cmd),
            patch("lgs_switch_mcp.server._send_config", return_value="ok") as sent,
        ):
            result = callback(object())
            sent.assert_called_once()
            assert sent.call_args.args[1] == ["no snmp community name public"]
        return result

    with patch("lgs_switch_mcp.server.run_in_session", side_effect=fake_session):
        result = snmp_community_remove("public", dry_run=False)
    assert SECRET not in result
    assert "no longer present" in result
    assert "no snmp community name public" in result


def test_snmp_community_remove_refuses_without_configured(
    community_env: str,
) -> None:
    from lgs_switch_mcp.server import snmp_community_remove

    only_defaults = """
Community Index: public
Community Name: public
Security Name: none
"""

    def fake_session(callback: Any, **_kwargs: Any) -> str:
        def exec_cmd(_conn: Any, command: str) -> str:
            if command == READBACK_SNMP_COMMUNITY:
                return only_defaults
            if command == READBACK_SNMP_GROUP:
                return GROUP_SHOW
            if command == READBACK_SNMP_ACCESS:
                return ACCESS_SHOW_RW
            if command == READBACK_SNMP_VIEW:
                return VIEW_SHOW_RESTRICTED
            raise AssertionError(command)

        with (
            patch("lgs_switch_mcp.server._snmp_exec", side_effect=exec_cmd),
            patch("lgs_switch_mcp.server._send_config") as sent,
        ):
            try:
                return callback(object())
            finally:
                sent.assert_not_called()

    with patch("lgs_switch_mcp.server.run_in_session", side_effect=fake_session):
        result = snmp_community_remove("public", dry_run=False)
    assert result.startswith("Rejected:")
    assert "not present" in result
    assert SECRET not in result


def test_snmp_community_remove_refuses_configured_name(community_env: str) -> None:
    from lgs_switch_mcp.server import snmp_community_remove

    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_community_remove(SECRET, dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "configured SWITCH_SNMP_COMMUNITY" in result
    assert SECRET not in result


def test_snmp_user_remove_and_already_absent() -> None:
    from lgs_switch_mcp.server import snmp_user_remove

    def fake_session_present(callback: Any, **_kwargs: Any) -> str:
        after = USER_SHOW.replace("noAuthUser", "goneUser")

        def exec_cmd(_conn: Any, command: str) -> str:
            assert command == READBACK_SNMP_USER
            return after if exec_cmd.calls else USER_SHOW  # type: ignore[attr-defined]

        exec_cmd.calls = 0  # type: ignore[attr-defined]

        def counted(_conn: Any, command: str) -> str:
            text = USER_SHOW if exec_cmd.calls == 0 else after
            exec_cmd.calls += 1  # type: ignore[attr-defined]
            return text

        with (
            patch("lgs_switch_mcp.server._snmp_exec", side_effect=counted),
            patch("lgs_switch_mcp.server._send_config", return_value="ok") as sent,
        ):
            result = callback(object())
            sent.assert_called_once()
            assert sent.call_args.args[1] == ["no snmp user noAuthUser"]
        return result

    with patch(
        "lgs_switch_mcp.server.run_in_session", side_effect=fake_session_present
    ):
        result = snmp_user_remove("noAuthUser", dry_run=False)
    assert "no longer present" in result
    assert "no snmp user noAuthUser" in result

    def fake_session_absent(callback: Any, **_kwargs: Any) -> str:
        with (
            patch(
                "lgs_switch_mcp.server._snmp_exec",
                return_value="User                    : templateMD5\n",
            ),
            patch("lgs_switch_mcp.server._send_config") as sent,
        ):
            result = callback(object())
            sent.assert_not_called()
        return result

    with patch(
        "lgs_switch_mcp.server.run_in_session", side_effect=fake_session_absent
    ):
        result = snmp_user_remove("noAuthUser", dry_run=False)
    assert "was not present" in result
    assert "no configuration was sent" in result


def test_show_snmp_community_is_allowed_and_redacted(
    reset_command_file: None,
    community_env: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from lgs_switch_mcp.server import show

    monkeypatch.setattr(
        "lgs_switch_mcp.server.run_show",
        lambda cmd: redact_show_output(cmd, COMMUNITY_SHOW),
    )
    result = show("show snmp community")
    assert SECRET not in result
    assert "[REDACTED]" in result
    assert not result.startswith("Command rejected:")


def test_show_snmp_bare_still_denied(reset_command_file: None) -> None:
    from lgs_switch_mcp.server import show

    result = show("show snmp")
    assert result.startswith("Command rejected:")


# ---------------------------------------------------------------------------
# Regression tests from Cody's security probes (probe.py, probe2.py, p3.py, p5.py,
# re1.py, re2.py)
# ---------------------------------------------------------------------------


def _secret_in(text: str, secret: str) -> bool:
    """True if the secret or a common escaped/repr form appears in text."""
    if secret in text or secret.lower() in text.lower():
        return True
    escaped = __import__("re").escape(secret)
    if escaped in text or escaped.replace("\\", "\\\\") in text:
        return True
    if repr(secret) in text or repr(escaped) in text:
        return True
    # Recover by stripping backslashes, as in probe2.py.
    stripped = text.replace("\\", "")
    return secret in stripped


class _FakeConn:
    def __init__(self, cfg: Any = None) -> None:
        self.cfg = cfg
        self.width: int | None = None

    def send_config_set(self, cmds: list[str], **_kwargs: Any) -> str:
        if callable(self.cfg):
            return self.cfg(cmds)
        return self.cfg or ""

    def disconnect(self) -> None:
        return None

    def set_terminal_width(self, width: int) -> None:
        self.width = width


def _run_snmp_tool(
    tool: str,
    fake: _FakeConn,
    shows: dict[str, Any],
    *args: Any,
) -> str:
    from lgs_switch_mcp import connection, server

    def fake_paged(_conn: Any, command: str, *_a: Any, **_k: Any) -> str:
        value = shows.get(command, "")
        if isinstance(value, Exception):
            raise value
        return value

    with (
        patch.object(connection, "connect_params", lambda **_k: {}),
        patch.object(connection, "ConnectHandler", lambda **_k: fake),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", fake_paged),
        patch.object(server, "send_paged", fake_paged),
    ):
        return getattr(server, tool)(*args, dry_run=False)


def test_cody_cmd_verify_timeout_does_not_leak(community_env: str, audit_log) -> None:
    """Finding 1: netmiko cmd_verify ReadTimeout must not return or audit str(exc)."""
    from netmiko.exceptions import ReadTimeout

    def cfg_timeout(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        pat = __import__("re").escape(cmds[-1].strip())
        raise ReadTimeout(f"\n\nPattern not detected: {pat!r} in output.\n")

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg_timeout),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert SECRET not in result
    assert not _secret_in(result, SECRET)
    assert "ReadTimeout" in result
    assert "exception text is omitted" in result
    assert not result.startswith("Rejected:")
    audit = audit_log.read_text(encoding="utf-8")
    assert not _secret_in(audit, SECRET)
    record = json.loads(audit.splitlines()[-1])
    assert record["allowed"] is True
    assert not _secret_in(record["result"], SECRET)


def test_cody_wrapped_echo_does_not_leak(monkeypatch: pytest.MonkeyPatch, audit_log) -> None:
    """Finding 2: a line wrap mid-secret must not leak either half."""
    secret = "HaIfMibComm9xLongSecret42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)

    def cfg_wrap(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        line = cmds[-1]
        cut = len("snmp community name ") + 12
        return (
            f"sw(config)# {line[:cut]}\r\n{line[cut:]}\r\n"
            "% Invalid input detected\r\nsw(config)#"
        )

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg_wrap),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert not _secret_in(result, secret)
    assert secret[:12] not in result
    assert secret[12:] not in result
    assert "device output is omitted" in result
    assert "Invalid input" in result
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), secret)


def test_cody_wrapped_echo_at_column_60(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "A" * 20 + "Bcdefgh1234"
    assert 8 <= len(secret) <= 32
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)

    def cfg_wrap(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        line = cmds[-1]
        wrapped = line[:60] + "\r\n" + line[60:]
        return f"sw(config)# {wrapped}\r\n% Invalid input detected\r\nsw(config)#"

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg_wrap),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert not _secret_in(result, secret)
    frag = secret[60 - len("snmp community name ") :] if 60 > len("snmp community name ") else secret
    assert frag not in result or frag == ""
    assert "device output is omitted" in result
    assert "Invalid input" in result


def test_cody_short_invalid_env_does_not_mangle_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 9: a short or invalid env community must not be used for redaction."""
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "a")
    assert redact_secrets("Gi0/1 admin state up") == "Gi0/1 admin state up"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "1")
    assert redact_secrets("Gi0/1 1.3.6.1.2.1.31") == "Gi0/1 1.3.6.1.2.1.31"
    from lgs_switch_mcp.server import startup_checks

    warnings = startup_checks()
    assert any("invalid" in item or "not used" in item or "SWITCH_SNMP_COMMUNITY" in item for item in warnings)
    assert all("is not shown" in item or "1" not in item or "invalid" in item.lower() or "disabled" in item.lower() or "not 1" in item or "empty" in item.lower() or "SWITCH" in item for item in warnings)
    joined = "\n".join(warnings)
    # The warning must not echo the bad secret as a standalone assigned value.
    assert "SWITCH_SNMP_COMMUNITY=1" not in joined
    assert "'1'" not in joined


def test_cody_unparseable_readback_after_send_is_not_rejected(
    community_env: str, audit_log
) -> None:
    """Finding 5: config sent + unparseable read-back is verification failed, allowed=True."""
    sent: list[str] = []
    shows = {
        READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED,
        READBACK_SNMP_COMMUNITY: "Idx  Name  Sec\n1  HaIfMibComm9x  ifmibsec\n",
        READBACK_SNMP_GROUP: GROUP_SHOW,
        READBACK_SNMP_ACCESS: ACCESS_SHOW_RW,
    }

    def cfg(cmds: list[str]) -> str:
        sent.extend(cmds)
        return "ok"

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg),
        shows,
        "ifmib",
        "ro",
    )
    assert sent, "configuration should have been sent"
    assert result.startswith("Error: Configuration was sent, verification failed")
    assert "Rejected:" not in result
    assert not _secret_in(result, SECRET)
    record = json.loads(audit_log.read_text(encoding="utf-8").splitlines()[-1])
    assert record["allowed"] is True
    assert "Configuration was sent, verification failed" in record["result"]
    assert not _secret_in(record["result"], SECRET)


def test_cody_unparseable_listing_redacts_whole_body(community_env: str) -> None:
    """Finding 6: unknown layout must not show foreign communities."""
    table = (
        "Index  Community Name     Security Name\n"
        "1      public            none\n"
        "2      OldSecretComm77    oldsec\n"
        "3      HaIfMibComm9x      ifmibsec\n"
    )
    redacted = redact_show_output("show snmp community", table)
    assert SECRET not in redacted
    assert "OldSecretComm77" not in redacted
    assert "public" not in redacted
    assert "unparseable show snmp community output" in redacted


def test_cody_verification_is_exact_but_device_spelling_is_redacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 11: verification is exact; redaction still covers the device spelling."""
    from lgs_switch_mcp.snmp_cli import find_community_entry, parse_snmp_community

    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", "haifmibcomm9X")
    entry = find_community_entry(parse_snmp_community(COMMUNITY_SHOW), "haifmibcomm9X")
    assert entry is None
    with pytest.raises(ValidationError, match="not present"):
        assert_configured_community_ready(
            community_output=COMMUNITY_SHOW,
            group_output=GROUP_SHOW,
            access_output=ACCESS_SHOW_RW,
            view_output=VIEW_SHOW_RESTRICTED,
            community="haifmibcomm9X",
        )
    redacted = redact_secrets("Community Name: HaIfMibComm9x")
    assert "HaIfMibComm9x" not in redacted
    assert "haifmibcomm9X" not in redacted
    assert "[REDACTED]" in redacted


def test_cody_index_as_name_is_not_globally_replaced(community_env: str) -> None:
    """Finding 10: do not globally replace a community index that equals a name."""
    listing = (
        "Community Index: 1\n"
        "Security Name: v1sec\n"
        "Storage Type: nonVolatile\n"
        "Row Status: active (since 10:01)\n"
    )
    redacted = redact_community_listing(listing)
    assert "Community Index: 1" in redacted
    assert "v1sec" in redacted
    assert "10:01" in redacted
    assert "[REDACTED]" not in redacted or "Community Index: [REDACTED]" not in redacted


def test_cody_write_view_unknown_label_aborts(community_env: str) -> None:
    """Finding 3: only an explicit 'none' write view is read-only."""
    acc = ACCESS_SHOW_ISO_WRITE.replace("Write View:", "Write View Name:")
    # The parser will not see Write View, so write_view is empty -> abort.
    with pytest.raises(ValidationError, match="no write view"):
        assert_configured_community_ready(
            community_output=COMMUNITY_SHOW,
            group_output=GROUP_SHOW,
            access_output=acc,
            view_output=VIEW_SHOW_RESTRICTED,
            community=SECRET,
        )


def test_cody_v3_model_is_not_accepted_as_v2c_fallback(community_env: str) -> None:
    """Finding 4: v2c fallback applies only when the model field is empty."""
    grp = GROUP_SHOW.replace("Security Model: v2c", "Security Model: v3")
    acc = ACCESS_SHOW_RW.replace("Security Model: v2c", "Security Model: v3 priv")
    with pytest.raises(ValidationError, match="not mapped to an SNMP group|no v2c access"):
        assert_configured_community_ready(
            community_output=COMMUNITY_SHOW,
            group_output=grp,
            access_output=acc,
            view_output=VIEW_SHOW_RESTRICTED,
            community=SECRET,
        )


def test_cody_empty_model_fallback_still_allowed(community_env: str) -> None:
    grp = GROUP_SHOW.replace("Security Model: v2c\n", "")
    acc = ACCESS_SHOW_RW.replace("Security Model: v2c\n", "")
    status = assert_configured_community_ready(
        community_output=COMMUNITY_SHOW,
        group_output=grp,
        access_output=acc,
        view_output=VIEW_SHOW_RESTRICTED,
        community=SECRET,
    )
    assert "ifmibgrp" in status


def test_cody_snmp_tools_disable_session_log(
    community_env: str, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding 7: SNMP write tools must not open a session log."""
    from lgs_switch_mcp import connection, server

    log = tmp_path / "session.log"
    monkeypatch.setenv("SWITCH_SESSION_LOG", str(log))
    captured: dict[str, Any] = {}

    def fake_handler(**params: Any) -> _FakeConn:
        captured.update(params)
        return _FakeConn("ok")

    def fake_paged(_conn: Any, command: str, *_a: Any, **_k: Any) -> str:
        mapping = {
            READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED,
            READBACK_SNMP_COMMUNITY: COMMUNITY_SHOW,
            READBACK_SNMP_GROUP: GROUP_SHOW,
            READBACK_SNMP_ACCESS: ACCESS_SHOW_RW,
        }
        return mapping.get(command, "")

    with (
        patch.object(connection, "ConnectHandler", fake_handler),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", fake_paged),
        patch.object(server, "send_paged", fake_paged),
    ):
        server.snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
        assert captured, "the tool must reach the connection layer"
        assert "session_log" not in captured
        captured.clear()
        server.snmp_write_view_create("ifmibw", "ifAdminStatus", dry_run=False)
        server.snmp_view_create("ifmib", "power-ethernet", dry_run=False)
    assert captured, "the tool must reach the connection layer"
    assert "session_log" not in captured
    assert not log.exists() or log.read_text(encoding="utf-8") == ""


def test_cody_session_log_redact_handles_wrapped_echo(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "HaIfMibComm9xLongSecret42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)
    path = tmp_path / "s.log"
    path.write_text(
        "LGS(config)# snmp community name HaIfMibComm9\r\n"
        "xLongSecret42 security vsec\r\n"
        f"LGS(config)# snmp community name {secret} security vsec\r\n",
        encoding="utf-8",
    )
    path.chmod(0o644)
    monkeypatch.setenv("SWITCH_SESSION_LOG", str(path))
    redact_session_log_file()
    body = path.read_text(encoding="utf-8")
    assert not _secret_in(body, secret)
    assert secret[:12] not in body
    assert secret[12:] not in body
    assert (path.stat().st_mode & 0o777) == 0o600


def test_cody_write_tools_require_enable_flag(
    community_env: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding 8: SWITCH_SNMP_WRITE_ENABLED=1 is required and off by default."""
    from lgs_switch_mcp.server import (
        snmp_community_create,
        snmp_community_remove,
        snmp_user_remove,
        snmp_view_create,
        snmp_write_view_create,
    )

    monkeypatch.delenv("SWITCH_SNMP_WRITE_ENABLED", raising=False)
    with patch("lgs_switch_mcp.server.run_in_session") as run:
        view = snmp_view_create("ifmib", "interfaces", dry_run=False)
        write_view = snmp_write_view_create("ifmibw", "ifAdminStatus", dry_run=False)
        create = snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
        remove = snmp_community_remove("public", dry_run=False)
        user = snmp_user_remove("noAuthUser", dry_run=False)
    run.assert_not_called()
    for result in (view, write_view, create, remove, user):
        assert result.startswith("Rejected:")
        assert "SWITCH_SNMP_WRITE_ENABLED" in result
        assert SECRET not in result


def test_cody_readback_exception_after_send_is_verification_failed(
    community_env: str, audit_log
) -> None:
    def cfg(_cmds: list[str]) -> str:
        return "ok"

    def later(_conn: Any, command: str, *_a: Any, **_k: Any) -> str:
        if command == READBACK_SNMP_VIEW and later.calls == 0:
            later.calls += 1
            return VIEW_SHOW_RESTRICTED
        if command == READBACK_SNMP_USER:
            return ""
        raise SwitchConnectionError(f"timeout after sending {SECRET}")

    later.calls = 0  # type: ignore[attr-defined]

    from lgs_switch_mcp import connection, server

    with (
        patch.object(connection, "connect_params", lambda **_k: {}),
        patch.object(connection, "ConnectHandler", lambda **_k: _FakeConn(cfg)),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", later),
        patch.object(server, "send_paged", later),
    ):
        result = server.snmp_community_create("ifmib", "ro", dry_run=False)
    assert result.startswith("Error: Configuration was sent, verification failed")
    assert not _secret_in(result, SECRET)
    record = json.loads(audit_log.read_text(encoding="utf-8").splitlines()[-1])
    assert record["allowed"] is True
    assert not _secret_in(record["result"], SECRET)




def test_cody_wrapped_echo_with_prompt_redraw_omits_device_text(
    monkeypatch: pytest.MonkeyPatch, audit_log
) -> None:
    """Retest A: a mid-wrap prompt redraw must not leak, and device text is omitted."""
    secret = "HaIfMibComm9xLongx42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)
    cut = len("snmp community name ") + 8

    def cfg_wrap(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        line = cmds[-1]
        return (
            f"LGS(config)# {line[:cut]}\r\n"
            f"LGS(config)# {line[cut:]}\r\n"
            "% Invalid input detected\r\nLGS(config)#"
        )

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg_wrap),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert not _secret_in(result, secret)
    assert secret[:8] not in result
    assert secret[8:] not in result
    assert "device output is omitted" in result
    assert "Invalid input" in result
    assert "LGS(config)" not in result
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), secret)


def test_cody_wrapped_echo_with_ansi_erase_omits_device_text(
    monkeypatch: pytest.MonkeyPatch, audit_log
) -> None:
    """Retest A: ANSI erase mid-wrap must not leak, and device text is omitted."""
    secret = "HaIfMibComm9xLongx42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)
    cut = len("snmp community name ") + 8

    def cfg_wrap(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        line = cmds[-1]
        return (
            f"LGS(config)# {line[:cut]}\r\n"
            f"\x1b[K{line[cut:]}\r\n"
            "% Invalid input detected\r\nLGS(config)#"
        )

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg_wrap),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert not _secret_in(result, secret)
    assert secret[:8] not in result
    assert secret[8:] not in result
    assert "device output is omitted" in result
    assert "Invalid input" in result
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), secret)


def test_cody_wrapped_echo_with_dollar_scroll_omits_device_text(
    monkeypatch: pytest.MonkeyPatch, audit_log
) -> None:
    """Retest A: a '$' scroll leftover mid-wrap must not leak, and device text is omitted."""
    secret = "HaIfMibComm9xLongx42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)
    cut = len("snmp community name ") + 8

    def cfg_wrap(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        line = cmds[-1]
        return (
            f"LGS(config)# {line[:cut]}\r\n"
            f"${line[cut:]}\r\n"
            "% Invalid input detected\r\nLGS(config)#"
        )

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg_wrap),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert not _secret_in(result, secret)
    assert secret[:8] not in result
    assert secret[8:] not in result
    assert "device output is omitted" in result
    assert "Invalid input" in result
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), secret)


def test_cody_redact_secrets_strips_ansi_and_prompt_redraws(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Retest A: elsewhere, ANSI and prompt redraws are stripped before redaction."""
    from lgs_switch_mcp.validation import redact_secrets

    secret = "HaIfMibComm9xLongx42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)
    cut = 12
    with_prompt = (
        f"snmp community name {secret[:cut]}\r\n"
        f"LGS(config)# {secret[cut:]} security ifmibsec\n"
    )
    with_ansi = (
        f"snmp community name {secret[:cut]}\r\n"
        f"\x1b[K{secret[cut:]} security ifmibsec\n"
    )
    for raw in (with_prompt, with_ansi):
        redacted = redact_secrets(raw)
        assert not _secret_in(redacted, secret)
        assert secret[:cut] not in redacted
        assert secret[cut:] not in redacted
        assert "[REDACTED]" in redacted
        assert "\x1b" not in redacted
        assert "LGS(config)" not in redacted


def test_cody_readback_readtimeout_after_send_is_verification_failed(
    community_env: str, audit_log
) -> None:
    """Retest B: a raw ReadTimeout after send is verification-failed, allowed=True."""
    from netmiko.exceptions import ReadTimeout

    def cfg(_cmds: list[str]) -> str:
        return "ok"

    def later(_conn: Any, command: str, *_a: Any, **_k: Any) -> str:
        if command == READBACK_SNMP_VIEW and later.calls == 0:
            later.calls += 1
            return VIEW_SHOW_RESTRICTED
        if command == READBACK_SNMP_USER:
            return ""
        raise ReadTimeout(f"timed out reading after {SECRET}")

    later.calls = 0  # type: ignore[attr-defined]

    from lgs_switch_mcp import connection, server

    with (
        patch.object(connection, "connect_params", lambda **_k: {}),
        patch.object(connection, "ConnectHandler", lambda **_k: _FakeConn(cfg)),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", later),
        patch.object(server, "send_paged", later),
    ):
        result = server.snmp_community_create("ifmib", "ro", dry_run=False)
    assert result.startswith("Error: Configuration was sent, verification failed")
    assert not _secret_in(result, SECRET)
    record = json.loads(audit_log.read_text(encoding="utf-8").splitlines()[-1])
    assert record["allowed"] is True
    assert not _secret_in(record["result"], SECRET)


def test_cody_show_tool_disables_session_log_for_snmp_shows(
    community_env: str, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retest C: show snmp community/viewtree/user must not open a session log."""
    from lgs_switch_mcp import connection, server

    log = tmp_path / "session.log"
    monkeypatch.setenv("SWITCH_SESSION_LOG", str(log))
    captured: dict[str, Any] = {}

    def fake_handler(**params: Any) -> _FakeConn:
        captured.clear()
        captured.update(params)
        return _FakeConn("ok")

    def fake_paged(_conn: Any, command: str, *_a: Any, **_k: Any) -> str:
        mapping = {
            "show snmp community": COMMUNITY_SHOW,
            "show snmp viewtree": VIEW_SHOW_RESTRICTED,
            "show snmp user": USER_SHOW,
            "show system information": "INFO",
        }
        return mapping.get(command, "")

    with (
        patch.object(connection, "ConnectHandler", fake_handler),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", fake_paged),
        patch.object(server, "send_paged", fake_paged),
    ):
        for command in (
            "show snmp community",
            "show snmp viewtree",
            "show snmp user",
        ):
            result = server.show(command)
            assert "session_log" not in captured, command
            assert not _secret_in(result, SECRET)
        server.show("show system information")
        assert "session_log" in captured
    assert not log.exists() or log.read_text(encoding="utf-8") == ""


def test_cody_session_log_redacts_community_name_by_label(
    tmp_path, community_env: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retest C / re2: Community Name fields are masked even if not the env secret."""
    foreign = "OldSecretComm77"
    path = tmp_path / "session.log"
    path.write_text(
        "LGS# show snmp community\n"
        "Community Index: old\n"
        f"Community Name: {foreign}\n"
        "Security Name: oldsec\n"
        "------\n"
        f"Community Name: {SECRET}\n"
        "Security Name: ifmibsec\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SWITCH_SESSION_LOG", str(path))
    redact_session_log_file()
    body = path.read_text(encoding="utf-8")
    assert foreign not in body
    assert SECRET not in body
    assert "Community Name: [REDACTED]" in body
    # 0.3.0: index and security name values are masked by the line rules too.
    assert "Community Index: [REDACTED]" in body
    assert "Security Name: [REDACTED]" in body
    assert "oldsec" not in body
    assert "LGS# show snmp community" in body


def test_cody_no_terminal_width_helper() -> None:
    """Retest D: cisco_s300 already sends terminal width 511; no extra helper."""
    import inspect

    from lgs_switch_mcp import connection

    assert not hasattr(connection, "_set_terminal_width_best_effort")
    assert "wide_terminal" not in inspect.signature(connection.session).parameters
    assert "wide_terminal" not in inspect.signature(connection.run_in_session).parameters
    assert "wide_terminal" not in inspect.signature(
        connection.run_config_and_readbacks
    ).parameters



_CODY_PROMPT_LIKE_SAMPLES = (
    "Port#  Name   Status",
    "Entry#1 active",
    "Total>  5",
    "LGS328PC# show interfaces status",
)


@pytest.mark.parametrize("with_secret", [False, True], ids=["no-env-secret", "with-env-secret"])
@pytest.mark.parametrize("sample", _CODY_PROMPT_LIKE_SAMPLES)
def test_cody_redact_secrets_preserves_hash_and_gt_line_starts(
    monkeypatch: pytest.MonkeyPatch, with_secret: bool, sample: str
) -> None:
    """Prompt-like 'Word#' / 'Word>' text must stay byte-identical.

    Normalization runs only when the text contains 'snmp community' and
    a valid community is configured. These samples contain neither a
    wrap mid-secret nor that phrase, so they must not change — with or
    without SWITCH_SNMP_COMMUNITY.
    """
    if with_secret:
        monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", SECRET)
    else:
        monkeypatch.delenv("SWITCH_SNMP_COMMUNITY", raising=False)
    assert redact_secrets(sample) == sample



def test_cody_show_snmp_community_listing_keeps_hash_and_gt_headers(
    community_env: str,
) -> None:
    """A show-snmp-community echo must not strip '#-headers' or 'Status> ' lines."""
    listing = (
        "LGS328PC# show snmp community\n"
        "No# Community Index: 1\n"
        f"Community Name: {SECRET}\n"
        "Status> active\n"
        "Security Name: ifmibsec\n"
    )
    out = redact_secrets(listing)
    assert SECRET not in out
    assert "No# Community Index: 1" in out
    assert "Status> active" in out
    assert "LGS328PC# show snmp community" in out
    assert "Community Name: [REDACTED]" in out
    # Only the secret was replaced; the rest of the listing is intact.
    assert out == listing.replace(SECRET, "[REDACTED]")


# ---------------------------------------------------------------------------
# Write views (Task 48; simplified on the operator's decision of 2026-11-13): a
# write view holds only the columns ifAdminStatus, ifAlias and
# pethPsePortAdminEnable. There are no per-port exclusions any more; the
# protected ports are refused by the port tools only (SWITCH_PROTECTED_PORTS).
# ---------------------------------------------------------------------------

POE_COL = "1.3.6.1.2.1.105.1.1.1.3"
ADMIN_COL = "1.3.6.1.2.1.2.2.1.7"
ALIAS_COL = "1.3.6.1.2.1.31.1.1.1.18"


def _view_block(name: str, oid: str, view_type: str, mask: str = "") -> str:
    return (
        f"View Name: {name}\nSubtree OID: {oid}\nSubtree Mask: {mask}\n"
        f"View Type: {view_type}\nStorage Type: nonVolatile\nRow Status: active\n"
    )


def _views(*blocks: str) -> str:
    return "------------------------------\n".join(blocks)


WRITE_VIEW_OK = _views(
    _view_block("ifmibw", ADMIN_COL, "included"),
    _view_block("ifmibw", POE_COL, "included"),
)


def _read_view_ifmib() -> str:
    return _views(
        _view_block("ifmib", "1.3.6.1.2.1.2", "included"),
        _view_block("ifmib", "1.3.6.1.2.1.31", "included"),
        _view_block("ifmib", "1.3.6.1.2.1.105", "included"),
    )


def test_write_view_command_is_one_include() -> None:
    assert build_write_view_commands("ifmibw", ADMIN_COL) == [
        f"snmp view ifmibw {ADMIN_COL} included"
    ]
    assert build_write_view_commands("ifmibw", POE_COL) == [
        f"snmp view ifmibw {POE_COL} included"
    ]


def test_write_subtrees_are_columns_only() -> None:
    assert normalize_write_subtree("ifAdminStatus") == ADMIN_COL
    assert normalize_write_subtree("ifadminstatus") == ADMIN_COL
    assert normalize_write_subtree(ADMIN_COL) == ADMIN_COL
    assert normalize_write_subtree("ifAlias") == ALIAS_COL
    assert normalize_write_subtree(f" {ALIAS_COL} ") == ALIAS_COL
    assert normalize_write_subtree("pethPsePortAdminEnable") == POE_COL
    assert normalize_write_subtree(POE_COL) == POE_COL
    for bad in (
        "power-ethernet",
        "POWER-ETHERNET-MIB",
        "1.3.6.1.2.1.105",
        "interfaces",
        "1.3.6.1.2.1.2",
        "ifmib",
        "1.3.6.1.2.1.31",
        # Instances and other columns are not write subtrees either.
        f"{ADMIN_COL}.10",
        f"{POE_COL}.1.10",
        "1.3.6.1.2.1.105.1.1.1.4",
        f".{ADMIN_COL}",
        "1",
        "",
    ):
        with pytest.raises(ValidationError, match="not allowed in a write view"):
            normalize_write_subtree(bad)


def test_community_commands_require_split_views() -> None:
    with pytest.raises(ValidationError, match="separate write_view"):
        build_community_create_commands("ifmib", "rw", SECRET)
    with pytest.raises(ValidationError, match="must differ"):
        build_community_create_commands("ifmib", "rw", SECRET, "IFMIB")
    with pytest.raises(ValidationError, match="only valid with access 'rw'"):
        build_community_create_commands("ifmib", "ro", SECRET, "ifmibw")
    cmds = build_community_create_commands("ifmib", "rw", SECRET, "ifmibw")
    assert cmds[2] == "snmp access ifmibgrp v2c read ifmib write ifmibw notify none"


def test_protected_index_envs_are_gone() -> None:
    """The view-level port exclusions and their envs were removed on purpose."""
    import lgs_switch_mcp.snmp_cli as cli
    import lgs_switch_mcp.validation as val

    for module in (cli, val):
        for name in (
            "parse_protected_ifindexes",
            "parse_protected_poe_indexes",
            "required_write_exclusions",
            "required_poe_exclusions",
            "write_view_exclusions",
        ):
            assert not hasattr(module, name), name


# --- masks -----------------------------------------------------------------


def test_mask_is_exact_without_oid() -> None:
    for mask in ("", " ", "-", "none", "1", "1.1.1.1", "ff", "FF:FF", "0xff", "ff ff"):
        assert mask_is_exact(mask), mask
    for mask in ("0", "1.0.1", "fe", "7f", "ff:00", "1.1.0", "?", "fff", "1.2"):
        assert not mask_is_exact(mask), mask


@pytest.mark.parametrize(
    ("mask", "oid"),
    [
        # Redy's read check: the switch prints "Subtree Mask : 1" for OID 1.
        ("1", "1"),
        # Short masks are extended with ones (RFC 3415).
        ("1", ADMIN_COL),
        ("1.1.1", POE_COL),
        ("1.1.1.1.1.1.1.1.1", ADMIN_COL),
        # Hex: bits beyond the OID length do not matter (full masks).
        ("fe", "1.3.6.1.2.1.2"),  # 7 arcs
        ("ff:80", "1.3.6.1.2.1.2.2.1"),  # 9 arcs
        ("ff:c0", "1.3.6.1.2.1.31.1.1.1"),  # 10 arcs
        ("ff:e0", POE_COL),  # 11 arcs
        ("ff:ff:ff", POE_COL),
        ("0xffe0", POE_COL),
        ("FF E0", POE_COL),
        ("1.1.1.1.1.1.1.1.1.1.1.0", POE_COL),  # 12th bit is beyond the OID
    ],
)
def test_full_mask_for_oid_is_exact(mask: str, oid: str) -> None:
    assert mask_is_exact(mask, oid)


@pytest.mark.parametrize(
    ("mask", "oid"),
    [
        ("0", "1"),
        ("1.0", ADMIN_COL),
        ("fe", "1.3.6.1.2.1.2.2"),  # 8 arcs, 8th bit 0 -> wildcard
        ("ff:7f", ADMIN_COL),
        ("ff:c0", POE_COL),  # 11th bit 0
        ("ff:80", "1.3.6.1.2.1.31.1.1.1"),  # 10th bit 0
        ("?", ADMIN_COL),
        ("ff", "not an oid"),
    ],
)
def test_partial_mask_for_oid_is_wildcard(mask: str, oid: str) -> None:
    assert not mask_is_exact(mask, oid)


# --- Redy's live viewtree format (read-only check) --------------------------

REDY_VIEWTREE = """\
View Name    : iso
Subtree OID  : 1
Subtree Mask : 1
View Type    : Included
Storage Type : Non-volatile
Row Status   : Active
------------------------------
View Name    : restricted
Subtree OID  : 1
Subtree Mask : 1
View Type    : Included
Storage Type : Non-volatile
Row Status   : Active
"""


def test_parse_redy_viewtree_format() -> None:
    entries = parse_snmp_viewtree(REDY_VIEWTREE)
    assert [(e.name, e.oid, e.mask, e.view_type) for e in entries] == [
        ("iso", "1", "1", "included"),
        ("restricted", "1", "1", "included"),
    ]
    for name in ("iso", "restricted"):
        assert view_entry_problem(entries, name) is None
    # The views cover the whole tree: never accepted as restricted access.
    ok, note = view_is_restricted(entries, "iso")
    assert not ok and "broad subtree 1" in note


def test_parse_redy_viewtree_blank_line_separated() -> None:
    """Blocks split only by blank lines are still separate entries."""
    listing = REDY_VIEWTREE.replace("------------------------------\n", "\n")
    entries = parse_snmp_viewtree(listing)
    assert [(e.name, e.oid) for e in entries] == [("iso", "1"), ("restricted", "1")]
    # Prompt/command echo before the first block does not create entries.
    echoed = "LGS328PC# show snmp viewtree\n\n" + listing + "\nLGS328PC#"
    assert [(e.name, e.oid) for e in parse_snmp_viewtree(echoed)] == [
        ("iso", "1"),
        ("restricted", "1"),
    ]


def _redy_block(name: str, oid: str, view_type: str, mask: str) -> str:
    return (
        f"View Name    : {name}\nSubtree OID  : {oid}\nSubtree Mask : {mask}\n"
        f"View Type    : {view_type}\nStorage Type : Non-volatile\nRow Status   : Active\n"
    )


@pytest.mark.parametrize("mask", ["1", "1.1.1.1.1.1.1.1.1.1.1", "ff:e0", ""])
def test_write_view_in_redy_format_with_full_mask_is_safe(mask: str) -> None:
    listing = _views(
        REDY_VIEWTREE,
        _redy_block("wv", ADMIN_COL, "Included", mask),
        _redy_block("wv", POE_COL, "Included", mask),
    )
    ok, note = view_is_write_safe(parse_snmp_viewtree(listing), "wv")
    assert ok, note
    assert note == f"write view wv includes only {ADMIN_COL}, {POE_COL}"


def test_write_view_in_redy_format_with_wildcard_mask_is_refused() -> None:
    listing = _views(REDY_VIEWTREE, _redy_block("wv", POE_COL, "Included", "ff:c0"))
    ok, note = view_is_write_safe(parse_snmp_viewtree(listing), "wv")
    assert not ok
    assert "unrecognised mask" in note


# --- view_is_write_safe ------------------------------------------------------


def test_view_is_write_safe_accepts_columns_only() -> None:
    ok, note = view_is_write_safe(parse_snmp_viewtree(WRITE_VIEW_OK), "ifmibw")
    assert ok, note
    assert note == f"write view ifmibw includes only {ADMIN_COL}, {POE_COL}"


def test_view_is_write_safe_tolerates_old_exclusions() -> None:
    """Exclusions from older builds only narrow the view; they are not required."""
    listing = _views(WRITE_VIEW_OK, _view_block("ifmibw", f"{ADMIN_COL}.124", "excluded"))
    ok, note = view_is_write_safe(parse_snmp_viewtree(listing), "ifmibw")
    assert ok, note


@pytest.mark.parametrize(
    ("listing", "message"),
    [
        (_views(WRITE_VIEW_OK, _view_block("ifmibw", "1.3.6.1.2.1.105", "included")),
         "whole POWER-ETHERNET-MIB"),
        (_views(WRITE_VIEW_OK, _view_block("ifmibw", "1", "included")),
         "not allowed in a write view"),
        (_views(WRITE_VIEW_OK, _view_block("ifmibw", "1.3.6.1.2.1.2", "included")),
         "includes subtree 1.3.6.1.2.1.2, which is not allowed"),
        # An instance written as "included" is not a column.
        (_views(WRITE_VIEW_OK, _view_block("ifmibw", f"{POE_COL}.1.10", "included")),
         "not allowed in a write view"),
        (_views(WRITE_VIEW_OK, _view_block("ifmibw", f"{ADMIN_COL}.124", "")),
         "included/excluded type"),
        (_view_block("ifmibw", ADMIN_COL, "included", mask="ff:7f"), "unrecognised mask"),
        (_view_block("ifmibw", f"{ADMIN_COL}.124", "excluded"), "no included subtrees"),
        (_view_block("ifmibw", "ifTable", "included"), "unrecognised OID format"),
        (VIEW_SHOW_RESTRICTED.replace("ifmibw", "other"), "was not found"),
    ],
)
def test_view_is_write_safe_rejects(listing: str, message: str) -> None:
    ok, note = view_is_write_safe(parse_snmp_viewtree(listing), "ifmibw")
    assert not ok
    assert message in note


@pytest.mark.parametrize(
    "spelling", ["iso.3.6.1.2.1.105", ".1.3.6.1.2.1.105", "1.3.6.1.2.1.105."]
)
def test_whole_poe_mib_in_any_spelling_is_not_write_safe(spelling: str) -> None:
    listing = _views(WRITE_VIEW_OK, _view_block("ifmibw", spelling, "included"))
    ok, note = view_is_write_safe(parse_snmp_viewtree(listing), "ifmibw")
    assert not ok
    assert "whole POWER-ETHERNET-MIB" in note


def test_columns_in_other_spelling_are_write_safe() -> None:
    listing = _views(
        _view_block("wv", f".{ADMIN_COL}", "included"),
        _view_block("wv", f"iso.{POE_COL[2:]}.", "included"),
    )
    ok, note = view_is_write_safe(parse_snmp_viewtree(listing), "wv")
    assert ok, note


def test_read_view_with_wildcard_mask_is_not_restricted() -> None:
    listing = _view_block("ifmib", "1.3.6.1.2.1.2", "included", mask="ff:00:01")
    ok, note = view_is_restricted(parse_snmp_viewtree(listing), "ifmib")
    assert ok, note  # bits beyond the 7 arcs do not matter
    listing = _view_block("ifmib", "1.3.6.1.2.1.2", "included", mask="fc")
    ok, note = view_is_restricted(parse_snmp_viewtree(listing), "ifmib")
    assert not ok
    assert "unrecognised mask" in note


def test_read_view_restricted_check_normalizes_and_refuses_unknown() -> None:
    ok, _ = view_is_restricted(
        parse_snmp_viewtree(_view_block("rv", "iso.3.6.1.2.1.105", "included")), "rv"
    )
    assert ok
    ok, note = view_is_restricted(
        parse_snmp_viewtree(_view_block("rv", ".1", "included")), "rv"
    )
    assert not ok and "broad subtree" in note
    ok, note = view_is_restricted(
        parse_snmp_viewtree(_view_block("rv", ".iso", "included")), "rv"
    )
    assert not ok and "unrecognised OID format" in note
    ok, note = view_is_restricted(
        parse_snmp_viewtree(_view_block("rv", "mib-2.105", "included")), "rv"
    )
    assert not ok and "unrecognised OID format" in note


# --- assert_configured_community_ready ---------------------------------------


def _ready(access: str, views: str, **kwargs: Any) -> str:
    return assert_configured_community_ready(
        community_output=COMMUNITY_SHOW,
        group_output=GROUP_SHOW,
        access_output=access,
        view_output=views,
        community=SECRET,
        **kwargs,
    )


def test_ready_verifies_split(community_env: str) -> None:
    status = _ready(
        ACCESS_SHOW_RW,
        VIEW_SHOW_WITH_POE,
        expected_read_view="ifmib",
        expected_write_view="ifmibw",
    )
    assert "read view ifmib includes only allow-listed subtrees" in status
    assert "1.3.6.1.2.1.105" in status  # PoE in the read view is fine
    assert f"write view ifmibw includes only {ADMIN_COL}" in status
    assert SECRET not in status


def test_ready_ro_community(community_env: str) -> None:
    ro = ACCESS_SHOW_RW.replace("Write View: ifmibw", "Write View: none")
    status = _ready(ro, VIEW_SHOW_RESTRICTED, expected_read_view="ifmib")
    assert "read-only" in status


def test_ready_refuses_same_read_and_write_view(community_env: str) -> None:
    same = ACCESS_SHOW_RW.replace("Write View: ifmibw", "Write View: IFMIB")
    with pytest.raises(ValidationError, match="same view for read and write"):
        _ready(same, VIEW_SHOW_RESTRICTED)


def test_ready_refuses_write_view_with_poe_mib(community_env: str) -> None:
    poe = _views(VIEW_SHOW_RESTRICTED, _view_block("ifmibw", "1.3.6.1.2.1.105", "included"))
    with pytest.raises(ValidationError, match="POWER-ETHERNET-MIB"):
        _ready(ACCESS_SHOW_RW, poe)


def test_ready_expected_views_are_exact(community_env: str) -> None:
    with pytest.raises(ValidationError, match="does not use the requested views"):
        _ready(
            ACCESS_SHOW_RW,
            VIEW_SHOW_RESTRICTED,
            expected_read_view="ifmib",
            expected_write_view="other_w",
        )
    with pytest.raises(ValidationError, match="does not use the requested views"):
        _ready(ACCESS_SHOW_RW, VIEW_SHOW_RESTRICTED, expected_read_view="ifmib")
    with pytest.raises(ValidationError, match="does not use the requested views"):
        _ready(
            ACCESS_SHOW_RW,
            VIEW_SHOW_RESTRICTED,
            expected_read_view="IFMIB",
            expected_write_view="ifmibw",
        )


# --- tools: prechecks before anything is sent --------------------------------


def _rw_listing(new_view: str) -> dict[str, str]:
    return {
        READBACK_SNMP_USER: "",
        READBACK_SNMP_VIEW: new_view,
        READBACK_SNMP_COMMUNITY: COMMUNITY_SHOW,
        READBACK_SNMP_GROUP: GROUP_SHOW,
        READBACK_SNMP_ACCESS: ACCESS_SHOW_RW,
    }


@pytest.mark.parametrize(
    "subtree",
    ["power-ethernet", "1.3.6.1.2.1.105", "interfaces", "1.3.6.1.2.1.31", "ifmib"],
)
def test_snmp_write_view_create_refuses_whole_subtrees(subtree: str) -> None:
    from lgs_switch_mcp.server import snmp_write_view_create

    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_write_view_create("ifmibw", subtree, dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "not allowed in a write view" in result


def test_snmp_write_view_create_needs_no_index_envs(monkeypatch: pytest.MonkeyPatch) -> None:
    """No SWITCH_SNMP_PROTECTED_* env is read; a stale one changes nothing."""
    for name in ("SWITCH_SNMP_PROTECTED_IFINDEXES", "SWITCH_SNMP_PROTECTED_POE_INDEXES"):
        monkeypatch.delenv(name, raising=False)
    switch = FakeSwitch()
    result = _run_on(switch, "snmp_write_view_create", "wv", "pethPsePortAdminEnable")
    assert result.startswith("Configuration sent:"), result
    monkeypatch.setenv("SWITCH_SNMP_PROTECTED_POE_INDEXES", "garbage")
    switch = FakeSwitch()
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert result.startswith("Configuration sent:"), result


def test_snmp_write_view_create_requires_write_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    from lgs_switch_mcp.server import snmp_write_view_create

    monkeypatch.delenv("SWITCH_SNMP_WRITE_ENABLED")
    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_write_view_create("ifmibw", "pethPsePortAdminEnable", dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "SWITCH_SNMP_WRITE_ENABLED" in result


@pytest.mark.parametrize(
    ("listing", "message"),
    [
        # The read view "ifmib" holds whole MIB subtrees (IF-MIB, PoE-MIB).
        (VIEW_SHOW_WITH_POE, "already includes 1.3.6.1.2.1.2,"),
        ("garbage without keys", "Could not parse show snmp viewtree"),
    ],
)
def test_snmp_write_view_create_prechecks_before_send(listing: str, message: str) -> None:
    from lgs_switch_mcp.server import snmp_write_view_create

    sent: list[list[str]] = []
    session = _fake_snmp_session({READBACK_SNMP_VIEW: listing}, sent)
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_write_view_create("ifmib", "ifAdminStatus", dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert message in result


def test_snmp_view_create_poe_allowed_on_read_view() -> None:
    from lgs_switch_mcp.server import snmp_view_create

    sent: list[list[str]] = []
    session = _fake_snmp_session(
        {READBACK_SNMP_ACCESS: ACCESS_SHOW_RW, READBACK_SNMP_VIEW: VIEW_SHOW_WITH_POE},
        sent,
    )
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_view_create("ifmib", "power-ethernet", dry_run=False)
    assert sent == [["snmp view ifmib 1.3.6.1.2.1.105 included"]]
    assert "Read-back check: view ifmib includes 1.3.6.1.2.1.105" in result


UNBOUND_ACCESS = ACCESS_SHOW_RW.replace("Write View: ifmibw", "Write View: none")


@pytest.mark.parametrize(
    ("view", "access", "views", "message"),
    [
        ("ifmibw", ACCESS_SHOW_RW, VIEW_SHOW_RESTRICTED, "is used as a write view"),
        ("IFMIBW", ACCESS_SHOW_RW, VIEW_SHOW_RESTRICTED, "is used as a write view"),
        # Not bound yet, but it holds a writable column.
        ("ifmibw", UNBOUND_ACCESS, VIEW_SHOW_RESTRICTED, "so it is a write view"),
        # Not bound yet, but it holds an excluded entry.
        (
            "pw",
            UNBOUND_ACCESS,
            _views(
                _view_block("pw", "1.3.6.1.2.1.31", "included"),
                _view_block("pw", f"{POE_COL}.1.10", "excluded"),
            ),
            "has an excluded entry",
        ),
        ("ifmib", "garbage without keys", VIEW_SHOW_RESTRICTED,
         "Could not parse show snmp group access"),
    ],
)
def test_snmp_view_create_refuses_whole_mib_in_write_view(
    view: str, access: str, views: str, message: str
) -> None:
    from lgs_switch_mcp.server import snmp_view_create

    sent: list[list[str]] = []
    session = _fake_snmp_session({READBACK_SNMP_ACCESS: access, READBACK_SNMP_VIEW: views}, sent)
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_view_create(view, "power-ethernet", dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert message in result


def test_snmp_community_create_rw_split_and_redaction(
    community_env: str, audit_log
) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    sent: list[list[str]] = []
    session = _fake_snmp_session(_rw_listing(VIEW_SHOW_WITH_POE), sent)
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
    assert len(sent) == 4
    assert sent[2] == ["snmp access ifmibgrp v2c read ifmib write ifmibw notify none"]
    assert sent[3] == [f"snmp community name {SECRET} security ifmibsec"]
    assert not _secret_in(result, SECRET)
    assert "snmp community name [REDACTED] security ifmibsec" in result
    assert f"write view ifmibw includes only {ADMIN_COL}" in result
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), SECRET)


def test_snmp_community_create_rw_with_poe_write_view(community_env: str) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    listing = _rw_listing(_views(_read_view_ifmib(), WRITE_VIEW_OK))
    sent: list[list[str]] = []
    with patch(
        "lgs_switch_mcp.server.run_in_session",
        side_effect=_fake_snmp_session(listing, sent),
    ):
        result = snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
    assert len(sent) == 4
    assert f"includes only {ADMIN_COL}, {POE_COL}" in result
    assert not _secret_in(result, SECRET)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("ifmib", "rw"), "separate write_view"),
        (("ifmib", "rw", "ifmib"), "must differ"),
        (("ifmib", "ro", "ifmibw"), "only valid with access 'rw'"),
        (("ifmib", "rw", "bad name"), "Invalid SNMP write view name"),
    ],
)
def test_snmp_community_create_rejects_bad_view_args(
    community_env: str, args: tuple[str, ...], message: str
) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_community_create(*args, dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert message in result
    assert SECRET not in result


@pytest.mark.parametrize(
    ("listing", "message"),
    [
        (_views(VIEW_SHOW_RESTRICTED, _view_block("ifmibw", "1.3.6.1.2.1.105", "included")),
         "POWER-ETHERNET-MIB"),
        (_views(VIEW_SHOW_RESTRICTED, _view_block("ifmibw", ALIAS_COL, "included", "ff:00")),
         "unrecognised mask"),
        (VIEW_SHOW_RESTRICTED.replace("ifmibw", "zzz"), "was not found"),
    ],
)
def test_snmp_community_create_rw_prechecks_write_view(
    community_env: str, listing: str, message: str
) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    sent: list[list[str]] = []
    session = _fake_snmp_session(_rw_listing(listing), sent)
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert message in result
    assert "snmp_write_view_create" in result
    assert SECRET not in result


def test_snmp_community_create_rw_access_mismatch_is_verification_failed(
    community_env: str,
) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    listing = _rw_listing(VIEW_SHOW_RESTRICTED)
    # The device bound the community with write none instead of ifmibw.
    listing[READBACK_SNMP_ACCESS] = UNBOUND_ACCESS
    sent: list[list[str]] = []
    with patch(
        "lgs_switch_mcp.server.run_in_session",
        side_effect=_fake_snmp_session(listing, sent),
    ):
        result = snmp_community_create("ifmib", "rw", "ifmibw", dry_run=False)
    assert len(sent) == 4
    assert result.startswith("Error: Configuration was sent, verification failed:")
    assert "does not use the requested views" in result
    assert SECRET not in result


# ---------------------------------------------------------------------------
# View names are compared exactly; case-only variants are refused
# (Cody, PR #8 review of 063cfd7). It is not live-confirmed whether ISS
# treats view names case-sensitively, so a "wv"/"WV" pair is ambiguous.
# ---------------------------------------------------------------------------

CASE_SPLIT_VIEWS = _views(
    # "wv" is a read view; "WV" is a write view.
    _view_block("wv", "1.3.6.1.2.1.2", "included"),
    _view_block("WV", ADMIN_COL, "included"),
)


def test_case_variant_view_names() -> None:
    views = parse_snmp_viewtree(CASE_SPLIT_VIEWS)
    assert case_variant_view_names(views, "wv") == ["WV"]
    assert case_variant_view_names(views, "WV") == ["wv"]
    assert case_variant_view_names(views, "Wv") == ["WV", "wv"]
    assert case_variant_view_names(views, "other") == []


@pytest.mark.parametrize("name", ["wv", "WV"])
def test_view_is_write_safe_refuses_case_merge(name: str) -> None:
    ok, note = view_is_write_safe(parse_snmp_viewtree(CASE_SPLIT_VIEWS), name)
    assert not ok
    assert "differs only in letter case" in note


def test_view_checks_are_case_sensitive() -> None:
    views = parse_snmp_viewtree(WRITE_VIEW_OK)
    ok, note = view_is_write_safe(views, "IFMIBW")
    assert not ok
    assert "differs only in letter case" in note
    ok, note = view_is_restricted(parse_snmp_viewtree(VIEW_SHOW_RESTRICTED), "IFMIB")
    assert not ok
    assert "differs only in letter case" in note


def test_attack_path_write_view_case_variant_refused_before_send() -> None:
    """snmp_view_create("wv", dry_run=False) then snmp_write_view_create("WV", dry_run=False) must fail."""
    from lgs_switch_mcp.server import snmp_write_view_create

    read_only_wv = _views(
        VIEW_SHOW_RESTRICTED, _view_block("wv", "1.3.6.1.2.1.2", "included")
    )
    sent: list[list[str]] = []
    session = _fake_snmp_session({READBACK_SNMP_VIEW: read_only_wv}, sent)
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_write_view_create("WV", "ifAdminStatus", dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert "differs only in letter case" in result


def test_attack_path_community_rw_case_variant_refused(community_env: str) -> None:
    """A community with write view "wv" must not pass via the "WV" write view."""
    from lgs_switch_mcp.server import snmp_community_create

    listing = _rw_listing(_views(VIEW_SHOW_RESTRICTED, CASE_SPLIT_VIEWS))
    sent: list[list[str]] = []
    with patch(
        "lgs_switch_mcp.server.run_in_session",
        side_effect=_fake_snmp_session(listing, sent),
    ):
        result = snmp_community_create("ifmib", "rw", "wv", dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert "differs only in letter case" in result
    assert SECRET not in result


@pytest.mark.parametrize(
    ("view", "subtree"),
    [("WV", "interfaces"), ("IFMIB", "interfaces"), ("IFMIB", "power-ethernet")],
)
def test_snmp_view_create_refuses_case_variant(view: str, subtree: str) -> None:
    from lgs_switch_mcp.server import snmp_view_create

    views = _views(VIEW_SHOW_RESTRICTED, _view_block("wv", "1.3.6.1.2.1.2", "included"))
    sent: list[list[str]] = []
    session = _fake_snmp_session(
        {READBACK_SNMP_VIEW: views, READBACK_SNMP_ACCESS: ACCESS_SHOW_RW}, sent
    )
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_view_create(view, subtree, dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert "differs only in letter case" in result


def test_snmp_view_create_refuses_unparseable_viewtree() -> None:
    from lgs_switch_mcp.server import snmp_view_create

    sent: list[list[str]] = []
    session = _fake_snmp_session(
        {READBACK_SNMP_ACCESS: ACCESS_SHOW_RW, READBACK_SNMP_VIEW: "garbage without keys"},
        sent,
    )
    with patch("lgs_switch_mcp.server.run_in_session", side_effect=session):
        result = snmp_view_create("ifmib", "interfaces", dry_run=False)
    assert sent == []
    assert result.startswith("Rejected:")
    assert "Could not parse show snmp viewtree" in result


# ---------------------------------------------------------------------------
# Stateful switch stand-in: apply with error_pattern, read-back verification
# and rollback to the exact previous viewtree on any failure.
# ---------------------------------------------------------------------------


class FakeSwitch:
    """Stateful viewtree stand-in for the netmiko connection.

    Behaves like ISS + netmiko: each config line gets an output line, a
    refused line prints "% Invalid input", and with ``error_pattern``
    netmiko raises at the first matching line and sends nothing after it.
    ``redy_format`` renders the viewtree like Redy's read check.
    """

    def __init__(
        self,
        views: list[tuple[str, str, str]] | None = None,
        *,
        refuse: Any = None,
        silent_drop: Any = None,
        access: str | None = None,
        redy_format: bool = False,
        mask: str = "",
    ) -> None:
        self.mask = mask
        self.views: list[tuple[str, str, str, str]] = [
            (name, oid, typ, mask) for name, oid, typ in (views or [("iso", "1", "included")])
        ]
        self.refuse = refuse or (lambda cmd: False)
        self.silent_drop = silent_drop or (lambda cmd: False)
        self.redy_format = redy_format
        self.access = access or (
            "Group Name: iso\nSecurity Model: v1\nRead View: iso\n"
            "Write View: iso\nNotify View: iso\n"
        )
        self.batches: list[list[str]] = []
        self.kwargs: list[dict[str, Any]] = []

    def tree(self) -> str:
        if self.redy_format:
            return "------------------------------\n".join(
                _redy_block(name, oid, typ.capitalize(), mask)
                for name, oid, typ, mask in self.views
            )
        return "------------------------------\n".join(
            _view_block(name, oid, typ, mask) for name, oid, typ, mask in self.views
        )

    def snapshot(self) -> list[tuple[str, str, str, str]]:
        return list(self.views)

    def _apply(self, cmd: str) -> None:
        parts = cmd.split()
        if parts[:3] == ["no", "snmp", "view"]:
            name, oid = parts[3], parts[4]
            before = len(self.views)
            self.views = [v for v in self.views if not (v[0] == name and v[1] == oid)]
            if len(self.views) == before:
                raise KeyError(cmd)
        elif parts[:2] == ["snmp", "view"]:
            self.views.append((parts[2], parts[3], parts[4], self.mask))

    def send_config_set(self, commands: list[str], **kwargs: Any) -> str:
        self.kwargs.append(kwargs)
        batch: list[str] = []
        self.batches.append(batch)
        output = ""
        pattern = kwargs.get("error_pattern")
        for cmd in commands:
            batch.append(cmd)
            line = cmd
            if self.refuse(cmd):
                line += "\n% Invalid input detected at '^' marker."
            elif not self.silent_drop(cmd):
                try:
                    self._apply(cmd)
                except KeyError:
                    line += "\n% Entry not found"
            output += line + "\n"
            if pattern and _re.search(pattern, output, flags=_re.MULTILINE):
                raise ConfigInvalidException(f"Invalid input detected at command: {cmd}")
        return output

    @property
    def sent(self) -> list[str]:
        return [cmd for batch in self.batches for cmd in batch]


def _run_on(switch: FakeSwitch, tool: str, *args: str) -> str:
    from lgs_switch_mcp import server

    def exec_cmd(_conn: Any, command: str) -> str:
        if command == READBACK_SNMP_VIEW:
            return switch.tree()
        if command == READBACK_SNMP_ACCESS:
            return switch.access
        raise AssertionError(f"unexpected show {command!r}")

    with (
        patch.object(server, "run_in_session", side_effect=lambda cb, **_k: cb(switch)),
        patch.object(server, "_snmp_exec", side_effect=exec_cmd),
    ):
        return getattr(server, tool)(*args, dry_run=False)


def _wv_entries(switch: FakeSwitch) -> list[tuple[str, str, str, str]]:
    return [v for v in switch.views if v[0] == "wv"]


# --- apply: happy paths ------------------------------------------------------


@pytest.mark.parametrize(
    ("subtree", "column"),
    [("ifAdminStatus", ADMIN_COL), ("ifAlias", ALIAS_COL), ("pethPsePortAdminEnable", POE_COL)],
)
def test_write_view_happy_path(subtree: str, column: str, audit_log) -> None:
    switch = FakeSwitch()
    result = _run_on(switch, "snmp_write_view_create", "wv", subtree)
    assert switch.batches == [[f"snmp view wv {column} included"]]
    # Sent with error_pattern so netmiko stops at a "%" line.
    assert [kw.get("error_pattern") for kw in switch.kwargs] == ["%"]
    assert not any(" excluded" in cmd for cmd in switch.sent)
    assert result.startswith("Configuration sent:")
    assert f"Read-back check: write view wv includes only {column}." in result


def test_write_view_happy_path_redy_format() -> None:
    """End to end against Redy's viewtree format with "Subtree Mask : 1"."""
    switch = FakeSwitch(
        views=[("iso", "1", "included"), ("restricted", "1", "included")],
        redy_format=True,
        mask="1",
    )
    result = _run_on(switch, "snmp_write_view_create", "wv", "pethPsePortAdminEnable")
    assert switch.batches == [[f"snmp view wv {POE_COL} included"]]
    assert f"Read-back check: write view wv includes only {POE_COL}." in result


def test_write_view_adds_second_column() -> None:
    switch = FakeSwitch(views=[("iso", "1", "included"), ("wv", ADMIN_COL, "included")])
    result = _run_on(switch, "snmp_write_view_create", "wv", "pethPsePortAdminEnable")
    assert switch.batches == [[f"snmp view wv {POE_COL} included"]]
    assert f"includes only {ADMIN_COL}, {POE_COL}" in result


def test_write_view_nothing_to_send_when_present_in_other_spelling() -> None:
    switch = FakeSwitch(views=[("iso", "1", "included"), ("wv", f"iso.{ADMIN_COL[2:]}", "included")])
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert switch.batches == []
    assert result.startswith("Nothing to send")


# --- apply: failures and rollback --------------------------------------------


def test_include_refused_is_rolled_back() -> None:
    switch = FakeSwitch(refuse=lambda cmd: cmd.endswith(" included"))
    before = switch.snapshot()
    result = _run_on(switch, "snmp_write_view_create", "wv", "pethPsePortAdminEnable")
    assert result.startswith("Error: Configuration was sent, verification failed:")
    assert switch.batches[-1] == [f"no snmp view wv {POE_COL}"]
    assert "Rolled back" in result and "ROLLBACK NOT VERIFIED" not in result
    assert switch.snapshot() == before


def test_include_silently_dropped_is_verification_failure_with_rollback() -> None:
    switch = FakeSwitch(silent_drop=lambda cmd: cmd.endswith(" included"))
    before = switch.snapshot()
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert result.startswith("Error: Configuration was sent, verification failed:")
    assert "write view 'wv' was not found in the read-back" in result
    assert "Rolled back" in result
    assert switch.snapshot() == before


class _TimeoutAfterInclude(FakeSwitch):
    def send_config_set(self, commands: list[str], **kwargs: Any) -> str:
        if commands and commands[0].endswith(" included"):
            self.kwargs.append(kwargs)
            self.batches.append(list(commands))
            self._apply(commands[0])
            raise TimeoutError("timeout after include was applied")
        return super().send_config_set(commands, **kwargs)


def test_timeout_after_include_applied_is_rolled_back() -> None:
    switch = _TimeoutAfterInclude()
    before = switch.snapshot()
    result = _run_on(switch, "snmp_write_view_create", "wv", "pethPsePortAdminEnable")
    assert "Configuration was sent, verification failed" in result
    assert "timeout after include" in result
    assert "Rolled back" in result
    assert switch.batches[-1] == [f"no snmp view wv {POE_COL}"]
    assert switch.snapshot() == before


def test_readback_with_wildcard_mask_is_rolled_back() -> None:
    """The include lands, but the device shows it with a partial mask."""
    switch = FakeSwitch(mask="ff:7f")
    switch.views = [("iso", "1", "included", "")]
    before = switch.snapshot()
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert result.startswith("Error: Configuration was sent, verification failed:")
    assert "unrecognised mask" in result
    assert "Rolled back" in result
    assert switch.snapshot() == before


def test_readback_exception_after_include_is_rolled_back() -> None:
    from lgs_switch_mcp import server

    switch = FakeSwitch()
    real_read = server._read_views
    calls = {"n": 0}

    def flaky_read(conn: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:  # the verification read right after the include
            raise TimeoutError("viewtree read-back timed out")
        return real_read(conn)

    with patch.object(server, "_read_views", side_effect=flaky_read):
        result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert "verification failed: viewtree read-back timed out" in result
    assert "Rolled back" in result
    assert _wv_entries(switch) == []


def test_rollback_refused_is_reported_not_verified() -> None:
    switch = FakeSwitch(refuse=lambda cmd: cmd.startswith("no snmp view"))
    original = switch._apply

    def apply_with_alias(cmd: str) -> None:
        original(cmd)
        if cmd.endswith(" included"):
            # The device also shows an extra column, so verification fails.
            switch.views.append(("wv", "1.3.6.1.2.1.2", "included", ""))

    switch._apply = apply_with_alias  # type: ignore[method-assign]
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert result.startswith("Error: Configuration was sent, verification failed:")
    assert "ROLLBACK NOT VERIFIED" in result
    assert "do not bind a community" in result
    assert "The switch reported an error for the removal." in result


class _RollbackBoom(FakeSwitch):
    def send_config_set(self, commands: list[str], **kwargs: Any) -> str:
        if commands and commands[0].startswith("no "):
            self.kwargs.append(kwargs)
            self.batches.append(list(commands))
            raise TimeoutError("rollback send timeout")
        return super().send_config_set(commands, **kwargs)


def test_rollback_send_raises_is_reported() -> None:
    switch = _RollbackBoom(silent_drop=lambda cmd: cmd.endswith(" included"))
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    # Nothing was installed, so the viewtree still matches the state before.
    assert "Rolled back" in result
    assert "The switch reported an error for the removal." in result
    switch = _RollbackBoom(refuse=lambda cmd: False)
    original = switch._apply

    def apply_and_widen(cmd: str) -> None:
        original(cmd)
        switch.views.append(("wv", "1", "included", ""))

    switch._apply = apply_and_widen  # type: ignore[method-assign]
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert "ROLLBACK NOT VERIFIED" in result


def test_existing_column_failing_verification_is_not_removed() -> None:
    """A column that was already there is never removed by this call."""
    switch = FakeSwitch(
        views=[
            ("iso", "1", "included"),
            ("wv", ADMIN_COL, "included"),
            ("wv", "1.3.6.1.2.1.2", "included"),
        ]
    )
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert result.startswith("Rejected:")
    assert "already includes 1.3.6.1.2.1.2" in result
    assert switch.batches == []


def test_present_column_in_unsafe_view_is_refused_without_send() -> None:
    """Nothing to add, but the view fails the check: refuse, remove nothing."""
    switch = FakeSwitch(
        views=[("iso", "1", "included"), ("wv", ADMIN_COL, "included"), ("wv", ALIAS_COL, "")]
    )
    before = switch.snapshot()
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAdminStatus")
    assert result.startswith("Rejected: Nothing was sent:")
    assert "included/excluded type" in result
    assert switch.batches == []
    assert switch.snapshot() == before


def test_send_config_passes_error_pattern_to_netmiko() -> None:
    from lgs_switch_mcp.connection import CONFIG_ERROR_PATTERN, _send_config

    switch = FakeSwitch()
    _send_config(switch, ["snmp view a 1.3.6.1.2.1.2 included"])
    _send_config(switch, ["snmp view a 1.3.6.1.2.1.31 included"], error_pattern=CONFIG_ERROR_PATTERN)
    assert "error_pattern" not in switch.kwargs[0]
    assert switch.kwargs[1]["error_pattern"] == "%"
    refused = FakeSwitch(refuse=lambda cmd: True)
    with pytest.raises(SwitchConnectionError):
        _send_config(
            refused,
            ["snmp view a 1.3.6.1.2.1.2 included", "snmp view a 1.3.6.1.2.1.31 included"],
            error_pattern=CONFIG_ERROR_PATTERN,
        )
    assert refused.sent == ["snmp view a 1.3.6.1.2.1.2 included"]


# --- central OID normalization -------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "arcs"),
    [
        ("1.3.6.1", (1, 3, 6, 1)),
        (" 1.3.6.1 ", (1, 3, 6, 1)),
        (".1.3.6.1", (1, 3, 6, 1)),
        ("1.3.6.1.", (1, 3, 6, 1)),
        ("iso.3.6.1", (1, 3, 6, 1)),
        ("ISO.3.6.1", (1, 3, 6, 1)),
        (".iso.3.6.1.", (1, 3, 6, 1)),
        ("0.0", (0, 0)),
        ("1", (1,)),
    ],
)
def test_oid_arcs_accepts_known_spellings(raw: str, arcs: tuple[int, ...]) -> None:
    assert oid_arcs(raw) == arcs
    assert canonical_oid(raw) == ".".join(map(str, arcs))


@pytest.mark.parametrize(
    "raw",
    ["", " ", ".", "..1.3", "1..3", "01.3", "1.03", "+1.3", "-1.3", "1.3 ff",
     "1.3/ff", "1.3.x", "org.6.1", "iso.iso", "1.3.6.1 mask ff", "\u0661.3",
     # "iso." only as iso.3...; never reinterpreted (Cody, retest of d4014b4).
     "iso", ".iso", "iso.", "iso.1.3.6.1.2.1.2.2.1.7", "iso.2.3", "iso.03.6", "iso.30.6"],
)
def test_oid_arcs_refuses_unknown_formats(raw: str) -> None:
    assert oid_arcs(raw) is None
    assert canonical_oid(raw) is None


def test_oid_within_compares_whole_arcs() -> None:
    assert oid_within(f"{POE_COL}.1.10", POE_COL)
    assert oid_within(".iso.3.6.1.2.1.105.1.1.1.3.1.10", POE_COL)
    assert oid_within(POE_COL, POE_COL)
    assert not oid_within("1.3.6.1.2.1.105", "1.3.6.1.2.1.10")
    assert not oid_within("1.3.6.1.2.1.2.2.1.70", ADMIN_COL)
    assert not oid_within("garbage", "1")


@pytest.mark.parametrize("spelling", [".{oid}", "iso.{rest}", ".iso.{rest}", " {oid}. "])
def test_precheck_sees_writable_column_in_any_spelling(spelling: str) -> None:
    """A whole MIB must not get into a write view through another OID spelling."""
    column = spelling.format(oid=ADMIN_COL, rest=ADMIN_COL.split(".", 1)[1])
    switch = FakeSwitch(views=[("iso", "1", "included"), ("wv", column, "included")])
    result = _run_on(switch, "snmp_view_create", "wv", "power-ethernet")
    assert result.startswith("Rejected:")
    assert "so it is a write view" in result
    assert switch.batches == []


def test_precheck_refuses_unparseable_oid_in_view() -> None:
    switch = FakeSwitch(views=[("iso", "1", "included"), ("rv", "ifTable", "included")])
    result = _run_on(switch, "snmp_view_create", "rv", "power-ethernet")
    assert result.startswith("Rejected:")
    assert "unrecognised OID format" in result
    assert switch.batches == []


@pytest.mark.parametrize("mask", ["fc", "fd", "1.0.1", "7f", "0"])
def test_precheck_read_view_refuses_partial_mask(mask: str) -> None:
    """A wildcard mask is never safe, in the read-view precheck either."""
    switch = FakeSwitch()
    switch.views.append(("rv", "1.3.6.1.2.1.2", "included", mask))
    result = _run_on(switch, "snmp_view_create", "rv", "power-ethernet")
    assert result.startswith("Rejected:")
    assert "unrecognised mask" in result
    assert switch.batches == []


@pytest.mark.parametrize("mask", ["", "1", "ff", "fe", "1.1.1", "FF:FF", "ff:00"])
def test_precheck_read_view_accepts_full_mask(mask: str) -> None:
    switch = FakeSwitch()
    switch.views.append(("rv", "1.3.6.1.2.1.2", "included", mask))
    result = _run_on(switch, "snmp_view_create", "rv", "power-ethernet")
    assert result.startswith("Configuration sent:"), result


@pytest.mark.parametrize("mask", ["ff:7f", "fc"])
def test_write_view_target_refuses_partial_mask(mask: str) -> None:
    switch = FakeSwitch()
    switch.views.append(("wv", ADMIN_COL, "included", mask))
    result = _run_on(switch, "snmp_write_view_create", "wv", "ifAlias")
    assert result.startswith("Rejected:")
    assert "unrecognised mask" in result
    assert switch.batches == []


def test_snmp_view_create_readback_matches_normalized_oid() -> None:
    switch = FakeSwitch()
    original = switch._apply

    def apply_dotted(cmd: str) -> None:
        original(cmd)
        name, oid, typ, mask = switch.views[-1]
        switch.views[-1] = (name, "." + oid, typ, mask)

    switch._apply = apply_dotted  # type: ignore[method-assign]
    result = _run_on(switch, "snmp_view_create", "rv", "power-ethernet")
    assert "Read-back check: view rv includes 1.3.6.1.2.1.105." in result


def test_iso_dot_one_write_column_is_refused() -> None:
    """iso.1.3.6... is unreadable, not 1.1.3.6... (fail-closed)."""
    assert oid_arcs("iso.1.3.6.1.2.1.2.2.1.7") is None
    switch = FakeSwitch(views=[("iso", "1", "included"), ("wv", "iso.1.3.6.1.2.1.2.2.1.7", "included")])
    result = _run_on(switch, "snmp_view_create", "wv", "power-ethernet")
    assert result.startswith("Rejected:")
    assert "unrecognised OID format" in result
    assert switch.batches == []


def test_only_rollback_removes_view_entries() -> None:
    """No code except the write-view rollback builds a 'no snmp view' command."""
    import inspect

    import lgs_switch_mcp.snmp_cli as cli
    from lgs_switch_mcp import connection, server

    source = "\n".join(inspect.getsource(m) for m in (server, cli, connection))
    # String literals only (docstrings use ``no snmp view``), any spacing,
    # and a split ["no", "snmp", ...] construction.
    pattern = _re.compile(r"""["']no\s+snmp\s+view|["']no["']\s*,\s*["']snmp""")
    sites = [line.strip() for line in source.splitlines() if pattern.search(line)]
    assert sites == [
        'conn, [f"no snmp view {view_name} {oid}"], error_pattern=CONFIG_ERROR_PATTERN'
    ]


# ---------------------------------------------------------------------------
# What is left of the port protection: the tools refuse to switch off the
# protected ports (production: 0/10 Unraid via PoE splitter, 0/24 uplink).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port", ["0/10", "0/24"])
def test_tools_refuse_switching_off_protected_ports(
    port: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lgs_switch_mcp.writetools import poe_disable, port_disable

    monkeypatch.setenv("SWITCH_PROTECTED_PORTS", "0/10,0/24")
    with patch("lgs_switch_mcp.writes.run_in_session") as run:
        admin = port_disable(port, dry_run=False)
        poe = poe_disable(port, dry_run=False)
    run.assert_not_called()
    for result in (admin, poe):
        assert result.startswith("Rejected:")
        assert f"protected port {port}" in result


@pytest.mark.parametrize("value", [None, "", " , ", "0/24,gi0/10"])
def test_tools_fail_closed_without_valid_protected_ports(
    value: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lgs_switch_mcp.writetools import poe_disable, port_disable

    if value is None:
        monkeypatch.delenv("SWITCH_PROTECTED_PORTS", raising=False)
    else:
        monkeypatch.setenv("SWITCH_PROTECTED_PORTS", value)
    with patch("lgs_switch_mcp.writes.run_in_session") as run:
        admin = port_disable("0/3", dry_run=False)
        poe = poe_disable("0/3", dry_run=False)
    run.assert_not_called()
    assert admin.startswith("Rejected:") and poe.startswith("Rejected:")


def test_port_0_15_needs_caution_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    """0.3.0: 0/15 (EoC converter with Zigbee router) is a caution port
    when SWITCH_CAUTION_PORTS lists it: writes need confirm_caution_port."""
    from lgs_switch_mcp.writetools import poe_disable

    monkeypatch.setenv("SWITCH_PROTECTED_PORTS", "0/10,0/24")
    monkeypatch.setenv("SWITCH_CAUTION_PORTS", "0/15")
    with patch("lgs_switch_mcp.writes.run_in_session", return_value={"ok": 1}) as run:
        refused = poe_disable("0/15", dry_run=False)
        assert refused.startswith("Rejected:") and "caution port" in refused
        run.assert_not_called()
        assert '"ok": 1' in poe_disable("0/15", confirm_caution_port=True, dry_run=False)
    run.assert_called_once()


def test_run_show_sequence_redacts_like_run_show(
    community_env: str, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#5 on 0.2.0: run_show_sequence uses send_paged_redacted and keeps
    SNMP listings out of the session log, as run_show / run_shows do."""
    from lgs_switch_mcp import connection

    monkeypatch.setenv("SWITCH_SESSION_LOG", str(tmp_path / "session.log"))
    captured: list[dict[str, Any]] = []

    def fake_handler(**params: Any) -> _FakeConn:
        captured.append(dict(params))
        return _FakeConn("ok")

    def fake_paged(_conn: Any, command: str, *_a: Any, **_k: Any) -> str:
        return {"show snmp community": COMMUNITY_SHOW}.get(command, f"User Name: {SECRET}")

    with (
        patch.object(connection, "ConnectHandler", fake_handler),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", fake_paged),
    ):
        results = connection.run_show_sequence(["show snmp community", "show system information"])
        assert "session_log" not in captured[-1]
        plain = connection.run_show_sequence(["show system information"])
        assert "session_log" in captured[-1]
    for _command, output, error in results + plain:
        assert error is None
        assert output is not None
        assert not _secret_in(output, SECRET)
        assert "[REDACTED]" in output


# ---------------------------------------------------------------------------
# Review findings on PR #9: timeout leak + abbreviated SNMP shows (Refs #5)
# ---------------------------------------------------------------------------


# Dummy name used only in fixtures; never a real community.
_FOREIGN_COMMUNITY = "OldSecretComm77"

_FOREIGN_COMMUNITY_SHOW = (
    COMMUNITY_SHOW
    + "------------------------------\n"
    + "Community Index: old\n"
    + f"Community Name: {_FOREIGN_COMMUNITY}\n"
    + "Security Name: oldsec\n"
)


class _IdleTimeoutChannel:
    """Releases one scripted reply, then goes silent so send_paged times out."""

    RETURN = "\n"
    base_prompt = "LGS328PC"

    def __init__(self, replies: list[list[str]]) -> None:
        self._replies = [list(item) for item in replies]
        self._queue: list[str] = []

    def clear_buffer(self) -> None:
        return None

    def write_channel(self, _data: str) -> None:
        if self._replies:
            self._queue.extend(self._replies.pop(0))

    def read_channel(self) -> str:
        return self._queue.pop(0) if self._queue else ""

    def disconnect(self) -> None:
        return None


@pytest.mark.parametrize(
    "command",
    [
        "show snmp community",
        "SHOW SNMP COMMUNITY",
        "  show   snmp   community  ",
        "sh snmp comm",
        "sh snmp community",
        "show snmp comm",
        "sho snmp commun",
        "show snmp co",
    ],
)
def test_redact_show_output_masks_abbreviated_community_listings(
    command: str, community_env: str
) -> None:
    out = redact_show_output(command, _FOREIGN_COMMUNITY_SHOW)
    assert not _secret_in(out, SECRET)
    assert _FOREIGN_COMMUNITY not in out
    assert "Community Name: public" not in out
    assert "[REDACTED]" in out


@pytest.mark.parametrize(
    "command",
    ["show running-config", "show snmp group", "show system information"],
)
def test_redact_show_output_masks_community_fields_in_other_shows(
    command: str, community_env: str
) -> None:
    """0.3.0: fail-closed line rules mask foreign community names everywhere."""
    out = redact_show_output(command, _FOREIGN_COMMUNITY_SHOW)
    assert not _secret_in(out, SECRET)
    assert _FOREIGN_COMMUNITY not in out
    assert "Community Name: [REDACTED]" in out
    assert "Storage Type: volatile" in out


@pytest.mark.parametrize(
    ("command", "sensitive"),
    [
        ("show snmp community", True),
        ("SHOW SNMP COMMUNITY", True),
        ("  show   snmp   community  ", True),
        ("sh snmp comm", True),
        ("sh snmp community", True),
        ("show snmp comm", True),
        ("sho snmp co", True),
        ("show snmp viewtree", True),
        ("sh snmp viewt", True),
        ("show snmp view", True),
        ("sh snmp user", True),
        ("show snmp us", True),
        ("show snmp group", False),
        ("show snmp group access", False),
        ("show system information", False),
        ("show running-config", False),
        ("s snmp community", False),
        ("show snmp c", False),
        ("show snmp", False),
        ("show interfaces", False),
    ],
)
def test_is_snmp_sensitive_show_matches_abbreviations(
    command: str, sensitive: bool
) -> None:
    from lgs_switch_mcp.connection import _is_snmp_sensitive_show

    assert _is_snmp_sensitive_show(command) is sensitive


def test_run_show_sequence_disables_session_log_for_abbreviations(
    community_env: str, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lgs_switch_mcp import connection

    monkeypatch.setenv("SWITCH_SESSION_LOG", str(tmp_path / "session.log"))
    captured: list[dict[str, Any]] = []

    def fake_handler(**params: Any) -> _FakeConn:
        captured.append(dict(params))
        return _FakeConn("ok")

    def fake_paged(_conn: Any, _command: str, *_a: Any, **_k: Any) -> str:
        return _FOREIGN_COMMUNITY_SHOW

    with (
        patch.object(connection, "ConnectHandler", fake_handler),
        patch.object(connection, "disable_paging_best_effort", lambda _c: None),
        patch.object(connection, "send_paged", fake_paged),
    ):
        for cmds in (
            ["sh snmp comm"],
            ["sh snmp community"],
            ["show snmp comm"],
            ["show system information", "sh snmp comm"],
        ):
            captured.clear()
            results = connection.run_show_sequence(list(cmds))
            assert "session_log" not in captured[-1], cmds
            for command, output, error in results:
                assert error is None
                assert output is not None
                if connection._is_snmp_sensitive_show(command):
                    assert not _secret_in(output, SECRET)
                    assert _FOREIGN_COMMUNITY not in output
                    assert "[REDACTED]" in output
        captured.clear()
        unsensitive = connection.run_show_sequence(["show system information"])
        assert "session_log" in captured[-1]
        assert unsensitive[0][2] is None
        assert _FOREIGN_COMMUNITY not in (unsensitive[0][1] or "")
        assert "Community Name: [REDACTED]" in (unsensitive[0][1] or "")


@pytest.mark.parametrize(
    "command",
    ["show snmp community", "sh snmp comm", "show snmp viewtree", "show snmp user"],
)
def test_send_paged_timeout_omits_last_line_for_sensitive_snmp_show(
    command: str, community_env: str
) -> None:
    from lgs_switch_mcp.connection import send_paged

    chan = _IdleTimeoutChannel(
        [[f"{command}\r\n", f"Community Name: {_FOREIGN_COMMUNITY}"]]
    )
    with pytest.raises(SwitchConnectionError) as excinfo:
        send_paged(chan, command, timeout=0.05, poll_interval=0.01)
    msg = str(excinfo.value)
    assert f"No prompt after {command!r}" in msg
    assert "last line:" not in msg
    assert _FOREIGN_COMMUNITY not in msg
    assert not _secret_in(msg, SECRET)
    assert "pages: 0" in msg


def test_send_paged_timeout_keeps_redacted_last_line_for_other_shows(
    community_env: str,
) -> None:
    from lgs_switch_mcp.connection import send_paged

    chan = _IdleTimeoutChannel(
        [["show interfaces\r\n", f"Description: {SECRET} uplink"]]
    )
    with pytest.raises(SwitchConnectionError) as excinfo:
        send_paged(chan, "show interfaces", timeout=0.05, poll_interval=0.01)
    msg = str(excinfo.value)
    assert "No prompt after 'show interfaces'" in msg
    assert "last line:" in msg
    assert "uplink" in msg
    assert not _secret_in(msg, SECRET)
    assert "[REDACTED]" in msg


# ---------------------------------------------------------------------------
# Names without underscore, step-by-step community create
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("snmp_view_create", ("ha_read", "interfaces")),
        ("snmp_write_view_create", ("ha_write", "ifAdminStatus")),
        ("snmp_community_create", ("ha_read", "ro")),
        ("snmp_community_create", ("haread", "rw", "ha_write")),
    ],
)
def test_snmp_names_reject_underscore(
    community_env: str, tool: str, args: tuple[str, ...]
) -> None:
    from lgs_switch_mcp import server

    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = getattr(server, tool)(*args, dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "the switch rejects underscores" in result


def test_snmp_community_create_refuses_underscore_community(
    monkeypatch: pytest.MonkeyPatch, audit_log
) -> None:
    from lgs_switch_mcp.server import snmp_community_create

    secret = "Made_Up_Value42"
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", secret)
    with patch("lgs_switch_mcp.server.run_in_session") as run:
        result = snmp_community_create("ifmib", "ro", dry_run=False)
    run.assert_not_called()
    assert result.startswith("Rejected:")
    assert "underscore" in result
    assert not _secret_in(result, secret)
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), secret)
    assert redact_secrets(f"echo {secret}") == "echo [REDACTED]"


@pytest.mark.parametrize("failing", [1, 2, 3, 4])
def test_snmp_community_create_stops_at_failed_step(
    community_env: str, audit_log, failing: int
) -> None:
    sent: list[str] = []

    def cfg(cmds: list[str]) -> str:
        sent.extend(cmds)
        return "% Invalid Input" if len(sent) == failing else ""

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    steps = build_community_create_commands("ifmib", "ro", "[REDACTED]")
    assert len(sent) == failing
    assert result.startswith("Error: ")
    assert f"Step {failing} of 4 failed: {steps[failing - 1]}." in result
    assert "No later step was sent." in result
    if failing == 1:
        assert "No step was sent without an error before it." in result
        assert "Entries may be left" not in result
    else:
        assert "Sent without an error before it: step 1 (" in result
    assert ("Entries may be left" in result) == (failing > 2)
    assert ("The SNMP user ifmibsec is not on the switch." in result) == (failing <= 2)
    assert "% Invalid Input" in result
    assert not _secret_in(result, SECRET)
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), SECRET)


def test_snmp_community_create_step_timeout_does_not_leak(
    community_env: str, audit_log
) -> None:
    from netmiko.exceptions import ReadTimeout

    def cfg(cmds: list[str]) -> str:
        if "community" in cmds[-1]:
            raise ReadTimeout(f"Pattern not detected: {cmds[-1]!r} in output.")
        return ""

    result = _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )
    assert "Step 4 of 4 failed" in result
    assert "ReadTimeout" in result
    assert "Pattern not detected" not in result
    assert not _secret_in(result, SECRET)
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), SECRET)


# ---------------------------------------------------------------------------
# The SNMP user is created before the group (the switch refuses it otherwise)
# ---------------------------------------------------------------------------

USER_CMD = "snmp user ifmibsec"
GROUP_CMD = "snmp group ifmibgrp user ifmibsec security-model v2c"
ACCESS_CMD = "snmp access ifmibgrp v2c read ifmib write none notify none"
COMMUNITY_CMD = f"snmp community name {SECRET} security ifmibsec"
REMOVE_CMD = "no snmp user ifmibsec"
DEVICE_ERROR = "% User Entry does NOT exist"
ROLLED_BACK = "Rolled back: SNMP user ifmibsec removed."
NOT_THERE = "The SNMP user ifmibsec is not on the switch."
NOT_VERIFIED = "ROLLBACK NOT VERIFIED: SNMP user ifmibsec may still be on the switch"


class _CommunitySwitch:
    """Stateful users and group members; ``fail`` maps a command to an error."""

    def __init__(
        self,
        *,
        users: tuple[str, ...] = (),
        fail: dict[str, str] | None = None,
        fail_read: str = "",
        group_applies_then_fails: bool = False,
        extra_group: str = "",
    ) -> None:
        self.users = list(users)
        self.members: list[str] = []
        self.fail = fail or {}
        self.fail_read = fail_read
        self.group_applies_then_fails = group_applies_then_fails
        self.extra_group = extra_group
        self.sent: list[str] = []

    def show(self, _conn: Any, command: str) -> str:
        if command == self.fail_read and self.sent:
            raise SwitchConnectionError("read timed out")
        if command == READBACK_SNMP_USER:
            return "".join(
                f"User                    : {name}\n------------------------------\n"
                for name in self.users
            )
        if command == READBACK_SNMP_GROUP:
            added = "".join(
                "Security Model : v2c\n"
                f"Security Name  : {name}\n"
                "Group Name     : ifmibgrp\n------------------------------\n"
                for name in self.members
            )
            return REAL_GROUP_SHOW + added + self.extra_group
        return {
            READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED,
            READBACK_SNMP_COMMUNITY: COMMUNITY_SHOW,
            READBACK_SNMP_ACCESS: ACCESS_SHOW_RW.replace(
                "Write View: ifmibw", "Write View: none"
            ),
        }[command]

    def send(self, _conn: Any, commands: list[str], **_kwargs: Any) -> str:
        (command,) = commands
        self.sent.append(command)
        if command == GROUP_CMD and self.group_applies_then_fails:
            self.members.append("ifmibsec")
            raise SwitchConnectionError("timed out")
        if command in self.fail:
            raise SwitchConnectionError(self.fail[command])
        if command == USER_CMD:
            self.users.append("ifmibsec")
        elif command == GROUP_CMD:
            self.members.append("ifmibsec")
        elif command == REMOVE_CMD:
            self.users.remove("ifmibsec")
        return "ok"


def _create_on(switch: _CommunitySwitch, *, dry_run: bool = False) -> str:
    from lgs_switch_mcp.server import snmp_community_create

    with (
        patch("lgs_switch_mcp.server.run_in_session", side_effect=lambda cb, **_k: cb(object())),
        patch("lgs_switch_mcp.server._snmp_exec", side_effect=switch.show),
        patch("lgs_switch_mcp.server._send_config", side_effect=switch.send),
    ):
        return snmp_community_create("ifmib", "ro", dry_run=dry_run)


def _assert_no_secret(result: str, audit_log) -> None:
    assert not _secret_in(result, SECRET)
    assert not _secret_in(audit_log.read_text(encoding="utf-8"), SECRET)


def test_real_group_layout_is_parsed() -> None:
    from lgs_switch_mcp.snmp_cli import parse_snmp_group, parse_snmp_user

    assert [(g.group, g.user, g.model) for g in parse_snmp_group(REAL_GROUP_SHOW)] == [
        ("iso", "noAuthUser", "v1"),
        ("snmp", "none", "v3"),
    ]
    assert [u.name for u in parse_snmp_user(USER_SHOW)] == ["noAuthUser", "templateMD5"]


def test_snmp_community_create_sends_user_first(community_env: str, audit_log) -> None:
    switch = _CommunitySwitch(users=("noAuthUser",))
    result = _create_on(switch)
    assert switch.sent == [USER_CMD, GROUP_CMD, ACCESS_CMD, COMMUNITY_CMD]
    assert "Read-back check:" in result
    _assert_no_secret(result, audit_log)


def test_snmp_community_create_skips_existing_user(community_env: str, audit_log) -> None:
    switch = _CommunitySwitch(users=("ifmibsec",))
    assert "Read-back check:" in _create_on(switch)
    assert switch.sent == [GROUP_CMD, ACCESS_CMD, COMMUNITY_CMD]

    failing = _CommunitySwitch(users=("ifmibsec",), fail={GROUP_CMD: DEVICE_ERROR})
    result = _create_on(failing)
    assert failing.sent == [GROUP_CMD]
    assert "Step 1 of 3 failed" in result
    assert DEVICE_ERROR in result
    assert "Entries may be left" not in result
    _assert_no_secret(result, audit_log)


@pytest.mark.parametrize(
    ("kwargs", "sent", "sentence"),
    [
        ({"fail": {GROUP_CMD: DEVICE_ERROR}}, [USER_CMD, GROUP_CMD, REMOVE_CMD], ROLLED_BACK),
        ({"fail": {USER_CMD: DEVICE_ERROR}}, [USER_CMD], NOT_THERE),
        (
            {"fail": {GROUP_CMD: DEVICE_ERROR, REMOVE_CMD: "refused"}},
            [USER_CMD, GROUP_CMD, REMOVE_CMD],
            NOT_VERIFIED,
        ),
        ({"group_applies_then_fails": True}, [USER_CMD, GROUP_CMD], NOT_VERIFIED),
        (
            {"fail": {GROUP_CMD: DEVICE_ERROR}, "fail_read": READBACK_SNMP_USER},
            [USER_CMD, GROUP_CMD],
            NOT_VERIFIED,
        ),
        (
            {"fail": {GROUP_CMD: DEVICE_ERROR}, "extra_group": "Group Name : odd\n"},
            [USER_CMD, GROUP_CMD],
            NOT_VERIFIED,
        ),
    ],
    ids=[
        "group_refused", "user_refused", "remove_refused", "user_in_group", "read_fails",
        "group_without_member",
    ],
)
def test_snmp_community_create_user_rollback(
    community_env: str, audit_log, kwargs: dict[str, Any], sent: list[str], sentence: str
) -> None:
    switch = _CommunitySwitch(**kwargs)
    result = _create_on(switch)
    assert switch.sent == sent
    assert result.startswith("Error: Step ")
    assert sentence in result
    if DEVICE_ERROR in kwargs.get("fail", {}).values():
        assert DEVICE_ERROR in result
    _assert_no_secret(result, audit_log)


@pytest.mark.parametrize("command", [ACCESS_CMD, COMMUNITY_CMD], ids=["access", "community"])
def test_snmp_community_create_no_user_rollback_after_group(
    community_env: str, audit_log, command: str
) -> None:
    switch = _CommunitySwitch(fail={command: "refused"})
    result = _create_on(switch)
    assert switch.sent[-1] == command
    assert REMOVE_CMD not in switch.sent
    assert "Entries may be left" in result
    assert "'show snmp user'" in result
    _assert_no_secret(result, audit_log)


def test_snmp_community_create_refuses_unparseable_user_list(
    community_env: str, audit_log
) -> None:
    switch = _CommunitySwitch()
    show = switch.show
    switch.show = lambda conn, command: (  # type: ignore[method-assign]
        "Name  Auth\nnoAuthUser  none" if command == READBACK_SNMP_USER else show(conn, command)
    )
    result = _create_on(switch)
    assert switch.sent == []
    assert result.startswith("Rejected:")
    assert "show snmp user" in result
    _assert_no_secret(result, audit_log)


def test_snmp_community_create_flags_v3_group_of_user(community_env: str, audit_log) -> None:
    switch = _CommunitySwitch(
        extra_group="Security Model : v3\nSecurity Name  : ifmibsec\nGroup Name     : other\n"
    )
    result = _create_on(switch)
    assert result.startswith("Error: Configuration was sent, verification failed:")
    assert "security model v3" in result
    _assert_no_secret(result, audit_log)


@pytest.mark.parametrize(
    ("users", "steps"), [((), 4), (("ifmibsec",), 3)], ids=["new_user", "existing_user"]
)
def test_snmp_community_create_dry_run_lists_all_steps(
    community_env: str, audit_log, users: tuple[str, ...], steps: int
) -> None:
    switch = _CommunitySwitch(users=users)
    result = _create_on(switch, dry_run=True)
    commands = json.loads(result)["commands"]
    assert len(commands) == steps
    assert (USER_CMD in commands) is (steps == 4)
    assert switch.sent == []
    _assert_no_secret(result, audit_log)


REJECTION_SECRET = "HaIfMibComm9xLongx42"
MARKER_MESSAGE = "% Invalid input detected at '^' marker."


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (
            (
                "sw(config)# snmp community name HaIfMibC\r\n"
                "omm9xLongx42 security ifmibsec\r\n"
                f"{MARKER_MESSAGE}\r\nsw(config)#"
            ),
            MARKER_MESSAGE,
        ),
        ("LGS328PC(config)#% Invalid Input", "% Invalid Input"),
        (f"% Name {REJECTION_SECRET} already exists", "% Name [REDACTED] already exists"),
        ("% mibcomm bad", None),
        ("% Incomplete command", "% Incomplete command"),
        ("% Entry 'foo9' does NOT exist", "% Entry [REDACTED] does NOT exist"),
        ("name HaIfMibComm9x % Wrong value", "% Wrong value"),
        ("Error: nope", None),
        (
            "% Name HaI\r\nfMibComm9xLongx42 exists",
            "% Name [REDACTED]",
        ),
        ("% Name H.", "% Name [REDACTED]"),
    ],
)
def test_safe_rejection_message(output: str, expected: str | None) -> None:
    from lgs_switch_mcp.validation import safe_rejection_message

    commands = [f"snmp community name {REJECTION_SECRET} security ifmibsec"]
    assert safe_rejection_message(output, commands) == expected


def test_safe_rejection_message_keeps_fixed_phrase_with_short_overlap() -> None:
    from lgs_switch_mcp.validation import safe_rejection_message

    commands = ["snmp community name Zatxqwvkz7 security ifmibsec"]
    assert safe_rejection_message(MARKER_MESSAGE, commands) == MARKER_MESSAGE


def _reject_community_step(
    monkeypatch: pytest.MonkeyPatch, device_message: str
) -> str:
    monkeypatch.setenv("SWITCH_SNMP_COMMUNITY", REJECTION_SECRET)

    def cfg(cmds: list[str]) -> str:
        if "community" not in cmds[-1]:
            return ""
        return f"sw(config)# {cmds[-1]}\r\n{device_message}\r\nsw(config)#"

    return _run_snmp_tool(
        "snmp_community_create",
        _FakeConn(cfg),
        {READBACK_SNMP_VIEW: VIEW_SHOW_RESTRICTED},
        "ifmib",
        "ro",
    )


def test_community_rejection_shows_device_message(
    community_env: str, audit_log, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _reject_community_step(monkeypatch, "% Invalid input")
    audit = audit_log.read_text(encoding="utf-8")
    for text in (result, audit):
        assert "Device message: % Invalid input (" in text
        assert not _secret_in(text, REJECTION_SECRET)


def test_community_rejection_stays_hidden_without_safe_message(
    community_env: str, audit_log, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _reject_community_step(monkeypatch, "% mibcomm bad")
    audit = audit_log.read_text(encoding="utf-8")
    assert (
        "Device rejected the configuration sequence. The device output is "
        "omitted because the sequence may include a community string."
    ) in result
    for text in (result, audit):
        assert "mibcomm" not in text
        assert not _secret_in(text, REJECTION_SECRET)
