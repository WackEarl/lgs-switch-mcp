# lgs-switch-mcp

[![CI](https://github.com/WackEarl/lgs-switch-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/WackEarl/lgs-switch-mcp/actions/workflows/ci.yml)

stdio MCP server for a single Linksys LGS-series switch (developed against the
LGS328PC CLI). Previously published as `netmiko-mcp-linksys`. The GitHub
repository is [WackEarl/lgs-switch-mcp](https://github.com/WackEarl/lgs-switch-mcp)
(the previous path redirects).

This project is a separate wrapper, based on [netmiko](https://github.com/ktbyers/netmiko)
and [netmiko-mcp](https://github.com/ktbyers/netmiko_mcp) by Kirk Byers. The `show`
tool reuses netmiko-mcp's command filter (`netmiko_mcp.security.validate_command`)
and the same allow/deny list format (`commands.yml`). Configuration tools send
only fixed command sequences built by this wrapper; the model never supplies
free-form config. See [Credits](#credits).

**Current version: 0.4.3.** Read tools return parsed JSON and masked config
reads; the write tools are narrow, default to `dry_run=true` and refuse
protected ports; SNMP setup tools are unlock-gated. Developed and live-tested
on an LGS328PC with firmware 1.01.02.02, see the
[live tests](docs/live-tests.md). What changed in each version is in the
[CHANGELOG](CHANGELOG.md).

## Install

The intended way to run this server is the packaged entrypoint, pinned to a
tag:

```bash
uvx --from git+https://github.com/WackEarl/lgs-switch-mcp@v0.4.3 lgs-switch-mcp
```

From a local checkout:

```bash
uvx --from /path/to/lgs-switch-mcp lgs-switch-mcp
```

The previous command name `netmiko-mcp-linksys` still works and prints a
deprecation warning.

The process speaks MCP over stdio. It does **not** open an SSH session at
startup; a connection is made only when a tool is called.

`paramiko==4.0.0` is intentional. The target switch speaks `ssh-rsa` with
SHA-1; paramiko 5.x rejects that host-key algorithm.

A compatibility shim, `lgs_mcp.py`, exists only for the older hub invocation
`python /config/netmiko/lgs_mcp.py`. That file is not a standalone
implementation: it imports `lgs_switch_mcp` (the previous
`netmiko_mcp_linksys` import still works as a deprecated alias). Prefer the
`uvx --from ... lgs-switch-mcp` entry above. If you must keep the old
command, add `--with git+https://github.com/WackEarl/lgs-switch-mcp@v0.4.3`
so the package is installed in that environment.

## Configuration

### Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `SWITCH_HOST` | yes (at tool call) | Switch IP or hostname. |
| `SWITCH_USER` | yes (at tool call) | SSH username. |
| `SWITCH_PASSWORD` | yes (at tool call) | SSH password. Never logged or returned. |
| `SWITCH_SNMP_COMMUNITY` | yes before `snmp_community_create` / `snmp_community_remove` | SNMPv2c community string for the new, non-default community. Never a tool argument, never logged or returned (shown as `[REDACTED]`). Must not be `public` or `private`; 8–32 characters from `[A-Za-z0-9_]` (no dots or dashes). `snmp_community_create` also refuses `_`, because the switch rejected it in a view name. An invalid value is not used for redaction. |
| `SWITCH_SNMP_WRITE_ENABLED` | yes (`1`) before any SNMP write tool | Hard gate, **off by default**. SNMP write tools refuse unless this is exactly `1`. Leave it unset until the remaining unconfirmed CLI (community create/remove) has been verified live. |
| `SWITCH_DEVICE_TYPE` | no | netmiko device type. Default: `cisco_s300`. |
| `SWITCH_KNOWN_HOSTS` | yes (at tool call) | Path to an OpenSSH `known_hosts` file with the switch host key. System host keys are not used. |
| `SWITCH_PROTECTED_PORTS` | yes before any port write | Comma-separated ports (e.g. `0/10,0/24`). `port_disable` and `poe_disable` refuse them; every other port write tool except `port_enable` and `poe_enable` refuses them in every direction (`port_set_description`, `port_security_set`, `storm_control_set`, `rate_limit_set`, `poe_cycle`, `cable_diag`, `clear_counters(port)`). The configured list is shown in the descriptions of the port write tools. If this variable is unset, empty, or contains an invalid port, those tools fail closed (every port is refused). |
| `SWITCH_CAUTION_PORTS` | no | Comma-separated ports (e.g. `0/15`) where every port write tool needs `confirm_caution_port=true`. The flag is recorded in the audit log; the list is shown in the tool descriptions. Unset means no caution ports; an invalid entry refuses all port writes (fail-closed). |
| `SWITCH_SYSLOG_ALLOWED` | yes before `syslog_set` | Comma-separated IPv4 addresses that `syslog_set` may configure as a syslog target. There is no free value: unset, empty, or invalid refuses `syslog_set`. |
| `SWITCH_BACKUP_DIR` | no | Directory for masked config backups and pre-write snapshots. Default `/data/netmiko/backups` (created with mode `0700`, files `0600`). |
| `SWITCH_STATE_DIR` | no | Directory for small state files (`counters_delta` baseline). Default `/data/netmiko/state`. |
| `SWITCH_PRE_WRITE_SNAPSHOT` | no | `required` (default): a real write first stores a masked running-config snapshot and is refused if that fails. `best-effort`: write anyway and report the failure. `off`: no snapshot. `save_config` stores the masked running-config it saves under the same rule (the LGS cannot show its startup-config). The running-config for the snapshot comes from the background dump (see `config_read`): a slow dump answers `Pending: …` and nothing is sent; call again to write. |
| `NETMIKO_MCP_COMMAND_FILE` | yes for `show`, `port_overview` and the parsed read tools | Path to a `commands.yml` allow/deny list. See `examples/commands.yml`. Restart the server after edits (`lru_cache`). |
| `SWITCH_AUDIT_LOG` | no (recommended) | If set, append JSON lines per tool call: a `"phase": "start"` line with a `call_id` before the tool runs, and the result line with the same `call_id` and `duration_ms`. A start line without a result marks a call that was cut off (hub timeout such as MCP error `-32001`, server restart); `audit_tail` lists it as `unfinished`. The file is created with mode `0600`. Passwords are redacted from parameters and results. There is no default path; unset means no audit (warned at startup). An unwritable path does not break tools: a warning goes to stderr and the result gets an `audit_warning:` line. |
| `SWITCH_READ_TIMEOUT` | no | Seconds without new output before a command is given up. Also passed to netmiko as `read_timeout_override` (cut to the call budget left). Default `60`, range `1`–`600`. |
| `SWITCH_CALL_BUDGET` | no | Wall-clock seconds one tool call may spend on the switch: waiting for the session lock, connecting and every command. Default `45`, range `5`–`600`. When it runs out the call ends with a tool error; the SSH session is aborted (Ctrl-C), logged out and closed, and the reconnect cooldown starts (`SWITCH_COOLDOWN_BASE`). Keep it about 15 s below the caller's request timeout: MCP clients give up after 60 s by default (MCP error `-32001`); the hub's own `MCP_CALL_TIMEOUT_MS` defaults to 300 s. Applying writes (`dry_run=false`) are not cut by it (a write must not stop between sending and its read-back); they still wait at most one budget for the session lock. |
| `SWITCH_SESSION_IDLE` | no | Seconds a clean SSH session is kept open for the next call, then logged out with `exit`. Default `10`, range `0`–`300`; `0` logs out after every call. There is never more than one SSH session to the switch (tool calls and the background config dump share it). |
| `SWITCH_LOGOUT_TIMEOUT` | no | Seconds the switch gets to close the channel after `exit`; after that the transport is closed hard. Default `3`, range `0.5`–`30`. |
| `SWITCH_COOLDOWN_BASE` | no | Reconnect protection. After a command timeout or a failed or slow connect, no new SSH connection is opened for this many seconds; the call answers `Switch cooling down …; retry in Ns` at once. The cooldown doubles with every further failure in a row and resets after a successful call. Stored in `SWITCH_STATE_DIR/ssh-breaker.json`, so a server restart keeps it. Default `30`, range `0`–`3600`; `0` turns it off. Nothing retries automatically. |
| `SWITCH_COOLDOWN_MAX` | no | Ceiling of the doubling cooldown. Default `600`, range `1`–`86400`. |
| `SWITCH_CONFIG_DUMP_TIMEOUT` | no | Limit in seconds for one background running-config dump (`config_read`, `config_backup`, `config_diff`). Default `240`, range `30`–`600`. See `config_read`. |
| `SWITCH_PAGING_OFF` | no | `1` (default) sends `configure terminal` / `set cli pagination off` / `end` at session start, best effort. `0` skips it; the pager loop handles paging either way. |
| `SWITCH_SESSION_LOG` | no | Debug only. If set, netmiko appends a session log there (mode `0600`). netmiko masks the password (`no_log`) and only channel reads are recorded. The log does contain full show output (MAC/ARP tables, descriptions); unset it after debugging. An unwritable path disables the log with a warning. |

Python 3.12 or newer is required.

### mcp-hub entry snippet

Secrets stay in hub template variables. Write tools are gated by the hub
`unlock` feature (0.12+); `maxMinutes: 0` means every call needs a fresh
approval. See [Unlock classes](#unlock-classes-proposal) for the
proposed per-tool classes; the snippet below gates every write tool with
`maxMinutes: 0`, which is the safe default for a hub that supports only
one unlock block per server. Keep `SWITCH_SNMP_WRITE_ENABLED` unset (the tools refuse)
until the community-create syntax has been confirmed live; only then set it to `1` in the
hub env (shown below as the value to use after that confirmation). Fill `SWITCH_PROTECTED_PORTS` after the first read test —
until it is set to a valid list, disable and PoE-off are refused.

The snippet below is the current production pin (`@v0.4.3` and the new
command name). The previous command `netmiko-mcp-linksys` remains a
deprecated alias.

```json
{
  "switch": {
    "command": "uvx",
    "args": [
      "--python", "3.12",
      "--from", "git+https://github.com/WackEarl/lgs-switch-mcp@v0.4.3",
      "lgs-switch-mcp"
    ],
    "env": {
      "SWITCH_HOST": "192.0.2.10",
      "SWITCH_USER": "${SWITCH_USER}",
      "SWITCH_PASSWORD": "${SWITCH_PASSWORD}",
      "SWITCH_SNMP_COMMUNITY": "${SWITCH_SNMP_COMMUNITY}",
      "SWITCH_SNMP_WRITE_ENABLED": "1",
      "SWITCH_DEVICE_TYPE": "cisco_s300",
      "SWITCH_KNOWN_HOSTS": "/config/netmiko/known_hosts",
      "SWITCH_PROTECTED_PORTS": "<uplink and management ports, e.g. 0/24>",
      "SWITCH_CAUTION_PORTS": "<ports that need confirm_caution_port, e.g. 0/15>",
      "SWITCH_SYSLOG_ALLOWED": "<syslog receiver IPv4, e.g. 192.0.2.20>",
      "SWITCH_BACKUP_DIR": "/data/netmiko/backups",
      "SWITCH_STATE_DIR": "/data/netmiko/state",
      "SWITCH_PRE_WRITE_SNAPSHOT": "required",
      "NETMIKO_MCP_COMMAND_FILE": "/config/netmiko/commands.yml",
      "SWITCH_AUDIT_LOG": "/data/netmiko/switch-audit.log",
      "SWITCH_READ_TIMEOUT": "60",
      "SWITCH_CALL_BUDGET": "45",
      "SWITCH_SESSION_IDLE": "10",
      "SWITCH_LOGOUT_TIMEOUT": "3",
      "SWITCH_COOLDOWN_BASE": "30",
      "SWITCH_COOLDOWN_MAX": "600",
      "UV_CACHE_DIR": "/data/uv-cache",
      "UV_PYTHON_INSTALL_DIR": "/data/uv-python",
      "UV_TOOL_DIR": "/data/uv-tools",
      "PATH": "/usr/local/bin:/usr/bin:/bin",
      "HOME": "/home/node"
    },
    "unlock": {
      "tools": [
        "save_config",
        "mgmt_services_set",
        "snmp_view_create",
        "snmp_write_view_create",
        "snmp_community_create",
        "snmp_community_remove",
        "snmp_user_remove",
        "port_disable",
        "poe_disable",
        "poe_cycle",
        "port_security_set",
        "storm_control_set",
        "rate_limit_set",
        "cable_diag",
        "syslog_set",
        "clear_counters",
        "system_identity_set"
      ],
      "maxMinutes": 0
    }
  }
}
```

Paths under `/config` are read-only inside the hub container; put the audit
log, the backup and state directories (and an optional
`SWITCH_SESSION_LOG`) under `/data`.

Free (not gated): `show`, `port_overview`, all parsed read tools,
`config_read`, `config_backup`, `config_diff`, `audit_tail`, `show_help`,
`port_set_description`, `port_enable`, `poe_enable`.

### Unlock classes (proposal)

The hub locks per tool, not per parameter; that is why 0.3.0 splits
`port_set_admin_state` / `poe_set` into enable and disable tools. Proposed
classes for the hub entry (needs a hub that supports more than one
unlock block per server; until then use `maxMinutes: 0` for all):

| Class | Tools |
| --- | --- |
| Free | all read tools except `cable_diag`; `port_set_description`, `port_enable`, `poe_enable` |
| Unlock, short slot (about 15 minutes) | `syslog_set`, `port_security_set`, `storm_control_set`, `poe_cycle`, `cable_diag`, `clear_counters`, `system_identity_set`, `rate_limit_set`, `port_disable`, `poe_disable` |
| Unlock, `maxMinutes: 0` (every call) | `save_config`, `mgmt_services_set`, the five SNMP tools |

A dry run of a gated tool also needs the unlock, because the hub cannot
see the `dry_run` parameter. That is intended: the dry run reads the
device.

Copy `examples/commands.yml` to `NETMIKO_MCP_COMMAND_FILE`. Create
`SWITCH_KNOWN_HOSTS` yourself from a verified host key; do not use
`examples/known_hosts` as-is (it is a placeholder, not a real key).

### Paging

The LGS CLI (ISS-based firmware) pages long output. netmiko's `cisco_s300`
driver sends `terminal datadump`, which this firmware does not honour, and
`set cli pagination off` is rejected in privileged exec. This package
therefore:

1. Tries `set cli pagination off` in Global Configuration mode
   (`configure terminal` … `end`) at the start of each session, best effort.
   A rejection only logs one warning. The setting is a CLI display option; it
   would only persist if `save_config` is run afterwards. Set
   `SWITCH_PAGING_OFF=0` to skip it.
2. Runs every exec command (`show`, read-backs, `save`) through its own read
   loop: when the last visible line is a pager prompt (`--More--`,
   `-- More --`, `--More-- (NN%)`, `More: <space>, Quit: q …`,
   `<--- More --->`, `Press any key to continue`) it sends one space, and it
   finishes on the real prompt (`<hostname>#`). Pager text, backspaces, ANSI
   sequences, orphaned ESC bytes, other control characters, the command echo,
   and the trailing prompt are stripped. Blank lines directly before or after
   a page break (the pager's erase sequence, which netmiko turns into
   newlines, and trailing blanks at the end of a page) are dropped; blank
   lines elsewhere in the output are kept.
3. Gives up after `SWITCH_READ_TIMEOUT` seconds without new output. The error
   contains the last visible line, so an unknown pager prompt can be added.
4. For `save` only: if the last visible line ends in a Y/N confirmation
   (`(y/n)`, `[Y/N]`, `(yes/no)`, optionally followed by `:` or `?`), it
   answers `y` once. A second confirmation is not answered and fails. Any
   other prompt (for example `Are you sure?` or `[confirm]`) is not
   answered and runs into the timeout; `save_config` then reports that
   whether startup-config was written is unknown. `show` and read-backs
   never answer a confirmation. The real LGS328PC save prompt is **not
   live-confirmed** ([#4](https://github.com/WackEarl/lgs-switch-mcp/issues/4)).

## Tools

| Tool | Effect | Saved? |
| --- | --- | --- |
| `show(command)` | Allow-listed show command via `netmiko_mcp.security.validate_command`, then `send_command`. Pipe, semicolon, and newlines are rejected. Deny wins. | n/a |
| `port_overview()` | Read-only bundle of `show system information`, `show vlan`, `show power inline`, and `show interfaces`, each passed through the same command filter, run in one SSH session. If one command fails, the remaining ones are not sent and are listed as not run. | n/a |
| `port_enable(port, confirm_caution_port=False, dry_run=True)` | `interface gigabitethernet 0/N` then `no shutdown`. Allowed on protected ports. Replaces `port_set_admin_state(enabled=True)`. | no |
| `port_disable(port, confirm_caution_port=False, dry_run=True)` | `interface gigabitethernet 0/N` then `shutdown`. Protected ports refused (fail-closed). Replaces `port_set_admin_state(enabled=False)`. | no |
| `poe_enable(port, …)` / `poe_disable(port, …)` | `power inline enable` / `power inline disable`. PoE ports: `0/1`–`0/24`. `poe_disable` refuses protected ports. Replace `poe_set`. | no |
| `port_set_description(port, text?, confirm_caution_port=False, dry_run=True)` | `description "<text>"` (always quoted, the LGS CLI takes only one word unquoted) or `no description` when `text` is omitted. Protected ports refused (fail-closed), caution ports need `confirm_caution_port=true` (0.3.1). The result includes an informational read-back note (verified, quoted, empty, probably truncated, or could not verify). | no |
| `save_config(dry_run=True)` | The LGS cannot show its startup-config. Dry run: masked diff from the running-config stored at the last save through this server to the current running-config, and the `Config Save Status`. Real: stores the masked running-config that is saved (`SWITCH_BACKUP_DIR`, tag `pre-save`; refused if that fails while `SWITCH_PRE_WRITE_SNAPSHOT=required`), sends privileged exec `save`, returns the diff to the previous save copy and the `Config Save Status`. Gate with hub `unlock`. | yes |
| `snmp_view_create(view_name, subtree)` | Add one **included** subtree from a fixed OID allowlist (`interfaces`, `ifmib`, `power-ethernet`) to a **read** view. Refused for a view that is used as a write view or holds a writable column or an excluded entry. Gate with hub `unlock` and `SWITCH_SNMP_WRITE_ENABLED=1`. **Not live-confirmed.** | no |
| `snmp_write_view_create(view_name, subtree)` | Add one writable column to a **write** view: `ifAdminStatus` (`1.3.6.1.2.1.2.2.1.7`), `ifAlias` (`1.3.6.1.2.1.31.1.1.1.18`) or `pethPsePortAdminEnable` (`1.3.6.1.2.1.105.1.1.1.3`, PoE on/off). One `snmp view <view> <column> included` line, sent with a `%` error check and verified in `show snmp viewtree`; on failure it is removed again (see below). Whole MIB subtrees are never allowed. **No per-port exclusions:** the column is writable for every port, protected ports included. Gate with hub `unlock` and `SWITCH_SNMP_WRITE_ENABLED=1`. **Create and viewtree read-back live-confirmed; rollback (`no snmp view`) is not.** | no |
| `snmp_community_create(view_name, access, write_view=None)` | Create a v2c community from `SWITCH_SNMP_COMMUNITY` bound to an existing restricted read view (`view_name`). `ro`: write view `none`. `rw`: requires a separate `write_view` that passes the write-view check (only writable columns). The secret is never a tool argument. Gate with hub `unlock` and `SWITCH_SNMP_WRITE_ENABLED=1`. **Not live-confirmed.** | no |
| `snmp_community_remove(name)` | Remove `public` or `private` only, and only after the configured community is verified present with a restricted view. Never removes the configured community. Gate with hub `unlock` and `SWITCH_SNMP_WRITE_ENABLED=1`. **Not live-confirmed.** | no |
| `snmp_user_remove(name)` | Remove `noAuthUser` only. Gate with hub `unlock` and `SWITCH_SNMP_WRITE_ENABLED=1`. **Not live-confirmed.** | no |

All SNMP tools also take `dry_run=True` (default): the read-only
prechecks run and the commands of the first configuration step are
returned; nothing is sent.

New in 0.3.0, read-only (JSON output, `include_raw=true` adds the
redacted device text where offered):

| Tool | Reads |
| --- | --- |
| `health_summary(log_entries=10)` | One session: `show system information` (uptime, Config Save Status), `show power detail` (budget, consumption), `show power inline` (W per port), `show interfaces status` (up/down, speed, duplex), `show interfaces counters` (only ports with error/discard counters > 0), `show logging` (last entries); `show device temperature`, `show system fan status`, `show system utilization` (0.3.1, `environment`, only if allow-listed; a missing one is named in `environment_skipped`). |
| `port_status()` | Per port: link, speed, duplex, description, VLANs, PoE (W/class/status), LLDP neighbor. |
| `port_counters(port?)` | `show interfaces counters`, all ports or one. |
| `counters_delta(port?)` | Difference since the previous call (baseline in `SWITCH_STATE_DIR`); `new_errors` lists growing error/discard counters. The first call stores the baseline. |
| `mac_table(port?, mac?)` | `show mac-address-table` and `count`, filtered by port or MAC. If the listing (with its own total line) and the count differ, `count_note` says so. |
| `lldp_neighbors()` | `show lldp neighbors`. |
| `poe_status()` | `show power detail` and `show power inline`. On the LGS328PC `admin` is the `State` column and `auto_class` is derived from the Power Limit Type (`Enabled` for `Auto Class`). |
| `config_read(source="running")` | Masked `show current running-config`. `source="startup"` answers `Not available:` (the LGS has no show command for the startup-config). Stays denied for `show`. The dump runs in the background (limit `SWITCH_CONFIG_DUMP_TIMEOUT`): if it is not done within the call budget the answer is `Pending: …`, and the next `config_read`, `config_backup` or `config_diff` within 5 minutes gets the finished dump once (`read_at`, `dump_seconds`, `age_seconds`). A dump from before a configuration change through this server is never handed out. On an LGS328PC a dump takes about 3 minutes; until it ends, other switch calls answer `Switch session busy` after their call budget, and nothing is sent for them. |
| `config_backup(source="running", tag?)` | Stores the masked running-config as `SWITCH_BACKUP_DIR/YYYY-MM-DD_HHMM_running[_tag].cfg`; returns path, SHA256 and the diff to the previous running backup. |
| `config_diff()` | Masked diff from the running-config stored by the last `save_config` through this server (tag `pre-save`) to the current running-config, plus `Config Save Status`. Without such a copy only the status is returned. Saves made elsewhere are not seen. |
| `audit_tail(n=50)` | Last `n` (1–500) audit entries, redacted again on read; finished calls carry `duration_ms`, calls without a result are listed as `unfinished` with `age_ms` since their start. |
| `show_help(prefix="")` | Types `show <prefix> ?`, reads the help listing, clears the line with Ctrl-U. Nothing is executed. `prefix`: up to five words from `[a-z0-9-]`. `keyword  description` help lines without a sensitive word are not treated as config lines (0.3.1); everything else is redacted as usual. |

New in 0.3.0, writes (all `dry_run=True` by default, none saves):

| Tool | CLI (LGS ISS manual) |
| --- | --- |
| `port_security_set(port, limit?, …)` | `port-security <1-256>` / `no port-security` (interface). Read-back `show interface port-security gigabitethernet 0/N`. |
| `storm_control_set(port, storm_type, level_pps?, …)` | `storm-control {broadcast\|unknown-multicast\|dlf} level <pps>` / `no storm-control <type> level`. Read-back: the interface block of the masked running-config. |
| `rate_limit_set(port, direction, kbps?, …)` | `rate-limit {input\|output} <1-80000000>` / `no rate-limit <direction>`. Read-back: interface block. |
| `poe_cycle(port, off_seconds=5, …)` | `power inline disable`, wait 2–60 s, `power inline enable`, in one session. PoE is switched on again in a `finally`, with one retry in a new session; if both fail the result says the port may be left disabled. |
| `cable_diag(port, …)` | `show interface cable-diag gigabitethernet 0/N` (stays denied for `show`). Active test: may drop the link for a few seconds. |
| `syslog_set(server_ip, port=514, facility="local0", severity="informational", enabled=True)` | `logging-server facility <f> severity <s> ipv4 <ip> port <p>`, `logging-service enable`, `logging severity <s>`; `enabled=false` sends `no logging-server …` with the same arguments. `server_ip` only from `SWITCH_SYSLOG_ALLOWED`. Severity keywords: `emergencies`, `alerts`, `critical`, `errors`, `warnings`, `notification`, `informational`, `debugging`. |
| `mgmt_services_set(http?, https?, disable_telnet=False)` | `set ip http {enable\|disable}`, `ip http secure server` / `no ip http secure server`, `no ip telnet service`. SSH cannot be changed, Telnet cannot be enabled. HTTP is disabled only after HTTPS reads back `Enabled` in the same session; HTTP and HTTPS cannot both be disabled in one call. |
| `clear_counters(port?, …)` | Privileged exec `clear counters [gigabitethernet 0/N]`. Resets the `counters_delta` baseline. |
| `system_identity_set(location?, contact?, name?)` | `system location`, `system contact` (values `[A-Za-z0-9 ._-]`, quoted when they contain a space), `set switch-name` (no spaces; sent last, the prompt is re-detected). |

Port write tools take `confirm_caution_port` (see `SWITCH_CAUTION_PORTS`).
Single ports only; `interface range` is not supported.

There are no VLAN, reboot, or reset tools.

Port format: `0/1` … `0/28` (no leading zeros). PoE: `0/1` … `0/24`.
The interface prefix the switch prints is accepted and normalised before
any check: `Gi0/15`, `gi 0/15` and `GigabitEthernet0/15` become `0/15`
(protected and caution ports apply to the normalised port).
Descriptions: 1–32 characters from `[A-Za-z0-9 ._-]`, with no leading or
trailing spaces. Quotes are not allowed in the input, so the wrapper's
own quoting cannot be broken out of.

The SNMP tools, their command sequences, checks and limits are described in
[docs/snmp.md](docs/snmp.md).

## Security

- **Default deny** for `show`. Only commands listed in `allowed_commands` run;
  `denied_commands` always wins. The allow list does not expand abbreviations
  (`sh sys info` is not `show system information`). See the netmiko-mcp 0.3.0 validator docs.
  Rejections from the `show` tool name the reason (`DENY_MATCH`,
  `NO_ALLOW_MATCH`, …). For `show version` and bare prefixes such as
  `show system` the message also names the complete allowed command.
  The wrapper also rejects `|`, `;`, and newlines before that filter runs
  (`allow_pipe` is not honoured).
- **No free-form config.** Interface commands are built only by this package.
  The only other config sequence is the fixed best-effort
  `set cli pagination off` at session start (see [Paging](#paging)).
- **No VLAN, reboot, or reset tools.**
- **Protected ports, fail-closed.** `SWITCH_PROTECTED_PORTS` blocks
  `port_disable` and `poe_disable`, and every direction of the other port
  write tools (port security, storm control, rate limit, PoE cycle, cable
  diagnostics, clear counters on a named port) and, since 0.3.1,
  `port_set_description`. `port_enable` and `poe_enable` stay allowed. If
  the variable is
  unset, empty, or contains an invalid port identifier, those tools refuse
  every port.
- **Caution ports.** `SWITCH_CAUTION_PORTS` ports need
  `confirm_caution_port=true` for every port write (the description
  included since 0.3.1); the flag is in the audit log.
- **Dry run by default.** Every write tool (including `save_config` and the
  SNMP tools) defaults to `dry_run=true`: it returns the exact CLI lines,
  the current state and the expected state, and sends nothing.
- **Snapshot, error check, diff.** A real write stores a masked
  running-config snapshot first (`SWITCH_PRE_WRITE_SNAPSHOT`; not for
  `poe_cycle`, `cable_diag` and `clear_counters`, which leave the config
  unchanged), sends with
  `%` as netmiko `error_pattern` (it stops at the first rejected line),
  reads the state back and returns a before/after diff.
- **Host-key pinning.** `ssh_strict=True`, `system_host_keys=False`,
  `use_keys=False`, `allow_agent=False`, key file from `SWITCH_KNOWN_HOSTS`.
- **No connection at startup.** Missing or dummy environment is enough for
  `initialize` and `tools/list`.
- **One session per tool call**, serialized with a process-wide lock.
- **No automatic save.** Running-config changes die on reboot until
  `save_config`. In the hub, `save_config` and the SNMP write tools
  must be gated by `unlock`.
- **Audit log** records time, tool, parameters, allow/deny, and a short
  result (`ok`, `dry run`, or the error), plus a start line per call so a
  call cut off by a hub timeout or restart stays visible. Passwords are redacted from
  parameters, results, and error text (`***`). The SNMP community
  (`SWITCH_SNMP_COMMUNITY`) is redacted as `[REDACTED]`, including
  `show snmp community` listings.
- **Fail-closed redaction of device text** (0.3.0). On top of the exact
  secrets above, all device output (tool results, config backups and
  snapshots, error text, session log) goes through line rules: PEM blocks
  and long key blobs are removed; `snmp community|targetparams|group|user`
  lines keep only their keywords (SNMPv3 auth/priv keys masked);
  `password|secret|key <value>` is masked to the end of the line;
  `Label : value` lines whose label names a secret keep only status
  vocabulary (Enabled, MD5, None, …). Any other line that still contains
  `password|key|secret|community|auth|priv` is replaced by
  `[REDACTED-LINE]`. `show radius server` is strict: only `Label : value`
  lines survive, other lines become `[REDACTED-LINE]` (lines are replaced,
  never dropped, so an empty result means the device printed nothing).
  Parsers run on redacted text.
  Audit failures never abort a tool; they are reported on stderr and as an
  `audit_warning:` line in the result.
- **paramiko 4.0.0** for `ssh-rsa`/SHA-1 host keys. Do not bump to 5.x
  without a live SSH check.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/snmp.md](docs/snmp.md) | SNMP tools: CLI syntax, read/write view split, PoE, protected ports |
| [docs/live-tests.md](docs/live-tests.md) | Retests, live test, live-test status and checklist |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |

## Development

```bash
uv sync --extra dev
uv run --extra dev pytest
```

Pinned runtime dependencies: `netmiko==4.8.0`, `paramiko==4.0.0`,
`netmiko-mcp==0.3.0`, `mcp==2.3.0`.

## Credits

This repository's own code is licensed under the MIT License (`LICENSE`).
It is not a fork of the projects below. It depends on them at runtime and
follows netmiko-mcp's `commands.yml` format; their sources are not vendored
here. Copyright notices are also in `NOTICE`.

- [netmiko](https://github.com/ktbyers/netmiko) by Kirk Byers, MIT License
- [netmiko-mcp](https://github.com/ktbyers/netmiko_mcp) by Kirk Byers, Apache License 2.0

## License

[MIT](LICENSE); notices of the projects used are in [NOTICE](NOTICE).
