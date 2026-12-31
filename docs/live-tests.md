# Live tests

Open and done checks on the real switch, by the network admin.

## Retest 0.3.2 (network admin)

1. `config_read()`: masked running-config, or `Pending` first and the
   result on the next call. No hub timeout. Then `config_backup()` and
   `config_diff()`.
2. `show users`: a result or a tool error within about 45 s, no `-32001`;
   right after it `show clock` works.
3. `health_summary`: `environment.fan` present (deployed `commands.yml`
   needs `show system fan status`), or `environment_skipped` says why.
4. `poe_status`: `admin` and `auto_class` filled.
5. `port_counters(port="Gi0/15")` works like `port="0/15"`; write tools
   with `dry_run=true` refuse `Gi0/10` and `Gi0/24` as protected ports.
6. `audit_tail`: finished calls with `duration_ms`, cut-off ones as
   `unfinished` with `age_ms`.
7. Sessions: restart the MCP server once after the update so SSH
   sessions left by 0.3.1 are gone, and check in the switch's web UI
   that no old SSH sessions remain. Two read calls within 10 s use one
   login (audit log, switch log); about 10 s after the last call the
   session is gone again.
8. Cooldown: one `show users` that runs into the call budget is
   followed by `Switch cooling down …; retry in 30s` for the next call,
   without a new login. After the cooldown one call works again.

## Retest 0.3.1 (network admin)

1. `config_read()` returns the masked running-config; `config_read("startup")`
   answers `Not available`. No secret visible in the config.
2. `config_backup()`, then `config_diff()` (no baseline yet: only the status).
3. `poe_status`, `health_summary`, `port_status` with `include_raw=true`:
   PoE ports, VLANs and `environment` filled, `parse_warnings` empty.
4. `show monitor all`, `show priority-map in-priority-type vlanPri` (and
   `ipDscp`), `show device temperature`, `show system fan status`, `show
   system utilization`; `show
   version` is refused.
5. `show_help("")`: no `[REDACTED-LINE]` between `security-suite` and
   `snmp-server`.
6. `audit_tail`: start and result lines folded, `duration_ms` present.
7. The write checks 7–13 of the 0.3.0 list below (not run yet), including
   `save_config` (now: stored copy and diff to the previous save).

## Live test 0.3.0 (network admin)

Results of the first check (read tools only) are in the
[CHANGELOG](../CHANGELOG.md) for 0.3.1; points 7–13 are still open. The original list, in this order:

1. `show running-config` and `show startup-config` exist (`config_read`
   for both). Result: only `show current running-config` exists, no
   startup show (fixed in 0.3.1).
2. `config_read` output: no secret is visible (communities, SNMPv3 keys,
   user passwords, RADIUS key, certificates); structure stays readable.
3. Parsers against real output: `health_summary`, `port_status`,
   `port_counters`, `mac_table`, `lldp_neighbors`, `poe_status` with
   `include_raw=true`; `parse_warnings` should be empty.
4. New `show` entries from the list above, one by one; especially that
   `show radius server` hides the key.
5. `show_help("")`, `show_help("interfaces")`: help listing comes back,
   the prompt is clean afterwards, nothing is executed. Then look for
   `show env*`, `show cpu*`, `show memory*`, `show storm-control*`,
   `authorized-manager`.
6. `counters_delta` twice (baseline, then delta).
7. Dry runs of every write tool; then on a free port (e.g. 0/18), with
   `dry_run=false`: `port_security_set` (limit, then off),
   `storm_control_set` (then off), `rate_limit_set` (then off),
   `poe_cycle`, `cable_diag`, `clear_counters("0/18")`. Confirm
   the read-backs and the interface block of the running-config.
8. `syslog_set` to the allow-listed receiver, then `enabled=false`: does
   `no logging-server …` with the full arguments remove the entry?
9. `system_identity_set(location=…, contact=…)`; quoting of values with
   spaces. `name` only if a prompt change is acceptable (the prompt is
   re-detected; a broken session afterwards would show here).
10. `mgmt_services_set(https=true)`, check HTTPS in a browser, then
    `mgmt_services_set(http=false)`; read-back wording of `show ip http
    secure server status` (`Enabled`/`Disabled`).
11. `clear_counters()` without port: does it ask for a confirmation?
12. `save_config(dry_run=true)`, then `dry_run=false`: stored copy of the
    saved running-config, diff and `Config Save Status`; the save prompt (#4).
13. Protected ports: every port write tool except `port_enable` and
    `poe_enable` refuses the protected ports (`port_set_description`
    included since 0.3.1); caution ports need `confirm_caution_port=true`.
14. `audit_tail` shows the calls above, without secrets.

## Live-test status

Confirmed on LGS328PC, firmware 1.01.02.02, in the 0.2.0 live check
(network admin, commit 177dc84, 2026-11-13):

- Device error lines start with `%` (example: `% Invalid input
  detected at '^' marker`).
- `snmp view <view> <column> included` (no mask) is accepted for a
  write-view column such as `1.3.6.1.2.1.105.1.1.1.3` or
  `1.3.6.1.2.1.2.2.1.7`.
- `show snmp viewtree` prints `Subtree OID  : 1.3.6.1.2.1.105.1.1.1.3`
  / `Subtree Mask : 1.1.1.1.1.1.1.1.1.1.1` (one `1` per arc),
  `View Type : Included`, `Storage Type : Non-volatile` immediately
  (no `save_config`), `Row Status : Active`. `show snmp view` is an
  alias of `viewtree`.
- `port_set_admin_state` and `poe_set` (CLI, not SNMP; 0.3.0 replaces
  them with `port_enable` / `port_disable` / `poe_enable` / `poe_disable`
  that send the same commands) worked on a free port (0/18) and were
  reversed.

Not verified in that check:

- The SNMP read/write path through an external client (GET/WALK of
  `1.3.6.1.2.1.105`, SET of `pethPsePortAdminEnable` / `ifAdminStatus`
  / `ifAlias`).
- Community create/remove syntax (the switch lists communities under a
  Community Index, so the ISS form with `index` may be required).
- `no snmp view <view> <oid>` removing exactly one entry.

Confirmed on LGS328PC, firmware 1.01.02.02 (0.1.0 and 0.1.1 live tests):

- paramiko 4.0.0 negotiates `ssh-rsa`/SHA-1; strict host-key check works.
- Login lands directly in privilege 15 (`LGS328PC#`); no enable needed, no
  banner, no second login prompt.
- `show version` does not exist; use `show system information`.
- Bare `show system` is not on the allowlist (incomplete prefixes
  failed live); use `show system information`, `show system fan
  status`, or `show system utilization`.
- Read-back `show power inline gigabitethernet 0/N` works.
- Read-back `show interfaces gigabitethernet 0/N` works; output starts with
  e.g. `Gi0/24 up, line protocol is up (connected)`.
- The pager loop completes long outputs (`show interfaces status`,
  `show power inline`, `show interfaces gigabitethernet 0/24`), tested with
  `SWITCH_PAGING_OFF=0`.
- Error heuristic: after ANSI/control stripping, a line is a failure if it
  contains `%` anywhere (including a same-line prompt such as
  `LGS328PC(config-if)#% Invalid input`), or if — after removing a leading
  prompt (`hostname`, optional `(config…)`, then `#` or `>`) — the remainder
  is not empty, is not one of the commands just sent (compared after
  dropping double quotes and collapsing whitespace), and contains the word
  `Error` or `Invalid` (case-insensitive). Echoed commands such as
  `description "Error LED"` or the unquoted echo `description Error LED`
  are skipped. Invalid commands on this firmware
  return `% Invalid input detected` (confirmed live).
- `description <two words>` unquoted is rejected (`% Invalid input detected`
  at the second word); fixed in 0.1.2 by quoting.

Still to confirm with 0.1.2:

- Quoted `description "<text>"` is accepted and shown without quotes in
  `show interfaces description`. The exact table layout of that command
  is assumed (Cisco/ISS-style fixed-width `Description` column, `Gi0/N`
  rows) and should be confirmed live.
- Page breaks without leftover ESC bytes or blank lines.
- Whether `set cli pagination off` in config mode is accepted.
- The other interface tools (`shutdown`, `power inline …`) and the output of
  `save`, including whether it asks for a confirmation and its exact text
  ([#4](https://github.com/WackEarl/lgs-switch-mcp/issues/4)).
- Hub `unlock` behaviour for `save_config`.

## SNMP live-test checklist (network admin)

Confirmed in the 0.2.0 live check (see [Live-test status](#live-test-status)):

- Refused config lines print an error starting with `%` (`% Invalid
  input detected at '^' marker`).
- `show snmp view` is an alias of `show snmp viewtree`.
- After `snmp_write_view_create`, `show snmp viewtree` prints the column
  OID as given (no leading dot), a mask of one `1` per arc
  (`1.1.1.1.1.1.1.1.1.1.1` for `1.3.6.1.2.1.105.1.1.1.3`), `View Type :
  Included`, and `Storage Type : Non-volatile` immediately, without
  `save_config`. The column is accepted without a mask in the create
  command.

Still unconfirmed:

- Exact syntax: does `snmp community name … security …` work, or is the
  ISS `index` form required? (The switch lists communities under a
  Community Index, so the `index` form may be needed.) Is `notify none`
  / `write none` accepted?
- Storage type of a new group / community and whether `save_config`
  actually persists them (new views are already Non-volatile).
- Whether `enable snmpagent` is required first.
- Is `snmp user <view>sec` (no password) accepted, and does `no snmp
  user <view>sec` remove it?
- Exact `show snmp community` layout (the parser assumes ISS
  `Key: value` blocks separated by `-----`). `show snmp viewtree`,
  `show snmp user`, `show snmp group` (which prints the member as
  `Security Name`) and `show snmp group access` use such blocks.
- Exact spelling of the default communities and of `noAuthUser`.
- SET of `ifAlias` with the new view.
- That `no snmp view <view> <oid>` removes exactly that entry (used
  for rollback; not triggered in the 0.2.0 check).
- That a GET/WALK of `1.3.6.1.2.1.105` works with the community and a
  SET of `pethPsePortAdminEnable` and `ifAdminStatus` works on a free
  port (e.g. 0/18) through an external SNMP client. If PoE SET fails,
  fall back to PoE read-only. Do **not** SET 0/10 or 0/24: nothing at
  SNMP level stops it.
- Confirm leftover `public` / `private` / `noAuthUser` are gone, and
  that the session log and tool output never contain the community.
- Terminal width: `cisco_s300` `session_preparation` already sends
  `terminal width 511`. Confirm that is in effect (no extra width
  command is sent by these tools) and that `snmp community` lines do
  not wrap mid-secret in a way that a later live check would miss.
