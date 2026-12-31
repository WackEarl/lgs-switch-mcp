# SNMP tools

These tools exist so Home Assistant can use a **non-default SNMPv2c
community** that is read-write (or read-only) but restricted to IF-MIB,
and so the default `public` / `private` communities and the default v3
user `noAuthUser` can be removed afterwards. They send only fixed
command sequences; there is no generic SNMP configure tool.

Creating a column in a write view (`snmp view <view> <column>
included`) and reading it back from `show snmp viewtree` were confirmed
in the 0.2.0 live check. **Community create/remove syntax and the SNMP
read/write path through an external client are not live-confirmed.**
`SWITCH_SNMP_WRITE_ENABLED` should stay unset (or anything other than
`1`) until then; the tools fail closed. The
command templates live in `src/lgs_switch_mcp/snmp_cli.py` and
cite their source. The primary source is the official Linksys LGSXXX
CLI User Manual, chapter 19
([MAN_LGSXXX_LNKPG-00878_Rev_A00.pdf](https://downloads.linksys.com/support/assets/others/MAN_LGSXXX_LNKPG-00878_Rev_A00.pdf)):

```
snmp view <ViewName> <OIDTree> included
snmp view <ViewName> <OIDTree> excluded
snmp user <UserName>
snmp group <GroupName> user <UserName> security-model v2c
snmp access <GroupName> v2c read <ReadView> write <WriteView|none> notify none
snmp community name <CommunityName> security <SecurityName>
no snmp community name <CommunityName>
no snmp user <UserName>
show snmp community
show snmp viewtree
show snmp group
show snmp group access
show snmp user
```

View names are compared exactly (case-sensitive). A view name that
differs from an existing view only in letter case (for example `wv` and
`WV`) is refused, because it is not confirmed whether the switch treats
view names case-sensitively.

This is **not** Cisco IOS (`snmp-server community X view V rw`). Generic
Aricent ISS documentation (Super Micro SNMP Configuration Guide, Cisco
Skylight/Flex SNMP commands) often uses `snmp community index <Index>
name <Name> security <Security>` and a `volatile|nonvolatile` storage
flag. The tools use the Linksys form **without** `index` and without
that flag. If the device rejects a command, stop and confirm the ISS
variant live; do not guess.

**No underscores.** On an LGS328PC, `snmp view ha_read 1.3.6.1.2.1.2
included` was rejected with `% Invalid Input`, while the same command with
`haread` was accepted. View names therefore may not contain `_`, the
derived group and security names have no separator, and
`snmp_community_create` refuses a community value that contains `_`
(`snmp_community_remove` and redaction still accept such a value).

`snmp_community_create` sends up to four commands one at a time (`snmp user
<view>sec`, group, access, community) and stops at the first failure. The
error names the step, what was sent before it and that nothing later was
sent. The switch refuses a group for an unknown user, so the user comes
first; if `show snmp user` already lists `<view>sec`, that step is left out
(three steps). If the user or group step fails, a user that this call
tried to create is removed again with `no snmp user`, unless a group already
holds it; the error says whether it is gone or may still be there. A user
that existed before is never removed. There is no rollback for group, access
and community: after a failure at those later steps, check `show snmp user`,
`show snmp group` and `show snmp group access`. The user has no password and
belongs to the v2c group only; if `show snmp group` lists it with another
security model, the call reports a failed verification.

The community string is **only** read from `SWITCH_SNMP_COMMUNITY` (8–32
characters from `[A-Za-z0-9_]`, not `public`/`private`). It is never a
tool argument and is not reused as the group or security name (those are
derived as `<view>grp` / `<view>sec`). It is replaced with `[REDACTED]`
in tool output, audit entries, and exceptions, including `re.escape`/`repr`
forms and a wrapped `snmp community name … security` span. An invalid env
value is not used for redaction (and is warned at startup). SNMP write
tools disable the netmiko session log for that session so a community
echo cannot sit in the log in the clear. The `show` tool also disables
the session log for `show snmp community`, `show snmp viewtree`, and
`show snmp user`. `show snmp community` output is redacted even when it
is run through the `show` tool; session-log Community Name fields are
masked by label even when the name is not the configured secret.
Validation failures never echo the secret.

Suggested order, each call unlock-gated:

1. `snmp_view_create("<view>", "interfaces")` — OID `1.3.6.1.2.1.2`
2. `snmp_view_create("<view>", "ifmib")` — OID `1.3.6.1.2.1.31`
3. `snmp_view_create("<view>", "power-ethernet")` — OID
   `1.3.6.1.2.1.105`, so HA can read PoE state and budget
4. For `rw` only:
   `snmp_write_view_create("<view>w", "ifAdminStatus")`,
   `snmp_write_view_create("<view>w", "ifAlias")` and, for PoE
   switching, `snmp_write_view_create("<view>w", "pethPsePortAdminEnable")`
5. `snmp_community_create("<view>", "rw", "<view>w")` (or
   `snmp_community_create("<view>", "ro")`)
6. `snmp_community_remove("public")` then `snmp_community_remove("private")`
   — refused unless the configured community is present and mapped to a
   read view whose included subtrees are only on that allowlist (not
   `iso` / the whole tree) and, if it has write access, to a separate
   write view that passes the write-view check below
7. `snmp_user_remove("noAuthUser")`
8. `save_config` when you are ready to persist

## Read/write view split

A RW community never writes through its read view. `snmp access` names a
separate write view (manual p. 103: `read <ReadView | none> write
<WriteView | none>`), so the read view holds whole MIB subtrees (IF-MIB,
ifMIB, POWER-ETHERNET-MIB) while the write view holds only the writable
columns. A write view passes the check (before
binding, after `snmp_write_view_create`, after `snmp_community_create`,
and before `snmp_community_remove`) only if, in `show snmp viewtree`:

- every entry of the view has an explicit `included` / `excluded` type,
  an OID in a known format and an exact mask (see below);
- it includes at least one subtree, and its included subtrees are only
  the columns `1.3.6.1.2.1.2.2.1.7` (ifAdminStatus),
  `1.3.6.1.2.1.31.1.1.1.18` (ifAlias) and `1.3.6.1.2.1.105.1.1.1.3`
  (pethPsePortAdminEnable), never a whole MIB such as `1.3.6.1.2.1.2` or
  `1.3.6.1.2.1.105` and never an instance;
- it is not the same view as the read view.

Excluded entries (for example from an older build) only narrow a view and
are accepted, but none are required or sent.

`snmp_write_view_create` sends one line, `snmp view <view> <column>
included`, with netmiko `error_pattern="%"` (ISS error lines start with
`%`), then reads `show snmp viewtree` back and runs the check above. If
the column was already there, nothing is sent. On any error after
sending, the column added by this call is removed again (`no snmp view
<view> <column>`) and `show snmp viewtree` must match the state before
the call exactly; otherwise the result says `ROLLBACK NOT VERIFIED` and
the view must not be bound to a community. A column that existed before
the call is never removed. The rollback is the only place that sends
`no snmp view`.

OIDs from `show snmp viewtree` go through one normalization
(`oid_arcs`): whitespace, one leading dot, a leading `iso` (= `1`, only
when followed by `3`) and trailing dots are accepted, so `.1.3.6.1…`,
`iso.3.6.1…` and `1.3.6.1…` are the same OID; `iso.1.3.6.1…`, a bare
`iso` and other variants are refused instead of reinterpreted. Prefixes are compared by whole arcs, so
`1.3.6.1.2.1.105` is not below `1.3.6.1.2.1.10`. Any other format makes
the check refuse (fail-closed), in the read-view precheck as well.

Masks follow RFC 3415: bit *n* belongs to sub-identifier *n*, a missing
or short mask is extended with ones, and bits beyond the OID length do
not matter. A mask is exact when every bit that covers an arc of the OID
is 1. Accepted spellings: empty / `none` / `-`, dotted bits (`1`,
`1.1.1`) and hex octets (`ff`, `ff:e0`, `0xffe0`). The 0.2.0 live check
showed that after adding a column, the switch prints a mask with one `1`
per arc (`Subtree Mask : 1.1.1.1.1.1.1.1.1.1.1` for
`1.3.6.1.2.1.105.1.1.1.3`) and `Storage Type : Non-volatile` immediately.
The earlier read-only check printed `Subtree Mask : 1` for OID `1`. A
hex mask such as `ff:e0` for an 11-arc column is also accepted, while a
mask with a 0 inside the OID (a wildcard, such as `ff:c0` for an 11-arc
OID) is refused.

The viewtree parser reads the layout from the network admin's read-only check:

```
View Name    : iso
Subtree OID  : 1
Subtree Mask : 1
View Type    : Included
```

(no leading dot, no `iso.`, with a mask; the views on the switch are
`iso` and `restricted`). Blocks are split on `-----` lines and before
every `View Name` line, so blank-line separated blocks work too.

After a create, the access entry must name exactly the requested read and
write views. A failed check before sending refuses; after sending it is
reported as "Configuration was sent, verification failed". Read views
are also refused if any of their entries has an unrecognised mask.

## PoE over SNMP

Home Assistant reads bandwidth counters from IF-MIB / ifMIB and PoE
state (detection status, power budget) from POWER-ETHERNET-MIB
`1.3.6.1.2.1.105`, which is **not** inside IF-MIB, through the read view.
It switches ports with `ifAdminStatus` (`1.3.6.1.2.1.2.2.1.7`), sets
descriptions with `ifAlias` (`1.3.6.1.2.1.31.1.1.1.18`), and turns PoE
on or off with `pethPsePortAdminEnable` (`1.3.6.1.2.1.105.1.1.1.3`)
through the write view (decision in Vikunja task 48). Only that PoE
column is writable, never the whole PoE MIB.

pethPsePortTable is indexed by
`pethPsePortGroupIndex.pethPsePortIndex`, which need not equal the port
number or the ifIndex. Whether the LGS328PC implements
`1.3.6.1.2.1.105` (or only a vendor MIB) is unconfirmed; if it does not,
the fallback is PoE read-only (no `pethPsePortAdminEnable` in the write
view).

> **Note on 0/15:** 0/15 feeds a LINOVISION EoC converter that powers the
> Zigbee router at the far end over PoE. Do **not** turn PoE (or the
> port) off on 0/15, or the Zigbee router goes down. The owner decided
> against a hard lock (task 48, comment 69): 0/15 is not in
> `SWITCH_PROTECTED_PORTS`. Since 0.3.0 it can be listed in
> `SWITCH_CAUTION_PORTS`, so the CLI port write tools need
> `confirm_caution_port=true`; SNMP does not block it.
> In Home Assistant its PoE and port switches should be disabled.

## SNMP and protected ports

**The protected ports are only protected at tool level.**
`SWITCH_PROTECTED_PORTS` (production: `0/10`, which powers the Unraid
server through a PoE splitter, and `0/24`, the uplink) is enforced by
the tools of this server: `port_disable`, `poe_disable` and the 0.3.0
port write tools refuse those ports, and refuse every port if the
variable is unset, empty or invalid (fail-closed). This server has no
tool that writes SNMP values itself.

There is **no** protection at SNMP level (the owner's decision of
2026-11-13; earlier builds excluded the protected ports in the write
view, which needed live ifIndex / PoE index mappings). The write view
makes `ifAdminStatus`, `ifAlias` and `pethPsePortAdminEnable` writable
for **every** port. Anyone who has the write community can switch off
0/10 or 0/24 (or cut their PoE) with a direct SNMP SET, past these tools;
the switch then needs local access to recover. Therefore:

- keep the write community secret and use it only where it is needed
  (Home Assistant); give everything else a read-only community;
- keep the write view to the columns that are really used (leave out
  `pethPsePortAdminEnable` if PoE switching is not needed);
- restrict UDP/161 at the firewall to the hosts that need it (the network
  admin handles the ACL as a separate work package); these tools set no
  source-IP / `transporttag` restriction;
- disable the HA switches for 0/10, 0/24 and 0/15.
