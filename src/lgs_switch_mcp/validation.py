"""Hard parameter checks applied before any switch connection is opened."""

from __future__ import annotations

import itertools
import os
import re
from collections.abc import Sequence

from lgs_switch_mcp.output import strip_controls

PORT_RE = re.compile(r"^0/([1-9]|1[0-9]|2[0-8])$")
POE_PORT_RE = re.compile(r"^0/([1-9]|1[0-9]|2[0-4])$")
DESCRIPTION_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,32}$")
UNSAFE_SHOW_CHARS_RE = re.compile(r"[|;\r\n]")

MAX_PORT = 28
MAX_POE_PORT = 24

_MISSING_PROTECTED = (
    "SWITCH_PROTECTED_PORTS is not set. Refusing to disable any port "
    "(fail-closed). Set it to a comma-separated list such as 0/24,0/25."
)
_EMPTY_PROTECTED = (
    "SWITCH_PROTECTED_PORTS is empty. Refusing to disable any port "
    "(fail-closed). Set it to a comma-separated list such as 0/24,0/25."
)


class ValidationError(ValueError):
    """User-facing validation failure. Safe to return as a tool result."""


REDACTED_COMMUNITY = "[REDACTED]"

# View / group / security identifiers. Capped at 28 so derived names
# "{view}grp" / "{view}sec" stay within the CLI's 32-character limit. No
# underscore: the switch (LGS328PC) rejects it in names.
SNMP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,27}$")
# Keep "_" allowed here: redaction uses this check, so a stricter pattern would
# stop redacting such values. snmp_community_create refuses them itself.
SNMP_COMMUNITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{7,31}$")
SNMP_COMMUNITY_MIN = 8
SNMP_COMMUNITY_MAX = 32
DEFAULT_SNMP_COMMUNITIES = frozenset({"public", "private"})
SNMP_REMOVE_COMMUNITY_ALLOWLIST = frozenset({"public", "private"})
SNMP_REMOVE_USER_ALLOWLIST = frozenset({"noAuthUser"})
SNMP_RESERVED_NAMES = frozenset(
    {
        "iso",
        "restricted",
        "default",
        "defaultsuper",
        "initial",
        "public",
        "private",
        "noauthuser",
        "templatemd5",
        "templatesha",
        "netman",
        "none",
        "all",
        "snmp",
    }
)


# "snmp community name <payload> security" may wrap mid-secret (ISS
# terminals are often ~80-144 columns). The payload may include wrap
# whitespace, prompt redraws, or ANSI; the keyword "security" is
# matched case-sensitively so this cannot eat later table labels such
# as "Security Name". The three words "snmp community name" are only
# space/tab-separated, so a "show snmp community" echo cannot open a
# span.
_COMMUNITY_CMD_SPAN_RE = re.compile(
    r"snmp[ \t]+community[ \t]+name"
    r"(?:\s|\\[nrt])+"
    r"[\s\S]+?"
    r"(?:\s|\\[nrt])+"
    r"security\b"
)


def valid_community_for_redaction() -> str | None:
    """Return SWITCH_SNMP_COMMUNITY only when it passes validation.

    A short or malformed value must not be used for replacement; it
    would mangle unrelated output (for example ``1`` inside ``Gi0/1``).
    """
    if "SWITCH_SNMP_COMMUNITY" not in os.environ:
        return None
    raw = os.environ["SWITCH_SNMP_COMMUNITY"]
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return validate_snmp_community_secret(raw)
    except ValidationError:
        return None


def redact_community_command_spans(text: str) -> str:
    """Replace a (possibly wrapped) community-config command with a redacted span.

    Each matched command span is replaced wholesale, which drops
    mid-span wrap artifacts (ANSI, prompt redraws, or a leftover
    ``$``) without rewriting text outside the span.
    """
    return _COMMUNITY_CMD_SPAN_RE.sub(
        "snmp community name " + REDACTED_COMMUNITY + " security",
        text,
    )


def _secret_variants(secret: str) -> list[str]:
    """Exact, case-preserving, re.escape, and repr/escape forms, longest first."""
    escaped = re.escape(secret)
    variants = {
        secret,
        escaped,
        escaped.replace("\\", "\\\\"),
        repr(secret),
        repr(escaped),
        repr(secret)[1:-1],
        repr(escaped)[1:-1],
    }
    return sorted((item for item in variants if item), key=len, reverse=True)


def _replace_secret_and_variants(text: str, secret: str, token: str) -> str:
    # Case-insensitive for the raw secret so a different device spelling
    # cannot leak. Escaped/repr forms are replaced exactly.
    text = re.sub(re.escape(secret), token, text, flags=re.IGNORECASE)
    for variant in _secret_variants(secret):
        if variant and variant in text and variant.lower() != secret.lower():
            text = text.replace(variant, token)
    return text


def redact_secrets(text: str) -> str:
    """Strip the switch password and SNMP community from shown or logged text.

    The community becomes ``[REDACTED]``; the SSH password stays ``***``
    (existing behaviour). The env community is only substituted when it
    is a valid secret (see valid_community_for_redaction). Without a
    valid community, this function does not rewrite the text except for
    an exact password replacement.

    Wrapped community-command spans (``snmp community name`` through
    ``security``, whitespace- and newline-tolerant) are redacted when a
    valid community is configured; ANSI and prompt redraws are
    normalized only inside those spans. All other output stays
    byte-identical except for those secret replacements.
    """
    community = valid_community_for_redaction()
    if community:
        text = redact_community_command_spans(text)
        text = _replace_secret_and_variants(text, community, REDACTED_COMMUNITY)
    password = os.environ.get("SWITCH_PASSWORD") or ""
    if password and password in text:
        text = text.replace(password, "***")
    return text


def require_snmp_write_enabled() -> None:
    """Fail closed unless SWITCH_SNMP_WRITE_ENABLED=1 (live syntax unconfirmed)."""
    raw = (os.environ.get("SWITCH_SNMP_WRITE_ENABLED") or "").strip()
    if raw != "1":
        raise ValidationError(
            "SNMP write tools are disabled until the CLI syntax is "
            "live-confirmed. Set SWITCH_SNMP_WRITE_ENABLED=1 to enable "
            "them (off by default)."
        )


def validate_snmp_name(name: str, *, what: str = "name") -> str:
    """Strict identifier for view / group / security names (not secrets)."""
    if not isinstance(name, str) or not SNMP_NAME_RE.fullmatch(name):
        raise ValidationError(
            f"Invalid SNMP {what} {name!r}. Use 1..28 characters matching "
            "[A-Za-z][A-Za-z0-9-]* (no underscores, dots, spaces, or quotes; "
            "the switch rejects underscores)."
        )
    if name.lower() in SNMP_RESERVED_NAMES:
        raise ValidationError(
            f"SNMP {what} {name!r} is reserved and cannot be used."
        )
    return name


def validate_snmp_access(access: str) -> str:
    if not isinstance(access, str) or access.lower() not in {"ro", "rw"}:
        raise ValidationError("access must be 'ro' or 'rw'.")
    return access.lower()


def validate_snmp_community_secret(raw: str | None = None) -> str:
    """Validate SWITCH_SNMP_COMMUNITY. Never echo the value in errors."""
    if raw is None:
        if "SWITCH_SNMP_COMMUNITY" not in os.environ:
            raise ValidationError(
                "SWITCH_SNMP_COMMUNITY is not set. Set it to a non-default "
                "community string (8..32 characters from [A-Za-z0-9_]). "
                "The value is never accepted as a tool argument."
            )
        raw = os.environ["SWITCH_SNMP_COMMUNITY"]
    if not isinstance(raw, str) or not raw:
        raise ValidationError(
            "SWITCH_SNMP_COMMUNITY is empty. Set it to a non-default "
            "community string (8..32 characters from [A-Za-z0-9_]). "
            "The value is not shown."
        )
    # Default names first, even when they are shorter than the minimum,
    # so the error is specific and still does not echo the value.
    if raw.lower() in DEFAULT_SNMP_COMMUNITIES:
        raise ValidationError(
            "SWITCH_SNMP_COMMUNITY must not be a default community "
            "(public or private)."
        )
    if raw != raw.strip() or not SNMP_COMMUNITY_RE.fullmatch(raw):
        raise ValidationError(
            "SWITCH_SNMP_COMMUNITY is invalid. Use "
            f"{SNMP_COMMUNITY_MIN}..{SNMP_COMMUNITY_MAX} characters from "
            "[A-Za-z0-9_], starting with alphanumeric, with no spaces, "
            "dots, dashes, or quotes. The value is not shown."
        )
    return raw


def validate_community_remove_name(name: str, configured: str) -> str:
    """Allow only public/private. Never allow the configured community."""
    if not isinstance(name, str) or not name:
        raise ValidationError(
            "Community name must be one of the removal allowlist: "
            + ", ".join(sorted(SNMP_REMOVE_COMMUNITY_ALLOWLIST))
            + "."
        )
    if name == configured or name.lower() == configured.lower():
        raise ValidationError(
            "Refusing to remove the configured SWITCH_SNMP_COMMUNITY community."
        )
    for allowed in SNMP_REMOVE_COMMUNITY_ALLOWLIST:
        if name == allowed or name.lower() == allowed.lower():
            return allowed
    raise ValidationError(
        f"Community {name!r} is not on the removal allowlist "
        f"({', '.join(sorted(SNMP_REMOVE_COMMUNITY_ALLOWLIST))})."
    )


def validate_user_remove_name(name: str) -> str:
    if not isinstance(name, str) or not name:
        raise ValidationError(
            "User name must be one of the removal allowlist: "
            + ", ".join(sorted(SNMP_REMOVE_USER_ALLOWLIST))
            + "."
        )
    for allowed in SNMP_REMOVE_USER_ALLOWLIST:
        if name == allowed or name.lower() == allowed.lower():
            return allowed
    raise ValidationError(
        f"SNMP user {name!r} is not on the removal allowlist "
        f"({', '.join(sorted(SNMP_REMOVE_USER_ALLOWLIST))})."
    )


def parse_protected_ports(raw: str | None = None) -> set[str]:
    """Return the configured protected ports, or raise (fail-closed).

    An unset, empty, or invalid SWITCH_PROTECTED_PORTS value is a
    configuration error, not "no ports are protected".
    """
    if raw is None:
        if "SWITCH_PROTECTED_PORTS" not in os.environ:
            raise ValidationError(_MISSING_PROTECTED)
        raw = os.environ["SWITCH_PROTECTED_PORTS"]
    ports = {part.strip() for part in raw.split(",") if part.strip()}
    if not ports:
        raise ValidationError(_EMPTY_PROTECTED)
    invalid = sorted(port for port in ports if not PORT_RE.fullmatch(port))
    if invalid:
        raise ValidationError(
            "SWITCH_PROTECTED_PORTS contains invalid port(s): "
            + ", ".join(invalid)
            + ". Refusing to disable any port (fail-closed)."
        )
    return ports


# Interface prefixes as the switch prints them (show interfaces counters:
# "Gi0/15"; config: "gigabitethernet 0/15"). Only in front of "0/".
_PORT_PREFIX_RE = re.compile(r"^(?:gigabitethernet|gi|ge)\s*(?=0/)", re.IGNORECASE)


def canonical_port(port: object) -> object:
    """``Gi0/15``, ``gi 0/15``, ``GigabitEthernet0/15`` -> ``0/15``.

    Anything else is returned unchanged, so validate_port still rejects it
    (no whitespace trimming, no leading zeros). Non-strings pass through untouched.
    Every port check (validation, protected and caution ports) uses this
    first, so an interface prefix cannot slip past the port policy.
    """
    if not isinstance(port, str):
        return port
    return _PORT_PREFIX_RE.sub("", port, count=1)


def validate_port(port: str, *, poe: bool = False) -> str:
    """Return the canonical port (``0/N``) or raise ValidationError."""
    port = canonical_port(port)  # type: ignore[assignment]
    if not isinstance(port, str) or not PORT_RE.fullmatch(port):
        raise ValidationError(
            f"Invalid port {port!r}. Expected 0/1..0/{MAX_PORT} (no leading zeros; "
            "a Gi prefix such as Gi0/15 is accepted)."
        )
    if poe and not POE_PORT_RE.fullmatch(port):
        raise ValidationError(
            f"PoE is only supported on 0/1..0/{MAX_POE_PORT}, not {port}."
        )
    return port


def validate_description(text: str) -> str:
    if not isinstance(text, str) or not DESCRIPTION_RE.fullmatch(text):
        raise ValidationError(
            "Invalid description. Use 1..32 characters from [A-Za-z0-9 ._-]; "
            "no quotes, '?', '|', or control characters."
        )
    if text != text.strip():
        raise ValidationError(
            "Invalid description. Leading or trailing spaces are not allowed."
        )
    return text


def reject_unsafe_show_command(command: str) -> str:
    """Reject '|', ';', and newlines before the netmiko-mcp filter runs."""
    if not isinstance(command, str) or UNSAFE_SHOW_CHARS_RE.search(command):
        raise ValidationError(
            "Command rejected: '|', ';', and newlines are not allowed."
        )
    return command


def reject_if_protected(port: str, *, disabling: bool, action: str) -> None:
    """Reject shutdown / PoE-off on ports listed in SWITCH_PROTECTED_PORTS.

    When disabling is True, an unset, empty, or invalid protected-port list
    also rejects the action (fail-closed). Enabling a port is still allowed.
    """
    if not disabling:
        return
    port = canonical_port(port)  # type: ignore[assignment]
    protected = parse_protected_ports()
    if port in protected:
        raise ValidationError(
            f"Refusing {action} on protected port {port}. "
            "Protected ports come from SWITCH_PROTECTED_PORTS."
        )


def reject_protected_port(port: str, *, action: str) -> None:
    """Refuse every write on a protected port (the 0.3.0 write tools).

    Unlike reject_if_protected, this applies to every direction (also
    "enable"/"set"), and an unset, empty, or invalid list refuses the
    action for every port (fail-closed).
    """
    port = canonical_port(port)  # type: ignore[assignment]
    protected = parse_protected_ports()
    if port in protected:
        raise ValidationError(
            f"Refusing {action} on protected port {port}. "
            "Protected ports come from SWITCH_PROTECTED_PORTS."
        )


def parse_caution_ports(raw: str | None = None) -> set[str]:
    """Return SWITCH_CAUTION_PORTS. Unset or empty means no caution ports.

    An invalid entry raises, so the caller refuses the write (fail-closed).
    """
    if raw is None:
        raw = os.environ.get("SWITCH_CAUTION_PORTS") or ""
    ports = {part.strip() for part in raw.split(",") if part.strip()}
    invalid = sorted(port for port in ports if not PORT_RE.fullmatch(port))
    if invalid:
        raise ValidationError(
            "SWITCH_CAUTION_PORTS contains invalid port(s): "
            + ", ".join(invalid)
            + ". Refusing port writes until it is fixed (fail-closed)."
        )
    return ports


def require_caution_confirmation(port: str, *, confirmed: bool, action: str) -> bool:
    """Refuse a write on a caution port unless confirm_caution_port=True.

    Returns True when the port is a caution port, so the caller can note it.
    """
    port = canonical_port(port)  # type: ignore[assignment]
    if port not in parse_caution_ports():
        return False
    if confirmed is not True:
        raise ValidationError(
            f"Port {port} is a caution port (SWITCH_CAUTION_PORTS). "
            f"Repeat {action} with confirm_caution_port=true if this is intended."
        )
    return True


def port_policy_text() -> str:
    """One line naming the configured protected and caution ports, for tool
    descriptions. Reads the environment; never raises (an invalid or unset
    list is described as fail-closed instead)."""
    try:
        protected = ", ".join(sorted(parse_protected_ports(), key=_port_sort_key))
        protected_text = f"Protected ports (SWITCH_PROTECTED_PORTS): {protected}."
    except ValidationError:
        protected_text = (
            "SWITCH_PROTECTED_PORTS is unset or invalid: port writes that check "
            "it are refused on every port (fail-closed)."
        )
    try:
        caution = sorted(parse_caution_ports(), key=_port_sort_key)
        caution_text = (
            f"Caution ports (SWITCH_CAUTION_PORTS, need confirm_caution_port=true): "
            f"{', '.join(caution)}." if caution else "Caution ports (SWITCH_CAUTION_PORTS): none."
        )
    except ValidationError:
        caution_text = (
            "SWITCH_CAUTION_PORTS is invalid: port writes are refused (fail-closed)."
        )
    return f"{protected_text} {caution_text}"


def _port_sort_key(port: str) -> tuple[int, int]:
    slot, _, number = port.partition("/")
    return (int(slot), int(number)) if slot.isdigit() and number.isdigit() else (999, 999)


SYSLOG_FACILITIES = tuple(f"local{n}" for n in range(8))
# ISS keywords from the manual ("notification", not "notifications").
SYSLOG_SEVERITIES = (
    "emergencies",
    "alerts",
    "critical",
    "errors",
    "warnings",
    "notification",
    "informational",
    "debugging",
)
STORM_TYPES = ("broadcast", "unknown-multicast", "dlf")
RATE_DIRECTIONS = ("input", "output")
IDENTITY_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,64}$")
_IPV4_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")


def validate_int(value: object, *, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValidationError(f"{name} must be an integer from {low} to {high}.")
    return value


def validate_choice(value: object, *, name: str, choices: Sequence[str]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ValidationError(f"{name} must be one of: {', '.join(choices)}.")
    return value


def syslog_allowlist() -> list[str]:
    """IPv4 targets from SWITCH_SYSLOG_ALLOWED; unset/empty/invalid raises."""
    raw = (os.environ.get("SWITCH_SYSLOG_ALLOWED") or "").strip()
    entries = [part.strip() for part in raw.split(",") if part.strip()]
    if not entries:
        raise ValidationError(
            "SWITCH_SYSLOG_ALLOWED is not set. syslog_set only accepts targets "
            "from that comma-separated IPv4 allowlist (fail-closed)."
        )
    invalid = [entry for entry in entries if not _IPV4_RE.fullmatch(entry)]
    if invalid:
        raise ValidationError(
            "SWITCH_SYSLOG_ALLOWED contains invalid IPv4 address(es): "
            + ", ".join(invalid)
            + ". Refusing syslog_set (fail-closed)."
        )
    return entries


def validate_syslog_target(server_ip: str) -> str:
    allowed = syslog_allowlist()
    if not isinstance(server_ip, str) or server_ip not in allowed:
        raise ValidationError(
            f"Syslog target {server_ip!r} is not in SWITCH_SYSLOG_ALLOWED "
            f"({', '.join(allowed)})."
        )
    return server_ip


SWITCH_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def validate_switch_name(name: str) -> str:
    """Switch name becomes the CLI prompt: no spaces, 1..32 of [A-Za-z0-9._-]."""
    if not isinstance(name, str) or not SWITCH_NAME_RE.fullmatch(name):
        raise ValidationError(
            "Invalid switch name. Use 1..32 characters from [A-Za-z0-9._-] (no spaces)."
        )
    return name


def validate_identity_text(text: str, *, name: str) -> str:
    if not isinstance(text, str) or not IDENTITY_RE.fullmatch(text) or text != text.strip():
        raise ValidationError(
            f"Invalid {name}. Use 1..64 characters from [A-Za-z0-9 ._-], "
            "without leading or trailing spaces."
        )
    return text


# Hostname, optional (config…) mode, then # or >. Used to drop a leading
# prompt so echoed commands and prompt-only lines can be skipped.
_PROMPT_PREFIX_RE = re.compile(r"^[\w.\-]+(?:\([^)\r\n]*\))?[#>]\s*")
_ERROR_WORD_RE = re.compile(r"\b(?:Error|Invalid)\b", re.IGNORECASE)


def _line_without_prompt(line: str) -> str:
    match = _PROMPT_PREFIX_RE.match(line)
    if match is None:
        return line
    return line[match.end() :].strip()


def _normalize_echo(text: str) -> str:
    """Drop double quotes, collapse whitespace, and strip for echo compares."""
    return " ".join(text.replace('"', "").split())


# Device words that may be quoted back: letters (hyphenated), one trailing
# punctuation mark, or the "^" marker. Anything else could be part of a value.
_SAFE_WORD_RE = re.compile(r"[A-Za-z]+(?:-[A-Za-z]+)*[.,:;!]?|\^|'\^'")
# Fixed CLI phrases reveal nothing, even if a value happens to share letters.
_FIXED_REJECTIONS = frozenset(
    {
        "invalid input",
        "invalid input detected",
        "invalid input detected at '^' marker",
        "incomplete command",
        "ambiguous command",
    }
)
_MAX_REJECTION_WORDS = 20
_SECRET_PIECE = 4


def _letters_and_digits(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def safe_rejection_message(text: str, commands: Sequence[str]) -> str | None:
    """The device's "%" message with every doubtful part removed, or None.

    Only the first line with "%" counts, and only what follows the "%".
    Words outside ``_SAFE_WORD_RE`` become ``[REDACTED]``. Unless the message
    is a fixed CLI phrase, it is dropped as a whole when it shares 4
    consecutive characters with a value after ``name`` or ``index`` in
    ``commands``; shorter words (1 to 3 letters or digits) that occur in such
    a value become ``[REDACTED]`` too, as a wrapped line can end inside it.
    """
    for line in text.splitlines():
        cleaned = strip_controls(line)
        if "%" in cleaned:
            break
    else:
        return None
    words = [
        word if _SAFE_WORD_RE.fullmatch(word) else REDACTED_COMMUNITY
        for word in cleaned.split("%", 1)[1].split()[:_MAX_REJECTION_WORDS]
    ]
    if not words:
        return None
    message = " ".join(words)
    if message.lower().rstrip(".") not in _FIXED_REJECTIONS:
        secrets = [
            _letters_and_digits(value)
            for command in commands
            for keyword, value in itertools.pairwise(command.split())
            if keyword.lower() in ("name", "index")
        ]
        shown = _letters_and_digits(message.replace(REDACTED_COMMUNITY, ""))
        for secret in secrets:
            if any(
                secret[start : start + _SECRET_PIECE] in shown
                for start in range(len(secret) - _SECRET_PIECE + 1)
            ):
                return None
        for index, word in enumerate(words):
            piece = _letters_and_digits(word)
            if 0 < len(piece) < _SECRET_PIECE and any(piece in s for s in secrets):
                words[index] = REDACTED_COMMUNITY
        message = " ".join(words)
    return f"% {message}"


def config_output_is_error(output: str, *, commands: Sequence[str]) -> bool:
    """Classify switch config/save output as a device rejection.

    Each line is first run through strip_controls (same helper as the
    output cleanup, including the terminated-OSC rule). After that:

    * If the line contains '%' anywhere, it is an error. That includes a
      prompt and an error on the same line, e.g.
      ``LGS328PC(config-if)#% Invalid input``. Sent commands cannot
      contain '%' (descriptions allow only [A-Za-z0-9 ._-]).
    * A leading prompt (hostname, optional ``(config…)``, then ``#`` or
      ``>``) is removed. An empty remainder (prompt-only) is skipped.
    * If the remainder matches one of the commands just sent — after
      dropping double quotes, collapsing whitespace, and stripping —
      the line is an echo and is skipped. An unquoted echo such as
      ``description Error LED`` therefore matches the sent
      ``description "Error LED"``.
    * Otherwise the words ``Error`` and ``Invalid`` (case-insensitive)
      are treated as a failure, so a line such as
      ``Error: port is protected`` is caught.
    """
    if not output:
        return False
    sent = {
        _normalize_echo(command)
        for command in commands
        if _normalize_echo(command)
    }
    for line in output.splitlines():
        stripped = strip_controls(line).strip()
        if not stripped:
            continue
        if "%" in stripped:
            return True
        remainder = _line_without_prompt(stripped)
        if not remainder or _normalize_echo(remainder) in sent:
            continue
        if _ERROR_WORD_RE.search(remainder):
            return True
    return False
