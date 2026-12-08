"""Time-limited write unlock.

When ``OPNSENSE_REQUIRE_UNLOCK=true``, write tools stay refused even with
``OPNSENSE_ALLOW_WRITES=true`` until a person unlocks them for a limited time.
The unlock is a file holding an ISO-8601 UTC expiry; the server reads it on
every write call, so locking and unlocking take effect without a restart, and
writes lock again on their own once the time is up.

The file is written by the command line, never by an MCP tool:

    opnsense-mcp unlock [DURATION]   # default 30m, at most 8h
    opnsense-mcp lock
    opnsense-mcp write-status

Location: ``OPNSENSE_WRITE_UNLOCK_FILE`` if set, else
``~/.config/opnsense-mcp/write-unlock``. The server and the command line use
the same rule, so both agree without configuration.
"""

from __future__ import annotations

import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

DEFAULT_DURATION = timedelta(minutes=30)
MAX_DURATION = timedelta(hours=8)

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhSMH]?)\s*$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "": 60}


def unlock_file_path() -> Path:
    """Return the unlock file location (env override, else the per-user default)."""
    override = os.environ.get("OPNSENSE_WRITE_UNLOCK_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "opnsense-mcp" / "write-unlock"


def parse_duration(text: str) -> timedelta:
    """Parse a duration such as ``30m``, ``2h``, ``90s`` or ``45`` (minutes).

    Raises:
        ValueError: If the text is not a duration, is zero, or exceeds MAX_DURATION.
    """
    match = _DURATION_RE.match(text)
    if match is None:
        msg = f"Invalid duration {text!r}: use a number with s, m or h, e.g. 30m or 2h"
        raise ValueError(msg)
    amount, unit = int(match.group(1)), match.group(2).lower()
    duration = timedelta(seconds=amount * _UNIT_SECONDS[unit])
    if duration <= timedelta(0):
        msg = "Duration must be greater than zero"
        raise ValueError(msg)
    if duration > MAX_DURATION:
        msg = f"Duration {text!r} exceeds the maximum of {_format_delta(MAX_DURATION)}"
        raise ValueError(msg)
    return duration


def read_unlock_expiry(path: Path) -> datetime | None:
    """Return the expiry stored in the unlock file, or None if absent or unreadable.

    An unreadable or malformed file counts as locked.
    """
    try:
        raw = path.read_text(encoding="utf-8").strip()
        expiry = datetime.fromisoformat(raw)
    except (OSError, ValueError):
        return None
    if expiry.tzinfo is None:
        return None
    return expiry


def unlocked_until(path: Path, now: datetime | None = None) -> datetime | None:
    """Return the expiry if writes are unlocked at ``now``, else None."""
    expiry = read_unlock_expiry(path)
    current = now or datetime.now(UTC)
    if expiry is None or expiry <= current:
        return None
    return expiry


def write_unlock(path: Path, duration: timedelta, now: datetime | None = None) -> datetime:
    """Unlock writes until ``now + duration``; return the expiry.

    The file is replaced atomically and, on POSIX, readable by its owner only.
    """
    expiry = (now or datetime.now(UTC)) + duration
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(expiry.isoformat(timespec="seconds") + "\n", encoding="utf-8")
    if os.name == "posix":
        tmp.chmod(0o600)
    tmp.replace(path)
    return expiry


def clear_unlock(path: Path) -> bool:
    """Lock writes; return True if an unlock file was removed."""
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True


def _format_delta(delta: timedelta) -> str:
    total = int(delta.total_seconds())
    hours, rest = divmod(total, 3600)
    minutes, seconds = divmod(rest, 60)
    parts = [f"{hours}h" if hours else "", f"{minutes}m" if minutes else "", f"{seconds}s" if seconds else ""]
    return "".join(parts) or "0s"


def _local(expiry: datetime) -> str:
    return expiry.astimezone().strftime("%H:%M:%S")


def cli(argv: list[str]) -> int:
    """Run ``unlock``, ``lock`` or ``write-status``; return the exit code."""
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    path = unlock_file_path()
    now = datetime.now(UTC)

    if command == "unlock":
        try:
            duration = parse_duration(args[0]) if args and args[0].strip() else DEFAULT_DURATION
        except ValueError as exc:
            print(f"Not unlocked: {exc}", file=sys.stderr)
            return 2
        expiry = write_unlock(path, duration, now)
        print(
            f"OPNsense writes UNLOCKED for {_format_delta(duration)}, until {_local(expiry)} "
            f"local time. They lock again on their own; `lock` ends it sooner. "
            f"Writes also need OPNSENSE_ALLOW_WRITES=true (the plugin's allow_writes option)."
        )
        return 0

    if command == "lock":
        removed = clear_unlock(path)
        print("OPNsense writes LOCKED." if removed else "OPNsense writes were already locked.")
        return 0

    if command == "write-status":
        until = unlocked_until(path, now)
        if until is None:
            print("OPNsense writes are LOCKED.")
        else:
            left = _format_delta(until - now)
            print(f"OPNsense writes are UNLOCKED until {_local(until)} local time ({left} left).")
        return 0

    print("usage: opnsense-mcp [unlock [DURATION] | lock | write-status]", file=sys.stderr)
    print(f"  unlock file: {path}", file=sys.stderr)
    return 2
