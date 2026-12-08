"""PreToolUse guard: Claude may not unlock OPNsense writes on its own.

Only the user unlocks writes, with /opnsense:unlock or `opnsense-mcp unlock` in
their own terminal. This hook denies the obvious ways for the model to do it
itself: running the unlock command line, writing the unlock file, calling
write_unlock(), or changing the plugin's options with `claude plugin configure`.

It matches command text, so it stops accidents and well-meant shortcuts, not a
determined bypass. The hard boundary is the OPNsense API key's privileges.

Standard library only; reads the hook event on stdin, prints a decision on stdout.
"""

from __future__ import annotations

import json
import re
import sys

_SHELL_TOOLS = {"Bash", "PowerShell", "Monitor"}
_FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}

_UNLOCK_FILE = re.compile(r"opnsense-mcp[/\\]+write-unlock", re.IGNORECASE)
_SHELL_PATTERNS = (
    re.compile(r"opnsense-mcp\b[^\n;|&]*\bunlock\b", re.IGNORECASE),
    _UNLOCK_FILE,
    re.compile(r"\bwrite_unlock\s*\("),
    re.compile(r"plugin\s+configure\s+[\"']?opnsense\b", re.IGNORECASE),
)

_REASON = (
    "Blocked by the opnsense plugin: only the user can unlock OPNsense writes "
    "(/opnsense:unlock, or `opnsense-mcp unlock` in their own terminal) or change "
    "the plugin's options. Ask the user instead."
)


def _blocked(event: dict[str, object]) -> bool:
    tool = event.get("tool_name")
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        return False
    if tool in _SHELL_TOOLS:
        command = tool_input.get("command")
        return isinstance(command, str) and any(p.search(command) for p in _SHELL_PATTERNS)
    if tool in _FILE_TOOLS:
        path = tool_input.get("file_path") or tool_input.get("notebook_path")
        return isinstance(path, str) and _UNLOCK_FILE.search(path) is not None
    return False


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return 0
    if isinstance(event, dict) and _blocked(event):
        decision = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": _REASON,
            }
        }
        print(json.dumps(decision))
    return 0


if __name__ == "__main__":
    sys.exit(main())
