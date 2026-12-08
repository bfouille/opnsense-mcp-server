# opnsense — Claude Code plugin

Runs this fork's MCP server with `uvx`, straight from a pinned git tag. There is no venv to
create and no machine-specific path: uv fetches and caches the package on first start.

## Requirements

- [uv](https://docs.astral.sh/uv/) on the PATH (`winget install astral-sh.uv`, or `pipx install uv`
  / `curl -LsSf https://astral.sh/uv/install.sh | sh` on Linux)
- A GitHub credential if this repository is private (`gh auth login` then `gh auth setup-git`)

## Install

In a Claude Code session:

```
/plugin marketplace add bfouille/claude-marketplace
/plugin install opnsense@bfouille
```

The install dialog asks for the API URL, key and secret (the last two are stored in secure
storage, not in settings.json), plus three switches that default to the safe value:
`verify_ssl` on, `allow_writes` off, `allow_sensitive` off. To use write tools at all, turn
`allow_writes` on, then unlock per session (see below).

From a shell (no dialog): `claude plugin install opnsense@bfouille`, then
`/plugin configure opnsense@bfouille` in a session.

## Write mode: locked until you unlock it

Write tools (add, update, delete, toggle, reconfigure...) need two things:

1. **`allow_writes` on**: the master switch, set once with `/plugin configure opnsense@bfouille`.
   Off means writes can never be unlocked.
2. **A time-limited unlock**, which only you can start:

| Command | What it does |
|---------|--------------|
| `/opnsense:unlock` | Unlocks writes for 30 minutes; `/opnsense:unlock 2h` for longer (at most 8h) |
| `/opnsense:lock` | Locks them again now |
| `/opnsense:write-status` | Says whether writes are unlocked, and until when |

Unlocking takes effect at once, with no restart, and writes lock again on their own when the
time is up. `opn_mcp_info` reports `write_mode` (true only while a write would really run) and
`write_unlocked_until`.

From a terminal outside Claude: `uvx --from git+https://github.com/bfouille/opnsense-mcp-server@<tag>
opnsense-mcp unlock 30m` (also `lock` and `write-status`). The unlock is the file
`~/.config/opnsense-mcp/write-unlock`, holding the UTC expiry.

**Why Claude can't unlock it itself:** `/opnsense:unlock` sets `disable-model-invocation`, so
only you can run it. A PreToolUse hook (`hooks/guard.py`) also denies Claude's Bash, PowerShell
and file edits that run the unlock command line, write the unlock file, or run
`claude plugin configure opnsense`. The hook matches command text: it stops accidents, not a
determined bypass. The boundary that really holds is the privileges of the OPNsense API key.

## Options

Change values later with `/plugin configure opnsense@bfouille`. Check with `/mcp`: the server
shows as `plugin:opnsense:opnsense`, and its tools are named `mcp__plugin_opnsense_opnsense__*`.

## Release a new version

1. Before merging, bump the tag everywhere it appears: `.mcp.json` (the `@<tag>` in `--from`), the
   three `commands/*.md` (same `@<tag>`), and `.claude-plugin/plugin.json` (`version`)
   (`grep -rn "@v" plugin/` lists them). Merge on `main`, then tag the merge commit `<tag>`.
2. Push the tag, and set `ref` to `<tag>` in `bfouille/claude-marketplace`.
3. On each machine: `/plugin marketplace update bfouille`, then `/plugin update opnsense@bfouille`.
