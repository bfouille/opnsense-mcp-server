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
`verify_ssl` on, `allow_writes` off, `allow_sensitive` off.

From a shell (no dialog): `claude plugin install opnsense@bfouille`, then
`/plugin configure opnsense@bfouille` in a session.

Change values later with `/plugin configure opnsense@bfouille`. Check with `/mcp`: the server
shows as `plugin:opnsense:opnsense`, and its tools are named `mcp__plugin_opnsense_opnsense__*`.

## Release a new version

1. Merge the change on `main`, then bump the tag in **both** `.mcp.json` (the `@<tag>` in `--from`)
   and `.claude-plugin/plugin.json` (`version`), commit, and tag that commit `<tag>`.
2. Push the tag, and set `ref` to `<tag>` in `bfouille/claude-marketplace`.
3. On each machine: `/plugin marketplace update bfouille`, then `/plugin update opnsense@bfouille`.
