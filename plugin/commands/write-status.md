---
description: Show whether OPNsense write tools are locked or unlocked, and until when
allowed-tools: Bash(uvx *), PowerShell(uvx *)
---

!`uvx --quiet --from git+https://github.com/bfouille/opnsense-mcp-server@v0.4.2-bf.2 opnsense-mcp write-status`

Repeat the line above to the user in one sentence. Do not call any tool. Note: writes also need the plugin's `allow_writes` option on (`/plugin configure opnsense@bfouille`).
