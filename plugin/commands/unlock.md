---
description: Unlock OPNsense write tools for a limited time (default 30m, max 8h)
argument-hint: "[duration, e.g. 30m, 2h, 90s]"
disable-model-invocation: true
allowed-tools: Bash(uvx *), PowerShell(uvx *)
---

!`uvx --quiet --from git+https://github.com/bfouille/opnsense-mcp-server@v0.4.2-bf.2 opnsense-mcp unlock $ARGUMENTS`

The line above is the result of the user's unlock command. Repeat it to the user in one sentence. Do not call any tool.
