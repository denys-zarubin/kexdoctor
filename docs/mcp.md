# Use kexdoctor from an AI coding agent (MCP)


`kexdoctor mcp` speaks the Model Context Protocol on standard input and output. An agent can ask it to scan this machine, probe a server you name, or explain a rule. No tool changes anything: there is no way to apply a fix through MCP.

## Register it

Install the binary first (see [Install](../README.md#install)) and make sure `kexdoctor` is in your `PATH`.

Claude Code:

```sh
claude mcp add kexdoctor -- kexdoctor mcp
```

Any client that reads an `mcpServers` file (Claude Code project scope `.mcp.json`, Cursor `.cursor/mcp.json`, Claude Desktop `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "kexdoctor": {
      "type": "stdio",
      "command": "kexdoctor",
      "args": ["mcp"]
    }
  }
}
```

## Tools

| Tool | What it does | Network |
|---|---|---|
| `scan_local` | Scans this machine: SSH, keys, certificates on disk, Git and OpenPGP signing, WireGuard, installed software | none |
| `scan_code` | Scans the paths you give for algorithm names in code and configuration | none |
| `probe_ssh` | Reads what the SSH servers you name offer before authentication | one connection per host you name |
| `probe_tls` | Handshakes with the TLS servers you name and reads their certificate chains | to the hosts you name |
| `evaluate_report` | Re-reads a saved JSON report under another policy | none |
| `explain_rule` | What one rule checks, and its sources with quotes | none |
| `list_rules` | Every rule | none |
| `list_policies` | The four policies and what each is for | none |
| `list_sources` | Every published source the rules cite | none |

## Check that it answers

```sh
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"check","version":"1"}}}' \
 '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | kexdoctor mcp
```

Two JSON lines come back: the server's name and version, then the tool list.

## What to keep in mind

A finding is the opinion of a policy with a cited source. It is not proof that something is weak. If the agent proposes a change from a finding, read the `may break` lines before you accept it, and prefer `kexdoctor fix --dry-run` in a terminal for the one change kexdoctor applies itself.
