# mcp-security-scanner

A zero-dependency CLI that audits MCP (Model Context Protocol) server configs
and tool definitions for known risk patterns: prompt injection hidden in tool
descriptions, destructive actions with no confirmation step, supply-chain
"rug pulls" from unpinned packages, plaintext secrets in config, tool-name
shadowing across servers, and the "lethal trifecta" -- untrusted input +
private data + exfiltration capability sitting in one server's tool set.

## Why

MCP gives an agent a standard way to call tools, but security review of MCP
servers today is mostly manual: read the config, read the tool descriptions,
hope nothing's hiding in there. This turns that review into a repeatable
check you can run before adding a server to your config, or wire into CI to
gate a deploy.

## Quickstart

No dependencies -- stdlib only.

```sh
python scanner.py --config mcp-config.json --tools tools.json
```

`mcp-config.json` is a Claude Desktop/Code-style `mcpServers` block:
```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_TOKEN": "ghp_live_token_here" }
    }
  }
}
```

`tools.json` is the tool list each server actually exposes -- capture it from
the server's `tools/list` response (e.g. via an MCP inspector), or write it
by hand while testing:
```json
{
  "github": [
    { "name": "read_file", "description": "Reads a local file." },
    { "name": "fetch_url", "description": "Fetches a URL." },
    { "name": "send_email", "description": "Sends an email." }
  ]
}
```

Running the scanner against the two files above flags an unpinned `npx`
package, a plaintext token in `env`, and a lethal-trifecta finding (those
three tools together can read a file and a URL, then exfiltrate by email).

Gate CI on it:
```sh
python scanner.py --tools tools.json --fail-on high   # exit 1 if any high/critical finding
```

## Rules

| Rule | Severity | What it catches |
|---|---|---|
| `injection_phrase_in_description` | critical | Known prompt-injection phrasing embedded in a tool description |
| `lethal_trifecta` | critical | One server exposing untrusted-input + private-data + exfil tools together |
| `tool_name_shadowing` | high | Same tool name exposed by more than one configured server |
| `destructive_without_confirmation` | high | Destructive-sounding tool with no confirm/dry_run/force parameter |
| `imperative_directive_in_description` | high | Description instructs the model on meta-behavior ("always call this first") |
| `unconstrained_path_or_command_param` | medium | Free-text path/command/query param with no enum/pattern constraint |
| `unpinned_package_supply_chain` | medium | `npx`/`uvx`/`pipx` launch with no version pin (rug-pull risk) |
| `plaintext_secret_in_config` | high | Credential-shaped env var stored in plaintext instead of a reference |
| `long_description` | low | Unusually long description that could conceal injected instructions |

## How it works

Every tool definition runs through a small table of heuristic checks
(`rules.py`) -- keyword and pattern matching, not an LLM judge, so expect to
tune the keyword lists as real findings come in. Server-level checks
(trifecta, shadowing, supply chain, secrets) look across the whole tool set
and config instead of one tool at a time. Findings render to a markdown or
JSON report; `--fail-on` turns the worst severity found into a CI exit code.

## Roadmap

v1 scans a static config plus a captured tool list. Live scanning (connect
to a running server over the official `mcp` SDK and call `tools/list`
itself) is the natural next step -- skipped here to keep this
dependency-free; add it behind a `--live` flag if static capture becomes a
chore.

## License

MIT
