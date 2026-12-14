# GeometerDB Examples

Runnable examples and copy-pasteable integration snippets for guarding AI agent tool calls against stale policy, privilege escalation, and untrusted writes.

## Start a Local Server

Start the local server (or interactive demo) before running the Python or TypeScript examples:

```bash
geometerdb serve --db ./agent.db
```

## Example Index

| File | Description |
| --- | --- |
| [`python_agent.py`](python_agent.py) | End-to-end Python support agent: checks a ₹5,000 credit precondition, catches a mid-flight policy cap drop, quarantines a prompt-injection write, and verifies the signed receipt. |
| [`ts_agent.ts`](ts_agent.ts) | End-to-end TypeScript tool-guard handler covering the same check/commit, stale-cap, quarantine, and receipt-verification flow. |
| [`agent_tool_guard_recipes.md`](agent_tool_guard_recipes.md) | ~15-line tool-guard wrappers for OpenAI, Anthropic, LangGraph, and the Vercel AI SDK. |
| [`mcp-config.json`](mcp-config.json) | Copy-pasteable MCP server configuration for Claude Code, Cursor, and Claude Desktop. |

## Run the Examples

```bash
# Python (stdlib only, Python 3.9+)
python3 examples/python_agent.py

# TypeScript (Node 22+ native type stripping, or Deno / Bun / tsx)
node --experimental-strip-types examples/ts_agent.ts
```

## MCP Configuration (Claude Code / Cursor / Claude Desktop)

Copy [`mcp-config.json`](mcp-config.json) into your client's MCP settings file:

```json
{
  "mcpServers": {
    "geometerdb": {
      "command": "geometerdb",
      "args": ["mcp", "--db", "./agent.db"]
    }
  }
}
```
