# Try GeometerDB locally

With the CLI on PATH, run these commands from the repository root.

```sh
python3 examples/python_agent.py
node --experimental-strip-types examples/ts_agent.ts
cargo run -p geometerdb --example quickstart
cargo run -p geometerdb --example stale_policy_guard
geometerdb test --cases examples/safety.json --html report.html
```

The Python 3.9+ and Node 22.13+ examples each launch a temporary private server.
Use `GEOMETERDB_BIN` for a CLI outside PATH. No payment provider is contacted.

- [Guard an agent tool](agent_tool_guard_recipes.md)
- [Write a safety test or run the GitHub Action](safety.md)
- [Local MCP settings](mcp-config.json) start a disposable session with three agent tools.
- [Sample CSV](customers.csv) and [JSON](policies.json) for `geometerdb import`.
