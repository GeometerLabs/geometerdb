#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GEOMETERDB_BIN="${GEOMETERDB_BIN:-$PWD/target/debug/geometerdb}"
python3 -m unittest discover -s sdk/python
node --test sdk/typescript/test*.mjs
python3 examples/python_agent.py
node --experimental-strip-types examples/ts_agent.ts
