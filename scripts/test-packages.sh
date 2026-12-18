#!/usr/bin/env bash
set -euo pipefail
dist="$(cd "$1" && pwd)"
temp="$(mktemp -d)"
trap 'rm -rf "$temp"' EXIT
cd "$temp"
unset GEOMETERDB_BIN
export npm_config_cache="$temp/cache"
python3 -m venv env
env/bin/python -m pip install --no-index --find-links "$dist" geometerdb
env/bin/geometerdb demo
env/bin/python -c 'from geometerdb import GeometerDB
with GeometerDB.local() as db:
    assert db.health().ok'
npm install --no-audit --offline --ignore-scripts "$dist"/geometerdb-[0-9]*.tgz "$dist"/geometer-geometerdb-cli-"$2"-*.tgz
node_modules/.bin/geometerdb demo
node --input-type=module -e 'import {GeometerDB} from "geometerdb";
const db = await GeometerDB.local();
try { if (!(await db.health()).ok) throw new Error("Server not ready"); } finally { await db.close(); }'
