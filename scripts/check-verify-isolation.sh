#!/usr/bin/env bash
# Purpose: Enforce strict dependency & WASM isolation for crates/geometerdb-verify.
# Architectural layer: Workspace gate (ADR 0001, docs/plan.md §4).
#
# Checks:
#   1. crates/geometerdb-verify/Cargo.toml contains ZERO workspace, storage, SQL,
#      async runtime, or network dependencies.
#   2. When Cargo.lock exists, `cargo tree --offline -p geometerdb-verify` contains
#      none of those forbidden crates anywhere in the resolved dependency graph.
#   3. If the `wasm32-unknown-unknown` rustup target is installed, runs
#      `cargo check --offline -j ${CARGO_JOBS:-4} -p geometerdb-verify --target wasm32-unknown-unknown --features wasm --no-default-features`;
#      otherwise prints a clear note and verifies
#      `cargo check --offline -j ${CARGO_JOBS:-4} -p geometerdb-verify --no-default-features`.
#
# Exit status: 0 clean, 1 violation or check failure.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
CARGO_OFFLINE_FLAGS="${CARGO_FLAGS---offline}"
CARGO_JOBS="${CARGO_JOBS:-4}"

FORBIDDEN_CRATES=(
  "geometerdb-core"
  "geometerdb-storage"
  "geometerdb-sql"
  "geometerdb-index"
  "geometerdb-query"
  "geometerdb-cli"
  "tokio"
  "rusqlite"
  "sqlx"
  "tokio-postgres"
  "axum"
  "tonic"
  "reqwest"
  "hyper"
  "memmap2"
  "getrandom"
)

VERIFY_TOML="${ROOT_DIR}/crates/geometerdb-verify/Cargo.toml"

if [[ ! -f "${VERIFY_TOML}" ]]; then
  echo "check-verify-isolation: ${VERIFY_TOML} not found" >&2
  exit 1
fi

# 1. Inspect crates/geometerdb-verify/Cargo.toml for forbidden dependencies.
python3 - "${ROOT_DIR}" "${VERIFY_TOML}" "${FORBIDDEN_CRATES[@]}" <<'PYEOF'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
toml_path = Path(sys.argv[2]).resolve()
forbidden = set(sys.argv[3:])

rel = toml_path.relative_to(root).as_posix()
dep_section_re = re.compile(
    r"^\s*\[\s*(?:(?:dev-|build-)?dependencies|target\.[^]]+\.(?:dev-|build-)?dependencies)(?:\.([^\]]+))?\s*\]"
)
key_re = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=")
pkg_re = re.compile(r'package\s*=\s*["\']([A-Za-z0-9_-]+)["\']')

in_deps = False
violations = []

for lineno, raw in enumerate(toml_path.read_text(encoding="utf-8").splitlines(), start=1):
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    if line.startswith("["):
        m = dep_section_re.match(line)
        if m:
            in_deps = True
            sub = m.group(1)
            if sub and sub.strip() in forbidden:
                violations.append(
                    f"{rel}:{lineno}: forbidden dependency '{sub.strip()}' in geometerdb-verify"
                )
        else:
            in_deps = False
        continue
    if in_deps:
        km = key_re.match(line)
        if km and km.group(1) in forbidden:
            violations.append(
                f"{rel}:{lineno}: forbidden dependency '{km.group(1)}' in geometerdb-verify"
            )
        pm = pkg_re.search(line)
        if pm and pm.group(1) in forbidden:
            violations.append(
                f"{rel}:{lineno}: forbidden dependency '{pm.group(1)}' (renamed) in geometerdb-verify"
            )

for v in violations:
    print(v)

if violations:
    print(f"check-verify-isolation: {len(violations)} manifest violation(s) found", file=sys.stderr)
    sys.exit(1)

print(f"check-verify-isolation: {rel} manifest clean (0 forbidden deps)")
PYEOF

cd "${ROOT_DIR}"

# Build optional cargo flags array safely (supports empty CARGO_FLAGS=).
CARGO_EXTRA=()
if [[ -n "${CARGO_OFFLINE_FLAGS}" ]]; then
  read -r -a CARGO_EXTRA <<< "${CARGO_OFFLINE_FLAGS}"
fi

# 2. Check resolved dependency graph via `cargo tree` when Cargo.lock exists.
if [[ -f "${ROOT_DIR}/Cargo.lock" ]]; then
  TREE_OUT="$(cargo tree ${CARGO_EXTRA[@]+"${CARGO_EXTRA[@]}"} -p geometerdb-verify)"
  python3 - "${TREE_OUT}" "${FORBIDDEN_CRATES[@]}" <<'PYEOF'
import re
import sys

tree_out = sys.argv[1]
forbidden = set(sys.argv[2:])
crate_line_re = re.compile(r"([A-Za-z0-9_-]+)\s+v[0-9]")

violations = []
for lineno, line in enumerate(tree_out.splitlines(), start=1):
    m = crate_line_re.search(line)
    if m and m.group(1) in forbidden:
        violations.append(
            f"cargo-tree:{lineno}: forbidden transitive dependency '{m.group(1)}' in geometerdb-verify ({line.strip()})"
        )

for v in violations:
    print(v)

if violations:
    print(f"check-verify-isolation: {len(violations)} dependency-tree violation(s)", file=sys.stderr)
    sys.exit(1)

print("check-verify-isolation: cargo tree -p geometerdb-verify clean (0 forbidden crates)")
PYEOF
else
  echo "check-verify-isolation: note: Cargo.lock not present yet; skipping cargo tree check"
fi

# 3. Verify compilation (WASM target if installed, otherwise native --no-default-features).
if command -v rustup >/dev/null 2>&1 && rustup target list --installed | grep -qx "wasm32-unknown-unknown"; then
  echo "check-verify-isolation: checking wasm32-unknown-unknown build (--features wasm --no-default-features)"
  cargo check ${CARGO_EXTRA[@]+"${CARGO_EXTRA[@]}"} \
    -j "${CARGO_JOBS}" \
    -p geometerdb-verify \
    --target wasm32-unknown-unknown \
    --features wasm \
    --no-default-features
else
  echo "check-verify-isolation: note: rustup target 'wasm32-unknown-unknown' is not installed; verifying native --no-default-features build instead"
  cargo check ${CARGO_EXTRA[@]+"${CARGO_EXTRA[@]}"} \
    -j "${CARGO_JOBS}" \
    -p geometerdb-verify \
    --no-default-features
fi

echo "check-verify-isolation: PASS"
