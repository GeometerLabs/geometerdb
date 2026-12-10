#!/usr/bin/env bash
# Purpose: Enforce the Apache-2.0 open-source IP boundary inside `geometerdb` (ADR 0001).
# Architectural layer: Workspace gate (`make boundary`, included in `make gates`).
#
# Scans all tracked (and non-ignored untracked) files in the repository, excluding this
# script itself and Cargo.lock, and FAILS (exit 1) if any forbidden proprietary engine,
# confidential-computing format, internal sibling-repo, or local absolute path keyword appears.
#
# Exit status: 0 clean, 1 boundary violation found, 2 environment error.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

python3 - "${ROOT_DIR}" <<'PYEOF'
import os
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()

FORBIDDEN_KEYWORDS = [
    "lorentz",
    "busemann",
    "poincare",
    "poincaré",
    "rlng",
    "gtv1",
    "gts1",
    "gtt1",
    "trust-vault",
    "trust-sealed",
    "sev-snp",
    "intel tdx",
    "ehbp",
    "memory-licence-issue",
    "../semantic",
    "../trust",
    "../quantum",
    "../commerce",
    "../memory",
    "../public-web",
    "../geometer-docs",
    "../geometer-verify",
    "private development",
    "pending owner review",
    "/users/",
]

EXCLUDED_REL_PATHS = {
    "scripts/check-open-source-boundary.sh",
    "Cargo.lock",
}

SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
}


def collect_files() -> list[Path]:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            stderr=subprocess.PIPE,
        )
        paths: list[Path] = []
        for raw in out.split(b"\0"):
            if not raw:
                continue
            rel = raw.decode("utf-8", errors="surrogateescape")
            if rel in EXCLUDED_REL_PATHS:
                continue
            full = root / rel
            if full.is_file():
                paths.append(full)
        return sorted(paths)
    except (OSError, subprocess.CalledProcessError):
        paths = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                rel = full.relative_to(root).as_posix()
                if rel in EXCLUDED_REL_PATHS:
                    continue
                paths.append(full)
        return sorted(paths)


def main() -> int:
    files = collect_files()
    violations: list[str] = []

    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            print(f"check-open-source-boundary: failed reading {rel}: {exc}", file=sys.stderr)
            return 2

        # Skip binary files containing NUL bytes.
        if b"\x00" in raw_bytes:
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            lowered = line.lower()
            for kw in FORBIDDEN_KEYWORDS:
                if kw in lowered:
                    violations.append(f"{rel}:{lineno}: forbidden keyword '{kw}'")

    for v in violations:
        print(v)

    print(
        f"check-open-source-boundary: checked {len(files)} file(s); {len(violations)} violation(s)"
    )
    return 1 if violations else 0


sys.exit(main())
PYEOF
