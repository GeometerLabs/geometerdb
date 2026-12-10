#!/usr/bin/env bash
# Purpose: Enforce strict purity & determinism inside crates/geometerdb-core.
# Architectural layer: Workspace gate (ADR 0001, docs/plan.md §4).
#
# Verifies that crates/geometerdb-core/Cargo.toml and non-test Rust code in
# crates/geometerdb-core/src/**/*.rs contain ZERO forbidden IO, network, database,
# async runtime, wall-clock, or OS-randomness crates/APIs:
#   tokio, hyper, reqwest, rusqlite, sqlx, tokio-postgres, memmap2, std::net,
#   std::fs, std::process, std::time::SystemTime, std::time::Instant (allowed
#   inside #[cfg(test)] only), Utc::now, Local::now, rand::thread_rng,
#   rand::rng, getrandom.
#
# Exit status: 0 clean, 1 purity violation found, 2 usage/environment error.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

python3 - "${ROOT_DIR}" <<'PYEOF'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
core_dir = root / "crates" / "geometerdb-core"
cargo_toml = core_dir / "Cargo.toml"
src_dir = core_dir / "src"

FORBIDDEN_CARGO_CRATES = {
    "tokio",
    "hyper",
    "reqwest",
    "rusqlite",
    "sqlx",
    "tokio-postgres",
    "memmap2",
    "getrandom",
}

# Patterns forbidden in all non-test production code under crates/geometerdb-core/src.
# Note: std::time::Instant is permitted ONLY inside #[cfg(test)] items.
FORBIDDEN_RUST_PATTERNS = [
    ("tokio", re.compile(r"\btokio\b")),
    ("hyper", re.compile(r"\bhyper\b")),
    ("reqwest", re.compile(r"\breqwest\b")),
    ("rusqlite", re.compile(r"\brusqlite\b")),
    ("sqlx", re.compile(r"\bsqlx\b")),
    ("tokio-postgres", re.compile(r"\btokio[_-]postgres\b")),
    ("memmap2", re.compile(r"\bmemmap2\b")),
    ("std::net", re.compile(r"\bstd::net\b|\bstd::\{[^}]*\bnet\b")),
    ("std::fs", re.compile(r"\bstd::fs\b|\bstd::\{[^}]*\bfs\b")),
    ("std::process", re.compile(r"\bstd::process\b|\bstd::\{[^}]*\bprocess\b")),
    (
        "std::time::SystemTime",
        re.compile(r"\bstd::time::SystemTime\b|\bstd::time::\{[^}]*\bSystemTime\b"),
    ),
    (
        "std::time::Instant",
        re.compile(r"\bstd::time::Instant\b|\bstd::time::\{[^}]*\bInstant\b"),
    ),
    ("Utc::now", re.compile(r"\bUtc::now\b")),
    ("Local::now", re.compile(r"\bLocal::now\b")),
    ("rand::thread_rng", re.compile(r"\brand::thread_rng\b")),
    ("rand::rng", re.compile(r"\brand::rng\b")),
    ("getrandom", re.compile(r"\bgetrandom\b")),
]

# Also check inside #[cfg(test)] for everything EXCEPT std::time::Instant.
FORBIDDEN_IN_TEST_PATTERNS = [
    (name, pat)
    for (name, pat) in FORBIDDEN_RUST_PATTERNS
    if name != "std::time::Instant"
]


def rel(path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces, preserving newlines."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment (Rust supports nested /* ... */)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        # Raw string literal: r"...", r#"..."#, br#"..."#
        if (ch == "r" or (ch == "b" and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                out.append(" " * (j - i + 1))
                j += 1
                end_seq = '"' + ("#" * hashes)
                while j < n:
                    if src.startswith(end_seq, j):
                        out.append(" " * len(end_seq))
                        j += len(end_seq)
                        break
                    out.append("\n" if src[j] == "\n" else " ")
                    j += 1
                i = j
                continue
        # Normal / byte string literal
        if ch == '"' or (ch == "b" and i + 1 < n and src[i + 1] == '"'):
            if ch == "b":
                out.append(" ")
                i += 1
            out.append(" ")
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        # Character literal (distinguish from lifetime like 'a or 'static)
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 2
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append(" " * (j - i + 1))
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("   ")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


CFG_TEST_RE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]"
)


def split_prod_and_test(cleaned: str) -> tuple[str, str]:
    """Split comment/string-stripped Rust code into (prod_code, test_code), preserving line numbers."""
    n = len(cleaned)
    is_test = [False] * n
    pos = 0
    while True:
        m = CFG_TEST_RE.search(cleaned, pos)
        if not m:
            break
        start = m.start()
        i = m.end()
        while i < n:
            if cleaned[i].isspace():
                i += 1
                continue
            if cleaned[i] == "#" and i + 1 < n and cleaned[i + 1] == "[":
                bracket = 0
                while i < n:
                    if cleaned[i] == "[":
                        bracket += 1
                    elif cleaned[i] == "]":
                        bracket -= 1
                        if bracket == 0:
                            i += 1
                            break
                    i += 1
                continue
            break

        brace_depth = 0
        saw_brace = False
        while i < n:
            c = cleaned[i]
            if c == "{":
                brace_depth += 1
                saw_brace = True
            elif c == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    if saw_brace and brace_depth == 0:
                        i += 1
                        break
            elif c == ";" and not saw_brace:
                i += 1
                break
            i += 1

        for k in range(start, min(i, n)):
            is_test[k] = True
        pos = max(i, m.end())

    prod_chars = []
    test_chars = []
    for idx, ch in enumerate(cleaned):
        if ch == "\n":
            prod_chars.append("\n")
            test_chars.append("\n")
        elif is_test[idx]:
            prod_chars.append(" ")
            test_chars.append(ch)
        else:
            prod_chars.append(ch)
            test_chars.append(" ")
    return "".join(prod_chars), "".join(test_chars)


def check_cargo_toml(path: Path) -> list[str]:
    violations: list[str] = []
    section = ""
    dep_section_re = re.compile(
        r"^\s*\[\s*(?:(?:dev-|build-)?dependencies|target\.[^]]+\.(?:dev-|build-)?dependencies)(?:\.([^\]]+))?\s*\]"
    )
    key_re = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=")
    pkg_re = re.compile(r'package\s*=\s*["\']([A-Za-z0-9_-]+)["\']')

    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, raw in enumerate(lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            m = dep_section_re.match(line)
            if m:
                section = "deps"
                sub = m.group(1)
                if sub and sub.strip() in FORBIDDEN_CARGO_CRATES:
                    violations.append(
                        f"{rel(path)}:{lineno}: forbidden dependency crate '{sub.strip()}' in geometerdb-core"
                    )
            else:
                section = ""
            continue
        if section == "deps":
            km = key_re.match(line)
            if km:
                dep_name = km.group(1)
                if dep_name in FORBIDDEN_CARGO_CRATES:
                    violations.append(
                        f"{rel(path)}:{lineno}: forbidden dependency crate '{dep_name}' in geometerdb-core"
                    )
            pm = pkg_re.search(line)
            if pm and pm.group(1) in FORBIDDEN_CARGO_CRATES:
                violations.append(
                    f"{rel(path)}:{lineno}: forbidden dependency crate '{pm.group(1)}' (renamed) in geometerdb-core"
                )
    return violations


def check_rust_file(path: Path) -> list[str]:
    violations: list[str] = []
    src = path.read_text(encoding="utf-8")
    cleaned = strip_comments_and_strings(src)
    prod_code, test_code = split_prod_and_test(cleaned)

    for lineno, line in enumerate(prod_code.splitlines(), start=1):
        for name, pat in FORBIDDEN_RUST_PATTERNS:
            if pat.search(line):
                violations.append(
                    f"{rel(path)}:{lineno}: forbidden API/crate '{name}' in geometerdb-core non-test code"
                )

    for lineno, line in enumerate(test_code.splitlines(), start=1):
        for name, pat in FORBIDDEN_IN_TEST_PATTERNS:
            if pat.search(line):
                violations.append(
                    f"{rel(path)}:{lineno}: forbidden API/crate '{name}' in geometerdb-core test code"
                )
    return violations


def main() -> int:
    if not cargo_toml.is_file():
        print(
            f"check-core-purity: {rel(cargo_toml)} not found; ensure crates/geometerdb-core exists",
            file=sys.stderr,
        )
        return 1

    violations: list[str] = []
    violations.extend(check_cargo_toml(cargo_toml))

    rs_files = sorted(src_dir.rglob("*.rs")) if src_dir.is_dir() else []
    for rs in rs_files:
        violations.extend(check_rust_file(rs))

    for v in violations:
        print(v)

    print(
        f"check-core-purity: checked {rel(cargo_toml)} and {len(rs_files)} Rust source files; "
        f"{len(violations)} violations"
    )
    return 1 if violations else 0


sys.exit(main())
PYEOF
