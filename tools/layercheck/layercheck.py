#!/usr/bin/env python3
"""
Purpose: Enforce architectural crate dependency boundaries (clean DAG) and Python import rules.
Architectural layer: Workspace compliance gate (`make layers`).

Reads `tools/layercheck/rules.json` and verifies:
  1. Every crate under `crates/*/Cargo.toml` is declared in `rules.json`, only
     depends on permitted internal `geometerdb-*` crates along the strict DAG:
       geometerdb-verify (no internal deps)
       | geometerdb-core (no internal deps or only pure geometerdb-verify)
       -> geometerdb-storage, geometerdb-sql, geometerdb-index
       -> geometerdb-query
       -> geometerdb-cli
     and never depends on any crate in its `deny_crates` list (including
     `[dependencies]`, `[build-dependencies]`, `[dev-dependencies]`, and
     target-specific tables).
  2. Any declared Python import rules are checked statically and dynamically.

Exit status: 0 clean, 1 boundary violation found, 2 tool error.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
}

DEP_SECTION_RE = re.compile(
    r"^\s*\[\s*(?:(?:dev-|build-)?dependencies|target\.[^]]+\.(?:dev-|build-)?dependencies)(?:\.([^\]]+))?\s*\]"
)
KEY_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=")
PKG_RE = re.compile(r'package\s*=\s*["\']([A-Za-z0-9_-]+)["\']')


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    message: str


def resolve_root(root_arg: str) -> Path:
    if root_arg:
        return Path(root_arg).resolve()
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"],
            stderr=subprocess.PIPE,
            text=True,
        ).strip()
        if out:
            return Path(out).resolve()
    except (OSError, subprocess.CalledProcessError):
        pass
    return Path(__file__).resolve().parents[2]


def rel_path(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def extract_cargo_deps(cargo_toml: Path) -> tuple[str, list[tuple[str, int]]]:
    """Return (package_name, [(dep_crate_name, 1_based_line), ...])."""
    text = cargo_toml.read_text(encoding="utf-8")
    lines = text.splitlines()

    pkg_name = cargo_toml.parent.name
    if tomllib is not None:
        data = tomllib.loads(text)
        pkg_name = data.get("package", {}).get("name", pkg_name)

    deps: list[tuple[str, int]] = []
    in_deps = False
    for lineno, raw in enumerate(lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            m = DEP_SECTION_RE.match(line)
            if m:
                in_deps = True
                sub = m.group(1)
                if sub:
                    deps.append((sub.strip(), lineno))
            else:
                in_deps = False
            continue
        if in_deps:
            km = KEY_RE.match(line)
            if km:
                key = km.group(1)
                pm = PKG_RE.search(line)
                actual = pm.group(1) if pm else key
                deps.append((actual, lineno))
    return pkg_name, deps


def check_rust_crates(root: Path, rules: dict) -> tuple[int, list[Violation]]:
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return 0, []

    internal_prefix = rules.get("internal_prefix", "geometerdb-")
    crate_rules: dict = rules.get("rust_crates", {})
    violations: list[Violation] = []
    checked = 0

    for toml_path in sorted(crates_dir.glob("*/Cargo.toml")):
        checked += 1
        rel = rel_path(root, toml_path)
        pkg_name, deps = extract_cargo_deps(toml_path)
        rule = crate_rules.get(pkg_name)
        if rule is None:
            violations.append(
                Violation(
                    path=rel,
                    line=1,
                    message=f"crate '{pkg_name}' is not declared in tools/layercheck/rules.json",
                )
            )
            continue

        allow_internal = set(rule.get("allow_internal", []))
        allow_any_internal = "*" in allow_internal
        deny_crates = set(rule.get("deny_crates", []))

        for dep, lineno in deps:
            if dep == pkg_name:
                continue
            if dep.startswith(internal_prefix):
                if not allow_any_internal and dep not in allow_internal:
                    violations.append(
                        Violation(
                            path=rel,
                            line=lineno,
                            message=(
                                f"crate '{pkg_name}' must not depend on internal crate '{dep}' "
                                f"(allowed internal: {sorted(allow_internal)})"
                            ),
                        )
                    )
            if dep in deny_crates:
                violations.append(
                    Violation(
                        path=rel,
                        line=lineno,
                        message=f"crate '{pkg_name}' forbids dependency '{dep}' ({rule.get('description', '')})",
                    )
                )

    return checked, violations


def _matching_root(mod_name: str, banned: set[str]) -> str | None:
    top = mod_name.split(".", 1)[0].replace("-", "_")
    if top in banned:
        return top
    return None


def check_python_file(root: Path, py_file: Path, banned: set[str], rule_name: str) -> list[Violation]:
    rel = rel_path(root, py_file)
    src = py_file.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError as exc:
        return [
            Violation(
                path=rel,
                line=exc.lineno or 1,
                message=f"Python syntax error during layercheck: {exc.msg}",
            )
        ]

    violations: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                hit = _matching_root(alias.name, banned)
                if hit:
                    violations.append(
                        Violation(
                            path=rel,
                            line=node.lineno,
                            message=f"forbidden import '{alias.name}' ({rule_name})",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                hit = _matching_root(node.module, banned)
                if hit:
                    violations.append(
                        Violation(
                            path=rel,
                            line=node.lineno,
                            message=f"forbidden from-import '{node.module}' ({rule_name})",
                        )
                    )
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name in {"__import__", "import_module"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    hit = _matching_root(arg0.value, banned)
                    if hit:
                        violations.append(
                            Violation(
                                path=rel,
                                line=node.lineno,
                                message=f"forbidden dynamic import '{arg0.value}' ({rule_name})",
                            )
                        )
    return violations


def check_python_rules(root: Path, rules: dict) -> tuple[int, list[Violation]]:
    py_rules = rules.get("python_import_rules", [])
    violations: list[Violation] = []
    checked = 0

    for rule in py_rules:
        under = root / rule["under"]
        if not under.is_dir():
            continue
        banned = {m.replace("-", "_") for m in rule.get("deny_imports", [])}
        rule_name = rule.get("name", "python_import_rule")

        for dirpath, dirnames, filenames in os.walk(under):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                checked += 1
                violations.extend(
                    check_python_file(root, Path(dirpath) / fname, banned, rule_name)
                )

    return checked, violations


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce GeometerDB Rust crate DAG and Python import boundaries."
    )
    parser.add_argument(
        "--root",
        default="",
        help="Repository root (default: git rev-parse --show-toplevel)",
    )
    parser.add_argument(
        "--rules",
        default="",
        help="Path to rules.json (default: tools/layercheck/rules.json)",
    )
    args = parser.parse_args(argv)

    try:
        root = resolve_root(args.root)
        rules_path = (
            Path(args.rules).resolve()
            if args.rules
            else Path(__file__).resolve().parent / "rules.json"
        )
        rules = json.loads(rules_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"layercheck: {exc}", file=sys.stderr)
        return 2

    crates_checked, rust_violations = check_rust_crates(root, rules)
    py_checked, py_violations = check_python_rules(root, rules)
    violations = sorted(
        rust_violations + py_violations,
        key=lambda v: (v.path, v.line, v.message),
    )

    for v in violations:
        print(f"{v.path}:{v.line}: {v.message}")

    print(
        f"layercheck: {crates_checked} Rust crate(s) and {py_checked} Python file(s) checked; "
        f"{len(violations)} violations"
    )
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
