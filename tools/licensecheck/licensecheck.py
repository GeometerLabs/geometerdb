#!/usr/bin/env python3
"""
Purpose: Enforce permissive-only supply chain across GeometerDB Rust, Python, and TypeScript manifests.
Architectural layer: Workspace supply-chain compliance gate (`make licences`).

Checks:
  1. Rust workspace licences via `cargo deny --offline check licenses` (falling back
     to `cargo metadata` / `Cargo.lock` inspection when `cargo-deny` is unavailable or
     `Cargo.lock` is not yet generated), plus direct Cargo.toml banned-crate scan.
  2. Optional Python & Node/TS manifests for banned packages (`falkordblite`,
     `graphiti-core`, `pymupdf`, `kuzu`, `neo4j`, `surrealdb`, `cozo`, `xtdb`)
     and non-permissive licences (AGPL, GPL, LGPL, MPL, SSPL, BSL/BUSL — allowing
     permissive Boost `BSL-1.0`).

Exit status: 0 clean, 1 licence or banned-package violation, 2 tool error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


# Normalized package names (lowercase, underscores mapped to hyphens).
BANNED_PACKAGES: set[str] = {
    "falkordblite",
    "falkordb",
    "graphiti-core",
    "pymupdf",
    "fitz",
    "kuzu",
    "neo4j",
    "surrealdb",
    "cozo",
    "pycozo",
    "xtdb",
}

# Non-permissive licence detectors. Note: Boost Software License `BSL-1.0` is
# permissive and explicitly allowed in deny.toml; Business Source License
# (`BUSL`, `BSL-1.1`, bare `BSL`, `Business Source License`) is banned.
DISALLOWED_LICENCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AGPL", re.compile(r"\bAGPL(?:[- ]?\d(?:\.\d)?)?\b|Affero\s+General\s+Public", re.IGNORECASE)),
    ("GPL", re.compile(r"(?<![AL])\bGPL(?:[- ]?\d(?:\.\d)?)?\b|GNU\s+General\s+Public", re.IGNORECASE)),
    ("LGPL", re.compile(r"\bLGPL(?:[- ]?\d(?:\.\d)?)?\b|Lesser\s+General\s+Public", re.IGNORECASE)),
    ("MPL", re.compile(r"\bMPL(?:[- ]?\d(?:\.\d)?)?\b|Mozilla\s+Public\s+License", re.IGNORECASE)),
    ("SSPL", re.compile(r"\bSSPL(?:[- ]?\d(?:\.\d)?)?\b|Server\s+Side\s+Public", re.IGNORECASE)),
    ("BUSL/BSL", re.compile(r"\bBUSL(?:[- ]?\d(?:\.\d)?)?\b|\bBSL[- ]1\.1\b|Business\s+Source\s+License", re.IGNORECASE)),
    ("BSL", re.compile(r"\bBSL\b(?!-1\.0\b)", re.IGNORECASE)),
]

PYTHON_MANIFESTS = [
    "sdk/python/pyproject.toml",
]

NODE_MANIFESTS = [
    "sdk/ts/package.json",
]

PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


@dataclass(frozen=True)
class Violation:
    source: str
    message: str


def normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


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


def find_disallowed_licence(text: str) -> list[str]:
    """Return disallowed licence labels if an SPDX expression has no clean permissive option."""
    if not text or not text.strip():
        return []
    branches = re.split(r"\s+OR\s+|\s*/\s*", text.strip())
    branch_hits: list[list[str]] = []
    for branch in branches:
        hits = [
            label
            for label, pat in DISALLOWED_LICENCE_PATTERNS
            if pat.search(branch)
        ]
        branch_hits.append(hits)
    if any(len(h) == 0 for h in branch_hits):
        return []
    seen: list[str] = []
    for h in branch_hits:
        for label in h:
            if label not in seen:
                seen.append(label)
    return seen


def check_rust_manifests_for_banned(root: Path) -> list[Violation]:
    violations: list[Violation] = []
    manifests = []
    root_toml = root / "Cargo.toml"
    if root_toml.is_file():
        manifests.append(root_toml)
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        manifests.extend(sorted(crates_dir.glob("*/Cargo.toml")))

    for mpath in manifests:
        rel = rel_path(root, mpath)
        text = mpath.read_text(encoding="utf-8")
        if tomllib is not None:
            data = tomllib.loads(text)
            dep_tables: list[dict] = []
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                if isinstance(data.get(key), dict):
                    dep_tables.append(data[key])
            ws_deps = data.get("workspace", {}).get("dependencies")
            if isinstance(ws_deps, dict):
                dep_tables.append(ws_deps)
            for table in dep_tables:
                for dep_key, spec in table.items():
                    actual = spec.get("package", dep_key) if isinstance(spec, dict) else dep_key
                    if normalize_pkg(actual) in BANNED_PACKAGES:
                        violations.append(
                            Violation(rel, f"banned crate '{actual}' declared in Cargo.toml")
                        )
            pkg_lic = data.get("package", {}).get("license", "")
            for bad in find_disallowed_licence(str(pkg_lic)):
                violations.append(
                    Violation(rel, f"non-permissive package licence '{pkg_lic}' ({bad})")
                )
    return violations


def check_cargo_lock_fallback(root: Path, offline: bool) -> list[Violation]:
    violations: list[Violation] = []
    lock_path = root / "Cargo.lock"
    if lock_path.is_file():
        text = lock_path.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'^\s*name\s*=\s*"([^"]+)"', text, re.MULTILINE):
            name = m.group(1)
            if normalize_pkg(name) in BANNED_PACKAGES:
                violations.append(
                    Violation("Cargo.lock", f"banned crate '{name}' found in Cargo.lock")
                )

    if shutil.which("cargo") and lock_path.is_file():
        cmd = ["cargo", "metadata", "--format-version", "1"]
        if offline:
            cmd.append("--offline")
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                meta = json.loads(proc.stdout)
                for pkg in meta.get("packages", []):
                    name = pkg.get("name", "")
                    lic = pkg.get("license") or ""
                    if normalize_pkg(name) in BANNED_PACKAGES:
                        violations.append(
                            Violation("cargo-metadata", f"banned crate '{name}' in dependency graph")
                        )
                    for bad in find_disallowed_licence(lic):
                        violations.append(
                            Violation(
                                "cargo-metadata",
                                f"crate '{name}' has non-permissive licence '{lic}' ({bad})",
                            )
                        )
            except json.JSONDecodeError:
                pass
    return violations


def check_rust_licences(root: Path, offline: bool) -> list[Violation]:
    violations = check_rust_manifests_for_banned(root)
    lock_path = root / "Cargo.lock"
    crates_dir = root / "crates"

    if not crates_dir.is_dir() or not any(crates_dir.glob("*/Cargo.toml")):
        print("licensecheck: note: no workspace crates present yet; skipping cargo-deny")
        return violations

    if not lock_path.is_file():
        print("licensecheck: note: Cargo.lock not present yet; manifest check only")
        return violations

    if shutil.which("cargo-deny"):
        # Note: cargo-deny requires global flags like `--offline` BEFORE the `check` subcommand.
        cmd = ["cargo", "deny"]
        if offline:
            cmd.append("--offline")
        cmd.extend(["check", "licenses"])
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            print(f"licensecheck: {' '.join(cmd)} PASS")
            return violations

        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if "rejected" in combined.lower() or "unlicensed" in combined.lower() or "error[l" in combined.lower():
            violations.append(
                Violation("cargo-deny", f"cargo deny check licenses failed:\n{combined}")
            )
            return violations

        print(
            "licensecheck: note: cargo-deny could not complete cleanly offline; "
            "falling back to cargo metadata / Cargo.lock scan"
        )
        violations.extend(check_cargo_lock_fallback(root, offline))
        return violations

    print("licensecheck: note: cargo-deny not installed; falling back to cargo metadata / Cargo.lock scan")
    violations.extend(check_cargo_lock_fallback(root, offline))
    return violations


def check_python_manifest(root: Path, path: Path) -> list[Violation]:
    rel = rel_path(root, path)
    text = path.read_text(encoding="utf-8")
    violations: list[Violation] = []

    if tomllib is not None:
        data = tomllib.loads(text)
        project = data.get("project", {})
        dep_specs: list[str] = []
        if isinstance(project.get("dependencies"), list):
            dep_specs.extend(str(d) for d in project["dependencies"])
        opt_deps = project.get("optional-dependencies", {})
        if isinstance(opt_deps, dict):
            for group_deps in opt_deps.values():
                if isinstance(group_deps, list):
                    dep_specs.extend(str(d) for d in group_deps)

        poetry = data.get("tool", {}).get("poetry", {})
        for sec in ("dependencies", "dev-dependencies"):
            if isinstance(poetry.get(sec), dict):
                dep_specs.extend(str(k) for k in poetry[sec].keys())

        for spec in dep_specs:
            m = PEP508_NAME_RE.match(spec)
            if not m:
                continue
            pkg = m.group(1)
            if normalize_pkg(pkg) in BANNED_PACKAGES:
                violations.append(
                    Violation(rel, f"banned Python dependency '{pkg}' (spec: {spec})")
                )

        lic = project.get("license")
        lic_text = lic.get("text", "") if isinstance(lic, dict) else str(lic or "")
        for bad in find_disallowed_licence(lic_text):
            violations.append(Violation(rel, f"non-permissive project licence '{lic_text}' ({bad})"))
        for clf in project.get("classifiers", []):
            if "License ::" in str(clf):
                for bad in find_disallowed_licence(str(clf)):
                    violations.append(
                        Violation(rel, f"non-permissive licence classifier '{clf}' ({bad})")
                    )
    else:
        for pkg in BANNED_PACKAGES:
            if re.search(rf'["\']{re.escape(pkg)}["\'\s><=~!]', text, re.IGNORECASE):
                violations.append(Violation(rel, f"banned Python dependency '{pkg}'"))
    return violations


def check_node_manifest(root: Path, path: Path) -> list[Violation]:
    rel = rel_path(root, path)
    data = json.loads(path.read_text(encoding="utf-8"))
    violations: list[Violation] = []

    for section in (
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ):
        deps = data.get(section, {})
        if not isinstance(deps, dict):
            continue
        for pkg in deps.keys():
            base = pkg.split("/")[-1]
            if normalize_pkg(pkg) in BANNED_PACKAGES or normalize_pkg(base) in BANNED_PACKAGES:
                violations.append(
                    Violation(rel, f"banned JS/TS package '{pkg}' in {section}")
                )

    lic = data.get("license", "")
    if isinstance(lic, str):
        for bad in find_disallowed_licence(lic):
            violations.append(Violation(rel, f"non-permissive package licence '{lic}' ({bad})"))

    lockfile = path.parent / "package-lock.json"
    if lockfile.is_file():
        lrel = rel_path(root, lockfile)
        try:
            ldata = json.loads(lockfile.read_text(encoding="utf-8"))
            packages = ldata.get("packages", {})
            if isinstance(packages, dict):
                for pkg_path, meta in packages.items():
                    if not isinstance(meta, dict):
                        continue
                    pname = meta.get("name") or pkg_path.split("node_modules/")[-1]
                    if pname and normalize_pkg(pname.split("/")[-1]) in BANNED_PACKAGES:
                        violations.append(
                            Violation(lrel, f"banned JS/TS package '{pname}' in package-lock.json")
                        )
                    plic = meta.get("license", "")
                    if isinstance(plic, str):
                        for bad in find_disallowed_licence(plic):
                            violations.append(
                                Violation(
                                    lrel,
                                    f"package '{pname or pkg_path}' has non-permissive licence '{plic}' ({bad})",
                                )
                            )
        except json.JSONDecodeError:
            pass

    return violations


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce GeometerDB permissive-only licences & banned-package exclusions."
    )
    parser.add_argument(
        "--root",
        default="",
        help="Repository root (default: git rev-parse --show-toplevel)",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Allow cargo-deny / cargo metadata network access (default: --offline)",
    )
    args = parser.parse_args(argv)

    try:
        root = resolve_root(args.root)
    except Exception as exc:
        print(f"licensecheck: {exc}", file=sys.stderr)
        return 2

    offline = not args.online
    cargo_flags_env = os.environ.get("CARGO_FLAGS")
    if cargo_flags_env is not None and "--offline" not in cargo_flags_env.split():
        offline = False

    violations: list[Violation] = []
    violations.extend(check_rust_licences(root, offline=offline))

    checked_manifests = 0
    for rel_m in PYTHON_MANIFESTS:
        p = root / rel_m
        if p.is_file():
            checked_manifests += 1
            violations.extend(check_python_manifest(root, p))

    for rel_m in NODE_MANIFESTS:
        p = root / rel_m
        if p.is_file():
            checked_manifests += 1
            violations.extend(check_node_manifest(root, p))

    for v in violations:
        print(f"{v.source}: {v.message}")

    print(
        f"licensecheck: checked Rust supply chain + {checked_manifests} Python/JS manifest(s); "
        f"{len(violations)} violations"
    )
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
