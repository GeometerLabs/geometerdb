#!/usr/bin/env python3
"""
Purpose: Enforce GeometerDB's empirical claim and wording policy (docs/plan.md §0 & §6).
Architectural layer: Workspace compliance gate (`make words`).

Blocks prohibited hype phrases ("hallucination-free", "poison-proof",
"100% accurate recall", "guaranteed compliant", "certified safe",
"GDPR-certified"), unmeasured byte-compression claims, and banner label colons
(`:` inside `**Banner line:**` quotes).

Design:
  - Markdown files are scanned line-by-line with fenced code blocks (``` / ~~~)
    and inline code spans (`...`) stripped so code identifiers and backticked
    policy citations do not cause false positives.
  - HTML/JSX/TSX/Svelte/Astro/templates blank out <code>/<pre> blocks while
    preserving line numbers.
  - Rust, Python, JS, and TS source files scan string literals and comments so
    identifiers and keywords never cause false positives while CLI/UI copy is
    still enforced.
  - Internal compliance/engineering reference docs (`docs/adr/`, `docs/plan.md`,
    `docs/threat-model.md`, `docs/compliance.md`, `docs/Deferred.md`,
    `tools/wordcheck/`) are allowlisted by default.
  - Inline or preceding-line `wordcheck:ignore` and top-of-file (first 5 lines)
    `wordcheck:ignore-file` opt-outs are honoured.

Exit status: 0 clean, 1 prohibited wording found, 2 tool error.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Rule:
    term: str
    pattern: re.Pattern[str]


PROHIBITED_RULES: list[Rule] = [
    Rule("hallucination-free", re.compile(r"\bhallucination[- ]free\b", re.IGNORECASE)),
    Rule("poison-proof", re.compile(r"\bpoison[- ]proof\b", re.IGNORECASE)),
    Rule(
        "100% accurate recall",
        re.compile(r"\b100%\s+accurate\s+recall\b", re.IGNORECASE),
    ),
    Rule(
        "guaranteed compliant",
        re.compile(r"\bguaranteed\s+compliant\b", re.IGNORECASE),
    ),
    Rule("certified safe", re.compile(r"\bcertified\s+safe\b", re.IGNORECASE)),
    Rule("GDPR-certified", re.compile(r"\bGDPR[- ]certified\b", re.IGNORECASE)),
    # Unmeasured byte-compression claims
    Rule(
        "unmeasured byte-compression claim",
        re.compile(
            r"\b(?:\d+(?:\.\d+)?\s*[x×]|orders?\s+of\s+magnitude)\s+"
            r"(?:smaller|less|fewer)?\s*(?:memory|ram|storage|bytes?|footprint|compression)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "unmeasured byte-compression claim",
        re.compile(r"\bhyperbolic\s+(?:byte[- ]?)?compression\b", re.IGNORECASE),
    ),
    Rule(
        "unmeasured byte-compression claim",
        re.compile(
            r"\bcompress(?:es|ing|ed)?\s+(?:memory|ram|storage|embeddings?|vectors?)\s+"
            r"(?:by\s+\d|into\s+(?:tiny|low|small|a\s+few)\s+dim)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "unmeasured byte-compression claim",
        re.compile(
            r"\b(?:saves?|reduces?|cuts?)\s+(?:memory|ram|storage|bytes?)\s+by\s+\d+%",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "unmeasured byte-compression claim",
        re.compile(
            r"\b\d+%\s+(?:smaller|less|fewer)\s+(?:memory|ram|storage|bytes?|footprint)\b",
            re.IGNORECASE,
        ),
    ),
]

BANNER_LINE_RE = re.compile(
    r'\*\*Banner\s+line:\*\*\s*(?:"([^"]*)"|“([^”]*)”|\'([^\']*)\')',
    re.IGNORECASE,
)

DEFAULT_TARGETS: list[str] = [
    "README.md",
    "docs",
    "crates",
    "examples",
    "bench",
    "sdk",
]

DEFAULT_ALLOWLIST: list[str] = [
    "docs/adr/",
    "docs/plan.md",
    "docs/threat-model.md",
    "docs/compliance.md",
    "docs/Deferred.md",
    "tools/wordcheck/",
]

SKIP_DIRS: set[str] = {
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "testdata",
}

SCANNABLE_EXTS: set[str] = {
    ".md",
    ".mdx",
    ".txt",
    ".html",
    ".htm",
    ".tmpl",
    ".astro",
    ".svelte",
    ".jsx",
    ".tsx",
    ".ts",
    ".js",
    ".mjs",
    ".cjs",
    ".rs",
    ".py",
}

INLINE_CODE_RE = re.compile(r"`[^`]*`")
HTML_CODE_RE = re.compile(r"<(?:code|pre)\b[^>]*>.*?</(?:code|pre)>", re.IGNORECASE | re.DOTALL)

PY_STRING_OR_COMMENT_RE = re.compile(
    r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|#[^\n]*'
)
RUST_STRING_OR_COMMENT_RE = re.compile(
    r'r(#*)"[\s\S]*?"\1|"(?:\\.|[^"\\])*"|/\*[\s\S]*?\*/|//[^\n]*'
)
JS_STRING_OR_COMMENT_RE = re.compile(
    r'`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*'
)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    term: str
    match: str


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


def is_allowlisted(rel: str, allowlist: Iterable[str]) -> bool:
    for entry in allowlist:
        if entry.endswith("/"):
            if rel.startswith(entry):
                return True
        elif rel == entry:
            return True
    return False


def has_file_ignore(src: str) -> bool:
    for line in src.splitlines()[:5]:
        if "wordcheck:ignore-file" in line:
            return True
    return False


def has_line_ignore(line: str) -> bool:
    return "wordcheck:ignore" in line and "wordcheck:ignore-file" not in line


def is_comment_only_line(trimmed: str) -> bool:
    return (
        trimmed.startswith("//")
        or trimmed.startswith("#")
        or (trimmed.startswith("<!--") and trimmed.endswith("-->"))
    )


def check_line_text(rel: str, line_no: int, text: str) -> list[Violation]:
    out: list[Violation] = []
    for rule in PROHIBITED_RULES:
        m = rule.pattern.search(text)
        if m:
            out.append(Violation(path=rel, line=line_no, term=rule.term, match=m.group(0)))
    bm = BANNER_LINE_RE.search(text)
    if bm:
        quote = next((g for g in bm.groups() if g is not None), "")
        if ":" in quote:
            out.append(
                Violation(
                    path=rel,
                    line=line_no,
                    term="banner label colon",
                    match=quote,
                )
            )
    return out


def scan_markdown(rel: str, src: str) -> list[Violation]:
    out: list[Violation] = []
    in_fence = False
    fence_char = ""
    prev_ignore = False

    for idx, raw in enumerate(src.splitlines()):
        line_no = idx + 1
        trimmed = raw.strip()

        if not in_fence:
            if trimmed.startswith("```"):
                in_fence, fence_char = True, "`"
                prev_ignore = False
                continue
            if trimmed.startswith("~~~"):
                in_fence, fence_char = True, "~"
                prev_ignore = False
                continue
        else:
            if (fence_char == "`" and trimmed.startswith("```")) or (
                fence_char == "~" and trimmed.startswith("~~~")
            ):
                in_fence = False
            prev_ignore = False
            continue

        if has_line_ignore(raw):
            prev_ignore = is_comment_only_line(trimmed)
            continue
        if prev_ignore:
            prev_ignore = False
            continue

        cleaned = INLINE_CODE_RE.sub(" ", raw)
        out.extend(check_line_text(rel, line_no, cleaned))
    return out


def scan_plain_text(rel: str, src: str) -> list[Violation]:
    cleaned_src = HTML_CODE_RE.sub(lambda m: "\n" * m.group(0).count("\n"), src)
    out: list[Violation] = []
    prev_ignore = False
    for idx, raw in enumerate(cleaned_src.splitlines()):
        trimmed = raw.strip()
        if has_line_ignore(raw):
            prev_ignore = is_comment_only_line(trimmed)
            continue
        if prev_ignore:
            prev_ignore = False
            continue
        out.extend(check_line_text(rel, idx + 1, raw))
    return out


def scan_code_tokens(rel: str, src: str, token_re: re.Pattern[str]) -> list[Violation]:
    lines = src.splitlines()
    ignored_lines: set[int] = set()
    for idx, raw in enumerate(lines):
        line_no = idx + 1
        if has_line_ignore(raw):
            ignored_lines.add(line_no)
            if is_comment_only_line(raw.strip()):
                ignored_lines.add(line_no + 1)

    out: list[Violation] = []
    for m in token_re.finditer(src):
        start_line = 1 + src.count("\n", 0, m.start())
        token_text = m.group(0)
        for offset, part in enumerate(token_text.splitlines()):
            line_no = start_line + offset
            if line_no in ignored_lines:
                continue
            out.extend(check_line_text(rel, line_no, part))
    return out


def scan_file(rel: str, text: str) -> list[Violation]:
    ext = Path(rel).suffix.lower()
    if ext in {".md", ".mdx"}:
        return scan_markdown(rel, text)
    if ext == ".py":
        return scan_code_tokens(rel, text, PY_STRING_OR_COMMENT_RE)
    if ext == ".rs":
        return scan_code_tokens(rel, text, RUST_STRING_OR_COMMENT_RE)
    if ext in {".ts", ".js", ".mjs", ".cjs"}:
        return scan_code_tokens(rel, text, JS_STRING_OR_COMMENT_RE)
    return scan_plain_text(rel, text)


def collect_files(root: Path, targets: list[str], require_exists: bool) -> list[Path]:
    seen: set[Path] = set()
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        abs_p = p if p.is_absolute() else (root / p)
        if not abs_p.exists():
            if require_exists:
                raise FileNotFoundError(f"target not found: {abs_p}")
            continue
        if abs_p.is_file():
            resolved = abs_p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(resolved)
            continue
        for dirpath, dirnames, filenames in os.walk(abs_p):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() not in SCANNABLE_EXTS:
                    continue
                resolved = fpath.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    files.append(resolved)
    files.sort()
    return files


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce GeometerDB empirical claim & wording rules."
    )
    parser.add_argument(
        "--root",
        default="",
        help="Repository root (default: git rev-parse --show-toplevel)",
    )
    parser.add_argument(
        "--no-default-allow",
        action="store_true",
        help="Disable built-in compliance/ADR allowlist",
    )
    parser.add_argument("paths", nargs="*", help="Optional files or directories to scan")
    args = parser.parse_args(argv)

    try:
        root = resolve_root(args.root)
        targets = args.paths if args.paths else DEFAULT_TARGETS
        require_exists = bool(args.paths)
        allowlist = [] if args.no_default_allow else DEFAULT_ALLOWLIST
        files = collect_files(root, targets, require_exists)
    except Exception as exc:
        print(f"wordcheck: {exc}", file=sys.stderr)
        return 2

    violations: list[Violation] = []
    checked = 0
    for fpath in files:
        rel = rel_path(root, fpath)
        if is_allowlisted(rel, allowlist):
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"wordcheck: reading {rel}: {exc}", file=sys.stderr)
            return 2
        if has_file_ignore(text):
            continue
        checked += 1
        violations.extend(scan_file(rel, text))

    violations.sort(key=lambda v: (v.path, v.line, v.term))
    for v in violations:
        print(f'{v.path}:{v.line}: prohibited wording "{v.term}" (matched "{v.match}")')
    print(f"wordcheck: {checked} files checked; {len(violations)} violations")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
