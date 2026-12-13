#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Pinned invariants: promises tied to code, with checks that are proven to fail.

  pin.py map    [--root DIR]                 Inventory of what a threat model should cover
  pin.py check  [--file F] [--base REF] [--summary OUT]
                                             Run every check; with --base, name the
                                             promises a change touches
  pin.py verify [--file F] [--only ID]       Each check must pass now AND fail when its
                                             mutation is applied in a scratch copy

Standard library only. The invariants file is TOML (default docs/invariants.toml).
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

SKIP_DIRS = {".git", "target", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}
CODE_EXT = {".rs", ".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".java", ".kt", ".rb", ".php", ".cs", ".swift", ".c", ".cc", ".cpp", ".h", ".sh", ".toml", ".yaml", ".yml", ".json"}


# ---------------------------------------------------------------- helpers

def repo_root() -> Path:
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True)
        return Path(out.stdout.strip())
    except Exception:
        return Path.cwd()


def load(path: Path) -> list[dict]:
    with open(path, "rb") as f:
        data = tomllib.load(f)
    invs = data.get("invariant", [])
    for inv in invs:
        for k in ("id", "statement", "check"):
            if k not in inv:
                sys.exit(f"{path}: an invariant is missing '{k}'")
    return invs


def code_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d in (".github", ".claude")]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix in CODE_EXT:
                yield p


def run_check(inv: dict, root: Path, env: dict | None = None) -> tuple[bool, str]:
    """Returns (passed, detail)."""
    c = inv["check"]
    kind = c.get("kind")
    if kind == "cmd":
        p = subprocess.run(c["run"], shell=True, cwd=root, capture_output=True, text=True, env=env)
        out = (p.stdout + p.stderr).strip().splitlines()
        return p.returncode == 0, (out[-1] if out else f"exit {p.returncode}")
    if kind == "only-in":
        rx = re.compile(c["pattern"])
        allowed = set(c.get("allowed", []))
        hits = []
        for f in code_files(root):
            rel = f.relative_to(root).as_posix()
            if rel in allowed or rel.startswith(".claude/skills/pinning-invariants/") or rel.endswith("invariants.toml"):
                continue
            try:
                for n, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{rel}:{n}")
            except OSError:
                pass
        if hits:
            return False, "found outside " + ", ".join(sorted(allowed)) + ": " + ", ".join(hits[:5])
        return True, "only in " + ", ".join(sorted(allowed))
    if kind == "semgrep":
        if not shutil.which("semgrep"):
            return False, "semgrep is not installed (status counts as unverified)"
        p = subprocess.run(["semgrep", "--error", "--quiet", "--config", c["rule"], "."], cwd=root, capture_output=True, text=True)
        return p.returncode == 0, (p.stdout.strip().splitlines() or ["clean"])[-1]
    if kind == "manual":
        return False, "manual check: not pinned"
    return False, f"unknown check kind {kind!r}"


def anchor_line(root: Path, a: dict) -> str:
    """Resolve an anchor by symbol, so ordinary edits don't break it."""
    f = root / a["file"]
    sym = a.get("symbol")
    if not f.exists():
        return f"{a['file']} (MISSING)"
    if not sym:
        return a["file"]
    for n, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
        if sym in line:
            return f"{a['file']}:{n}"
    return f"{a['file']} (symbol '{sym}' NOT FOUND)"


def changed_files(base: str, root: Path) -> list[str]:
    p = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=root, capture_output=True, text=True)
    if p.returncode != 0:
        p = subprocess.run(["git", "diff", "--name-only", base], cwd=root, capture_output=True, text=True)
    return [x for x in p.stdout.split() if x]


def apply_mutation(inv: dict, root: Path) -> str | None:
    m = inv.get("mutation")
    if not m:
        return "no mutation given"
    f = root / m["file"]
    text = f.read_text() if f.exists() else ""
    if "append" in m:
        f.write_text(text + m["append"])
        return None
    if m["find"] not in text:
        return f"mutation text not found in {m['file']} (update the mutation)"
    f.write_text(text.replace(m["find"], m["replace"], 1))
    return None


# ---------------------------------------------------------------- commands

def cmd_check(args) -> int:
    root = repo_root()
    invs = load(root / args.file)
    touched: dict[str, list[str]] = {}
    if args.base:
        files = set(changed_files(args.base, root))
        for inv in invs:
            hit = sorted({a["file"] for a in inv.get("anchors", []) if a["file"] in files})
            if hit:
                touched[inv["id"]] = hit

    lines = ["## Pinned invariants", ""]
    failed = 0
    for inv in invs:
        ok, detail = run_check(inv, root)
        failed += not ok
        mark = "✅ holds" if ok else "❌ BROKEN"
        lines.append(f"**{inv['id']}** {mark}: {inv['statement']}")
        if inv["id"] in touched:
            lines.append(f"  - This change touches the code that keeps this promise: {', '.join(touched[inv['id']])}")
        if not ok:
            lines.append(f"  - {detail}")
            lines.append(f"  - Kept by: {', '.join(anchor_line(root, a) for a in inv.get('anchors', []))}")
        lines.append("")
    if args.base:
        lines.append(f"{len(touched)} of {len(invs)} promises touched by this change; {failed} broken.")
    else:
        lines.append(f"{len(invs) - failed} of {len(invs)} promises hold.")
    report = "\n".join(lines)
    print(report)
    if args.summary:
        with open(args.summary, "a") as fh:
            fh.write(report + "\n")
    return 1 if failed else 0


def cmd_verify(args) -> int:
    root = repo_root()
    invs = load(root / args.file)
    if args.only:
        invs = [i for i in invs if i["id"] in args.only]
    shared_target = Path(tempfile.gettempdir()) / "pin-mutant-target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(shared_target))
    bad = 0
    for inv in invs:
        print(f"{inv['id']}: {inv['statement']}")
        for a in inv.get("anchors", []):
            print(f"  anchor  {anchor_line(root, a)}")
        ok, detail = run_check(inv, root)
        print(f"  now     {'pass' if ok else 'FAIL'}  ({detail})")
        if not ok:
            print("  result  NOT PINNED: the check fails on the current code\n")
            bad += 1
            continue
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp) / "repo"
            shutil.copytree(root, scratch, ignore=shutil.ignore_patterns("target", ".git", "node_modules"))
            err = apply_mutation(inv, scratch)
            if err:
                print(f"  result  NOT PINNED: {err}\n")
                bad += 1
                continue
            story = inv["mutation"].get("story", "mutation applied")
            mok, mdetail = run_check(inv, scratch, env)
            print(f"  mutant  {'pass' if mok else 'fail'}  ({story} -> {mdetail})")
            if mok:
                print("  result  NOT PINNED: the check still passes when the promise is broken\n")
                bad += 1
            else:
                print("  result  pinned\n")
    print(f"{len(invs) - bad} of {len(invs)} invariants pinned.")
    return 1 if bad else 0


MAP_RULES = {
    "entry points": r"fn main\b|#\[tokio::main\]|app\.(get|post|put|delete)\(|@app\.route|router\.|http\.HandleFunc|addEventListener\(|argv|std::env::args|clap::|argparse|stdin",
    "secrets and keys": r"(?i)api[_-]?key|secret|token|password|\.ssh|credentials|getenv|env::var|process\.env|keychain|hmac|private[_-]?key",
    "data stores": r"OpenOptions|File::create|fs::write|open\([^)]*['\"][wa]|sqlite|postgres|redis|localStorage|writeFile",
    "outbound calls": r"reqwest|hyper::|fetch\(|axios|requests\.|urllib|http\.Get|Command::new|subprocess|exec\(|spawn\(",
    "access checks": r"(?i)\b(authorize|authenticate|permission|allow|deny|policy|is_admin|guard|verify|check_access)\b",
}


def cmd_map(args) -> int:
    root = Path(args.root).resolve()
    print(f"# Inventory of {root.name}\n")
    print("Starting points for the threat model. Grep-based: confirm each by reading the code.\n")
    for title, pat in MAP_RULES.items():
        rx = re.compile(pat)
        counts: dict[str, int] = {}
        for f in code_files(root):
            rel = f.relative_to(root).as_posix()
            if "/tests/" in f"/{rel}" or rel.startswith(".claude/"):
                continue
            try:
                n = sum(1 for line in f.read_text(errors="replace").splitlines() if rx.search(line))
            except OSError:
                continue
            if n:
                counts[rel] = n
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:8]
        print(f"## {title}")
        print("\n".join(f"- {k} ({v})" for k, v in top) or "- none found")
        print()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("map")
    m.add_argument("--root", default=".")
    c = sub.add_parser("check")
    c.add_argument("--file", default="docs/invariants.toml")
    c.add_argument("--base")
    c.add_argument("--summary")
    v = sub.add_parser("verify")
    v.add_argument("--file", default="docs/invariants.toml")
    v.add_argument("--only", nargs="*")
    a = ap.parse_args()
    return {"map": cmd_map, "check": cmd_check, "verify": cmd_verify}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
