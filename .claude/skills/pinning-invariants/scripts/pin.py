#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Pinned invariants: promises tied to code, with checks that are shown to fail.

  pin.py map    [--root DIR]                 Inventory of what a threat model should cover
  pin.py check  [--file F] [--base REF] [--summary OUT]
                                             Run every check. With --base, also run the
                                             base branch's checks against this code, name
                                             the promises a change touches, and flag any
                                             change to the checks themselves
  pin.py verify [--file F] [--only ID ...]   Each check must pass now AND fail when its
                                             mutation is applied in a scratch copy

Standard library only. The invariants file is TOML (default docs/invariants.toml).
A check command that exits 3 means "could not run" (for example, the build failed);
that never counts as the promise being broken, so a mutant that doesn't build is
reported as not pinned.

Checks run commands written in the invariants file. Read it, and pins/, before
running this on a repository you didn't write.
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

TOP_SKIP = {".git", "target", "node_modules", ".venv", "venv", "dist", "__pycache__"}
CODE_EXT = {".rs", ".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".java", ".kt", ".rb", ".php", ".cs", ".swift", ".c", ".cc", ".cpp", ".h", ".sh", ".toml", ".yaml", ".yml", ".json"}
# Files that define the checks. A change to any of them is always flagged.
PIN_PATHS = ("docs/invariants.toml", "pins/", ".claude/skills/pinning-invariants/", ".github/workflows/")
SOFT_STATUS = {"unverified", "known-weakness"}  # reported, but don't fail the build
COULD_NOT_RUN = 3


# ---------------------------------------------------------------- helpers

def git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")


def repo_root() -> Path:
    p = git(Path.cwd(), "rev-parse", "--show-toplevel")
    return Path(p.stdout.strip()) if p.returncode == 0 else Path.cwd()


def parse(text: str, where: str) -> list[dict]:
    invs = tomllib.loads(text).get("invariant", [])
    seen = set()
    for inv in invs:
        for k in ("id", "statement", "check"):
            if k not in inv:
                sys.exit(f"{where}: an invariant is missing '{k}'")
        if inv["id"] in seen:
            sys.exit(f"{where}: duplicate id {inv['id']}")
        seen.add(inv["id"])
    return invs


def load(path: Path) -> list[dict]:
    return parse(path.read_text(encoding="utf-8"), str(path))


def code_files(root: Path, exempt: set[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        if rel_dir == Path("."):
            dirnames[:] = [d for d in dirnames if d not in TOP_SKIP]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if p.suffix in CODE_EXT and rel not in exempt:
                yield p, rel


def run_check(inv: dict, root: Path, env: dict | None = None, exempt: set[str] | None = None) -> tuple[str, str]:
    """Returns (result, detail). result is 'pass', 'fail' or 'error' (could not run)."""
    c = inv["check"]
    kind = c.get("kind")
    if kind == "cmd":
        p = subprocess.run(c["run"], shell=True, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
        out = (p.stdout + p.stderr).strip().splitlines()
        detail = out[-1] if out else f"exit {p.returncode}"
        if p.returncode == 0:
            return "pass", detail
        return ("error" if p.returncode == COULD_NOT_RUN else "fail"), detail
    if kind == "only-in":
        rx = re.compile(c["pattern"])
        allowed = set(c.get("allowed", []))
        hits = []
        for f, rel in code_files(root, (exempt or set()) | allowed):
            try:
                for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{rel}:{n}")
            except OSError:
                pass
        if hits:
            return "fail", "found outside " + ", ".join(sorted(allowed)) + ": " + ", ".join(hits[:5])
        return "pass", "only in " + ", ".join(sorted(allowed)) + " (text search)"
    if kind == "semgrep":
        if not shutil.which("semgrep"):
            return "error", "semgrep is not installed"
        p = subprocess.run(["semgrep", "--error", "--quiet", "--config", c["rule"], "."], cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")
        return ("pass" if p.returncode == 0 else "fail"), (p.stdout.strip().splitlines() or ["clean"])[-1]
    if kind == "manual":
        return "error", "manual check: not pinned"
    return "error", f"unknown check kind {kind!r}"


def resolve_anchor(root: Path, a: dict) -> tuple[str, bool]:
    """Resolve an anchor by symbol, so ordinary edits don't break it. Returns (text, found)."""
    f = root / a["file"]
    sym = a.get("symbol")
    if not f.exists():
        return f"{a['file']} (FILE MISSING)", False
    if not sym:
        return a["file"], True
    for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if sym in line:
            return f"{a['file']}:{n}", True
    return f"{a['file']} (symbol '{sym}' NOT FOUND)", False


def changed_files(base: str, root: Path) -> list[str]:
    p = git(root, "diff", "-z", "--name-only", f"{base}...HEAD")
    if p.returncode != 0:
        sys.exit(f"can't diff against {base!r}: {p.stderr.strip()}")
    return [x for x in p.stdout.split("\0") if x]


def apply_mutation(inv: dict, root: Path) -> str | None:
    m = inv.get("mutation")
    if not m:
        return "no mutation given"
    f = root / m["file"]
    if "append" in m:
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text((f.read_text(encoding="utf-8") if f.exists() else "") + m["append"], encoding="utf-8")
        return None
    if "find" not in m or "replace" not in m:
        return "mutation needs find and replace, or append"
    text = f.read_text(encoding="utf-8") if f.exists() else ""
    if m["find"] not in text:
        return f"mutation text not found in {m['file']} (update the mutation)"
    f.write_text(text.replace(m["find"], m["replace"], 1), encoding="utf-8")
    return None


def base_copy(root: Path, base: str, rel_file: str, tmp: Path) -> tuple[Path, list[dict]] | None:
    """A scratch copy of this code with the base branch's checks laid over it."""
    shown = git(root, "show", f"{base}:{rel_file}")
    if shown.returncode != 0:
        return None
    scratch = tmp / "base-checks"
    shutil.copytree(root, scratch, ignore=shutil.ignore_patterns("target", "node_modules"))
    shutil.rmtree(scratch / "pins", ignore_errors=True)
    listing = git(root, "ls-tree", "-r", "-z", "--name-only", base, "--", "pins")
    for path in [x for x in listing.stdout.split("\0") if x]:
        blob = subprocess.run(["git", "show", f"{base}:{path}"], cwd=root, capture_output=True)
        dest = scratch / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob.stdout)
    (scratch / rel_file).write_text(shown.stdout, encoding="utf-8")
    return scratch, parse(shown.stdout, f"{base}:{rel_file}")


# ---------------------------------------------------------------- commands

def cmd_check(args) -> int:
    root = repo_root()
    invs = load(root / args.file)
    exempt = {args.file}
    lines = ["## Pinned invariants", ""]
    failed = 0

    touched: dict[str, list[str]] = {}
    pin_changes: list[str] = []
    if args.base:
        files = changed_files(args.base, root)
        fileset = set(files)
        pin_changes = [f for f in files if f.startswith(PIN_PATHS)]
        for inv in invs:
            hit = sorted({a["file"] for a in inv.get("anchors", []) if a["file"] in fileset})
            if hit:
                touched[inv["id"]] = hit

    for inv in invs:
        result, detail = run_check(inv, root, exempt=exempt)
        anchors = [resolve_anchor(root, a) for a in inv.get("anchors", [])]
        lost = [t for t, ok in anchors if not ok]
        soft = inv.get("status") in SOFT_STATUS
        bad = result != "pass" or bool(lost)
        if bad and not soft:
            failed += 1
        mark = {"pass": "✅ holds", "fail": "❌ BROKEN", "error": "⚠️ COULD NOT CHECK"}[result]
        if result == "pass" and lost:
            mark = "⚠️ ANCHOR LOST"
        if soft:
            mark += f" ({inv['status']})"
        lines.append(f"**{inv['id']}** {mark}: {inv['statement']}")
        if inv["id"] in touched:
            lines.append(f"  - This change touches the code that keeps this promise: {', '.join(touched[inv['id']])}")
        if result != "pass":
            lines.append(f"  - {detail}")
        if bad:
            lines.append(f"  - Kept by: {', '.join(t for t, _ in anchors)}")
        lines.append("")

    if args.base:
        with tempfile.TemporaryDirectory() as tmp:
            got = base_copy(root, args.base, args.file, Path(tmp))
            if got:
                scratch, base_invs = got
                ids = {i["id"] for i in invs}
                dropped = [i["id"] for i in base_invs if i["id"] not in ids]
                if dropped:
                    failed += 1
                    lines.append(f"❌ **This change removes promises:** {', '.join(dropped)}")
                mine = {i["id"]: i["check"] for i in invs}
                for inv in base_invs:
                    if inv.get("status") in SOFT_STATUS:
                        continue
                    if not pin_changes and mine.get(inv["id"]) == inv["check"]:
                        continue  # same check, same pins: already run above
                    result, detail = run_check(inv, scratch, exempt=exempt)
                    if result != "pass":
                        failed += 1
                        lines.append(f"❌ **{inv['id']}, as checked on {args.base}:** {detail}")
        if pin_changes:
            lines.append("")
            lines.append("⚠️ **This change edits the checks themselves.** Review these closely: " + ", ".join(pin_changes))
        lines.append("")
        lines.append(f"{len(touched)} of {len(invs)} promises touched by this change; {failed} problem(s).")
    else:
        lines.append(f"{len(invs) - failed} of {len(invs)} promises hold.")
    if not invs:
        failed += 1
        lines.append("❌ No invariants found.")

    report = "\n".join(lines)
    print(report)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")
    return 1 if failed else 0


def cmd_verify(args) -> int:
    root = repo_root()
    invs = load(root / args.file)
    if args.only:
        missing = set(args.only) - {i["id"] for i in invs}
        if missing:
            sys.exit(f"no invariant with id {', '.join(sorted(missing))}")
        invs = [i for i in invs if i["id"] in args.only]
    exempt = {args.file}
    bad = 0
    with tempfile.TemporaryDirectory(prefix="pin-") as work:
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(work) / "mutant-target"))
        for inv in invs:
            print(f"{inv['id']}: {inv['statement']}")
            for a in inv.get("anchors", []):
                print(f"  anchor  {resolve_anchor(root, a)[0]}")
            result, detail = run_check(inv, root, exempt=exempt)
            print(f"  now     {result}  ({detail})")
            if result != "pass":
                print("  result  NOT PINNED: the check doesn't pass on the current code\n")
                bad += 1
                continue
            scratch = Path(work) / f"repo-{inv['id']}"
            shutil.copytree(root, scratch, ignore=shutil.ignore_patterns("target", "node_modules"))
            err = apply_mutation(inv, scratch)
            if err:
                print(f"  result  NOT PINNED: {err}\n")
                bad += 1
                continue
            story = inv["mutation"].get("story", "mutation applied")
            mresult, mdetail = run_check(inv, scratch, env, exempt=exempt)
            print(f"  mutant  {mresult}  ({story} -> {mdetail})")
            if mresult == "fail":
                print("  result  pinned\n")
            else:
                why = "the check still passes when the promise is broken" if mresult == "pass" else "the check could not run on the mutant (did it build?)"
                print(f"  result  NOT PINNED: {why}\n")
                bad += 1
            shutil.rmtree(scratch, ignore_errors=True)
    print(f"{len(invs) - bad} of {len(invs)} invariants pinned.")
    return 1 if bad or not invs else 0


MAP_RULES = {
    "entry points": r"fn main\b|#\[tokio::main\]|app\.(get|post|put|delete)\(|@app\.route|router\.|http\.HandleFunc|addEventListener\(|std::env::args|clap::|argparse|stdin",
    "secrets and keys": r"(?i)api[_-]?key|secret|token|password|\.ssh|credentials|getenv|env::var|process\.env|keychain|hmac|private[_-]?key",
    "data stores": r"OpenOptions|File::create|fs::write|open\([^)]*['\"][wa]|sqlite|postgres|redis|localStorage|writeFile",
    "outbound calls": r"reqwest|hyper::|fetch\(|axios|requests\.|urllib|http\.Get|Command::new|subprocess|exec\(|spawn\(",
    "access checks": r"(?i)\b(authorize|authenticate|permission|allow|deny|policy|is_admin|guard|verify|check_access)\b",
}


def cmd_map(args) -> int:
    root = Path(args.root).resolve()
    print(f"# Inventory of {root.name}\n")
    print("Starting points for the threat model. Text search only: confirm each by reading the code.\n")
    for title, pat in MAP_RULES.items():
        rx = re.compile(pat)
        counts: dict[str, int] = {}
        for f, rel in code_files(root, set()):
            if rel.startswith((".claude/", "pins/", "tests/")) or "/tests/" in rel:
                continue
            try:
                n = sum(1 for line in f.read_text(encoding="utf-8", errors="replace").splitlines() if rx.search(line))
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
    # The report uses emoji. On a Windows console or pipe that defaults to a
    # legacy code page (cp1252), printing them raised UnicodeEncodeError.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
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
