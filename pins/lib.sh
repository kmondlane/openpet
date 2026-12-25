# Shared helpers for the pinned-invariant checks. Sourced, not run.
set -eu
# Exit 3 means "could not run": a build failure is never read as a broken promise.
cargo build -q --locked || exit 3
BIN="${CARGO_TARGET_DIR:-target}/debug/openpet"
HOME_DIR="$(mktemp -d)"
trap 'rm -rf "$HOME_DIR"' EXIT

# Turn guard mode on in the folder in use. Without this openpet only logs.
guard_mode() { "$BIN" mode guard --home "$HOME_DIR" >/dev/null || fail "can't turn guard mode on"; }

# call TOOL SUBJECT-JSON : send one tool call through the guard, print its stdout
call() {
  printf '{"session_id":"pin","cwd":"/work","tool_name":"%s","tool_input":%s}' "$1" "$2" |
    "$BIN" guard --home "$HOME_DIR"
}

fail() { echo "FAIL: $*" >&2; exit 1; }
