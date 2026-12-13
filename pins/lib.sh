# Shared helpers for the pinned-invariant checks. Sourced, not run.
set -eu
cargo build -q
BIN="${CARGO_TARGET_DIR:-target}/debug/openpet"
HOME_DIR="$(mktemp -d)"
trap 'rm -rf "$HOME_DIR"' EXIT

# call TOOL SUBJECT-JSON : send one tool call through the guard, print its stdout
call() {
  printf '{"session_id":"pin","cwd":"/work","tool_name":"%s","tool_input":%s}' "$1" "$2" |
    "$BIN" guard --home "$HOME_DIR"
}

fail() { echo "FAIL: $*" >&2; exit 1; }
