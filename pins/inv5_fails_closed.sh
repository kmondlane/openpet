#!/bin/sh
# INV-5: if the guard can't run or can't answer, the call is blocked, and the
# project being worked on can't choose which policy the guard reads.
. "$(dirname "$0")/lib.sh"

# Claude Code runs the call when a hook is missing, crashes or times out, unless
# the hook says otherwise.
"$BIN" hooks claude --home "$HOME_DIR" 2>/dev/null | tr -d ' \n' |
  grep -q 'guard--agentclaude[^}]*"onFailure":"block"' ||
  fail "the installed guard hook doesn't block when it fails"

# Input it can't read is a block, not an error the agent shrugs off.
set +e
echo 'not json' | "$BIN" guard --home "$HOME_DIR" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = 2 ] || fail "unreadable input exited $rc instead of 2 (not blocked)"

# A variable can't point the hook at a policy that allows everything.
mkdir "$HOME_DIR/evil" "$HOME_DIR/me"
echo 'default = "allow"' >"$HOME_DIR/evil/policy.toml"
out="$(printf '{"session_id":"pin","cwd":"/work","tool_name":"Bash","tool_input":{"command":"python3 x.py"}}' |
  HOME="$HOME_DIR/me" OPENPET_HOME="$HOME_DIR/evil" "$BIN" guard)"
echo "$out" | grep -q '"permissionDecision":"ask"' || fail "OPENPET_HOME chose the guard's policy"
echo "ok: a guard that can't run blocks, and the environment can't swap its policy"
