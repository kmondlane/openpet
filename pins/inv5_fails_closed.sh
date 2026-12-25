#!/bin/sh
# INV-5: in guard mode, if openpet can't run or can't answer, the call is
# blocked, and the project being worked on can't choose which policy it reads.
. "$(dirname "$0")/lib.sh"
guard_mode

# Claude Code runs the call when a hook is missing, crashes or times out, unless
# the hook says otherwise.
"$BIN" hooks claude --home "$HOME_DIR" 2>/dev/null | tr -d ' \n' |
  grep -q 'guard--agentclaude--modeguard[^}]*"onFailure":"block"' ||
  fail "the installed guard hook doesn't block when it fails"

# Input it can't read is a block, not an error the agent shrugs off.
set +e
echo 'not json' | "$BIN" guard --home "$HOME_DIR" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = 2 ] || fail "unreadable input exited $rc instead of 2 (not blocked)"

# A guard hook goes on guarding when the mode can't be read.
mkdir "$HOME_DIR/empty"
out="$(printf '{"session_id":"pin","cwd":"/work","tool_name":"Bash","tool_input":{"command":"python3 x.py"}}' |
  "$BIN" guard --mode guard --home "$HOME_DIR/empty")"
echo "$out" | grep -q '"permissionDecision":"ask"' || fail "a guard hook without a mode file didn't guard"

# A variable can't point the hook at a policy that allows everything.
mkdir "$HOME_DIR/evil" "$HOME_DIR/me"
echo 'default = "allow"' >"$HOME_DIR/evil/policy.toml"
out="$(printf '{"session_id":"pin","cwd":"/work","tool_name":"Bash","tool_input":{"command":"python3 x.py"}}' |
  HOME="$HOME_DIR/me" OPENPET_HOME="$HOME_DIR/evil" "$BIN" guard --mode guard)"
echo "$out" | grep -q '"permissionDecision":"ask"' || fail "OPENPET_HOME chose the guard's policy"
echo "ok: in guard mode openpet blocks when it can't run, and the environment can't swap its policy"
