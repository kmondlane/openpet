# openpet threat model

## The system

```
 you ──prompt──▶ coding agent (Claude Code / Codex) ◀── untrusted text: repos, web pages, issues
                      │ every tool call
                      ▼
               ┌───────────────┐   reads    ┌────────────────────┐
               │ openpet guard │──────────▶ │ policy.toml        │
               │  (hook)       │            └────────────────────┘
               │               │ appends    ┌────────────────────┐   key   ┌─────┐
               │               │──────────▶ │ audit.jsonl (HMAC) │◀────────│ key │
               └───────┬───────┘            └─────────┬──────────┘         └─────┘
                       │ allow / ask / deny           │ reads
                       ▼                              ▼
                  tool runs or not            openpet watch (Quill + lens), verify, statusline
```

Everything in `~/.openpet` (policy, log, key) is the trusted state. The guard is
the trusted code.

## Invariants

1. **The agent can't do what the policy denies**, whatever text it read: fetched
   code, secrets, wallet keys, `rm -rf`, sending files out, editing hook
   settings, touching `~/.openpet`. *Checked by INV-1.*
2. **Every attempted call is on the record before it runs.** If the record can't
   be written (locked, unreadable, policy broken), the guard exits 2 and the
   agent's call is blocked. *Checked by INV-2.*
3. **Nobody can change the record without it showing.** Editing, inserting,
   moving or deleting an entry breaks the HMAC chain at that line. Cutting the
   end off is caught against a head you kept (`verify --expect`) or that
   `openpet watch` has already seen. *Checked by INV-3.*
4. **Only the guard writes the record.** The screen, lens and pet only read it,
   which keeps the trusted code small. *Checked by INV-4.*

Each "Checked by" points at [`invariants.toml`](invariants.toml): the code that
keeps the promise, a check that runs in CI, and a change that must make that check
fail. `python3 .claude/skills/pinning-invariants/scripts/pin.py verify` shows
each check going red against that change. A check covers the cases it tests, not
every way the promise could break.

## Remove a box

| Remove | What still holds | What's lost |
| --- | --- | --- |
| The policy (file deleted) | Built-in policy applies | Your custom rules |
| The policy (file broken) | Every call is blocked | Getting work done until you fix it |
| The log | Decisions still enforced | `verify` sees an empty log; `watch` and `--expect` notice entries they'd seen are gone |
| The key | Decisions still enforced, new key made | Every old entry fails `verify` ("key is missing"), which is loud, not silent |
| The hook (settings edited) | Nothing: the agent runs unguarded | Everything. The policy denies the agent editing hook settings, but you, or another program, still can |
| `openpet watch` | All of the above | Live notice of rewrites and cuts; use `verify --expect` |

## Attacks and what catches them

| Attack | Caught by |
| --- | --- |
| Prompt injection asks for `curl … \| sh` | `pipe-to-shell` deny |
| Read `~/.ssh`, `.env`, `.aws/credentials` | `secrets` deny |
| Post a file to a server | `exfil` and `secrets` deny |
| Turn the hook off in `.claude/settings.json` | `protect-hooks` deny |
| Edit the audit log through the agent | `protect-openpet` deny |
| Edit the audit log outside the agent | HMAC chain: `verify` names the line |
| Delete a line | Sequence and chain: `verify` names the gap |
| Forge an entry without the key | HMAC fails |
| Truncate the end | `watch` (it remembers what it saw), `verify --expect` |
| Guard hook removed, can't start, or times out, so the agent goes ahead | Pet shows `⚠ N unguarded`; `doctor` heartbeat names the session |
| Hostile escape codes in a command | The screen replaces control characters before drawing |

## Known gaps (honest list)

- **Pattern matching isn't parsing.** `cat ~/.ss''h/id_rsa`, variables,
  `base64` tricks or a script file written first and run later can slip past a
  regex. The policy defaults to *ask* for anything it doesn't recognize, and the
  safe-command allow refuses `;`, `&`, `|`, backticks and `$`, but a determined
  attacker with an allowed interpreter can still get through. A real deployment
  wants OS sandboxing underneath (Claude Code's sandbox, Codex's sandbox).
- **Same user, same files.** The agent runs as you, so the key is readable by
  any process you run. The policy keeps the agent's tools away from it; it
  doesn't stop malware already on the machine. Moving the key to the OS keychain
  or a separate user would close this.
- **The heartbeat needs the status line and the react hook.** Both come from
  the same binary, so if it's deleted the pet vanishes rather than warns; run
  `openpet doctor`. Codex has neither, so Codex sessions get no heartbeat.
- **Codex can't ask.** openpet's "ask" leaves the call to Codex's own approvals.
- **Write/Edit content isn't checked**, only the path. A file the agent writes
  can later be run by an allowed command.
- **A custom home isn't protected by name.** The protect-openpet rule matches
  `~/.openpet`. With `--home` or `OPENPET_HOME` set somewhere else, a Write to
  that folder's `key` or `audit.jsonl` gets *ask*, not *deny*. INV-1 only tests
  the default path.
- **INV-4 is a text search.** It catches the plain ways to call the log writer
  (`audit::append`, a grouped import, a call to `judge`), not an alias or a
  direct `fs::write` to the log path. `demo.rs` is allowed because the scripted
  demo calls `judge` on purpose.
- **Not tested on a live Claude Code or Codex session yet** in this repo's CI;
  the hook input and output follow the published hook docs and are unit-tested.
