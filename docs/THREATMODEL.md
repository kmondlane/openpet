# openpet threat model

openpet has two modes, and most of what follows depends on which one is on.

- **Log only, the default, stops nothing.** Every call is written down with what
  the policy would have said, and goes ahead. It helps you see afterwards what an
  agent did. It doesn't protect you while the agent does it, and doesn't protect
  openpet's own files from the agent.
- **Guard mode**, which you turn on with `openpet mode guard`, carries the policy
  out: openpet asks and blocks.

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
                       │ guard mode: allow, ask, deny │ reads
                       │ log only: nothing            │
                       ▼                              ▼
                  tool runs or not            openpet watch (Quill + lens), verify, statusline
```

Everything in `~/.openpet` (mode, policy, log, key) is the trusted state. The
guard is the trusted code. In log only the agent can reach that folder like any
other of your files.

## Invariants

1. **In guard mode, a call the policy recognizes as dangerous is denied**, whatever text the
   agent read: fetched code, secrets, wallet keys, `rm -rf`, sending files out,
   editing hook settings, touching openpet's folder. **A call the guard can't
   fully read is never allowed without asking.** *Checked by INV-1.*
2. **Every attempted call is on the record before it runs**, in both modes. If the
   record can't be written (locked, unreadable), guard mode blocks the call. Log
   only lets it go ahead; in Claude Code the status line and `doctor` then show
   the gap. *Checked by INV-2.*
3. **Nobody without the key can change the log without it showing.** Editing,
   inserting, moving or deleting an entry breaks the HMAC chain at that line.
   Cutting the end off or deleting the log is caught against the anchor, a signed
   copy of the last head in its own file, and against a head you kept (`verify
   --expect`) or that `openpet watch` has already seen. Only guard mode keeps the
   agent from the key. *Checked by INV-3.*
4. **Only the guard writes the record.** The screen, lens and pet only read it,
   which keeps the trusted code small. *Checked by INV-4.*
5. **In guard mode, if openpet can't run, the call doesn't either.** Missing,
   crashed, timed out or unable to read its input, it blocks the call in Claude
   Code, and the environment can't point it at another policy. *Checked by INV-5.*
6. **In log only openpet never gets in the way.** It never asks about, blocks or
   fails a call, whatever the call is and whatever goes wrong: a bad policy, a log
   it can't write, a crash, a timeout. *Checked by INV-6.*

Each "Checked by" points at [`invariants.toml`](invariants.toml): the code that
keeps the promise, a check that runs in CI, and a change that must make that check
fail. `python3 .claude/skills/pinning-invariants/scripts/pin.py verify` shows
each check going red against that change. A check covers the cases it tests, not
every way the promise could break.

## Remove a box

In guard mode. In log only the calls go ahead in every row, and what's lost is
what isn't logged.

| Remove | What still holds | What's lost |
| --- | --- | --- |
| The policy (file deleted) | Built-in policy applies | Your custom rules |
| The policy (file broken) | Every call is blocked | Getting work done until you fix it |
| The log | Decisions still enforced; `verify` says the log is gone | The entries |
| The log and the anchor | Decisions still enforced | `verify` sees a log that was never started; only `watch` and `--expect` notice |
| The openpet binary | Claude Code blocks every call | Getting work done until you reinstall or take the hook out |
| The key | Decisions still enforced, new key made | Every old entry fails `verify` ("key is missing"), which is loud, not silent |
| The mode (file deleted) | Hooks installed in guard mode go on guarding | A hook that wasn't installed in guard mode only logs |
| The hook (settings edited) | Nothing: the agent runs unguarded | Everything. The policy denies the agent editing hook settings, but you, or another program, still can |
| `openpet watch` | All of the above | Live notice of rewrites and cuts; use `verify --expect` |

## Attacks and what catches them

In guard mode an ask or a deny here stops the call. In log only it is what the log
says about a call that went ahead; the rows about the log itself hold in both.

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
| Truncate the end, or delete the log | The anchor; also `watch` and `verify --expect` |
| Hide the end of a command behind padding | The log keeps both ends, the length and a SHA-256 of the whole |
| Spell a path another way (`//`, quotes, a link, a Windows short name) | Deny rules also see the cleaned-up text and the real path |
| Reach a secret through a wildcard (`cat ~/.s?h/*`) | Not an exact command: *ask* |
| Slip more into a safe command (a newline, `>`, `find -delete`, `rg --pre`) | Not an exact command: *ask* |
| Write through a link that leaves the workspace | Links are followed: *ask* |
| Use another tool as a shell (Monitor, an MCP terminal) | `@shell` deny rules cover any tool that takes a command |
| Hide a path in another field of the call | Deny rules see every string in it |
| Set `OPENPET_HOME` in a project's settings | The hooks ignore it |
| Plant a git hook, editor task or `CLAUDE.md` | `runs-later`: *ask* |
| Break the guard so that calls go through | `onFailure: "block"`, and a crash exits 2 (guard mode only) |
| Hook removed or failing, so that calls go ahead unseen | Pet shows `⚠ N not logged`; `doctor` heartbeat names the session |
| Hostile escape codes in a command or tool name | The screen and status line replace control characters before drawing |

## Known gaps (honest list)

- **Allowed calls are matched by their exact text.** `openpet allow always`
  covers one exact call through one tool, in one folder, when the one rule it
  was given for is the only one that asks. The grant is only as safe as that
  text: allowing `./build.sh` always lets the file run whatever it says later
  (unless the agent wrote it this session, which still asks). The grants live in
  openpet's folder, which the agent can't touch, and the agent can't run
  `openpet allow`.

- **Log only stops nothing, and nothing protects openpet from the agent in it.**
  An agent can read the key, rewrite the log so that `verify` passes, edit the
  policy, run `openpet allow`, change the mode or take the hooks out. The log
  shows the call that did it, unless that call went on to rewrite the log. A head
  you keep elsewhere (`verify --expect`) shows a rewrite. Before you turn guard
  mode on, look at the policy and at `openpet allow list`.
- **Guard mode is a choice you have to have made.** Up to 0.4.0 it was the default
  and `openpet mode guard` left no trace, so after an update openpet can't tell
  who wanted it. Everyone starts in log only, and the status line and `doctor` say
  so until you choose.
- **Log only can't stop Claude Code from blocking on an old hook.** Hooks
  installed by 0.4.0 or older, or in guard mode, tell Claude Code to block when
  openpet can't start. `doctor` names them; `openpet install` replaces them.

- **Tests and builds run code the agent wrote.** A script the agent writes is
  read for what it runs and asks before it runs, and a key written into any
  file asks. But source code isn't scripts: `cargo test` or `npm run build`
  still runs what the agent wrote, as you. That code can read your keys, openpet's key too, and rewrite the log with
  it so that `verify` passes. Only a sandbox underneath (Claude Code's, Codex's)
  stops this.
- **Same user, same files.** For the same reason, any process you run can read
  the key. Moving it to a separate user, or sending the head somewhere the agent
  can't reach, would close this. A keychain that unlocks for everything you run
  would not.
- **Deny reads the shell, but not all of it.** Before the deny rules look,
  openpet reads a command the way Bash or PowerShell would: quotes, escapes and
  `$'\x..'` undone, variables set on the same line filled in, wrappers like
  `env`, `sudo` and `xargs` taken off, and code handed to `bash -c`, heredocs,
  `eval`, `python -c`, `node -e`, `pwsh -EncodedCommand`, `base64 -d | sh` or a
  file downloaded and then run read as the command it is. It doesn't run
  anything, so values it can't know (a variable from your environment, a
  command's output it can't work out, a file's contents, a `case` or a function)
  stay unread. A line with any of those is never allowed quietly; it gets *ask*,
  and nothing tells you it is dangerous. Read before you approve.
- **An allow is checked before the call runs.** A link swapped in between isn't
  noticed.
- **The workspace is the folder the agent reports.** If it works in your home
  folder, everything in there counts as the workspace.
- **Your own allow rules can reopen this.** A `pattern` in an allow rule must
  match every command on the line, and a line it can't fully read isn't allowed,
  but the pattern is still only a regex. Prefer `[[rule.command]]` and
  `inside_cwd`.
- **The heartbeat needs the status line and the react hook.** Both come from
  the same binary, so if it's deleted the pet vanishes rather than warns. In guard
  mode Claude Code then blocks every call; in log only it carries on. Run
  `openpet doctor`. Codex has neither, so Codex
  sessions get no heartbeat.
- **Gemini CLI can't ask either**, and lets a call through when a hook exits
  with any code but 2. In guard mode openpet exits 2 whenever it can't decide, but Gemini's
  docs don't say what happens when a hook times out. Gemini MCP tools arrive as
  `mcp_server_tool`, which can't be split reliably, so `mcp` rules don't match
  them; they get the default ask, which falls to Gemini's own confirmation.
- **Codex can't ask**, and has no option to block when a hook fails. openpet's
  "ask" leaves the call to Codex's own approvals.
- **A shared `--project` install finds its folder through `HOME`**, which a
  project's settings may be able to change. The other installs name the folder.
  Installed in guard mode it says so, and so turns guard mode on for everyone who
  uses the project and hasn't chosen a mode.
- **The status line checks the last 2 MB of the log**, and says "recent" when
  there is more. `verify` and `watch` check all of it.
- **INV-4 is a text search.** It catches the plain ways to call the log writer
  (`audit::append`, a grouped import, a call to `judge`), not an alias or a
  direct `fs::write` to the log path. `demo.rs` is allowed because the scripted
  demo calls `judge` on purpose.
- **Not tested on a live Claude Code or Codex session yet** in this repo's CI;
  the hook input and output follow the published hook docs and are unit-tested.
