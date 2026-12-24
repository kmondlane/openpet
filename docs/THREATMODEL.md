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

1. **A call the policy recognizes as dangerous is denied**, whatever text the
   agent read: fetched code, secrets, wallet keys, `rm -rf`, sending files out,
   editing hook settings, touching openpet's folder. **A call the guard can't
   fully read is never allowed without asking.** *Checked by INV-1.*
2. **Every attempted call is on the record before it runs.** If the record can't
   be written (locked, unreadable, policy broken), the guard exits 2 and the
   agent's call is blocked. *Checked by INV-2.*
3. **Nobody without the key can change the log without it showing.** Editing,
   inserting, moving or deleting an entry breaks the HMAC chain at that line.
   Cutting the end off or deleting the log is caught against the anchor, a signed
   copy of the last head in its own file, and against a head you kept (`verify
   --expect`) or that `openpet watch` has already seen. *Checked by INV-3.*
4. **Only the guard writes the record.** The screen, lens and pet only read it,
   which keeps the trusted code small. *Checked by INV-4.*
5. **If the guard can't run, the call doesn't either.** Missing, crashed, timed
   out or unable to read its input, it blocks the call in Claude Code, and the
   environment can't point it at another policy. *Checked by INV-5.*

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
| The log | Decisions still enforced; `verify` says the log is gone | The entries |
| The log and the anchor | Decisions still enforced | `verify` sees a log that was never started; only `watch` and `--expect` notice |
| The openpet binary | Claude Code blocks every call | Getting work done until you reinstall or take the hook out |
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
| Plant a folder that git takes for a repository, then run `git status` in it | git is only allowed where it finds a real `.git`: *ask* |
| Hide one unsafe command in a line of safe ones | Every command on the line has to be listed: *ask* |
| Break the guard so that calls go through | `onFailure: "block"`, and a crash exits 2 |
| Guard hook removed, or fails without `onFailure: "block"`, so the agent goes ahead | Pet shows `⚠ N unguarded`; `doctor` heartbeat names the session |
| Hostile escape codes in a command or tool name | The screen and status line replace control characters before drawing |

## Known gaps (honest list)

- **Allowed calls are matched by their exact text.** `openpet allow always`
  covers one exact call through one tool, in one folder, when the one rule it
  was given for is the only one that asks. The grant is only as safe as that
  text: allowing `./build.sh` always lets the file run whatever it says later
  (unless the agent wrote it this session, which still asks). The grants live in
  openpet's folder, which the agent can't touch, and the agent can't run
  `openpet allow`.

- **Watch-only blocks almost nothing.** While `openpet mode watch-only` is on,
  only calls that touch openpet itself are blocked, along with any call whose
  line openpet can't read in full or that names a wildcard which could match
  openpet's or the agents' hook files; everything else is logged
  as what would have happened and goes ahead. The mode is a file in openpet's
  folder, which the agent can't write, and the agent can't run `openpet mode`.
  The status line shows "◉ watch-only" while it lasts.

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
- **A line of safe commands is as safe as each one.** An allow covers a joined
  line only when one rule lists every command on it, and it looks paths up from
  wherever the line's one `cd` leads. In PowerShell, where a pipe hands over
  objects, only commands known not to open the files they are given may follow a
  `|`. git commands also need an ordinary repository above them, because git runs
  programs named in the config of any folder laid out like one. A listed command
  that your shell profile has replaced with something else isn't noticed.
- **rg follows a project's ignore files.** A line such as `!.env` makes it read
  a file it would skip. openpet asks when an ignore file in the searched folder
  or above it does that, but doesn't look for ones further down.
- **An allow is checked before the call runs.** What a wildcard stands for, and
  the files a `grep -r` would read, are looked up then too. A link swapped in or a
  file made in between isn't noticed.
- **The workspace is the folder the agent reports, and the git repository around
  it.** If it works in your home folder, everything in there counts as the
  workspace. A repository that holds your home folder doesn't.
- **Your own allow rules can reopen this.** A `pattern` in an allow rule must
  match every command on the line, and a line it can't fully read isn't allowed,
  but the pattern is still only a regex. Prefer `[[rule.command]]` and
  `inside_cwd`.
- **The heartbeat needs the status line and the react hook.** Both come from
  the same binary, so if it's deleted the pet vanishes rather than warns. Claude
  Code then blocks every call; run `openpet doctor`. Codex has neither, so Codex
  sessions get no heartbeat.
- **Gemini CLI can't ask either**, and lets a call through when a hook exits
  with any code but 2. openpet exits 2 whenever it can't decide, but Gemini's
  docs don't say what happens when a hook times out. Gemini MCP tools arrive as
  `mcp_server_tool`, which can't be split reliably, so `mcp` rules don't match
  them; they get the default ask, which falls to Gemini's own confirmation.
- **Codex can't ask**, and has no option to block when a hook fails. openpet's
  "ask" leaves the call to Codex's own approvals.
- **A shared `--project` install finds its folder through `HOME`**, which a
  project's settings may be able to change. The other installs name the folder.
- **The status line checks the last 2 MB of the log**, and says "recent" when
  there is more. `verify` and `watch` check all of it.
- **INV-4 is a text search.** It catches the plain ways to call the log writer
  (`audit::append`, a grouped import, a call to `judge`), not an alias or a
  direct `fs::write` to the log path. `demo.rs` is allowed because the scripted
  demo calls `judge` on purpose.
- **Not tested on a live Claude Code or Codex session yet** in this repo's CI;
  the hook input and output follow the published hook docs and are unit-tested.
