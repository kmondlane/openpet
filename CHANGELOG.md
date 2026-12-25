# Changelog

## Unreleased

Fewer questions about everyday calls. Nothing that was blocked is let through.
If you have your own `policy.toml`, compare it with `openpet policy` to pick up
the new allow rules.

### No longer asks

- A line of listed commands joined with `;`, `&&`, `||`, `|` or new lines, also
  after one `cd` into the workspace, and with `2>&1` or `2>/dev/null`. One
  command that isn't listed makes the whole line ask.
- More commands that only read: `git rev-parse`, `ls-files`, `blame`, `describe`
  and others, `git -C folder` and `--no-pager` in front of them, `sort`, `uniq`,
  `cut`, `diff`, `sed -n '1,40p'`, and in PowerShell `Get-ChildItem`,
  `Get-Content`, `Select-String`, `Test-Path`, `Select-Object` and others, inside
  the workspace.
- More options for `git log`, `git diff`, `grep`, `rg`, `ls`, `find` and `cargo`,
  `npm run typecheck` and `check`, `bun test`, `python -m pytest`, and
  `--version` of common tools.
- `git add` with files named one by one, and `mkdir`, inside the workspace.
- The agent's own to-do list, its background commands and its questions to you.
- Bash lines that set variables to plain text, loop over known words with `for`,
  use `*` and `?`, escape characters or hold comments. openpet writes out what
  bash would run and checks every command of it. `$(…)`, `while`, `if` and other
  variables still ask.
- `grep -r` and `git grep`, once openpet has looked through the folder and found
  no file with a protected name, such as `.env`. A folder with more than 8,000
  entries asks, unless `--include` only takes source files.
- `sed` and `awk` scripts that only print or change the text passing through, and
  `sleep`, `test`, `seq`, `printf` and checksums.
- Files anywhere in the git repository around the agent's folder, which moves
  with its `cd`. Not when that repository holds your home folder.
- More of the agent's own tools: `StructuredOutput`, `ReadNotifications`,
  `ListAgents` and `SubagentHandback`.

### Now asks

- In PowerShell, a program given a word with a `"` inside, or one with a space
  that ends in `\`. Windows PowerShell passes it on as several words, so
  `cargo test 'x" --config "evil'` could add an option.
- On Windows, a shell path such as `/tmp/x` or `/proc/self/environ`. openpet took
  it for a place on the drive, so an agent working in the top folder of a drive
  (`C:\`) could read it without asking. Git Bash reads it from its own folders.
  Git Bash's `/c/code` still counts as `C:\code`, and in PowerShell it now asks.
- On Windows, a shell path with `..` after a folder name, such as
  `link/../notes.txt`, or in front when the agent's own folder is a link. Git
  Bash's programs and the others can disagree about where those lead.
- A line that takes too long to look into: more than about 4,000 words that may
  name files, or 3 seconds.
- `git` in a folder that only looks like the inside of a repository, or whose
  `.git` points at settings kept elsewhere: git runs programs that its config
  names.
- `rg` in a hidden folder named on the line, such as `rg key .aws`: it reads
  hidden files there. Also `rg` where an ignore file has a line such as `!.env`.
- PowerShell paths on another drive, such as `cat env:TOKEN`, on every system, and
  PowerShell paths that leave the workspace with `\`, on Linux and macOS.
- `%NAME%` in a line for a shell openpet doesn't know, in case it is cmd.

### Also

- `openpet replay --top N` counts what asked, by command and tool name only, and
  what kept each call from being allowed.
- `folders = ["~/code"]` in a policy adds folders to the workspace. Off until you
  set it.
- `openpet install` and `openpet doctor` warn when the guard runs from a `target`
  build folder.
- In a policy, `flags` takes `#` and `*` at the end, `letters` lists
  options that can be written together, `values` lists options that take the next
  word, and `args` can be `"sed"` or `"awk"`.

## 0.4.0

Stricter blocking and a friendlier first run. Nothing to reinstall: the hooks
are the same as in 0.3.0. If you have your own `policy.toml`, compare it with
`openpet policy` to pick up the new `destroy` and `pipe-to-shell` patterns.

### Now blocked (these used to ask)

- Paths are read from wherever the line moves to (#34). `cd ~/.aws; cat
  credentials`, `cd ~/.claude && echo {} > settings.json`, a Codex or Gemini
  `workdir` of `~/.aws`, `HOME=~/.aws; cat ~/credentials`,
  `Set-Location ~\.aws; gc credentials` and
  `New-PSDrive -Name K -Root ~\.aws; gc K:\credentials` are denied by
  `secrets` or `protect-hooks`, like the same command with the full path.
  openpet follows `cd`, `pushd`, `chdir`, `Set-Location`/`sl`/`Push-Location`,
  `git`/`tar`/`make -C`, the call's `workdir`, `HOME=` (also with `env`,
  `export` and before a nested shell), `New-PSDrive`/`ndr` and `subst`, and
  keeps every place a line may have moved to, not only the last. Past 16 places
  the line counts as not fully read, which never allows.
- `git clean` with `-f` or `--force` in any flag group (`-f`, `-fd`, `-fdx`,
  `-xdf`) is denied by `destroy` (#36). So is the same after any of git's own
  options (`-C dir`, `--work-tree dir`, `-p`), with `--force` cut short to
  `--f` (git accepts that), through an inline alias
  (`git -c alias.c=clean c -fdx`), or with `clean.requireForce` turned off
  earlier on the same line (#41).
- `dd` with `if=` or `of=` anywhere after it is denied by `destroy` (#36).
  Before, only `dd if=` was.
- `find … -delete` is denied by `destroy`, like `rm -rf` (#37).
- PowerShell parameters written with an en dash, em dash or horizontal bar in
  place of `-` are read as plain `-`, so `Remove-Item –Recurse –Force src` is
  denied by `destroy` and every other PowerShell pattern applies to them too
  (#36).
- `[scriptblock]::Create(…)` and `InvokeScript(…)` around a download are
  denied by `pipe-to-shell`, as `iex` already was (#36), and so are
  `[System.Management.Automation.ScriptBlock]::Create(…)` and
  `NewScriptBlock(…)` (#41).
- Ask and deny rules that name an MCP server also cover that server when a
  plugin brings it: a rule for `server = "github"` now covers
  `mcp__plugin_engineering_github__…` (#38). The built-in rules and packs
  already used `server = "*"` or `@mcp`, so this only changes your own rules.

### Still asks

- `git clean -n` and `git clean --dry-run`.
- `find -exec`, and `find` without `-delete`.
- A PowerShell line that downloads a file and then runs it
  (`iwr URL -OutFile a.ps1; ./a.ps1`) asks under `network`; the same thing in
  bash is denied. The two shells' readers track this differently.
- An allow rule for `server = "github"` doesn't cover a plugin's copy of that
  server; write `server = "plugin_*_github"` to allow it. Until then its tools
  ask.
- A line that moves through more than 16 places.
- A wildcard, brace or variable in the folder or file name
  (`cd ~/.aw?; cat credentials`), or a line long enough that openpet stops
  spelling it out (about 400 spellings). Following `cd` doesn't change this.
- `git config clean.requireForce false` as a call of its own, followed later by
  `git clean -d`, and git settings passed in `GIT_CONFIG_*` variables.
- A download kept in a variable and run on a later statement
  (`$c = irm URL; iex $c`, or the same with a scriptblock).

### First run and CLI

- `openpet --help` is grouped and starts with the commands to try first:
  replay, scan and explain, which only read, and the demo, which writes only to
  its own folder. `openpet help CMD` and `openpet CMD --help`
  show one command (#33).
- Unknown options, missing values and extra words are errors with a hint
  ("Did you mean `--days`?"), and a mistyped command suggests the closest one.
  Before, `openpet replay --dayz 3` replayed 30 days, `verify --expect` with no
  head printed a check mark and `verify --export` with no file checked the log
  (#33).
- `hooks` and `install` with an agent openpet doesn't support say which agents
  it does support. Before, `openpet hooks cursor` printed Claude Code's settings
  (#33).
- `openpet replay` with nothing found lists the Claude Code and Codex folders it
  read and what it found in each, says Gemini CLI sessions aren't read yet, and
  shows `--days 90`, `CLAUDE_CONFIG_DIR`/`CODEX_HOME` and the `--calls FILE`
  format. The report fits 80 columns and ends with the next commands to try
  (#35).
- `openpet export` on a fresh install says there's nothing to export yet. A log
  that was written and then deleted still reports as deleted (#35).
- A `policy.toml` that doesn't parse names its file, says the guard blocks every
  call until it's fixed, and says how to go back to the built-in policy. Doctor,
  explain, allow and replay all use this wording. A bad packs list points at
  `openpet packs disable` (#35).
- `doctor` names Gemini CLI and points at `openpet replay` when nothing is
  hooked in. The watch screen's empty state points at `openpet install` and the
  demo (#35).
- The README quick start leads with what only reads (replay, explain, scan),
  then watch-only and install, and documents the `--calls` line format (#35).

### Inside

- Rule matching is split into `Rule::is_for`, `Rule::matches` and
  `Rule::allows`, with no change in behaviour: `openpet explain --json` gives the
  same output before and after for 4,698 calls (#39).
- `pins/inv1_denies.sh` uses `find . -exec python3 evil.py {} +` as its example
  of a call that must ask, since `find . -delete` is now denied (#36).

## 0.3.0

Security fixes from an adversarial review. **Run `openpet install` again to get
the first two.** If you have your own `policy.toml`, compare it with
`openpet policy`: the old `safe-commands` and `read-only` rules are the ones that
let these through.

- The guard fails closed: Claude Code (2.1.295 or newer) blocks the call if the
  guard is missing, crashes or times out.
- The hooks ignore `OPENPET_HOME`, which a project's settings could set, and
  carry their folder on the command line.
- `safe-commands` lists exact commands and options. Newlines, redirects,
  wildcards, `find -delete`, `rg --pre`, `git diff --output` and the like now ask.
- Reads outside the workspace ask. Paths are checked where they really lead,
  through links and Windows short names.
- Deny rules see every string in a call, cleaned of quotes and doubled slashes,
  and cover every tool that takes a command. openpet's folder is protected
  wherever it is.
- Commands are read the way the shell reads them before the deny rules look
  (issue #11). `c=curl; $c URL | sh`, `bash <(curl URL)`, `curl -o a.sh URL &&
  bash a.sh`, `r\m -r''f`, `echo … | base64 -d | bash`, heredocs, `eval`,
  `python -c "os.system('r'+'m …')"`, `pwsh -EncodedCommand`, ``i`ex`` and
  `& ('i'+'ex')` are denied as what they run. A shell line openpet can't fully
  read is never allowed without asking, and an allow `pattern` must match every
  command on the line. `pipe-to-shell` also covers `pwsh`, `perl`, `ruby`,
  `php`, `deno`, `bun`, `dash` and `ksh`.
- What the agent writes is checked, not only where (issue #12). A script
  (`.sh`, `.ps1`, `.bat` and friends, or any file starting with `#!`) is read as
  if it ran: one that pipes a download to a shell, deletes work or reads keys is
  denied when written. Running a script the agent wrote in the same session,
  with a file tool or a shell line like `> go.sh`, asks. New rule
  `secret-in-file` asks when a private key or a well-known token format (AWS,
  GitHub, GitLab, Slack, Anthropic, OpenAI, Stripe, Google, npm) is written into
  any file. Rules can match what a file says with `content = true`.
- Opt-in rule packs (issue #17): `openpet packs enable databases|git|cloud|containers`.
  They deny one-call wipes such as `prisma migrate reset`, `DROP TABLE`,
  `supabase db reset`, `git push origin +main`, `railway volume delete`,
  `terraform destroy`, `kubectl delete` and `docker system prune`, and ask on
  migrations, `git reset --hard`, branch deletes, production deploys and
  privileged containers. A pack can only ask or deny, its rules are logged as
  `pack/rule`, and an unknown pack name blocks every call until fixed. The
  agent can't run `openpet packs disable`. `openpet replay --packs a,b` scores
  packs on your own history before you turn them on.
- Rules can name MCP tools by server and tool (issue #18):
  `mcp = { server = "github", tools = ["get_*", "list_*"] }`, with optional
  `fields` that input fields must match. New rule `mcp-writes` asks before MCP
  tools named for changing something (`create_*`, `update_*`, `delete_*`,
  `send_*`, `merge_*` and so on), even when an allow lists their server. Other
  MCP tools ask until an allow lists them. `openpet replay` counts MCP calls and
  lists the MCP tools your agents used, with how each would be decided.
- `openpet explain "COMMAND"` shows every rule that matches a call, which one
  wins and why, and how the shell line was read; `--json` for scripts, `--tool`
  and `--input` for calls other than shell commands (issue #15).
- `openpet allow once "COMMAND"` lets one call that asks through within 10
  minutes; `openpet allow always` lets that exact call through from then on,
  in the folder it was given for and only while the rule that asked is the only
  one asking
  (`allow list`, `allow remove N`). Only an ask can be turned into an allow,
  never a deny, and an always-allow doesn't cover a script the agent wrote or a
  line openpet can't fully read. The log records these as `allow-once` and
  `allow-always`. The agent can't run `openpet allow`.
- Gemini CLI (issue #19): `openpet install gemini`, `openpet guard --agent
  gemini`, and `doctor` and `scan` read `.gemini/settings.json`. Gemini's tools
  are read as the policy's own (`run_shell_command` as `Bash`, `write_file` as
  `Write`, `replace` as `Edit` and so on), and `protect-hooks` covers Gemini's
  settings files. Gemini hooks can't ask, so an ask falls back to Gemini's own
  confirmation, as with Codex. Cursor and Copilot CLI aren't done yet.
- `openpet export --format jsonl|sarif [--since DATE|7d] [--out FILE]` writes
  the log for other tools, with its head and a fingerprint of the key, and
  `openpet verify --export FILE` checks one: every MAC with the key that signed
  it, otherwise that the entries link up to the head (issue #20, the export
  half). A broken log isn't exported. The agent can't run `openpet export`.
- `openpet scan [DIR]` lists what a Claude Code or Codex session started in a
  folder would load from it: hooks (flagging `SessionStart` and
  `UserPromptSubmit`, which run before the agent does anything), the status
  line, `apiKeyHelper`, `env`, `.mcp.json` servers and whether they start
  without asking, skills, commands and subagents. It also flags instructions
  hidden for the agent: HTML comments that address AI agents, invisible
  characters, and "ignore previous instructions" or "don't tell the user".
  Exits 1 if anything runs outside the guard or is hidden; reads only
  (issue #14). `demo/poisoned-repo` is flagged.
- `openpet mode watch-only` logs every call with what openpet would decide,
  signed like the rest, and blocks nothing (issue #16). The feed, pet, status
  line and `verify` show these as would-ask and would-block. The rules that keep
  the agent out of openpet's folder, hooks and commands are still enforced, so
  the agent can't run `openpet mode`. `openpet mode guard` switches back.
  Entries from before keep verifying.
- New rule `runs-later`: writing git hooks, editor tasks, CI files, `.mcp.json`
  or `CLAUDE.md` asks.
- `verify` notices a log that was deleted, cut short or can't be read. Commands
  too long to log whole keep both ends, their length and a SHA-256. Old logs
  still verify; older versions of openpet can't read the new entries.
- The log is locked by the operating system, so a guard that died can't leave a
  lock behind that blocks calls or lets two write at once.
- The status line rereads only the end of a long log, and strips escape codes.
- The pet warns when tool calls ran without the guard (`⚠ N unguarded`), and `openpet doctor` names the sessions. Before, a removed hook or one that couldn't start let calls through with nothing on screen. ([#13](https://github.com/kmondlane/openpet/issues/13))
- The guard asks about deleting `settings.local.json.openpet-backup`, the backup that openpet 0.1 left next to your settings, instead of blocking it. Your settings files stay protected, and the `~/.openpet` folder stays off-limits.

- More fixes from a second review:
  - `git show HEAD:.env` and the like are covered by `secrets`, and editing
    `.gitignore`, `.ignore` or `.rgignore` asks, since a `!.env` line there
    lets search tools read secrets.
  - Recursive deletes are denied whatever order the flags come in
    (`rm ~/x -r -f`, `rm --force --recursive`).
  - Codex calls are read as shell commands however the shell is spelled
    (`/bin/bash -lc`, `env bash -c`, `zsh -o … -c`, `busybox sh -c`).
  - The log and the key are private to you (mode 600 in a 700 folder), and
    tokens, passwords and `Authorization` headers in commands are logged as
    `[redacted]`.
  - Running a script the agent wrote always asks, also for `.py`, `.js` and
    files with no extension, and from the folder the command runs in.
  - MCP `fields` rules see values nested in lists and objects, and field names
    in any case.
  - In watch-only mode, calls whose wildcards could reach openpet's or the
    agents' hook files, and shell lines openpet can't fully read, are still
    enforced.
  - `scan` reads only regular files, doesn't follow folder links out of the
    repo or round in circles, and prints the repo's text without control
    characters. `scan`, `doctor` and `uninstall` count a hook as openpet's only
    when the whole command is openpet's.
  - Gemini searches are checked with their `include` filter and older `path`
    field.
  - The workflows pin their actions to exact commits, don't keep the token, and
    build with `--locked`.

Known open items, not fixed in 0.3.0:

- `verify --export` on a file signed with another openpet's key checks only
  that the entries link up, and still reports it with a ✓. Compare the head
  with one you trust (`--expect`).
- Cutting the log and putting back an older anchor isn't noticed by `verify`;
  `verify --expect HEAD` and `openpet watch` still notice it.
- Release builds come with SHA-256 checksums but aren't signed.

## 0.2.0

See [docs/release-notes/v0.2.0.md](docs/release-notes/v0.2.0.md).

- A pet of your own beside Claude Code's prompt, with speech bubbles, a card
  and `pet`, `mute`, `off`, `rename`.
- `openpet doctor`: a read-only check of the install that names problems and
  fixes, including hooks that point at a moved binary.
- `openpet install` and `openpet uninstall` write openpet's hooks and the pet's
  status line into Claude Code's or Codex's settings file. They keep every other
  setting, back the old file up to `~/.openpet/backups/` first,
  refuse to touch a file that isn't valid JSON, and keep a status line that isn't openpet's unless asked.
- `openpet hooks` prints plain JSON on stdout (the hint about where it goes is
  on stderr), so its output can be saved straight to a settings file.
- The status line counts only the calls from the Claude Code session it is
  shown in.
- New policy rule `guard-setup`: the agent can't run `openpet install` or
  `openpet uninstall`.
- Release builds for Windows, macOS (Apple silicon and Intel) and Linux, made
  by the `release` workflow when a `v*` tag is pushed.

## 0.1.0

- The guard, the tamper-evident log, `watch`, `demo` and `replay`.
