# Changelog

## Unreleased

- The pet warns when tool calls ran without the guard (`⚠ N unguarded`), and `openpet doctor` names the sessions. Before, a removed hook or one that couldn't start let calls through with nothing on screen. ([#13](https://github.com/kmondlane/openpet/issues/13))
- The guard no longer blocks deleting `settings.local.json.openpet-backup`, the backup that openpet 0.1 left next to your settings. The `~/.openpet` folder stays off-limits.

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
