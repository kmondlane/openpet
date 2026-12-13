# invariants.toml format

```toml
[[invariant]]
id = "INV-2"                       # stable id, referenced from THREATMODEL.md
statement = "Every call the agent attempts is on the record before it gets an answer."
adversary = "A prompt-injected agent, or a change that adds a shortcut."
anchors = [                        # where the promise is kept
  { file = "src/guard.rs", symbol = "fn run" },   # resolved by symbol, not line
  { file = "policy.default.toml" },               # whole file
]
check = { kind = "cmd", run = "sh pins/inv2_recorded.sh" }
mutation = { file = "src/guard.rs", find = "...", replace = "...", story = "A PR adds a fast path that skips the log." }
status = "holds"                   # holds | known-weakness | unverified
```

## Check kinds

| kind | fields | passes when |
|---|---|---|
| `cmd` | `run` | the command exits 0. Best: run the real program against the promise |
| `only-in` | `pattern` (regex), `allowed` (files) | the pattern appears nowhere outside `allowed` |
| `semgrep` | `rule` (path) | semgrep finds nothing (needs semgrep installed) |
| `manual` | none | never; shows as not pinned |

## Mutations

`find` / `replace` (first match), or `append` to add text at the end of `file`.
`verify` copies the repo to a scratch folder, applies the mutation, and runs the
check there. Cargo builds share one target folder in the temp directory, so later
mutants rebuild quickly. Write the `story` as the pull request someone might
really open; it is what the demo and the report show.

## PR mode

`pin.py check --base REF` diffs against `REF`, lists promises whose anchor files
changed, runs every check, and writes the same Markdown to `--summary` (use
`$GITHUB_STEP_SUMMARY` in GitHub Actions). Exit code 1 if any promise is broken.
