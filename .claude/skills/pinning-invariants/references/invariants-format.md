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
check there. Mutants build in a private temp folder that is removed afterwards; they
share one Cargo target folder there, so later mutants rebuild quickly. Write the `story` as the pull request someone might
really open; it is what the demo and the report show.

## PR mode

`pin.py check --base REF` diffs against `REF`, lists promises whose anchor files
changed, runs every check, and writes the same Markdown to `--summary` (use
`$GITHUB_STEP_SUMMARY` in GitHub Actions). Exit code 1 if any promise is broken.

It also guards against a PR weakening its own checks:

- any change under `docs/invariants.toml`, `pins/`, the skill folder or
  `.github/workflows/` is listed as "edits the checks themselves";
- the base branch's `pins/` and invariants file are laid over a scratch copy of
  the PR's code and run there, so a promise the PR deletes or a check it softens
  still fails;
- in CI, the base branch's copy of `pin.py` runs when it exists.

`status = "known-weakness"` or `"unverified"` reports a failure without failing
the build. A lost anchor (file gone, symbol not found) fails the build. A check
command that exits 3 means "could not run" (for example, the build failed); in
`verify`, a mutant that can't be checked counts as not pinned.
