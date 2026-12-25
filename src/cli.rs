//! The command table: one place that says which commands exist, what each one
//! takes and what it does. `--help`, `openpet help CMD`, the check for unknown
//! options and the "did you mean" hints are all built from it, so they can't
//! drift apart.

pub struct Cmd {
    /// The names it answers to (`mute` and `unmute` share an entry).
    pub names: &'static [&'static str],
    /// Usage lines, without the leading `openpet `.
    pub usage: &'static [&'static str],
    pub about: &'static str,
    /// Options it takes. `"--days N"` takes a value; `"--fast"` doesn't.
    pub flags: &'static [&'static str],
    pub args: Args,
    pub group: Group,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Args {
    /// No words besides its options.
    None,
    /// At most one word besides its options (a folder, an agent).
    One,
    /// The command reads its own arguments (free text, subcommands, or a
    /// hook's command line), so they aren't checked here.
    Own,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Start,
    Guard,
    Log,
    Pet,
    Hooks,
}

impl Group {
    fn title(self) -> &'static str {
        match self {
            Group::Start => "START HERE (these only read; nothing is installed or changed)",
            Group::Guard => "LOG WHAT YOUR AGENT DOES (and stop it, in guard mode)",
            Group::Log => "THE LOG",
            Group::Pet => "YOUR PET",
            Group::Hooks => "RUN BY YOUR AGENT'S HOOKS (you don't need to run these)",
        }
    }
}

const GROUPS: [Group; 5] = [
    Group::Start,
    Group::Guard,
    Group::Log,
    Group::Pet,
    Group::Hooks,
];

pub const AGENTS: [&str; 3] = ["claude", "codex", "gemini"];

pub const COMMANDS: &[Cmd] = &[
    Cmd {
        names: &["replay"],
        usage: &[
            "replay [--days N] [--calls FILE] [--policy FILE] [--packs A,B]",
            "               [--examples]",
        ],
        about: "How the policy would have judged the tool calls your agents\nreally made (Claude Code and Codex logs, last 30 days). Runs\nnothing and logs nothing",
        flags: &[
            "--days N",
            "--calls FILE",
            "--policy FILE",
            "--packs A,B",
            "--examples",
        ],
        args: Args::None,
        group: Group::Start,
    },
    Cmd {
        names: &["scan"],
        usage: &["scan [DIR]"],
        about: "What an agent started in DIR would load and run: hooks, status\nline, MCP servers, skills, hidden instructions. Exit 1 if\nanything runs without openpet seeing it",
        flags: &[],
        args: Args::Own,
        group: Group::Start,
    },
    Cmd {
        names: &["demo"],
        usage: &["demo [--fast] [--no-tamper]"],
        about: "Play a prompt-injected agent through guard mode (its own folder;\nwatch it with `openpet watch --demo`)",
        flags: &["--fast", "--no-tamper"],
        args: Args::None,
        group: Group::Start,
    },
    Cmd {
        names: &["explain"],
        usage: &["explain [--tool T] [--cwd DIR] [--input JSON] [--json] CMD"],
        about: "Which rules match a call, which one wins and why",
        flags: &[],
        args: Args::Own,
        group: Group::Start,
    },
    Cmd {
        names: &["install"],
        usage: &[
            "install [claude|codex|gemini] [--local|--project|--user] [--dir DIR]",
            "                [--dry-run] [--replace-statusline]",
        ],
        about: "Add openpet's hooks (and, for Claude Code, the pet's status line)\nto the agent's settings file. Keeps your other settings; backs\nthe file up first. Claude default: .claude/settings.local.json here",
        flags: &[],
        args: Args::Own,
        group: Group::Guard,
    },
    Cmd {
        names: &["uninstall"],
        usage: &["uninstall [same options as install]"],
        about: "Take openpet's hooks back out",
        flags: &[],
        args: Args::Own,
        group: Group::Guard,
    },
    Cmd {
        names: &["doctor"],
        usage: &["doctor [--dir DIR]"],
        about: "Check the install: mode, policy, log, pet, and which settings\nfiles run openpet (reads only)",
        flags: &["--dir DIR"],
        args: Args::None,
        group: Group::Guard,
    },
    Cmd {
        names: &["mode"],
        usage: &["mode [log-only | guard]"],
        about: "Log-only (the default) logs every call with what the policy\nwould have said, and never asks or blocks. Guard asks and blocks",
        flags: &[],
        args: Args::Own,
        group: Group::Guard,
    },
    Cmd {
        names: &["packs"],
        usage: &["packs [list | show NAME | enable NAME | disable NAME]"],
        about: "Opt-in rules for databases, git, cloud and containers, added\nafter the policy's own",
        flags: &[],
        args: Args::Own,
        group: Group::Guard,
    },
    Cmd {
        names: &["allow"],
        usage: &["allow once|always [--tool T] CMD", "allow list | remove N"],
        about: "For guard mode: let a call through that asks, for 10 minutes or always.\nA deny stays a deny. `list` and `remove` manage the always list",
        flags: &[],
        args: Args::Own,
        group: Group::Guard,
    },
    Cmd {
        names: &["policy"],
        usage: &["policy"],
        about: "Print the built-in policy (save it as ~/.openpet/policy.toml\nto change it)",
        flags: &[],
        args: Args::None,
        group: Group::Guard,
    },
    Cmd {
        names: &["hooks"],
        usage: &["hooks [claude|codex|gemini]"],
        about: "Print the hook settings as JSON, to paste yourself",
        flags: &[],
        args: Args::One,
        group: Group::Guard,
    },
    Cmd {
        names: &["watch"],
        usage: &["[watch]"],
        about: "Quill and the lens: live feed, chain check, usage",
        flags: &[],
        args: Args::None,
        group: Group::Log,
    },
    Cmd {
        names: &["verify"],
        usage: &[
            "verify [--expect HEAD]",
            "verify --export FILE [--expect HEAD]",
        ],
        about: "Check the audit chain, or an export (links always, MACs with\nyour key). Exit 1 if broken",
        flags: &["--expect HEAD", "--export FILE"],
        args: Args::None,
        group: Group::Log,
    },
    Cmd {
        names: &["export"],
        usage: &["export [--format jsonl|sarif] [--since DATE|Nd] [--out FILE]"],
        about: "The log for other tools, with its head",
        flags: &[],
        args: Args::Own,
        group: Group::Log,
    },
    Cmd {
        names: &["card"],
        usage: &["card"],
        about: "Your pet's card: name, rarity, look, stats",
        flags: &[],
        args: Args::None,
        group: Group::Pet,
    },
    Cmd {
        names: &["pet"],
        usage: &["pet"],
        about: "Pet it (hearts for a moment)",
        flags: &[],
        args: Args::None,
        group: Group::Pet,
    },
    Cmd {
        names: &["mute", "unmute"],
        usage: &["mute | unmute"],
        about: "Hide or show its speech bubble",
        flags: &[],
        args: Args::None,
        group: Group::Pet,
    },
    Cmd {
        names: &["off", "on"],
        usage: &["off | on"],
        about: "Hide or show the pet (openpet keeps logging)",
        flags: &[],
        args: Args::None,
        group: Group::Pet,
    },
    Cmd {
        names: &["rename"],
        usage: &["rename NAME"],
        about: "Give it a name of your own (1 to 14 letters)",
        flags: &[],
        args: Args::Own,
        group: Group::Pet,
    },
    Cmd {
        names: &["guard"],
        usage: &["guard [--agent claude|codex|gemini] [--mode guard]"],
        about: "PreToolUse hook: reads the call on stdin, judges it, logs it and,\nin guard mode, answers the agent",
        flags: &[],
        args: Args::Own,
        group: Group::Hooks,
    },
    Cmd {
        names: &["react"],
        usage: &["react"],
        about: "PostToolUse hook: lets the pet react to failed commands and\ntest runs; never blocks",
        flags: &[],
        args: Args::Own,
        group: Group::Hooks,
    },
    Cmd {
        names: &["statusline"],
        usage: &["statusline"],
        about: "Your pet beside Claude Code's prompt: an animated sprite, a\nspeech bubble when something happens, its name and the counts",
        flags: &[],
        args: Args::Own,
        group: Group::Hooks,
    },
];

const GLOBAL_OPTIONS: &str = "OPTIONS
  --home DIR   Use DIR instead of $OPENPET_HOME or ~/.openpet
  --demo       Use the demo folder that `openpet demo` writes to
  -h, --help   This help (`openpet help CMD` for one command)
  -V, --version
";

pub fn find(name: &str) -> Option<&'static Cmd> {
    COMMANDS.iter().find(|c| c.names.contains(&name))
}

fn entry(c: &Cmd, out: &mut String) {
    for u in c.usage {
        // A line that starts with spaces carries on the one above it.
        out.push_str(if u.starts_with(' ') {
            "  "
        } else {
            "  openpet "
        });
        out.push_str(u);
        out.push('\n');
    }
    for l in c.about.lines() {
        out.push_str("      ");
        out.push_str(l);
        out.push('\n');
    }
}

/// The whole help, grouped so a new user sees where to start.
pub fn help() -> String {
    let mut out = String::from("openpet: a pet that watches your coding agent\n");
    for g in GROUPS {
        out.push('\n');
        out.push_str(g.title());
        out.push('\n');
        for c in COMMANDS.iter().filter(|c| c.group == g) {
            entry(c, &mut out);
        }
    }
    out.push('\n');
    out.push_str(GLOBAL_OPTIONS);
    out.push_str(
        "\nNew here? Run `openpet replay` to see what the policy would have said about\nyour own recent sessions, then `openpet install` in a project.\n",
    );
    out
}

/// Help for one command.
pub fn help_for(c: &Cmd) -> String {
    let mut out = String::new();
    entry(c, &mut out);
    out.push('\n');
    out.push_str(GLOBAL_OPTIONS);
    out
}

fn flag_name(spec: &str) -> &str {
    spec.split(' ').next().unwrap_or(spec)
}

fn takes_value(spec: &str) -> bool {
    spec.contains(' ')
}

/// Check a command's arguments against its entry. Commands that read their own
/// arguments pass through; for the rest an unknown option, a missing value or
/// an extra word is an error, with a hint where one is close.
pub fn check(c: &Cmd, rest: &[String]) -> Result<(), String> {
    if c.args == Args::Own {
        return Ok(());
    }
    let name = c.names[0];
    let mut words = 0;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a.starts_with('-') && a.len() > 1 {
            let Some(spec) = c.flags.iter().find(|f| flag_name(f) == a) else {
                let known: Vec<&str> = c.flags.iter().map(|f| flag_name(f)).collect();
                let mut msg = format!("{name}: unknown option `{a}`");
                if let Some(s) = closest(a, &known) {
                    msg.push_str(&format!(". Did you mean `{s}`?"));
                } else if known.is_empty() {
                    msg.push_str(". It takes none.");
                } else {
                    msg.push_str(&format!(". It takes {}.", known.join(", ")));
                }
                return Err(msg);
            };
            if takes_value(spec) {
                match rest.get(i + 1) {
                    Some(v) if !v.starts_with("--") => i += 1,
                    _ => {
                        return Err(format!("{name}: `{a}` needs a value, like `{spec}`.",));
                    }
                }
            }
        } else {
            words += 1;
            let most = if c.args == Args::One { 1 } else { 0 };
            if words > most {
                return Err(format!(
                    "{name}: unexpected `{a}`. Usage: openpet {}.",
                    c.usage[0]
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

/// The message for a command openpet doesn't have.
pub fn unknown_command(name: &str) -> String {
    let all: Vec<&str> = COMMANDS
        .iter()
        .flat_map(|c| c.names.iter().copied())
        .collect();
    match closest(name, &all) {
        Some(s) => format!("unknown command `{name}`. Did you mean `openpet {s}`?"),
        None => format!("unknown command `{name}`. See `openpet --help`."),
    }
}

/// The message for an agent openpet can't hook into.
pub fn unsupported_agent(name: &str) -> String {
    let mut msg = format!(
        "`{name}` isn't an agent openpet supports. It works with {}",
        AGENTS.join(", ")
    );
    match closest(name, &AGENTS) {
        Some(s) => msg.push_str(&format!(". Did you mean `{s}`?")),
        None => msg.push_str(". Cursor and GitHub Copilot CLI aren't supported yet."),
    }
    msg
}

/// The candidate within two edits of `word`, if there is exactly one best.
pub fn closest<'a>(word: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let mut best: Option<(usize, &str)> = None;
    for c in candidates {
        let d = distance(word, c);
        if d <= 2 && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, c));
        }
    }
    best.map(|(_, c)| c)
}

fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn help_fits_80_columns_and_lists_every_command() {
        let h = help();
        for l in h.lines() {
            assert!(l.chars().count() <= 80, "too wide: {l}");
        }
        for c in COMMANDS {
            for n in c.names {
                assert!(h.contains(n), "help is missing {n}");
            }
        }
        // Where to start comes first.
        let start = h.find("START HERE").unwrap();
        assert!(start < h.find("openpet install").unwrap());
        assert!(start < h.find("openpet replay").unwrap());
    }

    #[test]
    fn names_are_unique() {
        let mut all: Vec<&str> = COMMANDS
            .iter()
            .flat_map(|c| c.names.iter().copied())
            .collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n);
    }

    #[test]
    fn one_command_help() {
        let h = help_for(find("replay").unwrap());
        assert!(h.starts_with("  openpet replay [--days N]"), "{h}");
        assert!(h.contains("--home DIR"));
        assert!(!h.contains("openpet install"));
    }

    #[test]
    fn unknown_options_are_caught() {
        let replay = find("replay").unwrap();
        assert!(check(replay, &args(&["--days", "7", "--examples"])).is_ok());
        let e = check(replay, &args(&["--dayz", "3"])).unwrap_err();
        assert!(e.contains("Did you mean `--days`?"), "{e}");
        let e = check(replay, &args(&["--days"])).unwrap_err();
        assert!(e.contains("needs a value"), "{e}");
        let e = check(replay, &args(&["--days", "--examples"])).unwrap_err();
        assert!(e.contains("needs a value"), "{e}");
        let e = check(replay, &args(&["extra"])).unwrap_err();
        assert!(e.contains("unexpected `extra`"), "{e}");
    }

    #[test]
    fn verify_needs_values() {
        let verify = find("verify").unwrap();
        assert!(check(verify, &args(&["--expect", "abc123"])).is_ok());
        assert!(check(verify, &args(&["--export", "f.jsonl", "--expect", "ab"])).is_ok());
        assert!(check(verify, &args(&["--expect"])).is_err());
        assert!(check(verify, &args(&["--export"])).is_err());
    }

    #[test]
    fn commands_without_options_say_so() {
        let e = check(find("card").unwrap(), &args(&["--big"])).unwrap_err();
        assert!(e.contains("It takes none."), "{e}");
        let hooks = find("hooks").unwrap();
        assert!(check(hooks, &args(&["codex"])).is_ok());
        assert!(check(hooks, &args(&["codex", "gemini"])).is_err());
    }

    #[test]
    fn own_args_pass_through() {
        // explain and rename take free text, guard takes a hook's command line.
        for (c, a) in [
            ("explain", vec!["rm", "-rf", "/"]),
            ("rename", vec!["Mr", "Spike"]),
            ("guard", vec!["--agent", "claude"]),
        ] {
            assert!(check(find(c).unwrap(), &args(&a)).is_ok(), "{c}");
        }
    }

    #[test]
    fn suggests_near_misses_only() {
        assert_eq!(closest("replya", &["replay", "verify"]), Some("replay"));
        assert_eq!(
            closest("instal", &["install", "uninstall"]),
            Some("install")
        );
        assert_eq!(closest("frobnicate", &["replay", "verify"]), None);
        assert!(unknown_command("veriffy").contains("openpet verify"));
        assert!(unknown_command("zzzzzz").contains("--help"));
    }

    #[test]
    fn unsupported_agents_name_the_supported_ones() {
        let m = unsupported_agent("cursor");
        assert!(m.contains("claude, codex, gemini"), "{m}");
        assert!(m.contains("Cursor"), "{m}");
        assert!(unsupported_agent("codx").contains("Did you mean `codex`?"));
    }
}
