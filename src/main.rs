mod audit;
mod companion;
mod demo;
mod guard;
mod lens;
mod paths;
mod pet;
mod policy;
mod replay;
mod tui;
mod util;

use paths::Paths;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;

const HELP: &str = "openpet: a pet that watches your coding agent

USAGE
  openpet [watch]            Quill and the lens: live feed, chain check, usage
  openpet guard [--agent claude|codex]
                             PreToolUse hook: reads the call on stdin, decides,
                             records it, answers the agent
  openpet verify [--expect HEAD]
                             Check the audit chain (exit 1 if broken)
  openpet demo [--fast] [--no-tamper]
                             Play a prompt-injected agent through the guard
  openpet statusline         Your pet beside Claude Code's prompt: an animated
                             sprite, a speech bubble when something happens,
                             its name and the guard's counts
  openpet card               Your pet's card: name, rarity, look, stats
  openpet pet                Pet it (hearts for a moment)
  openpet mute | unmute      Hide or show its speech bubble
  openpet off | on           Hide or show the pet (the guard keeps running)
  openpet rename NAME        Give it a name of your own (1 to 14 letters)
  openpet react              PostToolUse hook: lets the pet react to failed
                             commands and test runs; never blocks
  openpet hooks [claude|codex]
                             Print the hook settings to paste
  openpet policy             Print the built-in policy
  openpet replay [--calls FILE] [--days N] [--policy FILE] [--examples]
                             Score the policy on the tool calls your agents
                             made (Claude Code and Codex logs, last 30 days),
                             without running or logging anything

OPTIONS
  --home DIR   Use DIR instead of $OPENPET_HOME or ~/.openpet
  --demo       Use the demo folder that `openpet demo` writes to
  -h, --help   This help
  -V, --version
";

struct Args {
    cmd: String,
    rest: Vec<String>,
    home: Option<PathBuf>,
    demo: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut cmd = None;
    let mut rest = Vec::new();
    let mut home = None;
    let mut demo = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--home" => home = Some(PathBuf::from(it.next().ok_or("--home needs a folder")?)),
            "--demo" => demo = true,
            _ if cmd.is_none() && !a.starts_with('-') => cmd = Some(a),
            _ => rest.push(a),
        }
    }
    Ok(Args {
        cmd: cmd.unwrap_or_else(|| "watch".into()),
        rest,
        home,
        demo,
    })
}

fn flag(rest: &[String], name: &str) -> bool {
    rest.iter().any(|a| a == name)
}

fn value(rest: &[String], name: &str) -> Option<String> {
    rest.iter()
        .position(|a| a == name)
        .and_then(|i| rest.get(i + 1))
        .cloned()
}

fn hooks(agent: &str) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "openpet".into());
    let cmd = format!("\"{}\" guard --agent {agent}", exe.replace('\\', "/"));
    let cmd_json = serde_json::to_string(&cmd).unwrap();
    if agent == "codex" {
        format!(
            "# ~/.codex/hooks.json (or .codex/hooks.json in a trusted project), then trust it with /hooks\n{{\n  \"hooks\": {{\n    \"PreToolUse\": [\n      {{ \"matcher\": \".*\", \"hooks\": [ {{ \"type\": \"command\", \"command\": {cmd_json}, \"timeout\": 10, \"statusMessage\": \"openpet is checking\" }} ] }}\n    ]\n  }}\n}}\n"
        )
    } else {
        let status =
            serde_json::to_string(&format!("\"{}\" statusline", exe.replace('\\', "/"))).unwrap();
        let react =
            serde_json::to_string(&format!("\"{}\" react", exe.replace('\\', "/"))).unwrap();
        format!(
            "// ~/.claude/settings.json (all projects) or .claude/settings.json (one project)\n{{\n  \"hooks\": {{\n    \"PreToolUse\": [\n      {{ \"matcher\": \"*\", \"hooks\": [ {{ \"type\": \"command\", \"command\": {cmd_json}, \"timeout\": 10 }} ] }}\n    ],\n    \"PostToolUse\": [\n      {{ \"matcher\": \"*\", \"hooks\": [ {{ \"type\": \"command\", \"command\": {react}, \"timeout\": 5 }} ] }}\n    ]\n  }},\n  \"statusLine\": {{ \"type\": \"command\", \"command\": {status}, \"refreshInterval\": 1 }}\n}}\n"
        )
    }
}

fn statusline(paths: &Paths) -> i32 {
    // Claude Code pipes its session JSON in; the pet doesn't need it.
    if !std::io::stdin().is_terminal() {
        let mut sink = Vec::new();
        let _ = std::io::stdin().take(1 << 20).read_to_end(&mut sink);
    }
    let r = audit::verify(paths);
    let last = r.entries.last();
    let now = util::now_unix_ms();
    let last_ms = last.and_then(|e| util::parse_rfc3339_ms(&e.ts));
    let age = last_ms
        .map(|t| now.saturating_sub(t) as f64 / 1000.0)
        .unwrap_or(f64::MAX);
    let mood = pet::mood(last, age, !r.intact());
    let chain = if r.intact() { "✓" } else { "✗ log broken" };
    let summary = format!(
        "{chain} · {} ok · {} asked · {} blocked",
        r.counts.allow, r.counts.ask, r.counts.deny
    );
    let soul = companion::load_or_hatch(paths);
    let bones = companion::bones(&soul.seed);
    let tamper = r
        .broken
        .as_ref()
        .map(|b| format!("Line {}: {}.", b.line, b.why));
    let reaction = companion::read_reaction(paths);
    let event = companion::current_event(
        last,
        last_ms,
        reaction.as_ref(),
        tamper.as_deref(),
        soul.petted_at,
        now,
    );
    let cols = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(80);
    let color = std::env::var_os("NO_COLOR").is_none();
    let mood = companion::mood_for(event.as_ref(), mood);
    let rows = companion::render(&companion::Status {
        bones: &bones,
        soul: &soul,
        mood,
        event,
        summary,
        frame: (now / 1000) as u64,
        cols,
        color,
    });
    for row in rows {
        println!("{row}");
    }
    0
}

fn pet_command(paths: &Paths, cmd: &str, rest: &[String]) -> i32 {
    let mut soul = companion::load_or_hatch(paths);
    let bones = companion::bones(&soul.seed);
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let name = companion::name_of(&soul, &bones);
    let msg = match cmd {
        "card" => {
            for l in companion::card(&soul, &bones, color) {
                println!("{l}");
            }
            return 0;
        }
        "pet" => {
            soul.petted_at = util::now_unix_ms();
            for l in companion::sprite(&bones, pet::Mood::Content, 0, true) {
                println!("{l}");
            }
            companion::say(&companion::Event::Petted, &bones, &name)
        }
        "mute" => {
            soul.muted = true;
            format!("{name} will keep quiet. `openpet unmute` brings the bubble back.")
        }
        "unmute" => {
            soul.muted = false;
            format!("{name} will speak up again.")
        }
        "off" => {
            soul.hidden = true;
            format!(
                "{name} is hidden from the status line. The guard still runs. `openpet on` brings it back."
            )
        }
        "on" => {
            soul.hidden = false;
            format!("{name} is back beside your prompt.")
        }
        "rename" => {
            let new = rest.join(" ").trim().to_string();
            let n = new.chars().count();
            if n == 0 || n > 14 || new.chars().any(|c| c.is_control()) {
                eprintln!("openpet: a name is 1 to 14 characters, like `openpet rename Spike`.");
                return 2;
            }
            soul.name = Some(new.clone());
            format!("{name} is now called {new}.")
        }
        _ => unreachable!(),
    };
    if let Err(e) = companion::save_soul(paths, &soul) {
        eprintln!("openpet: couldn't save your pet: {e}");
        return 1;
    }
    println!("{msg}");
    0
}

fn run_replay(paths: &Paths, rest: &[String]) -> i32 {
    let calls = match value(rest, "--calls") {
        Some(f) => match replay::read_calls_file(std::path::Path::new(&f)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("openpet: {e}");
                return 2;
            }
        },
        None => {
            let days = match value(rest, "--days").map(|d| d.parse::<u64>()) {
                None => 30,
                Some(Ok(d)) => d,
                Some(Err(_)) => {
                    eprintln!("openpet: --days needs a whole number");
                    return 2;
                }
            };
            let mut c = replay::read_claude(&paths::claude_dir(), days);
            c.extend(replay::read_codex(&paths::codex_dir(), days));
            c
        }
    };
    let (policy, name) = match value(rest, "--policy") {
        Some(f) => match std::fs::read_to_string(&f)
            .map_err(|e| format!("can't read {f}: {e}"))
            .and_then(|t| policy::Policy::parse(&t))
        {
            Ok(p) => (p, f),
            Err(e) => {
                eprintln!("openpet: {e}");
                return 2;
            }
        },
        None => match guard::load_policy(paths) {
            Ok(p) => (
                p,
                if paths.policy().exists() {
                    paths.policy().display().to_string()
                } else {
                    "the built-in policy".to_string()
                },
            ),
            Err(e) => {
                eprintln!("openpet: {e}");
                return 2;
            }
        },
    };
    if calls.is_empty() {
        println!("No tool calls found to replay.");
        return 0;
    }
    let scored = replay::score(&policy, &calls);
    print!(
        "{}",
        replay::report(&calls, &name, &scored, flag(rest, "--examples"))
    );
    0
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("openpet: {e}");
            std::process::exit(2);
        }
    };
    if flag(&args.rest, "-h") || flag(&args.rest, "--help") || args.cmd == "help" {
        print!("{HELP}");
        return;
    }
    if flag(&args.rest, "-V") || flag(&args.rest, "--version") {
        println!("openpet {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let paths = match (&args.home, args.demo || args.cmd == "demo") {
        (Some(h), _) => Paths::new(h.clone()),
        (None, true) => Paths::new(demo::demo_home()),
        (None, false) => Paths::from_env(),
    };
    let code = match args.cmd.as_str() {
        "watch" => {
            if !std::io::stdout().is_terminal() {
                eprintln!(
                    "openpet watch needs a terminal. Try `openpet verify` or `openpet statusline`."
                );
                2
            } else {
                match tui::run(paths) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("openpet: {e}");
                        1
                    }
                }
            }
        }
        "guard" => {
            let agent = match value(&args.rest, "--agent") {
                None => None,
                Some(a) => match guard::Agent::parse(&a) {
                    Some(a) => Some(a),
                    None => {
                        eprintln!("openpet: blocked, unknown --agent {a}");
                        std::process::exit(2);
                    }
                },
            };
            guard::run(&paths, agent)
        }
        "verify" => {
            let r = audit::verify(&paths);
            let expect = value(&args.rest, "--expect");
            match (&r.broken, expect) {
                (Some(b), _) => {
                    println!("✗ Broken at line {}: {}.", b.line, b.why);
                    println!("  {} entries before it are intact.", r.good);
                    1
                }
                (None, Some(x))
                    if !r.head.starts_with(&x)
                        && !r.entries.iter().any(|e| e.mac.starts_with(&x)) =>
                {
                    println!(
                        "✗ The head you expected ({x}) isn't in this log. It was cut or replaced."
                    );
                    1
                }
                (None, Some(x)) if !r.head.starts_with(&x) => {
                    println!(
                        "✓ Intact. {} entries; your anchor {x} is in the chain, with newer entries after it.",
                        r.good
                    );
                    0
                }
                _ => {
                    println!(
                        "✓ Intact. {} entries ({} allowed, {} asked, {} blocked). Head {}.",
                        r.good,
                        r.counts.allow,
                        r.counts.ask,
                        r.counts.deny,
                        r.short_head()
                    );
                    0
                }
            }
        }
        "demo" => demo::run(
            &paths,
            flag(&args.rest, "--fast"),
            !flag(&args.rest, "--no-tamper"),
        ),
        "statusline" => statusline(&paths),
        "card" | "pet" | "mute" | "unmute" | "off" | "on" | "rename" => {
            pet_command(&paths, &args.cmd, &args.rest)
        }
        "react" => {
            let mut raw = String::new();
            let _ = std::io::stdin().take(4 << 20).read_to_string(&mut raw);
            companion::react_hook(&paths, &raw);
            0
        }
        "hooks" => {
            let agent = args.rest.first().map(String::as_str).unwrap_or("claude");
            print!("{}", hooks(agent));
            0
        }
        "policy" => {
            print!("{}", policy::DEFAULT_POLICY);
            0
        }
        "replay" => run_replay(&paths, &args.rest),
        other => {
            eprintln!("openpet: unknown command `{other}`. See `openpet --help`.");
            2
        }
    };
    std::process::exit(code);
}
