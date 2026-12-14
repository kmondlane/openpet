mod audit;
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
  openpet statusline         One line for Claude Code's status line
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
        format!(
            "// ~/.claude/settings.json (all projects) or .claude/settings.json (one project)\n{{\n  \"hooks\": {{\n    \"PreToolUse\": [\n      {{ \"matcher\": \"*\", \"hooks\": [ {{ \"type\": \"command\", \"command\": {cmd_json}, \"timeout\": 10 }} ] }}\n    ]\n  }},\n  \"statusLine\": {{ \"type\": \"command\", \"command\": {status} }}\n}}\n"
        )
    }
}

fn statusline(paths: &Paths) -> i32 {
    // Claude Code pipes its session JSON in; openpet doesn't need it.
    if !std::io::stdin().is_terminal() {
        let mut sink = Vec::new();
        let _ = std::io::stdin().take(1 << 20).read_to_end(&mut sink);
    }
    let r = audit::verify(paths);
    let last = r.entries.last();
    let age = last
        .and_then(|e| util::parse_rfc3339_ms(&e.ts))
        .map(|t| util::now_unix_ms().saturating_sub(t) as f64 / 1000.0)
        .unwrap_or(f64::MAX);
    let mood = pet::mood(last, age, !r.intact());
    let chain = if r.intact() {
        "✓".to_string()
    } else {
        "✗ log broken".to_string()
    };
    let mut line = format!(
        "{} openpet {chain} · {} ok · {} asked · {} blocked",
        mood.face(),
        r.counts.allow,
        r.counts.ask,
        r.counts.deny
    );
    if let Some(e) = last.filter(|e| e.decision == audit::Decision::Deny && age < 120.0) {
        line.push_str(&format!(" · stopped {} ({})", e.tool, e.rule));
    }
    println!("{line}");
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
