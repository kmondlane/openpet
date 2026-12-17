mod allow;
mod audit;
mod call;
mod companion;
mod demo;
mod doctor;
mod export;
mod guard;
mod install;
mod lens;
mod mode;
mod packs;
mod paths;
mod pet;
mod policy;
mod realpath;
mod replay;
mod scan;
mod seen;
mod shellparse;
mod shellwords;
mod tui;
mod util;
mod written;

use paths::Paths;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

const HELP: &str = "openpet: a pet that watches your coding agent

USAGE
  openpet [watch]            Quill and the lens: live feed, chain check, usage
  openpet guard [--agent claude|codex|gemini]
                             PreToolUse hook: reads the call on stdin, decides,
                             records it, answers the agent
  openpet verify [--expect HEAD]
                             Check the audit chain (exit 1 if broken)
  openpet verify --export FILE [--expect HEAD]
                             Check an export: links always, MACs with your key
  openpet export [--format jsonl|sarif] [--since DATE|Nd] [--out FILE]
                             The log for other tools, with its head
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
  openpet install [claude|codex|gemini] [--local|--project|--user] [--dir DIR]
                  [--dry-run] [--replace-statusline]
                             Add openpet's hooks (and, for Claude Code, the
                             pet's status line) to the agent's settings file.
                             Keeps your other settings; backs the file up first.
                             Claude default: .claude/settings.local.json here
  openpet uninstall [same options]
                             Take openpet's hooks back out
  openpet doctor [--dir DIR]  Check the install: policy, log, pet, and which
                             settings files run openpet (reads only)
  openpet scan [DIR]          What an agent started in DIR would load and run:
                             hooks, status line, MCP servers, skills, hidden
                             instructions. Exit 1 if anything runs around the
                             guard (reads only)
  openpet hooks [claude|codex|gemini]
                             Print the hook settings as JSON
  openpet policy             Print the built-in policy
  openpet mode [guard | watch-only]
                             Watch-only logs what openpet would decide and
                             blocks nothing (it still guards its own files)
  openpet explain [--tool T] [--cwd DIR] [--input JSON] [--json] CMD
                             Which rules match a call, which one wins and why
  openpet allow once|always [--tool T] CMD
                             Let a call that asks through, once (for 10
                             minutes) or always. A deny stays a deny
  openpet allow list | remove N
                             The calls you allowed always
  openpet packs [list | show NAME | enable NAME | disable NAME]
                             Opt-in rules for databases, git, cloud and
                             containers, added after the policy's own
  openpet replay [--calls FILE] [--days N] [--policy FILE] [--packs A,B]
                 [--examples]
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

/// The settings block to paste, and a hint (for stderr) on where it goes. The
/// JSON on stdout is plain JSON, so `openpet hooks > file` gives a valid file.
fn hooks(agent: &str, home: &Path) -> (String, String) {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "openpet".into());
    let a = match agent {
        "codex" => install::Agent::Codex,
        "gemini" => install::Agent::Gemini,
        _ => install::Agent::Claude,
    };
    let hint = match a {
        install::Agent::Codex => {
            "# for ~/.codex/hooks.json (or .codex/hooks.json in a trusted project); then trust it with /hooks. `openpet install codex` does this for you."
        }
        install::Agent::Gemini => {
            "# for ~/.gemini/settings.json (or .gemini/settings.json in a project). `openpet install gemini` does this for you."
        }
        install::Agent::Claude => {
            "# for .claude/settings.local.json, .claude/settings.json or ~/.claude/settings.json. `openpet install` does this for you."
        }
    };
    let mut json =
        serde_json::to_string_pretty(&install::wanted(a, &exe, Some(home))).expect("json");
    json.push('\n');
    (hint.to_string(), json)
}

/// The hooks run in whatever folder the agent is in, so write paths in full.
fn full(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

fn session_of(raw: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let s = v.get("session_id")?.as_str()?;
    (!s.is_empty()).then(|| s.to_string())
}

fn count(entries: &[&audit::Entry]) -> audit::Counts {
    let mut c = audit::Counts::default();
    for e in entries {
        // Let through while watching: it went ahead, so it counts as ok here.
        if e.watched() {
            c.allow += 1;
            continue;
        }
        match e.decision {
            audit::Decision::Allow => c.allow += 1,
            audit::Decision::Ask => c.ask += 1,
            audit::Decision::Deny => c.deny += 1,
        }
    }
    c
}

/// How much of the log the status line rereads each second: some 4,000 calls.
const STATUSLINE_BYTES: u64 = 2 << 20;

fn statusline(paths: &Paths) -> i32 {
    // Claude Code pipes its session JSON in. The pet uses only session_id, so
    // the counts and bubbles are about this session, not every session ever.
    let mut session = None;
    if !std::io::stdin().is_terminal() {
        let mut raw = String::new();
        let _ = std::io::stdin().take(1 << 20).read_to_string(&mut raw);
        session = session_of(&raw);
    }
    let r = audit::verify_recent(paths, STATUSLINE_BYTES);
    let mine: Vec<&audit::Entry> = match &session {
        Some(sid) => r.entries.iter().filter(|e| &e.session == sid).collect(),
        None => r.entries.iter().collect(),
    };
    let counts = count(&mine);
    let unguarded = session
        .as_ref()
        .map(|sid| {
            let seen = seen::read(paths);
            let seen = seen.sessions.get(sid);
            match seen::unguarded(seen, mine.len()) {
                // Part of this session may be in the part that wasn't read.
                n if n > 0 && r.partial => {
                    seen::unguarded(seen, audit::entries_for_session(paths, sid))
                }
                n => n,
            }
        })
        .unwrap_or(0);
    let last = mine.last().copied();
    let now = util::now_unix_ms();
    let last_ms = last.and_then(|e| util::parse_rfc3339_ms(&e.ts));
    let age = last_ms
        .map(|t| now.saturating_sub(t) as f64 / 1000.0)
        .unwrap_or(f64::MAX);
    let mood = pet::mood(last, age, !r.intact());
    let chain = if !r.intact() {
        "✗ log broken".to_string()
    } else if unguarded > 0 {
        format!("⚠ {unguarded} unguarded")
    } else if r.partial {
        // Only the end of a long log was checked, so don't claim more.
        "✓ recent".to_string()
    } else {
        "✓".to_string()
    };
    let watched = mine.iter().filter(|e| e.watched()).count();
    let mut summary = format!(
        "{chain} · {} ok · {} asked · {} blocked",
        counts.allow, counts.ask, counts.deny
    );
    if mode::watching(paths) || watched > 0 {
        let would_deny = mine
            .iter()
            .filter(|e| e.watched() && e.decision == audit::Decision::Deny)
            .count();
        summary = format!(
            "{}{summary} · {} would ask · {would_deny} would block",
            if mode::watching(paths) {
                "◉ watch-only · "
            } else {
                ""
            },
            watched - would_deny
        );
    }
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
    let event = companion::with_unguarded(event, unguarded);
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
    let (mut policy, mut name) = match value(rest, "--policy") {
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
    if value(rest, "--policy").is_none()
        && let Ok(on) = packs::enabled(paths)
        && !on.is_empty()
    {
        name = format!("{name} with packs {}", on.join(", "));
    }
    // Try packs on your own history before turning them on.
    if let Some(list) = value(rest, "--packs") {
        let list: Vec<String> = list
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if let Err(e) = packs::add_to(&mut policy, &list) {
            eprintln!("openpet: {e}");
            return 2;
        }
        name = format!("{name}, trying packs {}", list.join(", "));
    }
    if calls.is_empty() {
        println!("No tool calls found to replay.");
        return 0;
    }
    let scored = replay::score(&policy, paths, &calls);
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
        // What the agent starts goes by its own command line, not by variables
        // that a project's settings can set.
        (None, false) if matches!(args.cmd.as_str(), "guard" | "react" | "statusline") => {
            Paths::new(paths::default_home())
        }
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
                Some(a) => match call::Agent::parse(&a) {
                    Some(a) => Some(a),
                    None => {
                        eprintln!("openpet: blocked, unknown --agent {a}");
                        std::process::exit(2);
                    }
                },
            };
            guard::run(&paths, agent)
        }
        "export" => export::run(&paths, &args.rest),
        "verify" if value(&args.rest, "--export").is_some() => export::verify(
            &paths,
            &value(&args.rest, "--export").unwrap_or_default(),
            value(&args.rest, "--expect").as_deref(),
        ),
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
                    let watched = if r.counts.watched > 0 {
                        format!(", {} only watched", r.counts.watched)
                    } else {
                        String::new()
                    };
                    println!(
                        "✓ Intact. {} entries ({} allowed, {} asked, {} blocked{watched}). Head {}.",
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
            let (where_, json) = hooks(agent, &full(&paths.home));
            eprintln!("{where_}");
            print!("{json}");
            0
        }
        "scan" => scan::run(&args.rest),
        "doctor" => {
            let dir = match value(&args.rest, "--dir") {
                Some(d) => PathBuf::from(d),
                None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            };
            doctor::run(&paths, &dir)
        }
        "install" | "uninstall" => {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "openpet".into());
            install::run(&args.cmd, &args.rest, exe, full(&paths.home))
        }
        "policy" => {
            print!("{}", policy::DEFAULT_POLICY);
            0
        }
        "packs" => packs::run(&paths, &args.rest),
        "mode" => mode::run(&paths, &args.rest),
        "explain" | "allow" => match guard::load_policy(&paths) {
            Ok(p) if args.cmd == "explain" => allow::explain(&paths, &p, &args.rest),
            Ok(p) => allow::run(&paths, &p, &args.rest),
            Err(e) => {
                eprintln!("openpet: {e}");
                2
            }
        },
        "replay" => run_replay(&paths, &args.rest),
        other => {
            eprintln!("openpet: unknown command `{other}`. See `openpet --help`.");
            2
        }
    };
    std::process::exit(code);
}
