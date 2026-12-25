//! `openpet doctor`: a read-only check of an install. It looks at the policy,
//! the log, the pet and every settings file openpet can be wired into, and says
//! what's wrong in plain words. It never writes anything.

use crate::install::{self, Agent, Opts, Scope};
use crate::mode::{self, Mode};
use crate::paths::Paths;
use crate::{audit, companion, guard, packs, seen, util};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

pub struct Line {
    pub level: Level,
    pub text: String,
}

fn line(level: Level, text: impl Into<String>) -> Line {
    Line {
        level,
        text: text.into(),
    }
}

/// The program a hook command runs: the quoted path, or the first word.
pub fn program_of(cmd: &str) -> String {
    let c = cmd.trim().trim_start_matches('&').trim();
    if let Some(rest) = c.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_string()
    } else {
        c.split_whitespace().next().unwrap_or("").to_string()
    }
}

fn on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|d| [d.join(name), d.join(format!("{name}.exe"))])
        .find(|p| p.is_file())
}

/// Does the program a hook runs exist? A bare name is looked up on PATH.
fn program_exists(prog: &str) -> bool {
    let p = Path::new(prog);
    if p.components().count() > 1 {
        p.is_file() || p.with_extension("exe").is_file()
    } else {
        on_path(prog).is_some()
    }
}

/// openpet's commands in one settings file, by what they do.
#[derive(Default, Debug)]
pub struct Wired {
    pub guard: Vec<String>,
    pub react: Vec<String>,
    pub statusline: Vec<String>,
    /// A guard hook lacks `onFailure: "block"`, so Claude Code runs the call
    /// when the guard can't.
    pub fails_open: bool,
    /// A guard hook has it, so Claude Code blocks the call then.
    pub fails_closed: bool,
    /// The mode the guard hook was installed with, if it says.
    pub mode: Option<Mode>,
}

pub fn wired(v: &Value) -> Wired {
    let mut w = Wired::default();
    let push = |w: &mut Wired, cmd: &str| {
        if !install::is_openpet_command(cmd) {
            return;
        }
        // What it runs comes right after the program, whose path can hold
        // any word.
        let after = cmd.trim_start().trim_start_matches('"');
        let after = after.strip_prefix(program_of(cmd).as_str());
        let after = after.unwrap_or(cmd).trim_start_matches('"');
        let words: Vec<&str> = after.split_whitespace().collect();
        match words.first() {
            Some(&"guard") => {
                let said = words.iter().position(|w| *w == "--mode");
                let said = said.and_then(|i| Mode::parse(words.get(i + 1)?));
                w.mode = w.mode.or(said);
                w.guard.push(cmd.to_string());
            }
            Some(&"react") => w.react.push(cmd.to_string()),
            Some(&"statusline") => w.statusline.push(cmd.to_string()),
            _ => {}
        }
    };
    if let Some(Value::Object(hooks)) = v.get("hooks") {
        for groups in hooks.values() {
            for g in groups.as_array().into_iter().flatten() {
                for h in g
                    .get("hooks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(c) = h.get("command").and_then(Value::as_str) {
                        let guards = w.guard.len();
                        push(&mut w, c);
                        let blocks = h.get("onFailure").and_then(Value::as_str) == Some("block");
                        w.fails_open |= w.guard.len() > guards && !blocks;
                        w.fails_closed |= w.guard.len() > guards && blocks;
                    }
                }
            }
        }
    }
    if let Some(c) = v
        .get("statusLine")
        .and_then(|s| s.get("command"))
        .and_then(Value::as_str)
    {
        push(&mut w, c);
    }
    w
}

fn check_settings(
    out: &mut Vec<Line>,
    label: &str,
    path: &Path,
    claude: bool,
    chosen: Option<Mode>,
) -> bool {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let v: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            out.push(line(
                Level::Fail,
                format!(
                    "{label}: {} isn't valid JSON ({e}), so the agent ignores it",
                    path.display()
                ),
            ));
            return false;
        }
    };
    let w = wired(&v);
    if w.guard.is_empty() && w.react.is_empty() && w.statusline.is_empty() {
        return false;
    }
    let mode = chosen.or(w.mode).unwrap_or(Mode::LogOnly);
    let mut parts = Vec::new();
    if !w.guard.is_empty() {
        parts.push(match mode {
            Mode::Guard => "guard",
            Mode::LogOnly => "log only",
        });
    }
    if claude && !w.react.is_empty() {
        parts.push("reactions");
    }
    if claude && !w.statusline.is_empty() {
        parts.push("pet");
    }
    out.push(line(
        Level::Ok,
        format!("{label}: {} ({})", parts.join(", "), path.display()),
    ));
    if w.guard.is_empty() {
        out.push(line(
            Level::Fail,
            format!(
                "{label}: the pet is set up but the hook that logs calls isn't. Run `openpet install` to add it."
            ),
        ));
    }
    if w.guard.len() > 1 {
        out.push(line(
            Level::Warn,
            format!(
                "{label}: openpet is listed {} times, so every call is logged that many times. `openpet install` tidies this up.",
                w.guard.len()
            ),
        ));
    }
    if claude && !w.guard.is_empty() && w.statusline.is_empty() {
        out.push(line(
            Level::Warn,
            format!(
                "{label}: another status line is in use, so the pet doesn't show. `openpet install --replace-statusline` swaps it."
            ),
        ));
    }
    if mode == Mode::Guard && !w.guard.is_empty() && w.mode != Some(Mode::Guard) {
        out.push(line(
            Level::Fail,
            format!(
                "{label}: this hook wasn't installed in guard mode, so calls go through unchecked if openpet can't tell its mode. Run `openpet install` again."
            ),
        ));
    }
    if mode == Mode::Guard && chosen.is_none() {
        out.push(line(
            Level::Warn,
            format!(
                "{label}: this hook turns guard mode on by itself. `openpet mode log-only` switches it off for you."
            ),
        ));
    }
    if claude && mode == Mode::LogOnly && w.fails_closed {
        out.push(line(
            Level::Warn,
            format!(
                "{label}: this hook is from guard mode, or from openpet 0.4.0 or older. Claude Code still blocks calls if openpet can't start. Run `openpet install` again to stop that."
            ),
        ));
    }
    if claude && mode == Mode::Guard && w.fails_open {
        out.push(line(
            Level::Fail,
            format!(
                "{label}: if the guard can't run, calls go through unchecked. Run `openpet install` again to block them instead."
            ),
        ));
    }
    for cmd in w.guard.iter().chain(&w.react).chain(&w.statusline) {
        let prog = program_of(cmd);
        if !program_exists(&prog) {
            out.push(line(
                Level::Fail,
                format!(
                    "{label}: `{prog}` doesn't exist. {} Run `openpet install` again from the openpet you use now.",
                    if claude && !w.guard.is_empty() && !w.fails_open {
                        "Claude Code blocks every call until it's back."
                    } else if mode == Mode::Guard {
                        "The agent carries on when a hook can't start, so calls go through unguarded."
                    } else {
                        "The agent carries on when a hook can't start, so nothing is logged."
                    }
                ),
            ));
            break;
        }
    }
    true
}

pub fn run(paths: &Paths, dir: &Path) -> i32 {
    let mut out = Vec::new();
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "openpet".into());
    out.push(line(
        Level::Ok,
        format!("openpet {} at {exe}", env!("CARGO_PKG_VERSION")),
    ));
    match on_path("openpet") {
        Some(p) => out.push(line(Level::Ok, format!("on PATH: {}", p.display()))),
        None => out.push(line(
            Level::Warn,
            "openpet isn't on PATH. That's fine for hooks written by `openpet install` (they use the full path), but you'll need the full path to run it yourself.",
        )),
    }

    // The mode comes first: someone whose openpet used to block has to be able
    // to see that it doesn't now.
    let chosen = mode::chosen(paths);
    out.push(match chosen {
        Some(Mode::Guard) => line(Level::Ok, "mode: guard. openpet asks and blocks"),
        Some(Mode::LogOnly) => line(
            Level::Ok,
            "mode: log only. openpet logs calls and stops none (`openpet mode guard` changes that)",
        ),
        None => line(
            Level::Warn,
            "mode: log only, the default. openpet logs calls and stops none, so it doesn't protect you. Up to 0.4.0 it asked and blocked by default. `openpet mode guard` turns that on; `openpet mode log-only` keeps it this way and hides this warning.",
        ),
    });

    // Policy.
    match guard::load_policy(paths) {
        Ok(_) if paths.policy().is_file() => out.push(line(
            Level::Ok,
            format!("policy: your own, {}", paths.policy().display()),
        )),
        Ok(_) => out.push(line(Level::Ok, "policy: built in")),
        Err(e) => out.push(line(
            Level::Fail,
            format!(
                "policy: {}",
                policy_problem(paths, &e, mode::current(paths, None))
            ),
        )),
    }

    // Rule packs. A bad list already shows as a policy failure above.
    if let Ok(on) = packs::enabled(paths) {
        out.push(line(
            Level::Ok,
            if on.is_empty() {
                "rule packs: none on (see `openpet packs`)".to_string()
            } else {
                format!("rule packs on: {}", on.join(", "))
            },
        ));
    }

    // Log.
    let r = audit::verify(paths);
    if r.entries.is_empty() && r.broken.is_none() {
        out.push(line(
            Level::Ok,
            "log: empty so far (it starts with the first tool call)",
        ));
    } else if let Some(b) = &r.broken {
        out.push(line(
            Level::Fail,
            format!(
                "log: broken at line {}: {}. Run `openpet verify` for details.",
                b.line, b.why
            ),
        ));
    } else {
        out.push(line(
            Level::Ok,
            format!(
                "log: intact, {} entries ({} allowed, {} asked, {} blocked, {} let through and only logged)",
                r.entries.len(),
                r.counts.allow,
                r.counts.ask,
                r.counts.deny,
                r.counts.watched
            ),
        ));
    }

    // Heartbeat: is every tool call that ran in the log?
    out.extend(heartbeat(
        &r.entries,
        &seen::read(paths),
        util::now_unix_ms(),
    ));

    // Pet (read only: a pet that hasn't hatched yet is not a problem).
    if paths.home.join("pet.json").is_file() {
        let soul = companion::load_or_hatch(paths);
        let bones = companion::bones(&soul.seed);
        let mut t = format!("pet: {}", companion::name_of(&soul, &bones));
        if soul.hidden {
            t.push_str(" (hidden: `openpet on` shows it)");
        } else if soul.muted {
            t.push_str(" (muted: `openpet unmute` lets it speak)");
        }
        out.push(line(Level::Ok, t));
    } else {
        out.push(line(
            Level::Ok,
            "pet: not hatched yet (it hatches the first time the status line runs, or with `openpet card`)",
        ));
    }

    // Settings files.
    let opts = |agent, scope| Opts {
        agent,
        scope,
        dir: dir.to_path_buf(),
        dry_run: true,
        replace_statusline: false,
        exe: exe.clone(),
        home: paths.home.clone(),
        mode: Mode::LogOnly,
    };
    let mut any = false;
    for (label, agent, scope) in [
        (
            "Claude Code, this project (local)",
            Agent::Claude,
            Scope::Local,
        ),
        (
            "Claude Code, this project (shared)",
            Agent::Claude,
            Scope::Project,
        ),
        ("Claude Code, all projects", Agent::Claude, Scope::User),
        ("Codex, this project", Agent::Codex, Scope::Project),
        ("Codex, all projects", Agent::Codex, Scope::User),
        ("Gemini CLI, this project", Agent::Gemini, Scope::Project),
        ("Gemini CLI, all projects", Agent::Gemini, Scope::User),
    ] {
        let p = install::settings_path(&opts(agent, scope));
        any |= check_settings(&mut out, label, &p, agent == Agent::Claude, chosen);
    }
    if !any {
        out.push(line(
            Level::Warn,
            format!(
                "openpet isn't hooked into Claude Code, Codex or Gemini CLI for {}. Run `openpet install` there (`openpet install codex` or `gemini` for the others). To see what it would do first, without installing: `openpet replay`.",
                dir.display()
            ),
        ));
    }

    let mut code = 0;
    for l in &out {
        let mark = match l.level {
            Level::Ok => "✓",
            Level::Warn => "!",
            Level::Fail => {
                code = 1;
                "✗"
            }
        };
        println!("{mark} {}", l.text);
    }
    code
}

/// What's wrong with the policy, and what to do about it, in words for a
/// person: which file, what openpet does meanwhile, and the way back. `err` is
/// what loading the policy said.
pub fn policy_problem(paths: &Paths, err: &str, mode: Mode) -> String {
    let meanwhile = match mode {
        Mode::Guard => "the guard blocks every call",
        Mode::LogOnly => "the log shows what the built-in policy would have said",
    };
    let file = paths.policy();
    let detail = err.trim_end();
    if let Some(toml) = detail.strip_prefix("policy: ") {
        let mut msg = format!(
            "{} doesn't parse, so {meanwhile} until it's fixed. Fix it, or delete it to go back to the built-in policy (`openpet policy` prints that one).",
            file.display()
        );
        for l in toml.lines() {
            msg.push_str("\n    ");
            msg.push_str(l);
        }
        return msg;
    }
    if detail.starts_with(&paths.packs().display().to_string()) {
        return format!(
            "{detail}. Until the list is fixed, {meanwhile}; `openpet packs disable NAME` takes a name out."
        );
    }
    format!("{detail}. Until this is fixed, {meanwhile}.")
}

/// Sessions in the last day where tool calls ran without an entry in the log.
pub fn heartbeat(entries: &[audit::Entry], s: &seen::Seen, now: u128) -> Vec<Line> {
    const DAY_MS: u128 = 24 * 60 * 60 * 1000;
    let recent: Vec<_> = s
        .sessions
        .iter()
        .filter(|(_, v)| now.saturating_sub(v.last) < DAY_MS)
        .collect();
    if recent.is_empty() {
        return vec![line(
            Level::Ok,
            "heartbeat: no Claude Code tool calls seen in the last day (the react hook counts them)",
        )];
    }
    let mut bad: Vec<(u64, &String, u128)> = recent
        .iter()
        .filter_map(|(sid, v)| {
            let guarded = entries.iter().filter(|e| &e.session == *sid).count();
            let n = seen::unguarded(Some(v), guarded);
            (n > 0).then_some((n, *sid, v.last))
        })
        .collect();
    if bad.is_empty() {
        return vec![line(
            Level::Ok,
            format!(
                "heartbeat: every tool call that ran is in the log ({} session{} in the last day)",
                recent.len(),
                if recent.len() == 1 { "" } else { "s" }
            ),
        )];
    }
    bad.sort_by(|a, b| b.2.cmp(&a.2));
    let mut out = vec![line(
        Level::Fail,
        "heartbeat: tool calls ran that aren't in the log. openpet's hook is missing, can't start or write, or timed out, and the agent went ahead. Check the settings files below.",
    )];
    for (n, sid, last) in bad.iter().take(3) {
        let short: String = sid.chars().take(8).collect();
        out.push(line(
            Level::Fail,
            format!(
                "  session {short}…: {n} not logged, last call at {} UTC",
                util::clock(&util::rfc3339_ms(*last))
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(session: &str) -> audit::Entry {
        audit::Entry {
            seq: 1,
            ts: String::new(),
            agent: "claude".into(),
            session: session.into(),
            cwd: String::new(),
            tool: "Bash".into(),
            subject: String::new(),
            cut: None,
            decision: audit::Decision::Allow,
            enforced: true,
            rule: "x".into(),
            reason: String::new(),
            prev: String::new(),
            mac: String::new(),
        }
    }

    #[test]
    fn heartbeat_names_sessions_that_ran_unguarded() {
        let now = 10 * 24 * 60 * 60 * 1000;
        let mut s = seen::Seen::default();
        s.sessions.insert(
            "good-session".into(),
            seen::Session {
                calls: 2,
                last: now - 1_000,
            },
        );
        let entries = vec![entry("good-session"), entry("good-session")];
        let out = heartbeat(&entries, &s, now);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].level, Level::Ok);

        s.sessions.insert(
            "bad-session".into(),
            seen::Session {
                calls: 3,
                last: now - 2_000,
            },
        );
        let out = heartbeat(&entries, &s, now);
        assert_eq!(out[0].level, Level::Fail);
        assert!(out[1].text.contains("bad-sess") && out[1].text.contains("3 not logged"));

        // A day later it's history, not a live problem.
        let out = heartbeat(&entries, &s, now + 2 * 24 * 60 * 60 * 1000);
        assert_eq!(out[0].level, Level::Ok);
    }

    #[test]
    fn a_broken_policy_names_the_file_and_the_way_back() {
        let paths = Paths::new(std::path::PathBuf::from("/h"));
        let Err(err) = crate::policy::Policy::parse("garbage = [") else {
            panic!("parsed");
        };
        let msg = policy_problem(&paths, &err, Mode::Guard);
        assert!(
            msg.starts_with(&format!("{} doesn't parse", paths.policy().display())),
            "{msg}"
        );
        assert!(
            msg.contains("delete it to go back to the built-in policy"),
            "{msg}"
        );
        // The parser's own detail is kept, indented under the message.
        assert!(msg.contains("\n    TOML parse error at line 1"), "{msg}");
        assert!(!msg.contains("policy: policy:"), "{msg}");

        let packs = format!("{}: no pack called `x`", paths.packs().display());
        assert!(policy_problem(&paths, &packs, Mode::Guard).contains("openpet packs disable"));
        // Log only never blocks, so it doesn't say that it does.
        for err in [&err, &packs] {
            let msg = policy_problem(&paths, err, Mode::LogOnly);
            assert!(
                !msg.contains("block") && msg.contains("the log shows"),
                "{msg}"
            );
        }
    }

    #[test]
    fn finds_the_program() {
        assert_eq!(
            program_of("\"C:/Program Files/openpet/openpet.exe\" guard --agent claude"),
            "C:/Program Files/openpet/openpet.exe"
        );
        assert_eq!(program_of("openpet statusline"), "openpet");
        assert_eq!(program_of("& \"/x/openpet\" react"), "/x/openpet");
    }

    #[test]
    fn sorts_openpet_commands() {
        let v = install::wanted(Agent::Claude, "/x/openpet", None, Mode::LogOnly);
        let w = wired(&v);
        assert_eq!(
            (w.guard.len(), w.react.len(), w.statusline.len()),
            (1, 1, 1)
        );
        let v = json!({"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"my-linter"}]}]},
                       "statusLine":{"type":"command","command":"npx ccstatusline"}});
        let w = wired(&v);
        assert!(w.guard.is_empty() && w.statusline.is_empty());
    }

    /// Someone whose hooks are from 0.4.0 is told that they no longer guard, and
    /// that they can still block when openpet is gone.
    #[test]
    fn says_when_the_hook_and_the_mode_differ() {
        let root = crate::realpath::tests::tmp("doctor-mode");
        let p = root.join("settings.json");
        std::fs::write(root.join("openpet"), "").unwrap();
        let exe = root.join("openpet").display().to_string();
        let check = |v: &Value, chosen| {
            std::fs::write(&p, v.to_string()).unwrap();
            let mut out = Vec::new();
            assert!(check_settings(&mut out, "t", &p, true, chosen));
            out.iter()
                .filter(|l| l.level != Level::Ok)
                .map(|l| l.text.clone())
                .collect::<Vec<_>>()
        };
        let log = install::wanted(Agent::Claude, &exe, None, Mode::LogOnly);
        let guard = install::wanted(Agent::Claude, &exe, None, Mode::Guard);
        let mut old = log.clone();
        old["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] = "block".into();

        assert!(check(&log, None).is_empty());
        assert!(check(&guard, Some(Mode::Guard)).is_empty());
        for (hook, chosen, want) in [
            (&old, None, "still blocks calls if openpet can't start"),
            (&guard, Some(Mode::LogOnly), "still blocks calls"),
            (&guard, None, "turns guard mode on by itself"),
            (&old, Some(Mode::Guard), "wasn't installed in guard mode"),
            (&log, Some(Mode::Guard), "go through unchecked"),
        ] {
            let said = check(hook, chosen);
            assert!(said.iter().any(|t| t.contains(want)), "{want}: {said:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn flags_a_missing_binary() {
        let d = std::env::temp_dir().join(format!("openpet-doctor-{}", std::process::id()));
        let p = d.join("settings.json");
        std::fs::create_dir_all(&d).unwrap();
        let v = install::wanted(Agent::Claude, "/nowhere/gone/openpet", None, Mode::Guard);
        std::fs::write(&p, v.to_string()).unwrap();
        let mut out = Vec::new();
        assert!(check_settings(&mut out, "t", &p, true, None));
        assert!(out.iter().any(|l| l.text.contains("blocks every call")));

        // Hooks from openpet 0.2 and before let calls through instead.
        let mut old = v.clone();
        let hook = &mut old["hooks"]["PreToolUse"][0]["hooks"][0];
        hook.as_object_mut().unwrap().remove("onFailure");
        std::fs::write(&p, old.to_string()).unwrap();
        let mut old = Vec::new();
        assert!(check_settings(&mut old, "t", &p, true, None));
        assert!(
            old.iter()
                .any(|l| l.level == Level::Fail && l.text.contains("go through unchecked"))
        );
        assert!(old.iter().any(|l| l.text.contains("unguarded")));
        assert!(
            out.iter()
                .any(|l| l.level == Level::Fail && l.text.contains("doesn't exist"))
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
