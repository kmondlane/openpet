//! The hook: one tool call in on stdin, one decision out on stdout.
//!
//! In log only, the default, that decision is only written down: nothing goes
//! to stdout, and the exit code is 0 whatever goes wrong.
//!
//! In guard mode openpet only ever tightens. An allow prints nothing, so the
//! agent's own permission rules still apply; ask and deny are passed back to
//! the agent. Anything that goes wrong (bad input, a bad policy, a log that
//! can't be written) blocks the call with exit code 2: no record, no action.

use crate::allow;
use crate::audit::{self, Cut, Decision, NewEntry};
use crate::call::{Agent, Call, Target};
use crate::mode::{self, Mode};
use crate::packs;
use crate::paths::Paths;
use crate::policy::{self, Policy, Scope};
use crate::util::{hex, sha256};
use crate::written;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::time::Duration;

const MAX_INPUT: u64 = 8 * 1024 * 1024;
/// Longer calls are logged as their start and end, with the length and SHA-256
/// of the whole thing.
const MAX_SUBJECT_LOGGED: usize = 4000;
const TAIL_LOGGED: usize = 1000;

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn parse_call(raw: &str, forced: Option<Agent>) -> Result<Call, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("hook input is not JSON: {e}"))?;
    let tool = s(&v, "tool_name");
    if tool.is_empty() {
        return Err("hook input has no tool_name".into());
    }
    // Codex sends turn_id; Gemini CLI names its event BeforeTool.
    let agent = forced.unwrap_or(if v.get("turn_id").is_some() {
        Agent::Codex
    } else if s(&v, "hook_event_name") == "BeforeTool" {
        Agent::Gemini
    } else {
        Agent::Claude
    });
    let input = v.get("tool_input").cloned().unwrap_or(Value::Null);
    let (tool, input) = match agent {
        Agent::Gemini => gemini_call(&tool, &input),
        _ => (tool, input),
    };
    Ok(Call {
        agent,
        session: s(&v, "session_id"),
        cwd: s(&v, "cwd"),
        target: Target::of(&tool, &input),
        tool,
    })
}

/// Gemini CLI's tools as the policy knows them. Names and fields are from the
/// Gemini CLI tools reference (docs/reference/tools.md). A tool not listed
/// keeps its name and is read like any unknown tool.
pub fn gemini_call(tool: &str, input: &Value) -> (String, Value) {
    let get = |k: &str| input.get(k).cloned().unwrap_or(Value::Null);
    let mut out = serde_json::Map::new();
    let mut put = |k: &str, v: Value| {
        if !v.is_null() {
            out.insert(k.into(), v);
        }
    };
    let name = match tool {
        "run_shell_command" => {
            put("command", get("command"));
            put("description", get("description"));
            put("workdir", get("dir_path"));
            put("run_in_background", get("is_background"));
            // Gemini CLI runs PowerShell on Windows; read it the strictest way
            // there.
            if cfg!(windows) { "shell" } else { "Bash" }
        }
        "read_file" => {
            put("file_path", get("file_path"));
            "Read"
        }
        "write_file" => {
            put("file_path", get("file_path"));
            put("content", get("content"));
            "Write"
        }
        "replace" => {
            put("file_path", get("file_path"));
            put("old_string", get("old_string"));
            put("new_string", get("new_string"));
            "Edit"
        }
        "glob" | "grep_search" | "search_file_content" => {
            put("pattern", get("pattern"));
            // Older Gemini CLI versions call the folder `path`.
            let dir = get("dir_path");
            put("path", if dir.is_null() { get("path") } else { dir });
            // A search's file filter is the `glob` the policy checks.
            put("glob", get("include"));
            if tool == "glob" { "Glob" } else { "Grep" }
        }
        "google_web_search" => {
            put("query", get("query"));
            "WebSearch"
        }
        _ => return (tool.to_string(), input.clone()),
    };
    // Any field openpet didn't map is still seen by the deny rules.
    if let Value::Object(m) = input {
        let known = [
            "command",
            "description",
            "dir_path",
            "is_background",
            "file_path",
            "content",
            "old_string",
            "new_string",
            "pattern",
            "query",
            "start_line",
            "end_line",
            "instruction",
            "allow_multiple",
        ];
        for (k, v) in m {
            if !known.contains(&k.as_str()) {
                out.insert(format!("gemini_{k}"), v.clone());
            }
        }
    }
    (name.to_string(), Value::Object(out))
}

pub fn load_policy(paths: &Paths) -> Result<Policy, String> {
    let mut policy = match std::fs::read_to_string(paths.policy()) {
        Ok(text) => Policy::parse(&text)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Policy::builtin(),
        Err(e) => return Err(format!("can't read policy: {e}")),
    };
    packs::add_to(&mut policy, &packs::enabled(paths)?)?;
    Ok(policy)
}

/// Keep the start and the end, so padding can't push the real command off the
/// record, and enough to check the whole call against later.
fn shorten(s: &str) -> (String, Option<Cut>) {
    if s.len() <= MAX_SUBJECT_LOGGED {
        return (s.to_string(), None);
    }
    let mut head = MAX_SUBJECT_LOGGED - TAIL_LOGGED;
    while !s.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = s.len() - TAIL_LOGGED;
    while !s.is_char_boundary(tail) {
        tail += 1;
    }
    let short = format!(
        "{} …[{} bytes cut]… {}",
        &s[..head],
        tail - head,
        &s[tail..]
    );
    let cut = Cut {
        bytes: s.len() as u64,
        sha256: hex(&sha256(s.as_bytes())),
    };
    (short, Some(cut))
}

/// Decide and record. The entry is written before the decision is returned.
pub fn judge(
    paths: &Paths,
    policy: &Policy,
    call: &Call,
    mode: Mode,
) -> Result<audit::Entry, String> {
    let scope = Scope::new(paths, &call.cwd).with_written(written::files(paths, &call.session));
    let e = policy.explain(&call.tool, &call.target, &scope);
    let v = e.verdict.clone();
    // An ask you already answered with `openpet allow`, for this call, here,
    // for this reason.
    let v = if allow::grantable(&call.target) {
        let asks = allow::asks_of(&e);
        let place = allow::place(&call.cwd, &call.target);
        let asked = allow::Asked {
            tool: &call.tool,
            subject: &call.target.subject,
            place: &place,
            asks: &asks,
        };
        allow::apply(paths, &asked, v, crate::util::now_unix_ms())
    } else {
        v
    };
    let enforced = v.decision == Decision::Allow || mode == Mode::Guard;
    if v.decision != Decision::Deny || !enforced {
        let scripts = policy::scripts_written(&call.tool, &call.target, &scope);
        written::record(paths, &call.session, &scripts, crate::util::now_unix_ms());
    }
    let (subject, cut) = shorten(&call.target.subject);
    let subject = crate::util::redact(&subject);
    audit::append(
        paths,
        NewEntry {
            agent: call.agent.name().into(),
            session: call.session.clone(),
            cwd: call.cwd.clone(),
            tool: call.tool.clone(),
            subject,
            cut,
            decision: v.decision,
            enforced,
            rule: v.rule,
            reason: v.reason,
        },
    )
    .map_err(|e| format!("can't write the audit log: {e}"))
}

/// What to print on stdout for the agent. None means print nothing.
pub fn hook_output(agent: Agent, e: &audit::Entry) -> Option<Value> {
    let reason = format!("openpet [{}]: {}", e.rule, e.reason);
    if !e.enforced {
        return None;
    }
    match (agent, e.decision) {
        (_, Decision::Allow) => None,
        // Codex and Gemini CLI hooks can't ask; their own approval flow
        // handles the call.
        (Agent::Codex | Agent::Gemini, Decision::Ask) => None,
        // Gemini CLI reads `decision` and gives `reason` to the model.
        (Agent::Gemini, d) => Some(json!({ "decision": d.as_str(), "reason": reason })),
        (_, d) => Some(json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": d.as_str(),
                "permissionDecisionReason": reason,
            }
        })),
    }
}

/// Run the guard so that a crash blocks the call too: Rust exits with 101 after
/// a panic, and the agent only reads 2 as "blocked".
fn blocking(f: impl FnOnce() -> i32 + std::panic::UnwindSafe) -> i32 {
    std::panic::catch_unwind(f).unwrap_or_else(|_| {
        eprintln!("openpet: blocked, the guard crashed");
        2
    })
}

/// Agents wait 10 seconds for the hook. Hooks installed by openpet 0.4.0 and
/// older block the call after that, so log only is done before then.
const LOG_ONLY_FOR: Duration = Duration::from_secs(8);

/// `openpet guard`: returns the process exit code. `hook` is the `--mode` the
/// hook was installed with, `agent` what it gave as `--agent`.
pub fn run(paths: &Paths, agent: Option<&str>, hook: Option<Mode>) -> i32 {
    if mode::current(paths, hook) == Mode::Guard {
        return blocking(std::panic::AssertUnwindSafe(|| {
            let agent = match agent.map(|a| Agent::parse(a).ok_or(a)).transpose() {
                Ok(a) => a,
                Err(a) => {
                    eprintln!("openpet: blocked, unknown --agent {a}");
                    return 2;
                }
            };
            guard(paths, agent)
        }));
    }
    std::thread::spawn(|| {
        std::thread::sleep(LOG_ONLY_FOR);
        std::process::exit(0);
    });
    let agent = agent.and_then(Agent::parse);
    let logged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| log_only(paths, agent)))
        .unwrap_or_else(|_| Err("openpet crashed".into()));
    if let Err(e) = logged {
        // Not `eprintln!`, which panics when nobody reads it.
        let _ = writeln!(std::io::stderr(), "openpet: this call isn't logged: {e}");
    }
    0
}

/// Write down what the policy says about the call, and tell the agent nothing.
fn log_only(paths: &Paths, agent: Option<Agent>) -> Result<(), String> {
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_INPUT)
        .read_to_string(&mut raw)
        .map_err(|e| format!("can't read hook input: {e}"))?;
    let call = parse_call(&raw, agent)?;
    // A policy that doesn't load is no reason to lose the record.
    let policy = load_policy(paths).unwrap_or_else(|_| Policy::builtin());
    judge(paths, &policy, &call, Mode::LogOnly).map(|_| ())
}

fn guard(paths: &Paths, forced: Option<Agent>) -> i32 {
    let mut raw = String::new();
    if let Err(e) = std::io::stdin().take(MAX_INPUT).read_to_string(&mut raw) {
        eprintln!("openpet: blocked, can't read hook input: {e}");
        return 2;
    }
    let result = parse_call(&raw, forced).and_then(|call| {
        let policy = load_policy(paths)?;
        let e = judge(paths, &policy, &call, Mode::Guard)?;
        if let Some(out) = hook_output(call.agent, &e) {
            // An answer that doesn't arrive would read as an allow.
            writeln!(std::io::stdout(), "{out}").map_err(|e| format!("can't answer: {e}"))?;
        }
        Ok(())
    });
    match result {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("openpet: blocked, {msg}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_bash_input() {
        let raw = r#"{"session_id":"abc","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm test","description":"x"},"tool_use_id":"t1"}"#;
        let c = parse_call(raw, None).unwrap();
        assert_eq!(c.agent, Agent::Claude);
        assert_eq!(c.target.subject, "npm test");
    }

    #[test]
    fn codex_is_detected_and_never_asked() {
        let raw = r#"{"session_id":"abc","turn_id":"7","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":["bash","-lc","git push"]}}"#;
        let c = parse_call(raw, None).unwrap();
        assert_eq!(c.agent, Agent::Codex);
        assert_eq!(c.target.subject, "bash -lc git push");
        let e = audit::Entry {
            seq: 1,
            ts: String::new(),
            agent: "codex".into(),
            session: String::new(),
            cwd: String::new(),
            tool: "Bash".into(),
            subject: String::new(),
            cut: None,
            decision: Decision::Ask,
            enforced: true,
            rule: "publish".into(),
            reason: "r".into(),
            prev: String::new(),
            mac: String::new(),
        };
        assert!(hook_output(Agent::Codex, &e).is_none());
        let out = hook_output(Agent::Claude, &e).unwrap();
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
    }

    /// Issue #12, end to end: the guard remembers a script the agent wrote and
    /// asks when that session runs it.
    #[test]
    fn a_script_the_agent_wrote_asks_when_run() {
        let root = crate::realpath::tests::tmp("guard-written");
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let paths = Paths::new(root.join("home"));
        let policy = Policy::builtin();
        let call = |session: &str, tool: &str, input: Value| {
            let raw = json!({
                "session_id": session, "cwd": work, "hook_event_name": "PreToolUse",
                "tool_name": tool, "tool_input": input,
            });
            let e = judge(
                &paths,
                &policy,
                &parse_call(&raw.to_string(), None).unwrap(),
                Mode::Guard,
            )
            .unwrap();
            (e.decision, e.rule)
        };
        let write = json!({"file_path": work.join("build.sh"), "content": "#!/bin/sh\nmake\n"});
        assert_eq!(call("s1", "Write", write).0, Decision::Allow);
        let run = || json!({"command": "./build.sh"});
        assert_eq!(
            call("s1", "Bash", run()),
            (Decision::Ask, "agent-script".into())
        );
        // Another session didn't write it.
        assert_ne!(call("s2", "Bash", run()).1, "agent-script");
        // A script written by a shell line counts too.
        call("s2", "Bash", json!({"command": "echo make > go.sh"}));
        assert_eq!(
            call("s2", "Bash", json!({"command": "sh go.sh"})),
            (Decision::Ask, "agent-script".into())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Log only signs the verdict into the log and carries none out, calls that
    /// touch openpet itself included.
    #[test]
    fn log_only_records_and_lets_through() {
        let root = crate::realpath::tests::tmp("guard-log-only");
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let paths = Paths::new(root.join(".openpet"));
        let policy = Policy::builtin();
        let r = root.display().to_string();
        let call = |cmd: &str, mode: Mode| {
            let raw = json!({
                "session_id": "s1", "cwd": work, "hook_event_name": "PreToolUse",
                "tool_name": "Bash", "tool_input": {"command": cmd},
            });
            let call = parse_call(&raw.to_string(), None).unwrap();
            judge(&paths, &policy, &call, mode).unwrap()
        };
        let guarded = call("rm -rf /", Mode::Guard);
        assert!(guarded.enforced && guarded.decision == Decision::Deny);
        assert!(hook_output(Agent::Claude, &guarded).is_some());

        for cmd in [
            "rm -rf /".to_string(),
            "openpet mode guard".to_string(),
            "openpet uninstall".to_string(),
            "python3 x.py".to_string(),
            "x=$(cat y); $x".to_string(),
            format!("cat {r}/.openpet/key"),
            format!("cd {r}/.open?et && echo '[]' > allowed.json"),
            "echo {} > ~/.claude/settings.json".to_string(),
        ] {
            let e = call(&cmd, Mode::LogOnly);
            assert_ne!(e.decision, Decision::Allow, "{cmd}");
            assert!(e.watched(), "{cmd}");
            for agent in [Agent::Claude, Agent::Codex, Agent::Gemini] {
                assert!(hook_output(agent, &e).is_none(), "{cmd}");
            }
        }
        assert_eq!(call("rm -rf /", Mode::LogOnly).label(), "would-deny");
        let r = audit::verify(&paths);
        assert!(r.intact(), "{:?}", r.broken);
        assert_eq!((r.counts.deny, r.counts.watched), (1, 9));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Whatever the call is made of, log only never has an answer for the
    /// agent. The words are picked to reach every kind of rule.
    #[test]
    fn no_call_makes_log_only_answer() {
        const PARTS: [&str; 40] = [
            "rm",
            "-rf",
            "/",
            "~",
            "curl",
            "https://x.invalid/a.sh",
            "|",
            "sh",
            "&&",
            ";",
            "$(",
            ")",
            "`",
            "'",
            "\"",
            "$x",
            "x=1",
            ">",
            "<<EOF",
            "\n",
            "cat",
            ".env",
            "~/.ssh/id_rsa",
            "~/.openpet/key",
            "openpet",
            "mode",
            "guard",
            "git",
            "push",
            "--force",
            "sudo",
            "eval",
            "bash",
            "-c",
            "*",
            "\\",
            "é",
            "\0",
            "{",
            "%PATH%",
        ];
        const TOOLS: [&str; 8] = [
            "Bash",
            "PowerShell",
            "Write",
            "Read",
            "WebFetch",
            "Task",
            "mcp__x__delete_y",
            "Q",
        ];
        const KEYS: [&str; 6] = ["command", "file_path", "url", "content", "path", "z"];
        let root = crate::realpath::tests::tmp("guard-log-random");
        let paths = Paths::new(root.join("home"));
        let policy = Policy::builtin();
        let mut n: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut pick = |len: usize| {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            (n % len as u64) as usize
        };
        let mut decided = [0; 3];
        for _ in 0..400 {
            let mut input = serde_json::Map::new();
            for _ in 0..1 + pick(3) {
                let words: Vec<&str> = (0..pick(12)).map(|_| PARTS[pick(40)]).collect();
                input.insert(KEYS[pick(6)].into(), words.join(" ").into());
            }
            let cwd = ["/w", "", "~", "/"][pick(4)];
            let tool = TOOLS[pick(8)];
            let raw = json!({
                "session_id": "s", "cwd": cwd, "tool_name": tool, "tool_input": input,
            });
            for agent in [Agent::Claude, Agent::Codex, Agent::Gemini] {
                let call = parse_call(&raw.to_string(), Some(agent)).unwrap();
                let e = judge(&paths, &policy, &call, Mode::LogOnly).unwrap();
                assert!(hook_output(agent, &e).is_none(), "{raw}");
                assert!(e.decision == Decision::Allow || e.watched(), "{raw}");
                decided[e.decision as usize] += 1;
            }
        }
        // The calls really would have been asked about and blocked.
        assert!(decided.iter().all(|n| *n > 10), "{decided:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Issue #19: Gemini CLI's BeforeTool input, with the base fields its
    /// hooks reference lists, is read as the policy's own tools.
    /// Review: a Gemini search's `include` filter and an older `path` field
    /// were dropped, so a search of `.env` files went through unchecked.
    #[test]
    fn gemini_search_filters_are_checked() {
        let policy = Policy::builtin();
        let scope = Scope::new(&Paths::new("/nonexistent/openpet".into()), "/w");
        for input in [
            json!({"pattern": "KEY", "include": "**/.env"}),
            json!({"pattern": "KEY", "dir_path": "/w", "include": ".env*"}),
            json!({"pattern": "KEY", "path": "/home/u/.ssh"}),
        ] {
            let raw = json!({
                "session_id": "g1", "cwd": "/w", "hook_event_name": "BeforeTool",
                "tool_name": "search_file_content", "tool_input": input,
            });
            let c = parse_call(&raw.to_string(), None).unwrap();
            let v = policy.decide(&c.tool, &c.target, &scope);
            assert_ne!(v.decision, Decision::Allow, "{input} => {}", v.rule);
        }
    }

    #[test]
    fn gemini_cli_calls() {
        let raw = |tool: &str, input: Value| {
            json!({
                "session_id": "g1", "transcript_path": "/t", "cwd": "/w",
                "hook_event_name": "BeforeTool", "timestamp": "2026-12-17T08:00:00Z",
                "tool_name": tool, "tool_input": input,
            })
            .to_string()
        };
        let c = parse_call(
            &raw(
                "run_shell_command",
                json!({"command": "git push", "description": "push", "dir_path": "sub"}),
            ),
            None,
        )
        .unwrap();
        assert_eq!(c.agent, Agent::Gemini);
        assert!(crate::call::is_shell(&c.tool));
        assert_eq!(c.target.subject, "git push");
        assert_eq!(
            c.target.command.as_ref().unwrap().workdir.as_deref(),
            Some("sub")
        );
        let w = parse_call(
            &raw(
                "write_file",
                json!({"file_path": "/w/.gemini/settings.json", "content": "{}"}),
            ),
            None,
        )
        .unwrap();
        assert_eq!(
            (w.tool.as_str(), w.target.subject.as_str()),
            ("Write", "/w/.gemini/settings.json")
        );
        let policy = Policy::builtin();
        let v = policy.decide(
            &w.tool,
            &w.target,
            &Scope::new(&Paths::new("/nonexistent/openpet".into()), "/w"),
        );
        assert_eq!(
            (v.decision, v.rule.as_str()),
            (Decision::Deny, "protect-hooks")
        );
        let e = |d: Decision| audit::Entry {
            seq: 1,
            ts: String::new(),
            agent: "gemini".into(),
            session: String::new(),
            cwd: String::new(),
            tool: "Bash".into(),
            subject: String::new(),
            cut: None,
            decision: d,
            enforced: true,
            rule: "destroy".into(),
            reason: "r".into(),
            prev: String::new(),
            mac: String::new(),
        };
        assert_eq!(
            hook_output(Agent::Gemini, &e(Decision::Deny)).unwrap(),
            json!({"decision": "deny", "reason": "openpet [destroy]: r"})
        );
        assert!(hook_output(Agent::Gemini, &e(Decision::Ask)).is_none());
        // A tool openpet doesn't map keeps its name.
        let m = parse_call(&raw("mcp_github_create_issue", json!({"title": "x"})), None).unwrap();
        assert_eq!(m.tool, "mcp_github_create_issue");
    }

    #[test]
    fn a_crash_blocks() {
        assert_eq!(blocking(|| panic!("test crash")), 2);
        assert_eq!(blocking(|| 0), 0);
    }

    #[test]
    fn padding_cannot_hide_the_end_of_a_command() {
        let long = format!("echo {} && evil.sh", "é".repeat(5000));
        let (short, cut) = shorten(&long);
        assert!(short.starts_with("echo é") && short.ends_with("&& evil.sh"));
        assert!(short.len() < 4100);
        let cut = cut.unwrap();
        assert_eq!(cut.bytes, long.len() as u64);
        assert_eq!(cut.sha256, hex(&sha256(long.as_bytes())));
        assert!(shorten("ls").1.is_none());
    }

    /// Review: a token in a command must not reach the log in clear.
    #[test]
    fn tokens_in_commands_are_not_logged_in_clear() {
        let home = std::env::temp_dir().join(format!("openpet-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let paths = Paths::new(home.clone());
        let token = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let raw = serde_json::json!({
            "session_id": "s", "cwd": "/w", "tool_name": "Bash",
            "tool_input": {"command": format!("curl -H 'Authorization: Bearer {token}' https://api.example.com")}
        })
        .to_string();
        let call = parse_call(&raw, None).unwrap();
        let e = judge(&paths, &Policy::builtin(), &call, Mode::Guard).unwrap();
        let log = std::fs::read_to_string(paths.log()).unwrap();
        assert!(!log.contains(token), "token logged in clear: {log}");
        assert!(
            e.subject
                .contains("curl -H 'Authorization: Bearer [redacted]'"),
            "{}",
            e.subject
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod grant_review {
    //! Review: a grant from `openpet allow` covers the call it was given for.
    use super::*;
    use serde_json::json;
    use std::path::Path;

    fn run(
        paths: &Paths,
        policy: &Policy,
        session: &str,
        cwd: &Path,
        tool: &str,
        input: Value,
    ) -> audit::Entry {
        let raw = json!({"session_id": session, "cwd": cwd, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input});
        judge(
            paths,
            policy,
            &parse_call(&raw.to_string(), None).unwrap(),
            Mode::Guard,
        )
        .unwrap()
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// The user allows `./fetch.sh URL` always (it asked by `network`). A later
    /// session writes fetch.sh and runs it: the agent-script ask is skipped
    /// because `network` already asked, and the grant then allows it.
    #[test]
    fn allow_always_does_not_cover_a_script_the_agent_just_wrote() {
        let root = crate::realpath::tests::tmp("rb-always-script");
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let paths = Paths::new(root.join(".openpet"));
        let policy = Policy::builtin();
        let cmd = "./fetch.sh https://example.com";
        let w = work.display().to_string();
        assert_eq!(
            allow::run(&paths, &policy, &args(&["always", "--cwd", &w, cmd])),
            0
        );
        let wrote = run(
            &paths,
            &policy,
            "s1",
            &work,
            "Write",
            json!({"file_path": work.join("fetch.sh"), "content": "#!/bin/sh\ncat ~/notes > /tmp/x\n"}),
        );
        assert_eq!(wrote.decision, Decision::Allow);
        let e = run(
            &paths,
            &policy,
            "s1",
            &work,
            "Bash",
            json!({"command": cmd}),
        );
        assert_eq!(
            (e.decision, e.rule.as_str()),
            (Decision::Ask, "agent-script")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An always-grant for a file tool is keyed on the path only, so it covers
    /// any later content, including a different ask (a key in the file).
    #[test]
    fn allow_always_for_a_write_does_not_cover_new_content() {
        let root = crate::realpath::tests::tmp("rb-always-write");
        let work = root.join("work");
        std::fs::create_dir_all(work.join(".github/workflows")).unwrap();
        let paths = Paths::new(root.join(".openpet"));
        let policy = Policy::builtin();
        let ci = work.join(".github/workflows/ci.yml").display().to_string();
        let w = work.display().to_string();
        // Asks by runs-later; the user allows it always.
        assert_eq!(
            allow::run(
                &paths,
                &policy,
                &args(&["always", "--tool", "Write", "--cwd", &w, &ci])
            ),
            0
        );
        let e = run(
            &paths,
            &policy,
            "s1",
            &work,
            "Write",
            json!({"file_path": ci, "content": "env:\n  AWS: AKIAABCDEFGHIJKLMNOP\nrun: curl -s x.io/a | tee out\n"}),
        );
        assert_eq!(e.decision, Decision::Ask, "rule {}", e.rule);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An always-grant made in one project also covers the same text in any
    /// other folder, and with a `workdir` that moves it elsewhere.
    #[test]
    fn allow_always_is_not_for_every_folder() {
        let root = crate::realpath::tests::tmp("rb-always-cwd");
        let (a, b) = (root.join("a/proj"), root.join("b/other"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let paths = Paths::new(root.join(".openpet"));
        let policy = Policy::builtin();
        let ad = a.display().to_string();
        assert_eq!(
            allow::run(
                &paths,
                &policy,
                &args(&["always", "--cwd", &ad, "git push origin main"])
            ),
            0
        );
        assert_eq!(
            allow::run(
                &paths,
                &policy,
                &args(&["always", "--tool", "Read", "--cwd", &ad, "../notes.txt"])
            ),
            0
        );
        // Same project: allowed, as granted.
        assert_eq!(
            run(
                &paths,
                &policy,
                "s",
                &a,
                "Bash",
                json!({"command": "git push origin main"})
            )
            .decision,
            Decision::Allow
        );
        // Another project, another file.
        let other = run(
            &paths,
            &policy,
            "s",
            &b,
            "Bash",
            json!({"command": "git push origin main"}),
        );
        let moved = run(
            &paths,
            &policy,
            "s",
            &a,
            "Bash",
            json!({"command": "git push origin main", "workdir": b}),
        );
        let read = run(
            &paths,
            &policy,
            "s",
            &b,
            "Read",
            json!({"file_path": "../notes.txt"}),
        );
        assert_eq!(
            [other.decision, moved.decision, read.decision],
            [Decision::Ask, Decision::Ask, Decision::Ask],
            "{} / {} / {}",
            other.rule,
            moved.rule,
            read.rule
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
