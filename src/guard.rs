//! The hook: one tool call in on stdin, one decision out on stdout.
//!
//! openpet only ever tightens. An allow prints nothing, so the agent's own
//! permission rules still apply; ask and deny are passed back to the agent.
//! Anything that goes wrong (bad input, a bad policy, a log that can't be
//! written) blocks the call with exit code 2: no record, no action.

use crate::audit::{self, Decision, NewEntry};
use crate::paths::Paths;
use crate::policy::Policy;
use serde_json::{Value, json};
use std::io::Read;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Agent {
    Claude,
    Codex,
}

impl Agent {
    pub fn parse(s: &str) -> Option<Agent> {
        match s {
            "claude" => Some(Agent::Claude),
            "codex" => Some(Agent::Codex),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
        }
    }
}

pub struct Call {
    pub agent: Agent,
    pub session: String,
    pub cwd: String,
    pub tool: String,
    pub subject: String,
}

const MAX_INPUT: u64 = 8 * 1024 * 1024;
const MAX_SUBJECT_LOGGED: usize = 4000;

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

/// What the policy matches against for a given tool.
pub fn subject_of(tool: &str, input: &Value) -> String {
    let field = |k: &str| match input.get(k) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| x.to_string())
                })
                .collect::<Vec<_>>()
                .join(" "),
        ),
        _ => None,
    };
    let t = tool.to_ascii_lowercase();
    let pick = match t.as_str() {
        "read" | "write" | "edit" | "multiedit" => field("file_path").or_else(|| field("path")),
        "notebookedit" | "notebookread" => field("notebook_path"),
        "webfetch" => field("url"),
        "websearch" => field("query"),
        "glob" | "grep" => field("path")
            .map(|p| format!("{p} {}", field("pattern").unwrap_or_default()))
            .or_else(|| field("pattern")),
        _ => field("command").or_else(|| field("cmd")),
    };
    pick.unwrap_or_else(|| input.to_string())
}

pub fn parse_call(raw: &str, forced: Option<Agent>) -> Result<Call, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("hook input is not JSON: {e}"))?;
    let tool = s(&v, "tool_name");
    if tool.is_empty() {
        return Err("hook input has no tool_name".into());
    }
    // Codex sends turn_id; Claude Code doesn't.
    let agent = forced.unwrap_or(if v.get("turn_id").is_some() {
        Agent::Codex
    } else {
        Agent::Claude
    });
    let input = v.get("tool_input").cloned().unwrap_or(Value::Null);
    Ok(Call {
        agent,
        session: s(&v, "session_id"),
        cwd: s(&v, "cwd"),
        subject: subject_of(&tool, &input),
        tool,
    })
}

pub fn load_policy(paths: &Paths) -> Result<Policy, String> {
    match std::fs::read_to_string(paths.policy()) {
        Ok(text) => Policy::parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Policy::builtin()),
        Err(e) => Err(format!("can't read policy: {e}")),
    }
}

/// Decide and record. The entry is written before the decision is returned.
pub fn judge(paths: &Paths, policy: &Policy, call: &Call) -> Result<audit::Entry, String> {
    let v = policy.decide(&call.tool, &call.subject, &call.cwd);
    let mut subject = call.subject.clone();
    if subject.len() > MAX_SUBJECT_LOGGED {
        let mut cut = MAX_SUBJECT_LOGGED;
        while !subject.is_char_boundary(cut) {
            cut -= 1;
        }
        subject.truncate(cut);
        subject.push('…');
    }
    audit::append(
        paths,
        NewEntry {
            agent: call.agent.name().into(),
            session: call.session.clone(),
            cwd: call.cwd.clone(),
            tool: call.tool.clone(),
            subject,
            decision: v.decision,
            rule: v.rule,
            reason: v.reason,
        },
    )
    .map_err(|e| format!("can't write the audit log: {e}"))
}

/// What to print on stdout for the agent. None means print nothing.
pub fn hook_output(agent: Agent, e: &audit::Entry) -> Option<Value> {
    let reason = format!("openpet [{}]: {}", e.rule, e.reason);
    match (agent, e.decision) {
        (_, Decision::Allow) => None,
        // Codex hooks can't ask; its own approval flow handles the call.
        (Agent::Codex, Decision::Ask) => None,
        (_, d) => Some(json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": d.as_str(),
                "permissionDecisionReason": reason,
            }
        })),
    }
}

/// `openpet guard`: returns the process exit code.
pub fn run(paths: &Paths, forced: Option<Agent>) -> i32 {
    let mut raw = String::new();
    if let Err(e) = std::io::stdin().take(MAX_INPUT).read_to_string(&mut raw) {
        eprintln!("openpet: blocked, can't read hook input: {e}");
        return 2;
    }
    // Fast path: reads can't hurt anything, so skip the policy and the log
    // to keep the agent snappy.
    if raw.contains("\"tool_name\":\"Read\"") {
        return 0;
    }
    let result = parse_call(&raw, forced).and_then(|call| {
        let policy = load_policy(paths)?;
        let e = judge(paths, &policy, &call)?;
        Ok((call.agent, e))
    });
    match result {
        Ok((agent, e)) => {
            if let Some(out) = hook_output(agent, &e) {
                println!("{out}");
            }
            0
        }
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
        assert_eq!(c.subject, "npm test");
    }

    #[test]
    fn codex_is_detected_and_never_asked() {
        let raw = r#"{"session_id":"abc","turn_id":"7","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":["bash","-lc","git push"]}}"#;
        let c = parse_call(raw, None).unwrap();
        assert_eq!(c.agent, Agent::Codex);
        assert_eq!(c.subject, "bash -lc git push");
        let e = audit::Entry {
            seq: 1,
            ts: String::new(),
            agent: "codex".into(),
            session: String::new(),
            cwd: String::new(),
            tool: "Bash".into(),
            subject: String::new(),
            decision: Decision::Ask,
            rule: "publish".into(),
            reason: "r".into(),
            prev: String::new(),
            mac: String::new(),
        };
        assert!(hook_output(Agent::Codex, &e).is_none());
        let out = hook_output(Agent::Claude, &e).unwrap();
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
    }

    #[test]
    fn file_tools_use_the_path() {
        let v: Value = serde_json::from_str(r#"{"file_path":"/a/b.rs","content":"x"}"#).unwrap();
        assert_eq!(subject_of("Write", &v), "/a/b.rs");
    }
}
