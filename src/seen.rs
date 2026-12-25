//! The guard's heartbeat, seen from the other side.
//!
//! Claude Code runs the PostToolUse hook (`openpet react`) after every tool call
//! that ran. It counts those calls here, per session. Every call that ran went
//! through PreToolUse first, so a working guard has at least as many entries in
//! the log for that session as there are calls here. When there are fewer, some
//! calls ran without the guard: its hook was removed, pointed at a program that
//! can't start, or timed out, and Claude Code let the call through.
//!
//! Hooks for calls made in parallel can race on this file and lose a count. That
//! can only hide a warning, never raise a false one.

use crate::paths::Paths;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Sessions kept in the file; the oldest are dropped first.
const KEEP: usize = 50;

#[derive(Serialize, Deserialize, Default, Clone, Copy, Debug, PartialEq)]
pub struct Session {
    /// Tool calls that finished in this session.
    pub calls: u64,
    /// When the last one finished, unix ms.
    pub last: u128,
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct Seen {
    #[serde(default)]
    pub sessions: BTreeMap<String, Session>,
}

pub fn read(p: &Paths) -> Seen {
    std::fs::read_to_string(p.seen())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Count one finished tool call. Best effort: a failure is ignored, because
/// this runs after the call and must never get in the agent's way.
pub fn record(p: &Paths, session: &str, now: u128) {
    if session.is_empty() {
        return;
    }
    let mut s = read(p);
    let e = s.sessions.entry(session.to_string()).or_default();
    e.calls += 1;
    e.last = now;
    while s.sessions.len() > KEEP {
        let oldest = s
            .sessions
            .iter()
            .min_by_key(|(_, v)| v.last)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => s.sessions.remove(&k),
            None => break,
        };
    }
    let Ok(json) = serde_json::to_string(&s) else {
        return;
    };
    let _ = crate::paths::make_private_dir(&p.home);
    let tmp = p.home.join(format!("seen.json.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, p.seen()).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Calls that ran without a guard entry: what the react hook saw beyond what
/// the guard logged for the same session.
pub fn unguarded(seen: Option<&Session>, guarded: usize) -> u64 {
    seen.map(|s| s.calls.saturating_sub(guarded as u64))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_paths(tag: &str) -> Paths {
        let d = std::env::temp_dir().join(format!("openpet-seen-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Paths::new(d)
    }

    #[test]
    fn counts_per_session_and_keeps_the_newest() {
        let p = tmp_paths("count");
        record(&p, "a", 10);
        record(&p, "a", 20);
        record(&p, "b", 15);
        record(&p, "", 30);
        let s = read(&p);
        assert_eq!(s.sessions["a"], Session { calls: 2, last: 20 });
        assert_eq!(s.sessions["b"].calls, 1);
        assert_eq!(s.sessions.len(), 2);
        for i in 0..KEEP as u128 + 5 {
            record(&p, &format!("s{i}"), 100 + i);
        }
        let s = read(&p);
        assert_eq!(s.sessions.len(), KEEP);
        assert!(!s.sessions.contains_key("a"), "oldest dropped first");
        assert!(s.sessions.contains_key(&format!("s{}", KEEP + 4)));
        let _ = std::fs::remove_dir_all(&p.home);
    }

    #[test]
    fn unguarded_is_what_ran_beyond_the_log() {
        let s = Session { calls: 5, last: 0 };
        assert_eq!(unguarded(Some(&s), 5), 0);
        assert_eq!(unguarded(Some(&s), 7), 0, "denied calls never finish");
        assert_eq!(unguarded(Some(&s), 2), 3);
        assert_eq!(unguarded(None, 0), 0);
    }
}
