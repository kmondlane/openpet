//! Scripts the agent wrote, remembered per session, so the guard can ask
//! before one of them is run.
//!
//! A script is written by a file tool (Write, Edit, a patch) or by a shell line
//! (`> run.sh`, `tee`, `curl -o`). It is remembered when the guard lets the
//! call through or asks about it, before the file exists, so a call that was
//! then turned down only costs an extra question later.
//!
//! Guards for calls made in parallel can race on this file and lose a name.
//! That can only lose a question, never block work, so the deny rules still
//! hold either way.

use crate::paths::Paths;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Sessions kept; the oldest are dropped first.
const KEEP: usize = 50;
/// Scripts kept per session; the oldest are dropped first.
const KEEP_FILES: usize = 500;

#[derive(Serialize, Deserialize, Default, Debug)]
struct Session {
    /// Real paths, oldest first.
    files: Vec<String>,
    /// When one was last added, unix ms.
    last: u128,
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct Written {
    #[serde(default)]
    sessions: BTreeMap<String, Session>,
}

fn read(p: &Paths) -> Written {
    std::fs::read_to_string(p.written())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// The scripts this session wrote.
pub fn files(p: &Paths, session: &str) -> Vec<PathBuf> {
    if session.is_empty() {
        return Vec::new();
    }
    read(p)
        .sessions
        .get(session)
        .map(|s| s.files.iter().map(PathBuf::from).collect())
        .unwrap_or_default()
}

/// Remember scripts this session wrote. Best effort.
pub fn record(p: &Paths, session: &str, scripts: &[PathBuf], now: u128) {
    if session.is_empty() || scripts.is_empty() {
        return;
    }
    let mut w = read(p);
    let e = w.sessions.entry(session.to_string()).or_default();
    for f in scripts {
        let f = f.to_string_lossy().into_owned();
        e.files.retain(|x| *x != f);
        e.files.push(f);
    }
    let extra = e.files.len().saturating_sub(KEEP_FILES);
    e.files.drain(..extra);
    e.last = now;
    while w.sessions.len() > KEEP {
        let oldest = w
            .sessions
            .iter()
            .min_by_key(|(_, v)| v.last)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => w.sessions.remove(&k),
            None => break,
        };
    }
    let Ok(json) = serde_json::to_string(&w) else {
        return;
    };
    let _ = crate::paths::make_private_dir(&p.home);
    let tmp = p
        .home
        .join(format!("written.json.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, p.written()).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_per_session_without_repeats() {
        let home = std::env::temp_dir().join(format!("openpet-written-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let p = Paths::new(home.clone());
        let a = PathBuf::from("/w/a.sh");
        let b = PathBuf::from("/w/b.ps1");
        record(&p, "s1", &[a.clone()], 1);
        record(&p, "s1", &[b.clone(), a.clone()], 2);
        record(&p, "s2", &[b.clone()], 3);
        assert_eq!(files(&p, "s1"), [b.clone(), a]);
        assert_eq!(files(&p, "s2"), [b]);
        assert!(files(&p, "s3").is_empty());
        assert!(files(&p, "").is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }
}
