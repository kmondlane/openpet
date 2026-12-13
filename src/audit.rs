//! The tamper-evident audit log.
//!
//! Each line of `audit.jsonl` is one tool call the agent attempted and what the
//! guard decided. Every entry carries `prev`, the MAC of the entry before it,
//! and `mac`, an HMAC-SHA256 over the entry under a key in the openpet folder.
//! Editing, inserting, reordering or deleting a line breaks the chain at that
//! line. Cutting lines off the end is caught against an anchor (the last head
//! you saw), which the pet keeps in memory and `verify --expect` checks.

use crate::paths::Paths;
use crate::util::{ct_eq, hex, hmac_sha256, now_unix_ms, rfc3339_ms};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

pub const GENESIS: &str = "genesis";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub agent: String,
    pub session: String,
    pub cwd: String,
    pub tool: String,
    pub subject: String,
    pub decision: Decision,
    pub rule: String,
    pub reason: String,
    pub prev: String,
    pub mac: String,
}

/// What the guard wants written; seq, ts, prev and mac are filled in here.
pub struct NewEntry {
    pub agent: String,
    pub session: String,
    pub cwd: String,
    pub tool: String,
    pub subject: String,
    pub decision: Decision,
    pub rule: String,
    pub reason: String,
}

fn mac_of(key: &[u8], e: &Entry) -> String {
    let mut body = e.clone();
    body.mac = String::new();
    let json = serde_json::to_string(&body).expect("entry serializes");
    let mut msg = Vec::with_capacity(json.len() + 80);
    msg.extend_from_slice(e.prev.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(json.as_bytes());
    hex(&hmac_sha256(key, &msg))
}

/// Load the MAC key, creating it on first use.
pub fn load_or_create_key(paths: &Paths) -> std::io::Result<Vec<u8>> {
    let p = paths.key();
    if let Ok(s) = fs::read_to_string(&p) {
        let s = s.trim();
        if s.len() >= 32 {
            return Ok(s.as_bytes().to_vec());
        }
    }
    fs::create_dir_all(&paths.home)?;
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    let k = hex(&raw);
    let mut f = OpenOptions::new().write(true).create_new(true).open(&p)?;
    f.write_all(k.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    }
    Ok(k.into_bytes())
}

struct Lock<'a>(&'a Path);

impl<'a> Lock<'a> {
    fn take(path: &'a Path) -> std::io::Result<Lock<'a>> {
        let start = Instant::now();
        loop {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(_) => return Ok(Lock(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // A lock older than 5 s belongs to a guard that died.
                    let stale = fs::metadata(path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(5));
                    if stale {
                        let _ = fs::remove_file(path);
                        continue;
                    }
                    if start.elapsed() > Duration::from_secs(3) {
                        return Err(std::io::Error::other("audit log is locked"));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

/// The last non-empty line of a file, read from the end.
fn last_line(path: &Path) -> std::io::Result<Option<String>> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = f.metadata()?.len();
    let take = len.min(256 * 1024);
    f.seek(SeekFrom::Start(len - take))?;
    let mut buf = Vec::with_capacity(take as usize);
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    Ok(text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(str::to_string))
}

/// Append one entry. Fails if the current head can't be read, so the guard
/// can fail closed: no record, no action.
pub fn append(paths: &Paths, new: NewEntry) -> std::io::Result<Entry> {
    fs::create_dir_all(&paths.home)?;
    let key = load_or_create_key(paths)?;
    let lock_path = paths.lock();
    let _lock = Lock::take(&lock_path)?;
    let log = paths.log();
    let (seq, prev) = match last_line(&log)? {
        None => (1, GENESIS.to_string()),
        Some(line) => {
            let last: Entry = serde_json::from_str(&line).map_err(|e| {
                std::io::Error::other(format!(
                    "last audit entry is unreadable ({e}); run `openpet verify`"
                ))
            })?;
            (last.seq + 1, last.mac)
        }
    };
    let mut e = Entry {
        seq,
        ts: rfc3339_ms(now_unix_ms()),
        agent: new.agent,
        session: new.session,
        cwd: new.cwd,
        tool: new.tool,
        subject: new.subject,
        decision: new.decision,
        rule: new.rule,
        reason: new.reason,
        prev,
        mac: String::new(),
    };
    e.mac = mac_of(&key, &e);
    let mut line = serde_json::to_string(&e).expect("entry serializes");
    line.push('\n');
    let mut f = OpenOptions::new().create(true).append(true).open(&log)?;
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    Ok(e)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counts {
    pub allow: u64,
    pub ask: u64,
    pub deny: u64,
}

#[derive(Debug, Clone)]
pub struct Break {
    pub line: usize,
    pub why: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    /// Entries that parsed, in file order (including any after a break).
    pub entries: Vec<Entry>,
    /// Number of entries before the first break.
    pub good: usize,
    pub broken: Option<Break>,
    pub head: String,
    pub counts: Counts,
}

impl Report {
    pub fn intact(&self) -> bool {
        self.broken.is_none()
    }
    /// The 12-character form of the head MAC that people can read out.
    pub fn short_head(&self) -> String {
        self.head.chars().take(12).collect()
    }
}

/// Check the whole chain. Never fails: a missing log is an empty, intact chain.
pub fn verify(paths: &Paths) -> Report {
    let key = match fs::read_to_string(paths.key()) {
        Ok(k) => Some(k.trim().as_bytes().to_vec()),
        Err(_) => None,
    };
    let mut r = Report {
        entries: Vec::new(),
        good: 0,
        broken: None,
        head: GENESIS.to_string(),
        counts: Counts::default(),
    };
    let f = match File::open(paths.log()) {
        Ok(f) => f,
        Err(_) => return r,
    };
    if key.is_none() {
        r.broken = Some(Break {
            line: 0,
            why: "the MAC key is missing".into(),
        });
    }
    let key = key.unwrap_or_default();
    let mut expect_seq = 1u64;
    let mut prev = GENESIS.to_string();
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let lineno = i + 1;
        let line = match line {
            Ok(l) => l,
            Err(_) => {
                r.broken.get_or_insert(Break {
                    line: lineno,
                    why: "line is not text".into(),
                });
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let e: Entry = match serde_json::from_str(&line) {
            Ok(e) => e,
            Err(_) => {
                r.broken.get_or_insert(Break {
                    line: lineno,
                    why: "entry is not valid".into(),
                });
                continue;
            }
        };
        if r.broken.is_none() {
            let why = if e.seq != expect_seq {
                Some(format!(
                    "expected entry #{expect_seq}, found #{} (a line was removed or moved)",
                    e.seq
                ))
            } else if e.prev != prev {
                Some(format!("entry #{} doesn't follow the one before it", e.seq))
            } else if !ct_eq(&mac_of(&key, &e), &e.mac) {
                Some(format!("entry #{} was edited after it was written", e.seq))
            } else {
                None
            };
            match why {
                Some(why) => r.broken = Some(Break { line: lineno, why }),
                None => {
                    r.good += 1;
                    prev = e.mac.clone();
                    expect_seq += 1;
                }
            }
        }
        match e.decision {
            Decision::Allow => r.counts.allow += 1,
            Decision::Ask => r.counts.ask += 1,
            Decision::Deny => r.counts.deny += 1,
        }
        r.entries.push(e);
    }
    r.head = prev;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> Paths {
        let d = std::env::temp_dir().join(format!("openpet-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        Paths::new(d)
    }

    fn add(p: &Paths, tool: &str, d: Decision) -> Entry {
        append(
            p,
            NewEntry {
                agent: "claude".into(),
                session: "s1".into(),
                cwd: "/w".into(),
                tool: tool.into(),
                subject: format!("{tool} subject"),
                decision: d,
                rule: "r".into(),
                reason: "why".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn chain_holds_and_counts() {
        let p = tmp("holds");
        add(&p, "Read", Decision::Allow);
        add(&p, "Bash", Decision::Deny);
        let last = add(&p, "WebFetch", Decision::Ask);
        let r = verify(&p);
        assert!(r.intact(), "{:?}", r.broken);
        assert_eq!(r.good, 3);
        assert_eq!(r.head, last.mac);
        assert_eq!(
            r.counts,
            Counts {
                allow: 1,
                ask: 1,
                deny: 1
            }
        );
    }

    #[test]
    fn edit_is_caught_at_that_entry() {
        let p = tmp("edit");
        add(&p, "Read", Decision::Allow);
        add(&p, "Bash", Decision::Deny);
        add(&p, "Read", Decision::Allow);
        let text = fs::read_to_string(p.log()).unwrap();
        fs::write(p.log(), text.replacen("\"deny\"", "\"allow\"", 1)).unwrap();
        let r = verify(&p);
        let b = r.broken.unwrap();
        assert_eq!(b.line, 2);
        assert!(b.why.contains("edited"), "{}", b.why);
        assert_eq!(r.good, 1);
    }

    #[test]
    fn deletion_is_caught() {
        let p = tmp("delete");
        add(&p, "A", Decision::Allow);
        add(&p, "B", Decision::Deny);
        add(&p, "C", Decision::Allow);
        let text = fs::read_to_string(p.log()).unwrap();
        let kept: Vec<&str> = text
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, l)| l)
            .collect();
        fs::write(p.log(), kept.join("\n") + "\n").unwrap();
        let b = verify(&p).broken.unwrap();
        assert!(b.why.contains("removed"), "{}", b.why);
    }

    #[test]
    fn forged_entry_without_key_is_caught() {
        let p = tmp("forge");
        add(&p, "A", Decision::Allow);
        let head = verify(&p).head;
        // An attacker who can write the log but not read the key appends a
        // well-formed entry with a made-up MAC.
        let fake = Entry {
            seq: 2,
            ts: "2026-12-13T00:00:00.000Z".into(),
            agent: "claude".into(),
            session: "s1".into(),
            cwd: "/w".into(),
            tool: "Bash".into(),
            subject: "harmless".into(),
            decision: Decision::Allow,
            rule: "r".into(),
            reason: "why".into(),
            prev: head,
            mac: "0".repeat(64),
        };
        let mut f = OpenOptions::new().append(true).open(p.log()).unwrap();
        writeln!(f, "{}", serde_json::to_string(&fake).unwrap()).unwrap();
        assert!(verify(&p).broken.is_some());
    }

    #[test]
    fn unreadable_head_refuses_to_append() {
        let p = tmp("head");
        add(&p, "A", Decision::Allow);
        let mut f = OpenOptions::new().append(true).open(p.log()).unwrap();
        writeln!(f, "garbage").unwrap();
        let err = append(
            &p,
            NewEntry {
                agent: "a".into(),
                session: "s".into(),
                cwd: "c".into(),
                tool: "t".into(),
                subject: "s".into(),
                decision: Decision::Allow,
                rule: "r".into(),
                reason: "r".into(),
            },
        );
        assert!(err.is_err());
    }
}
