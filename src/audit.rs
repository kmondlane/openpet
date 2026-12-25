//! The tamper-evident audit log.
//!
//! Each line of `audit.jsonl` is one tool call the agent attempted and what the
//! guard decided. Every entry carries `prev`, the MAC of the entry before it,
//! and `mac`, an HMAC-SHA256 over the entry under a key in the openpet folder.
//! Editing, inserting, reordering or deleting a line breaks the chain at that
//! line. Cutting lines off the end, or deleting the file, is caught against an
//! anchor: the last head, kept signed in its own file. The screen also keeps the
//! heads it saw in memory, and `verify --expect` checks one you wrote down.
//!
//! All of this holds against someone without the key. Whoever can read the key
//! can write a new history that checks out. Guard mode keeps the agent away
//! from it; log only doesn't.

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

/// The whole subject's length and SHA-256.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cut {
    pub bytes: u64,
    pub sha256: String,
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
    /// Set when `subject` was too long to log whole. Left out otherwise, so
    /// entries from before this field existed still match their MAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut: Option<Cut>,
    pub decision: Decision,
    /// False in log only: the decision was logged but the call went
    /// through. Left out when true, so older entries still match their MAC.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub enforced: bool,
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
    pub cut: Option<Cut>,
    pub decision: Decision,
    pub enforced: bool,
    pub rule: String,
    pub reason: String,
}

impl Entry {
    /// True when the call was let through though the policy would have asked
    /// or blocked (log only).
    pub fn watched(&self) -> bool {
        !self.enforced && self.decision != Decision::Allow
    }

    /// `deny`, or `would-deny` when it was only logged.
    pub fn label(&self) -> String {
        if self.watched() {
            format!("would-{}", self.decision.as_str())
        } else {
            self.decision.as_str().into()
        }
    }
}

fn yes() -> bool {
    true
}

fn is_yes(b: &bool) -> bool {
    *b
}

pub fn mac_of(key: &[u8], e: &Entry) -> String {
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
    make_home(paths)?;
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    let k = hex(&raw);
    let mut f = private(OpenOptions::new().write(true).create_new(true)).open(&p)?;
    f.write_all(k.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    }
    Ok(k.into_bytes())
}

/// Held while one guard reads the head and writes the next entry. The operating
/// system lets go of it when the guard exits, however it exits, so there is no
/// leftover lock to clean up and no moment when two guards both think they have
/// it.
struct Lock {
    _file: File,
}

impl Lock {
    fn take(path: &Path) -> std::io::Result<Lock> {
        // Must stay well under the hook's timeout.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(file) = Lock::attempt(path)? {
                return Ok(Lock { _file: file });
            }
            if Instant::now() > deadline {
                return Err(std::io::Error::other("audit log is locked"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// None while another guard has it.
    #[cfg(windows)]
    fn attempt(path: &Path) -> std::io::Result<Option<File>> {
        use std::os::windows::fs::OpenOptionsExt;
        const SHARING_VIOLATION: i32 = 32;
        let open = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(path);
        match open {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.raw_os_error() == Some(SHARING_VIOLATION) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// None while another guard has it.
    #[cfg(unix)]
    fn attempt(path: &Path) -> std::io::Result<Option<File>> {
        use rustix::fs::{FlockOperation, flock};
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match flock(&f, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(f)),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// The newest entry, remembered outside the log.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Anchor {
    seq: u64,
    head: String,
    mac: String,
}

impl Anchor {
    fn new(key: &[u8], seq: u64, head: &str) -> Anchor {
        let msg = format!("anchor\n{seq}\n{head}");
        Anchor {
            seq,
            head: head.to_string(),
            mac: hex(&hmac_sha256(key, msg.as_bytes())),
        }
    }

    /// Ok(None) if there is none, Err if it isn't one the guard wrote.
    fn read(paths: &Paths, key: &[u8]) -> Result<Option<Anchor>, ()> {
        let text = match fs::read_to_string(paths.anchor()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        let a: Anchor = serde_json::from_str(&text).map_err(|_| ())?;
        if ct_eq(&Anchor::new(key, a.seq, &a.head).mac, &a.mac) {
            Ok(Some(a))
        } else {
            Err(())
        }
    }

    fn write(&self, paths: &Paths) -> std::io::Result<()> {
        let tmp = paths.home.join("anchor.tmp");
        fs::write(
            &tmp,
            serde_json::to_string(self).expect("anchor serializes"),
        )?;
        fs::rename(tmp, paths.anchor())
    }
}

/// Move the anchor on to `e`, the entry just written. It only moves from the
/// entry right before: if the log was cut or replaced in between, the old
/// anchor stays, and `verify` keeps saying so.
fn move_anchor(paths: &Paths, key: &[u8], e: &Entry) {
    let follows = match Anchor::read(paths, key) {
        Ok(None) => true,
        Ok(Some(a)) => a.head == e.prev && a.seq + 1 == e.seq,
        Err(()) => false,
    };
    if follows {
        // The call is on the record already. An anchor that stays behind is
        // still true, it just vouches for fewer entries.
        let _ = Anchor::new(key, e.seq, &e.mac).write(paths);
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

/// openpet's folder, made readable by you alone when openpet makes it. The
/// log holds the commands the agent ran, and those can hold tokens.
fn make_home(paths: &Paths) -> std::io::Result<()> {
    if paths.home.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(&paths.home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.home, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// New files are made readable by you alone, from the start.
fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Append one entry. Fails if the current head can't be read, so the guard
/// can fail closed: no record, no action.
pub fn append(paths: &Paths, new: NewEntry) -> std::io::Result<Entry> {
    make_home(paths)?;
    let _lock = Lock::take(&paths.lock())?;
    let key = load_or_create_key(paths)?;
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
        cut: new.cut,
        decision: new.decision,
        enforced: new.enforced,
        rule: new.rule,
        reason: new.reason,
        prev,
        mac: String::new(),
    };
    e.mac = mac_of(&key, &e);
    let mut line = serde_json::to_string(&e).expect("entry serializes");
    line.push('\n');
    let mut f = private(OpenOptions::new().create(true).append(true)).open(&log)?;
    // A log made by an older openpet may still be readable by others.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata()?.permissions().mode() & 0o077 != 0 {
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    move_anchor(paths, &key, &e);
    Ok(e)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counts {
    pub allow: u64,
    pub ask: u64,
    pub deny: u64,
    /// Let through in log only, though the policy would have asked or
    /// blocked. Not counted in `ask` or `deny`.
    pub watched: u64,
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
    /// Only the newest part of the log was checked.
    pub partial: bool,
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

/// Check the whole chain. Never fails: a log that was never started is an empty,
/// intact chain.
pub fn verify(paths: &Paths) -> Report {
    check(paths, u64::MAX)
}

/// Check the entries in the last `bytes` of the log. For the status line, which
/// runs every second and can't reread a log that only ever grows.
pub fn verify_recent(paths: &Paths, bytes: u64) -> Report {
    check(paths, bytes)
}

/// How many entries the whole log has for one session, without checking them.
/// Much cheaper than `verify`.
pub fn entries_for_session(paths: &Paths, session: &str) -> usize {
    let log = fs::read(paths.log()).unwrap_or_default();
    // Quotes inside a logged command are escaped, so only the real field matches.
    let field = format!("\"session\":{}", serde_json::json!(session));
    String::from_utf8_lossy(&log).matches(&field).count()
}

fn check(paths: &Paths, bytes: u64) -> Report {
    let key = match fs::read_to_string(paths.key()) {
        Ok(k) => Some(k.trim().as_bytes().to_vec()),
        Err(_) => None,
    };
    let mut r = Report {
        entries: Vec::new(),
        good: 0,
        broken: None,
        partial: false,
        head: GENESIS.to_string(),
        counts: Counts::default(),
    };
    // Read before the log: an entry added in between makes the log longer than
    // the anchor, which is fine.
    let anchor = key.as_ref().map(|k| Anchor::read(paths, k));
    let mut f = match File::open(paths.log()) {
        Ok(f) => f,
        Err(e) => {
            let missing = e.kind() == std::io::ErrorKind::NotFound;
            let why = match anchor {
                _ if !missing => Some(format!("the log can't be read ({e})")),
                Some(Ok(Some(a))) => Some(format!("the log is gone; it had {} entries", a.seq)),
                _ => None,
            };
            r.broken = why.map(|why| Break { line: 0, why });
            return r;
        }
    };
    if key.is_none() {
        r.broken = Some(Break {
            line: 0,
            why: "the MAC key is missing".into(),
        });
    }
    let key = key.unwrap_or_default();
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    r.partial = len > bytes && f.seek(SeekFrom::Start(len - bytes)).is_ok();
    let mut f = BufReader::new(f);
    if r.partial {
        // The rest of the line that the cut landed in.
        let _ = f.read_until(b'\n', &mut Vec::new());
    }
    let mut start = r.partial;
    let mut expect_seq = 1u64;
    let mut prev = GENESIS.to_string();
    for (i, line) in f.lines().enumerate() {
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
        if std::mem::take(&mut start) {
            // What came before it wasn't read; take its word for that.
            expect_seq = e.seq;
            prev = e.prev.clone();
        }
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
            _ if e.watched() => r.counts.watched += 1,
            Decision::Allow => r.counts.allow += 1,
            Decision::Ask => r.counts.ask += 1,
            Decision::Deny => r.counts.deny += 1,
        }
        r.entries.push(e);
    }
    r.head = prev;
    if r.broken.is_none() {
        let last = r.entries.last().map_or(0, |e| e.seq);
        let why = match anchor {
            Some(Err(())) => Some("the anchor was changed".to_string()),
            Some(Ok(Some(a))) if a.seq > last => Some(format!(
                "the end was cut off: entry #{} was the last one written, now it's #{last}",
                a.seq
            )),
            Some(Ok(Some(a))) => r
                .entries
                .iter()
                .find(|e| e.seq == a.seq)
                .filter(|e| e.mac != a.head)
                .map(|e| format!("entry #{} isn't the one that was written", e.seq)),
            _ => None,
        };
        r.broken = why.map(|why| Break {
            line: r.entries.len(),
            why,
        });
    }
    r
}

/// A log to test with, for other modules' tests.
#[cfg(test)]
pub mod sample {
    use super::*;

    /// `n` entries cycling allow, ask, deny; the fifth is only watched.
    pub fn fill(p: &Paths, n: usize) {
        for i in 0..n {
            append(
                p,
                NewEntry {
                    agent: "claude".into(),
                    session: "s1".into(),
                    cwd: "/w".into(),
                    tool: "Bash".into(),
                    subject: format!("cmd {i}"),
                    cut: None,
                    decision: [Decision::Allow, Decision::Ask, Decision::Deny][i % 3],
                    enforced: i != 4,
                    rule: format!("r{}", i % 3),
                    reason: "why".into(),
                },
            )
            .unwrap();
        }
    }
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
                cut: None,
                decision: d,
                enforced: true,
                rule: "r".into(),
                reason: "why".into(),
            },
        )
        .unwrap()
    }

    /// Issue #16: an enforced entry serializes exactly as before, so logs
    /// written by older versions still verify, and a watched one is signed
    /// with its flag so it can't be passed off as enforced.
    #[test]
    fn watched_entries_are_signed_and_old_ones_still_verify() {
        let p = tmp("watched");
        let e = add(&p, "Bash", Decision::Deny);
        let line = serde_json::to_string(&e).unwrap();
        assert!(!line.contains("enforced"), "{line}");
        let w = append(
            &p,
            NewEntry {
                agent: "claude".into(),
                session: "s1".into(),
                cwd: "/w".into(),
                tool: "Bash".into(),
                subject: "rm -rf /".into(),
                cut: None,
                decision: Decision::Deny,
                enforced: false,
                rule: "destroy".into(),
                reason: "why".into(),
            },
        )
        .unwrap();
        assert!(w.watched());
        let r = verify(&p);
        assert!(r.intact(), "{:?}", r.broken);
        assert_eq!((r.counts.deny, r.counts.watched), (1, 1));
        // Flipping the flag on a watched line breaks the chain.
        let log = fs::read_to_string(p.log()).unwrap();
        fs::write(p.log(), log.replace(r#","enforced":false"#, "")).unwrap();
        assert!(!verify(&p).intact());
        let _ = fs::remove_dir_all(&p.home);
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
                deny: 1,
                watched: 0,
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
            cut: None,
            decision: Decision::Allow,
            enforced: true,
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
                cut: None,
                decision: Decision::Allow,
                enforced: true,
                rule: "r".into(),
                reason: "r".into(),
            },
        );
        assert!(err.is_err());
    }

    #[test]
    fn guards_at_the_same_time_keep_one_chain() {
        let p = tmp("lock");
        fs::create_dir_all(&p.home).unwrap();
        // Left behind by a guard that died. It must neither block nor let two in.
        fs::write(p.lock(), "").unwrap();
        std::thread::scope(|s| {
            for _ in 0..12 {
                s.spawn(|| (0..10).for_each(|_| drop(add(&p, "Read", Decision::Allow))));
            }
        });
        let r = verify(&p);
        assert!(r.intact(), "{:?}", r.broken);
        assert_eq!(r.good, 120);
    }

    #[test]
    fn a_held_lock_keeps_others_out() {
        let p = tmp("held");
        fs::create_dir_all(&p.home).unwrap();
        let held = Lock::take(&p.lock()).unwrap();
        assert!(Lock::attempt(&p.lock()).unwrap().is_none());
        drop(held);
        assert!(Lock::attempt(&p.lock()).unwrap().is_some());
    }

    #[test]
    fn a_deleted_or_shortened_log_is_caught() {
        let p = tmp("gone");
        assert!(verify(&p).intact(), "nothing recorded yet");
        for t in ["A", "B", "C"] {
            add(&p, t, Decision::Deny);
        }
        let text = fs::read_to_string(p.log()).unwrap();
        let first = text.lines().next().unwrap();
        fs::write(p.log(), format!("{first}\n")).unwrap();
        assert!(verify(&p).broken.unwrap().why.contains("cut off"));

        fs::remove_file(p.log()).unwrap();
        assert!(verify(&p).broken.unwrap().why.contains("gone"));
        // Carrying on, even past the old length, doesn't cover it up.
        for t in ["D", "E", "F", "G"] {
            add(&p, t, Decision::Allow);
            assert!(verify(&p).broken.is_some(), "after {t}");
        }
        // Nor does changing the anchor to match.
        let a = fs::read_to_string(p.anchor()).unwrap();
        fs::write(p.anchor(), a.replace("\"seq\":3", "\"seq\":1")).unwrap();
        assert!(verify(&p).broken.unwrap().why.contains("anchor"));
    }

    #[test]
    fn an_unreadable_log_is_not_called_intact() {
        let p = tmp("unreadable");
        add(&p, "A", Decision::Allow);
        fs::remove_file(p.log()).unwrap();
        fs::create_dir(p.log()).unwrap();
        // Without an anchor, so that only the failed read can give it away.
        fs::remove_file(p.anchor()).unwrap();
        assert!(!verify(&p).intact());
    }

    #[test]
    fn entries_from_before_cut_existed_still_verify() {
        let p = tmp("old");
        let e = add(&p, "A", Decision::Allow);
        // Written exactly as before: no `cut` field in the line.
        assert!(!serde_json::to_string(&e).unwrap().contains("cut"));
        assert!(verify(&p).intact());
    }

    #[test]
    fn a_recent_check_reads_only_the_end() {
        let p = tmp("recent");
        for _ in 0..50 {
            add(&p, "Read", Decision::Allow);
        }
        let r = verify_recent(&p, 3000);
        assert!(r.partial && r.intact(), "{:?}", r.broken);
        assert!(r.good > 2 && r.good < 20, "{}", r.good);
        assert_eq!(r.head, verify(&p).head);
        assert!(!verify_recent(&p, 1 << 20).partial);
        // An edit inside the part it reads is caught.
        let text = fs::read_to_string(p.log()).unwrap();
        let at = text.rfind("\"allow\"").unwrap();
        fs::write(
            p.log(),
            format!("{}\"deny\"{}", &text[..at], &text[at + 7..]),
        )
        .unwrap();
        assert!(!verify_recent(&p, 3000).intact());
    }

    #[test]
    fn a_session_is_counted_beyond_the_recent_part() {
        let p = tmp("session");
        let sid = add(&p, "Read", Decision::Allow).session;
        for _ in 0..40 {
            add(&p, "Read", Decision::Allow);
        }
        let r = verify_recent(&p, 3000);
        assert!(r.partial && r.good < 41);
        assert_eq!(entries_for_session(&p, &sid), 41);
        assert_eq!(entries_for_session(&p, "someone-else"), 0);
        // A command that mentions the session doesn't add to its count.
        let mut e = r.entries[0].clone();
        e.session = "other".into();
        e.subject = format!("echo '\"session\":\"{sid}\"'");
        let mut f = OpenOptions::new().append(true).open(p.log()).unwrap();
        writeln!(f, "{}", serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(entries_for_session(&p, &sid), 41);
    }

    /// Review: the log holds commands, and commands can hold tokens.
    #[cfg(unix)]
    #[test]
    fn the_log_and_key_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp("private");
        add(&p, "Bash", Decision::Allow);
        let mode = |f: &std::path::Path| fs::metadata(f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p.log()), 0o600, "log");
        assert_eq!(mode(&p.key()), 0o600, "key");
        assert_eq!(mode(&p.home), 0o700, "home");
        // A log left readable by an older openpet is closed up on the next entry.
        fs::set_permissions(p.log(), fs::Permissions::from_mode(0o644)).unwrap();
        add(&p, "Bash", Decision::Allow);
        assert_eq!(mode(&p.log()), 0o600, "old log");
        let _ = fs::remove_dir_all(&p.home);
    }
}
