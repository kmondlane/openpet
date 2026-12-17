//! `openpet export`: the log in a form other tools read, and `openpet verify
//! --export FILE` to check one.
//!
//! JSONL is a header line, then the entries exactly as logged. The header
//! names the first entry's `prev`, the head and a fingerprint of the key, so
//! anyone can check that the entries link up and end at the head, and whoever
//! holds the key can check every MAC. SARIF 2.1.0 lists the calls that were
//! asked about or blocked as results, for code-scanning dashboards, and carries
//! the same head.
//!
//! The export holds every command the agent ran, as logged. It can hold
//! secrets the agent typed, so treat it like the log itself.

use crate::audit::{self, Decision, Entry, GENESIS};
use crate::paths::Paths;
use crate::util::{ct_eq, hex, now_unix_ms, rfc3339_ms, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const FORMAT: &str = "openpet-export/1";

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub format: String,
    pub exported_at: String,
    /// Only entries at or after this time, when `--since` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub first_seq: u64,
    pub last_seq: u64,
    pub count: u64,
    /// The MAC of the entry before the first one exported (`genesis` when the
    /// export starts at the beginning).
    pub prev: String,
    /// The MAC of the last entry exported.
    pub head: String,
    /// The first 16 hex digits of SHA-256(key). Says which key signed the
    /// entries without giving anything away about it.
    pub key_id: String,
}

pub fn key_id(key: &[u8]) -> String {
    hex(&sha256(key))[..16].to_string()
}

/// `--since 2026-12-01`, `--since 7d`. Returns the RFC 3339 time to start at.
pub fn since(arg: &str, now_ms: u128) -> Result<String, String> {
    if let Some(n) = arg.strip_suffix('d') {
        let days: u128 = n
            .parse()
            .map_err(|_| format!("--since: `{arg}` isn't a number of days like 7d"))?;
        return Ok(rfc3339_ms(now_ms.saturating_sub(days * 86_400_000)));
    }
    let ok = arg.len() >= 10
        && arg.as_bytes()[4] == b'-'
        && arg.as_bytes()[7] == b'-'
        && arg[..4].bytes().all(|b| b.is_ascii_digit())
        && arg[5..7].bytes().all(|b| b.is_ascii_digit())
        && arg[8..10].bytes().all(|b| b.is_ascii_digit());
    if !ok {
        return Err(format!(
            "--since: `{arg}` isn't a date (2026-12-01, or a time in UTC) or a number of days (7d)"
        ));
    }
    Ok(arg.to_string())
}

#[derive(Debug)]
pub struct Exported {
    pub header: Header,
    pub entries: Vec<Entry>,
}

/// The entries to export, from an intact log only.
pub fn collect(paths: &Paths, since: Option<&str>) -> Result<Exported, String> {
    let r = audit::verify(paths);
    if let Some(b) = &r.broken {
        return Err(format!(
            "the log is broken at line {}: {}. `openpet verify` shows more; an export of it couldn't be trusted",
            b.line, b.why
        ));
    }
    let key =
        std::fs::read_to_string(paths.key()).map_err(|e| format!("can't read the key: {e}"))?;
    let all = r.entries;
    let start = since.map_or(0, |s| {
        all.iter()
            .position(|e| e.ts.as_str() >= s)
            .unwrap_or(all.len())
    });
    let prev = if start == 0 {
        GENESIS.to_string()
    } else {
        all[start - 1].mac.clone()
    };
    let entries: Vec<Entry> = all.into_iter().skip(start).collect();
    let header = Header {
        format: FORMAT.into(),
        exported_at: rfc3339_ms(now_unix_ms()),
        since: since.map(String::from),
        first_seq: entries.first().map_or(0, |e| e.seq),
        last_seq: entries.last().map_or(0, |e| e.seq),
        count: entries.len() as u64,
        head: entries
            .last()
            .map_or_else(|| prev.clone(), |e| e.mac.clone()),
        prev,
        key_id: key_id(key.trim().as_bytes()),
    };
    Ok(Exported { header, entries })
}

pub fn jsonl(x: &Exported) -> String {
    let mut s = serde_json::to_string(&x.header).expect("header serializes");
    s.push('\n');
    for e in &x.entries {
        s.push_str(&serde_json::to_string(e).expect("entry serializes"));
        s.push('\n');
    }
    s
}

pub fn sarif(x: &Exported) -> Value {
    let mut rules: Vec<String> = Vec::new();
    let mut results = Vec::new();
    for e in &x.entries {
        if e.decision == Decision::Allow {
            continue;
        }
        if !rules.contains(&e.rule) {
            rules.push(e.rule.clone());
        }
        let level = match (e.decision, e.watched()) {
            (_, true) => "note",
            (Decision::Deny, _) => "error",
            _ => "warning",
        };
        results.push(json!({
            "ruleId": e.rule,
            "level": level,
            "message": { "text": format!("{} {}: {} {}: {}", e.agent, e.label(), e.tool, e.subject, e.reason) },
            "properties": {
                "seq": e.seq, "ts": e.ts, "agent": e.agent, "session": e.session,
                "cwd": e.cwd, "tool": e.tool, "subject": e.subject,
                "decision": e.decision.as_str(), "enforced": e.enforced, "mac": e.mac,
            },
        }));
    }
    let reasons = |id: &String| {
        x.entries
            .iter()
            .find(|e| &e.rule == id)
            .map(|e| e.reason.clone())
            .unwrap_or_default()
    };
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "openpet",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/kmondlane/openpet",
                "rules": rules.iter().map(|id| json!({
                    "id": id, "shortDescription": { "text": reasons(id) },
                })).collect::<Vec<_>>(),
            }},
            "results": results,
            "properties": { "openpet": x.header },
        }],
    })
}

/// What `verify --export` found.
#[derive(Debug)]
pub struct Checked {
    pub header: Header,
    pub count: u64,
    /// None when no key was given or it isn't the one that signed the export.
    pub macs_checked: bool,
    pub broken: Option<String>,
}

/// Check a JSONL export. With the key that signed it, every MAC is checked;
/// without, only that the entries link up from `prev` to `head`.
pub fn check(text: &str, key: Option<&[u8]>) -> Checked {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header: Header = match lines.next().map(serde_json::from_str) {
        Some(Ok(h)) => h,
        _ => {
            return Checked {
                header: Header {
                    format: String::new(),
                    exported_at: String::new(),
                    since: None,
                    first_seq: 0,
                    last_seq: 0,
                    count: 0,
                    prev: String::new(),
                    head: String::new(),
                    key_id: String::new(),
                },
                count: 0,
                macs_checked: false,
                broken: Some("the first line isn't an openpet export header".into()),
            };
        }
    };
    let key = key.filter(|k| key_id(k) == header.key_id);
    let mut c = Checked {
        macs_checked: key.is_some(),
        count: 0,
        broken: None,
        header,
    };
    if c.header.format != FORMAT {
        c.broken = Some(format!("unknown export format `{}`", c.header.format));
        return c;
    }
    let mut prev = c.header.prev.clone();
    let mut seq = c.header.first_seq;
    for (i, line) in lines.enumerate() {
        let n = i + 2;
        let e: Entry = match serde_json::from_str(line) {
            Ok(e) => e,
            Err(_) => {
                c.broken = Some(format!("line {n} isn't a valid entry"));
                return c;
            }
        };
        let why = if e.seq != seq {
            Some(format!(
                "line {n}: expected entry #{seq}, found #{} (a line was removed or moved)",
                e.seq
            ))
        } else if e.prev != prev {
            Some(format!(
                "line {n}: entry #{} doesn't follow the one before it",
                e.seq
            ))
        } else if key.is_some_and(|k| !ct_eq(&audit::mac_of(k, &e), &e.mac)) {
            Some(format!("line {n}: entry #{} was edited", e.seq))
        } else {
            None
        };
        if let Some(why) = why {
            c.broken = Some(why);
            return c;
        }
        prev = e.mac;
        seq += 1;
        c.count += 1;
    }
    c.broken = if c.count != c.header.count {
        Some(format!(
            "the header says {} entries, the file has {}",
            c.header.count, c.count
        ))
    } else if prev != c.header.head {
        Some(
            "the last entry isn't the head the header names (entries were cut off or added)".into(),
        )
    } else {
        None
    };
    c
}

/// No log and no anchor: the guard has never written here. (A log that's gone
/// while its anchor stays is a deleted log, which `collect` reports.)
fn nothing_yet(paths: &Paths) -> bool {
    !paths.log().exists() && !paths.anchor().exists()
}

/// `openpet export [--format jsonl|sarif] [--since DATE|Nd] [--out FILE]`.
pub fn run(paths: &Paths, rest: &[String]) -> i32 {
    let mut format = "jsonl".to_string();
    let mut since_arg = None;
    let mut out = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned();
        match a.as_str() {
            "--format" => format = val().unwrap_or_default(),
            "--since" => since_arg = val(),
            "--out" => out = val(),
            other => {
                eprintln!("openpet: export: unknown option `{other}`");
                return 2;
            }
        }
    }
    let from = match since_arg.as_deref().map(|s| since(s, now_unix_ms())) {
        Some(Err(e)) => {
            eprintln!("openpet: {e}");
            return 2;
        }
        Some(Ok(s)) => Some(s),
        None => None,
    };
    if nothing_yet(paths) {
        eprintln!(
            "openpet: nothing to export yet. The log starts with the first tool call the guard checks; `openpet install` hooks it into your agent."
        );
        return 1;
    }
    let x = match collect(paths, from.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("openpet: can't export: {e}");
            return 1;
        }
    };
    let text = match format.as_str() {
        "jsonl" => jsonl(&x),
        "sarif" => {
            let mut s = serde_json::to_string_pretty(&sarif(&x)).expect("sarif serializes");
            s.push('\n');
            s
        }
        other => {
            eprintln!("openpet: export: unknown format `{other}`: jsonl or sarif");
            return 2;
        }
    };
    match out {
        Some(f) => {
            if let Err(e) = std::fs::write(&f, text) {
                eprintln!("openpet: can't write {f}: {e}");
                return 1;
            }
            eprintln!(
                "Exported {} entries (#{} to #{}), head {}. It holds every command as logged, so keep it as private as the log.",
                x.header.count,
                x.header.first_seq,
                x.header.last_seq,
                &x.header.head[..x.header.head.len().min(12)]
            );
        }
        None => print!("{text}"),
    }
    0
}

/// `openpet verify --export FILE [--expect HEAD]`.
pub fn verify(paths: &Paths, file: &str, expect: Option<&str>) -> i32 {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) => {
            println!("✗ Can't read {file}: {e}");
            return 1;
        }
    };
    let key = std::fs::read_to_string(paths.key()).ok();
    let c = check(&text, key.as_deref().map(|k| k.trim().as_bytes()));
    if let Some(why) = &c.broken {
        println!("✗ Broken: {why}.");
        return 1;
    }
    let head = &c.header.head[..c.header.head.len().min(12)];
    if let Some(x) = expect
        && !c.header.head.starts_with(x)
    {
        println!("✗ The export ends at {head}, not the head you expected ({x}).");
        return 1;
    }
    if c.macs_checked {
        println!(
            "✓ Intact. {} entries (#{} to #{}), every MAC checked with your key. Head {head}.",
            c.count, c.header.first_seq, c.header.last_seq
        );
    } else {
        println!(
            "✓ Linked. {} entries (#{} to #{}) follow each other from start to head {head}.",
            c.count, c.header.first_seq, c.header.last_seq
        );
        println!(
            "  The MACs weren't checked: it was signed with key {}, which isn't this openpet's. Without that key, compare the head with one you trust (`--expect HEAD`).",
            c.header.key_id
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(name: &str, n: usize) -> Paths {
        let p = Paths::new(crate::realpath::tests::tmp(name).join("home"));
        audit::sample::fill(&p, n);
        p
    }

    fn key(p: &Paths) -> Vec<u8> {
        std::fs::read_to_string(p.key())
            .unwrap()
            .trim()
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn jsonl_round_trips_through_verify() {
        let p = log("export-jsonl", 6);
        let x = collect(&p, None).unwrap();
        assert_eq!(
            (x.header.first_seq, x.header.last_seq, x.header.count),
            (1, 6, 6)
        );
        assert_eq!(x.header.prev, GENESIS);
        let text = jsonl(&x);
        let k = key(&p);
        let c = check(&text, Some(&k));
        assert!(c.broken.is_none() && c.macs_checked, "{c:?}");
        // Without the key, only the links are checked.
        let c = check(&text, None);
        assert!(c.broken.is_none() && !c.macs_checked);
        // A wrong key isn't used.
        assert!(!check(&text, Some(b"another key, 32 bytes or more.....")).macs_checked);
        let _ = std::fs::remove_dir_all(p.home.parent().unwrap());
    }

    #[test]
    fn tampering_with_an_export_is_caught() {
        let p = log("export-tamper", 5);
        let text = jsonl(&collect(&p, None).unwrap());
        let k = key(&p);
        let edited = text.replace("cmd 2", "cmd X");
        assert!(
            check(&edited, Some(&k))
                .broken
                .unwrap()
                .contains("was edited")
        );
        let lines: Vec<&str> = text.lines().collect();
        let dropped = [&lines[..3], &lines[4..]].concat().join("\n");
        assert!(
            check(&dropped, None)
                .broken
                .unwrap()
                .contains("expected entry #3")
        );
        let cut = lines[..lines.len() - 1].join("\n");
        assert!(check(&cut, None).broken.is_some());
        assert!(check("{}\n", None).broken.is_some());
        let _ = std::fs::remove_dir_all(p.home.parent().unwrap());
    }

    #[test]
    fn since_starts_mid_chain_and_still_verifies() {
        let p = log("export-since", 2);
        std::thread::sleep(std::time::Duration::from_millis(5));
        audit::sample::fill(&p, 3);
        let all = audit::verify(&p).entries;
        let x = collect(&p, Some(&all[2].ts)).unwrap();
        assert_eq!((x.header.first_seq, x.header.count), (3, 3));
        assert_eq!(x.header.prev, all[1].mac);
        assert!(check(&jsonl(&x), Some(&key(&p))).broken.is_none());
        // Nothing after: an empty export that still names the head.
        let none = collect(&p, Some("9999-01-01")).unwrap();
        assert_eq!(none.header.count, 0);
        assert_eq!(none.header.head, all.last().unwrap().mac);
        assert!(check(&jsonl(&none), None).broken.is_none());
        let _ = std::fs::remove_dir_all(p.home.parent().unwrap());
    }

    #[test]
    fn sarif_lists_asks_and_blocks() {
        let p = log("export-sarif", 6);
        let x = collect(&p, None).unwrap();
        let s = sarif(&x);
        assert_eq!(s["version"], "2.1.0");
        let results = s["runs"][0]["results"].as_array().unwrap();
        // 6 entries: 2 allow (skipped), 2 ask, 2 deny, one deny only watched.
        assert_eq!(results.len(), 4);
        let levels: Vec<&str> = results
            .iter()
            .map(|r| r["level"].as_str().unwrap())
            .collect();
        assert_eq!(levels, ["warning", "error", "note", "error"]);
        assert_eq!(s["runs"][0]["properties"]["openpet"]["head"], x.header.head);
        let _ = std::fs::remove_dir_all(p.home.parent().unwrap());
    }

    #[test]
    fn since_parses_dates_and_days() {
        assert_eq!(since("2026-12-01", 0).unwrap(), "2026-12-01");
        assert_eq!(since("1d", 86_400_000).unwrap(), "1970-01-01T00:00:00.000Z");
        assert!(since("yesterday", 0).is_err());
        assert!(since("xd", 0).is_err());
    }

    #[test]
    fn a_fresh_home_has_nothing_to_export() {
        let dir = std::env::temp_dir().join(format!("openpet-export-fresh-{}", now_unix_ms()));
        let p = Paths::new(dir.clone());
        assert!(nothing_yet(&p));
        assert_eq!(run(&p, &[]), 1);
        // A log that was written is not "nothing yet", even once deleted.
        let p = log("fresh-then-gone", 2);
        assert!(!nothing_yet(&p));
        std::fs::remove_file(p.log()).unwrap();
        assert!(!nothing_yet(&p));
        assert!(collect(&p, None).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_broken_log_isnt_exported() {
        let p = log("export-broken", 3);
        let text = std::fs::read_to_string(p.log()).unwrap();
        std::fs::write(p.log(), text.replace("cmd 1", "cmd Z")).unwrap();
        assert!(collect(&p, None).unwrap_err().contains("broken"));
        let _ = std::fs::remove_dir_all(p.home.parent().unwrap());
    }
}
