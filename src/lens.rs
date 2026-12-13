//! Lens: what your agents did, read from their own local logs.
//!
//! A redesign of Agentic Highway's Lens around one question: what did my
//! agent do? It reads Claude Code (`~/.claude/projects`) and Codex
//! (`~/.codex/sessions`) logs from the last 7 days, read-only, and counts
//! sessions, requests, tokens and which tools each agent reached for. No
//! network, no writes. Token counts follow each tool's own usage fields; they
//! are counts, not a bill.

use crate::paths::{claude_dir, codex_dir};
use crate::util::{civil_from_days, now_unix_ms};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const DAYS: usize = 7;
const MAX_LINE: usize = 4 * 1024 * 1024;

#[derive(Default, Debug, Clone)]
pub struct AgentUsage {
    pub sessions: usize,
    pub requests: u64,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    /// Tool name to number of calls.
    pub tools: BTreeMap<String, u64>,
    /// Tokens per day, oldest first, for the last DAYS days.
    pub per_day: [u64; DAYS],
    pub models: BTreeMap<String, u64>,
}

impl AgentUsage {
    pub fn total(&self) -> u64 {
        self.input + self.output + self.cache_read + self.cache_write
    }
    pub fn top_tools(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<_> = self.tools.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

#[derive(Default, Debug, Clone)]
pub struct Usage {
    pub claude: AgentUsage,
    pub codex: AgentUsage,
}

fn day_labels(now_ms: u128) -> Vec<String> {
    let today = (now_ms / 86_400_000) as i64;
    (0..DAYS as i64)
        .rev()
        .map(|k| {
            let (y, m, d) = civil_from_days(today - k);
            format!("{y:04}-{m:02}-{d:02}")
        })
        .collect()
}

fn day_index(days: &[String], ts: &str) -> Option<usize> {
    let d = ts.get(..10)?;
    days.iter().position(|x| x == d)
}

/// .jsonl files under `root` changed in the last DAYS days.
fn recent_jsonl(root: &Path) -> Vec<PathBuf> {
    let cutoff = SystemTime::now() - Duration::from_secs(86_400 * (DAYS as u64 + 1));
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0u8)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            let p = ent.path();
            if ft.is_dir() && depth < 5 {
                stack.push((p, depth + 1));
            } else if ft.is_file() && p.extension().is_some_and(|e| e == "jsonl") {
                let fresh = ent
                    .metadata()
                    .and_then(|m| m.modified())
                    .map(|t| t >= cutoff)
                    .unwrap_or(false);
                if fresh {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

/// Each line of a file, skipping lines that aren't text or are too long.
fn lines(path: &Path, mut f: impl FnMut(Value)) {
    let Ok(file) = File::open(path) else { return };
    let mut r = BufReader::new(file);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if buf.len() > MAX_LINE {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
            f(v);
        }
    }
}

fn n(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

pub fn read_claude(root: &Path, days: &[String]) -> AgentUsage {
    let mut u = AgentUsage::default();
    let mut sessions = HashSet::new();
    // One API request can be logged on several lines; keep the largest.
    let mut reqs: HashMap<String, (String, usize, u64, u64, u64, u64)> = HashMap::new();
    let mut tool_ids = HashSet::new();
    for path in recent_jsonl(&root.join("projects")) {
        lines(&path, |v| {
            if v.get("type").and_then(Value::as_str) != Some("assistant") {
                return;
            }
            let ts = v.get("timestamp").and_then(Value::as_str).unwrap_or("");
            let Some(di) = day_index(days, ts) else {
                return;
            };
            let Some(msg) = v.get("message") else { return };
            if let Some(sid) = v.get("sessionId").and_then(Value::as_str) {
                sessions.insert(sid.to_string());
            }
            if let Some(content) = msg.get("content").and_then(Value::as_array) {
                for c in content {
                    if c.get("type").and_then(Value::as_str) == Some("tool_use") {
                        let id = c
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if id.is_empty() || tool_ids.insert(id) {
                            let name = c.get("name").and_then(Value::as_str).unwrap_or("?");
                            *u.tools.entry(name.to_string()).or_default() += 1;
                        }
                    }
                }
            }
            let Some(usage) = msg.get("usage") else {
                return;
            };
            let key = format!(
                "{}:{}",
                msg.get("id").and_then(Value::as_str).unwrap_or(""),
                v.get("requestId").and_then(Value::as_str).unwrap_or(ts)
            );
            let model = msg
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            let row = (
                model,
                di,
                n(usage, "input_tokens"),
                n(usage, "output_tokens"),
                n(usage, "cache_read_input_tokens"),
                n(usage, "cache_creation_input_tokens"),
            );
            let sum = |r: &(String, usize, u64, u64, u64, u64)| r.2 + r.3 + r.4 + r.5;
            match reqs.get(&key) {
                Some(old) if sum(old) >= sum(&row) => {}
                _ => {
                    reqs.insert(key, row);
                }
            }
        });
    }
    for (_, (model, di, i, o, cr, cw)) in reqs {
        if model == "<synthetic>" {
            continue;
        }
        u.requests += 1;
        u.input += i;
        u.output += o;
        u.cache_read += cr;
        u.cache_write += cw;
        u.per_day[di] += i + o + cr + cw;
        *u.models.entry(model).or_default() += 1;
    }
    u.sessions = sessions.len();
    u
}

pub fn read_codex(root: &Path, days: &[String]) -> AgentUsage {
    let mut u = AgentUsage::default();
    for path in recent_jsonl(&root.join("sessions")) {
        let mut last_total: Option<Value> = None;
        let mut last_day = None;
        let mut model = String::new();
        let mut turns = 0u64;
        let mut any = false;
        lines(&path, |v| {
            let ts = v.get("timestamp").and_then(Value::as_str).unwrap_or("");
            let p = v.get("payload").cloned().unwrap_or(Value::Null);
            let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
            let ptype = p.get("type").and_then(Value::as_str).unwrap_or("");
            if let Some(di) = day_index(days, ts) {
                any = true;
                last_day = Some(di);
            }
            match (kind, ptype) {
                ("turn_context", _) => {
                    if let Some(m) = p.get("model").and_then(Value::as_str) {
                        model = m.to_string();
                    }
                }
                ("event_msg", "token_count") => {
                    if let Some(t) = p.get("info").and_then(|i| i.get("total_token_usage")) {
                        last_total = Some(t.clone());
                        turns += 1;
                    }
                }
                ("response_item", "function_call")
                | ("response_item", "custom_tool_call")
                | ("response_item", "local_shell_call") => {
                    let name = p.get("name").and_then(Value::as_str).unwrap_or(ptype);
                    *u.tools.entry(name.to_string()).or_default() += 1;
                }
                _ => {}
            }
        });
        if !any {
            continue;
        }
        u.sessions += 1;
        if let Some(t) = last_total {
            let cached = n(&t, "cached_input_tokens");
            let input = n(&t, "input_tokens").saturating_sub(cached);
            let output = n(&t, "output_tokens");
            u.input += input;
            u.output += output;
            u.cache_read += cached;
            u.requests += turns;
            if let Some(di) = last_day {
                u.per_day[di] += input + output + cached;
            }
            if !model.is_empty() {
                *u.models.entry(model).or_default() += turns;
            }
        }
    }
    u
}

pub fn read_all() -> Usage {
    let days = day_labels(now_unix_ms());
    Usage {
        claude: read_claude(&claude_dir(), &days),
        codex: read_codex(&codex_dir(), &days),
    }
}

/// 1234567 -> "1.2M".
pub fn human(n: u64) -> String {
    match n {
        0..=999 => n.to_string(),
        1_000..=999_999 => format!("{:.1}K", n as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1}M", n as f64 / 1e6),
        _ => format!("{:.1}B", n as f64 / 1e9),
    }
}

/// Eight-level bar chart, one character per value.
pub fn spark(vals: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = vals.iter().copied().max().unwrap_or(0);
    vals.iter()
        .map(|&v| {
            if max == 0 || v == 0 {
                '·'
            } else {
                BARS[((v * 7) / max) as usize]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn reads_claude_and_dedupes_requests() {
        let root = std::env::temp_dir().join(format!("openpet-lens-{}", std::process::id()));
        let dir = root.join("projects").join("p");
        fs::create_dir_all(&dir).unwrap();
        let days = day_labels(now_unix_ms());
        let today = format!("{}T10:00:00.000Z", days[DAYS - 1]);
        let mut f = File::create(dir.join("s.jsonl")).unwrap();
        for out in [5, 40] {
            writeln!(f, r#"{{"type":"assistant","sessionId":"s1","requestId":"r1","timestamp":"{today}","message":{{"id":"m1","model":"claude-x","content":[{{"type":"tool_use","id":"t1","name":"Bash"}}],"usage":{{"input_tokens":10,"output_tokens":{out},"cache_read_input_tokens":100,"cache_creation_input_tokens":0}}}}}}"#).unwrap();
        }
        writeln!(f, "not json").unwrap();
        let u = read_claude(&root, &days);
        assert_eq!(u.requests, 1);
        assert_eq!(u.output, 40);
        assert_eq!(u.tools.get("Bash"), Some(&1));
        assert_eq!(u.sessions, 1);
        assert_eq!(u.per_day[DAYS - 1], 150);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn spark_and_human() {
        assert_eq!(spark(&[0, 1, 7]), "·▂█");
        assert_eq!(human(1_234_567), "1.2M");
    }
}
