//! `openpet replay`: score a policy on the tool calls your agents really made.
//!
//! It reads Claude Code transcripts (`~/.claude/projects/**/*.jsonl`) and
//! Codex sessions (`~/.codex/sessions/**/*.jsonl`), or a JSONL file of calls,
//! and runs every call through the policy the way the guard would. It only
//! reads: nothing is written to the audit log, and no call is run.

use crate::audit::Decision;
use crate::call::{Target, is_shell};
use crate::paths::Paths;
use crate::policy::{Policy, Scope};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MAX_LINE: usize = 16 * 1024 * 1024;

pub struct Call {
    pub source: &'static str,
    pub session: String,
    pub cwd: String,
    pub tool: String,
    pub target: Target,
}

fn jsonl_under(root: &Path, days: u64) -> Vec<PathBuf> {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(86_400 * days))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0u8)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            let p = ent.path();
            if ft.is_dir() && depth < 6 {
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

fn each_line(path: &Path, mut f: impl FnMut(Value)) {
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

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Tool calls from Claude Code transcripts under `root/projects`.
pub fn read_claude(root: &Path, days: u64) -> Vec<Call> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for path in jsonl_under(&root.join("projects"), days) {
        each_line(&path, |v| {
            if v.get("type").and_then(Value::as_str) != Some("assistant") {
                return;
            }
            let Some(content) = v
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_array)
            else {
                return;
            };
            for c in content {
                if c.get("type").and_then(Value::as_str) != Some("tool_use") {
                    continue;
                }
                let id = str_of(c, "id");
                if !id.is_empty() && !seen.insert(id) {
                    continue;
                }
                let tool = str_of(c, "name");
                let input = c.get("input").cloned().unwrap_or(Value::Null);
                out.push(Call {
                    source: "claude",
                    session: str_of(&v, "sessionId"),
                    cwd: str_of(&v, "cwd"),
                    target: Target::of(&tool, &input),
                    tool,
                });
            }
        });
    }
    out
}

/// Tool calls from Codex sessions under `root/sessions`.
pub fn read_codex(root: &Path, days: u64) -> Vec<Call> {
    let mut out = Vec::new();
    for path in jsonl_under(&root.join("sessions"), days) {
        let session = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut cwd = String::new();
        each_line(&path, |v| {
            let p = v.get("payload").cloned().unwrap_or(Value::Null);
            let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
            let ptype = p.get("type").and_then(Value::as_str).unwrap_or("");
            match (kind, ptype) {
                ("session_meta", _) | ("turn_context", _) => {
                    let c = str_of(&p, "cwd");
                    if !c.is_empty() {
                        cwd = c;
                    }
                }
                ("response_item", "function_call") => {
                    let tool = str_of(&p, "name");
                    let args = p.get("arguments").cloned().unwrap_or(Value::Null);
                    let input = match &args {
                        Value::String(s) => serde_json::from_str(s).unwrap_or(args.clone()),
                        _ => args,
                    };
                    let wd = str_of(&input, "workdir");
                    out.push(Call {
                        source: "codex",
                        session: session.clone(),
                        cwd: if wd.is_empty() { cwd.clone() } else { wd },
                        target: Target::of(&tool, &input),
                        tool,
                    });
                }
                ("response_item", "local_shell_call") => {
                    let action = p.get("action").cloned().unwrap_or(Value::Null);
                    let wd = str_of(&action, "working_directory");
                    out.push(Call {
                        source: "codex",
                        session: session.clone(),
                        cwd: if wd.is_empty() { cwd.clone() } else { wd },
                        target: Target::of("local_shell", &action),
                        tool: "local_shell".into(),
                    });
                }
                ("response_item", "custom_tool_call") => {
                    let tool = str_of(&p, "name");
                    out.push(Call {
                        source: "codex",
                        session: session.clone(),
                        cwd: cwd.clone(),
                        target: Target::of(&tool, p.get("input").unwrap_or(&Value::Null)),
                        tool,
                    });
                }
                _ => {}
            }
        });
    }
    out
}

/// A JSONL file with one `{"tool", "input", "cwd", "session"}` per line.
pub fn read_calls_file(path: &Path) -> Result<Vec<Call>, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("{} line {}: {e}", path.display(), n + 1))?;
        let tool = str_of(&v, "tool");
        if tool.is_empty() {
            return Err(format!("{} line {}: no \"tool\"", path.display(), n + 1));
        }
        let input = v.get("input").cloned().unwrap_or(Value::Null);
        out.push(Call {
            source: "file",
            session: str_of(&v, "session"),
            cwd: str_of(&v, "cwd"),
            target: Target::of(&tool, &input),
            tool,
        });
    }
    Ok(out)
}

#[derive(Default, Clone, Copy)]
pub struct Tally {
    pub allow: usize,
    pub ask: usize,
    pub deny: usize,
}

impl Tally {
    fn add(&mut self, d: Decision) {
        match d {
            Decision::Allow => self.allow += 1,
            Decision::Ask => self.ask += 1,
            Decision::Deny => self.deny += 1,
        }
    }
    pub fn total(&self) -> usize {
        self.allow + self.ask + self.deny
    }
}

pub struct Scored {
    pub all: Tally,
    pub shell: Tally,
    pub mcp: Tally,
    /// `server/tool` -> how its calls went
    pub by_mcp: BTreeMap<String, Tally>,
    /// rule id -> (decision, count, first subject)
    pub by_rule: BTreeMap<String, (Decision, usize, String)>,
    /// What the asked calls were, for `--top`.
    pub asked: Asked,
}

/// What the calls that asked were, counted by command name and shape only:
/// no paths, arguments or text.
#[derive(Default)]
pub struct Asked {
    /// Command name (with its subcommand, such as `git status`) -> asked
    /// shell calls that ran it.
    pub heads: BTreeMap<String, usize>,
    /// Why a shell line couldn't be allowed as a whole -> asked shell calls.
    pub shapes: BTreeMap<&'static str, usize>,
    /// Tools other than the shell and MCP -> asked calls.
    pub tools: BTreeMap<String, usize>,
    /// The first thing that kept a shell line off the allow list, or where the
    /// file of another tool was -> asked calls.
    pub why: BTreeMap<String, usize>,
}

/// Programs whose second word says what they do.
const SUBCOMMANDS: &[&str] = &[
    "git",
    "cargo",
    "npm",
    "pnpm",
    "yarn",
    "npx",
    "gh",
    "docker",
    "docker-compose",
    "uv",
    "pip",
    "pip3",
    "go",
    "kubectl",
    "az",
    "gcloud",
    "aws",
    "openpet",
    "rustup",
    "winget",
    "dotnet",
    "bun",
    "deno",
    "terraform",
    "brew",
    "apt",
    "apt-get",
    "vercel",
    "wsl",
    "claude",
];

/// A command's name, and its subcommand for programs that have them. Only
/// names: a word that looks like a path, value or text is never kept.
pub fn head_of(command: &str) -> String {
    let mut words = command.split_whitespace();
    let Some(first) = words.next() else {
        return "(only sets a variable)".into();
    };
    if first.contains('=') && !first.starts_with(['-', '/', '.']) {
        return "(sets a variable first)".into();
    }
    let first = first.trim_matches(['"', '\'', '&']);
    let name = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name).to_string();
    let looks_like_name = |w: &str| {
        !w.is_empty()
            && w.len() <= 24
            && w.starts_with(|c: char| c.is_ascii_alphabetic())
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if !looks_like_name(&name) {
        return if first.contains(['/', '\\']) {
            "(runs a file by path)".into()
        } else {
            "(other)".into()
        };
    }
    if SUBCOMMANDS.contains(&name.as_str())
        && let Some(sub) = words.find(|w| !w.starts_with('-'))
        && looks_like_name(sub)
    {
        return format!("{name} {}", sub.to_ascii_lowercase());
    }
    name
}

pub fn score(policy: &Policy, paths: &Paths, calls: &[Call]) -> Scored {
    let mut s = Scored {
        all: Tally::default(),
        shell: Tally::default(),
        mcp: Tally::default(),
        by_mcp: BTreeMap::new(),
        by_rule: BTreeMap::new(),
        asked: Asked::default(),
    };
    // Scripts each session wrote so far, as the guard would remember them.
    let mut written: BTreeMap<String, Vec<std::path::PathBuf>> = BTreeMap::new();
    for c in calls {
        let own = written.get(&c.session).cloned().unwrap_or_default();
        let scope = Scope::new(paths, &c.cwd).with_written(own);
        let v = policy.decide(&c.tool, &c.target, &scope);
        if v.decision != Decision::Deny {
            let new = crate::policy::scripts_written(&c.tool, &c.target, &scope);
            written.entry(c.session.clone()).or_default().extend(new);
        }
        s.all.add(v.decision);
        if is_shell(&c.tool) {
            s.shell.add(v.decision);
        }
        if let Some((server, tool)) = crate::policy::mcp_parts(&c.tool) {
            s.mcp.add(v.decision);
            s.by_mcp
                .entry(format!("{server}/{tool}"))
                .or_default()
                .add(v.decision);
        }
        if v.decision == Decision::Ask {
            s.asked.add(c);
            // Only what no rule covers. The other asks have a rule's name.
            if v.rule == "default" || v.rule == "unparsed" {
                if let Some(why) = why(policy, c, &scope) {
                    *s.asked.why.entry(why).or_default() += 1;
                }
            }
        }
        s.by_rule
            .entry(v.rule)
            .or_insert((v.decision, 0, c.target.subject.clone()))
            .1 += 1;
    }
    s
}

/// What kept a call off the allow rules, without any of its text.
fn why(policy: &Policy, c: &Call, scope: &Scope) -> Option<String> {
    if is_shell(&c.tool) {
        return policy.why_not_listed(&c.target, scope);
    }
    let path = c.target.paths.first()?;
    let place = crate::realpath::resolve(path, Path::new(&c.cwd));
    let home = crate::paths::home_dir();
    let below = |p: &Path, dir: PathBuf| crate::realpath::within(p, &dir);
    let at = match place {
        None => "a path openpet can't place",
        Some(p) if below(&p, std::env::temp_dir()) => "the temp folder",
        Some(p) if below(&p, home.join(".claude")) => "~/.claude",
        Some(p) if below(&p, home) => "elsewhere in the home folder",
        Some(_) => "elsewhere",
    };
    Some(format!("{} in {at}", c.tool))
}

impl Asked {
    fn add(&mut self, c: &Call) {
        if crate::policy::mcp_parts(&c.tool).is_some() {
            return;
        }
        let line = c.target.command.as_ref().and_then(|cmd| {
            cmd.line
                .as_deref()
                .map(|l| crate::shellparse::read_in(l, cmd.shell, cmd.workdir.as_deref()))
        });
        if !is_shell(&c.tool) {
            *self.tools.entry(c.tool.clone()).or_default() += 1;
            return;
        }
        let Some(rd) = line else {
            *self.shapes.entry("no command line").or_default() += 1;
            return;
        };
        let shape = if !rd.complete || rd.dynamic {
            "can't be fully read ($(), variables, …)"
        } else if !rd.writes.is_empty() {
            "writes a file (>, tee, …)"
        } else if rd.commands.len() > 1 {
            "several commands (;, &&, |)"
        } else {
            "one command"
        };
        *self.shapes.entry(shape).or_default() += 1;
        let heads: std::collections::BTreeSet<String> =
            rd.commands.iter().map(|c| head_of(c)).collect();
        for h in heads {
            *self.heads.entry(h).or_default() += 1;
        }
    }
}

fn top_lines(map: &BTreeMap<String, usize>, n: usize) -> String {
    let mut v: Vec<_> = map.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut out = String::new();
    for (k, c) in v.iter().take(n) {
        out.push_str(&format!("  {c:>6}  {k}\n"));
    }
    if v.len() > n {
        out.push_str(&format!("  and {} more\n", v.len() - n));
    }
    out
}

/// `--top N`: what the asked calls were, by command name and shape only.
pub fn top(s: &Scored, n: usize) -> String {
    let a = &s.asked;
    let mut out = String::from("\nWhat asked, by command name only (no paths or arguments):\n");
    out.push_str("\nShell lines that asked, by shape:\n");
    let shapes: BTreeMap<String, usize> =
        a.shapes.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    out.push_str(&top_lines(&shapes, n));
    out.push_str("\nCommands in shell lines that asked (a line counts once per command):\n");
    out.push_str(&top_lines(&a.heads, n));
    if !a.why.is_empty() {
        out.push_str("\nWhat kept calls that no rule covers from being allowed:\n");
        out.push_str(&top_lines(&a.why, n));
    }
    if !a.tools.is_empty() {
        out.push_str("\nOther tools that asked:\n");
        out.push_str(&top_lines(&a.tools, n));
    }
    out
}

/// What `openpet replay` says when it finds nothing: where it looked, what was
/// there, and what to try next.
pub fn nothing_found(claude: &Path, codex: &Path, days: u64) -> String {
    let looked = |label: &str, dir: PathBuf| {
        let state = if !dir.is_dir() {
            "not found".to_string()
        } else {
            match jsonl_under(&dir, days).len() {
                0 => format!("no sessions from the last {days} days"),
                n => format!(
                    "{n} session file{} with no tool calls",
                    if n == 1 { "" } else { "s" }
                ),
            }
        };
        format!("  {label:<12} {}: {state}\n", dir.display())
    };
    let mut out = format!("No tool calls found from the last {days} days. Looked in:\n");
    out.push_str(&looked("Claude Code", claude.join("projects")));
    out.push_str(&looked("Codex", codex.join("sessions")));
    out.push_str(
        "\nGemini CLI sessions aren't read yet. Try `openpet replay --days 90` for a\n\
longer window, set CLAUDE_CONFIG_DIR or CODEX_HOME if your agent keeps its logs\n\
elsewhere, or give your own calls with `--calls FILE`, one JSON object a line:\n\
\x20 {\"tool\": \"Bash\", \"input\": {\"command\": \"git status\"}, \"cwd\": \"/your/project\"}\n",
    );
    out
}

fn pct(n: usize, of: usize) -> String {
    if of == 0 {
        "-".into()
    } else {
        format!("{:.1}%", n as f64 * 100.0 / of as f64)
    }
}

/// The header over the tally lines; 72 columns, so it fits a narrow window.
fn tally_header() -> String {
    format!(
        "  {:<12}{:>7}   {:>14}   {:>14}   {:>14}",
        "", "calls", "allowed", "asked", "blocked"
    )
}

fn tally_line(label: &str, t: Tally) -> String {
    let n = t.total();
    format!(
        "  {label:<12}{n:>7}   {:>7} {:>6}   {:>7} {:>6}   {:>7} {:>6}",
        t.allow,
        pct(t.allow, n),
        t.ask,
        pct(t.ask, n),
        t.deny,
        pct(t.deny, n)
    )
}

pub fn report(calls: &[Call], name: &str, s: &Scored, examples: bool) -> String {
    let mut out = String::new();
    let sessions: HashSet<_> = calls.iter().map(|c| (c.source, &c.session)).collect();
    let mut by_source: BTreeMap<&str, usize> = BTreeMap::new();
    for c in calls {
        *by_source.entry(c.source).or_default() += 1;
    }
    let sources = by_source
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    out.push_str(&format!(
        "Replayed {} from {} ({sources}) through {name}.\nNothing was run and nothing was written to the audit log.\n\n",
        plural(calls.len(), "tool call", "tool calls"),
        plural(sessions.len(), "session", "sessions")
    ));
    out.push_str(&tally_header());
    out.push('\n');
    out.push_str(&tally_line("all calls", s.all));
    out.push('\n');
    out.push_str(&tally_line("shell calls", s.shell));
    if s.mcp.total() > 0 {
        out.push('\n');
        out.push_str(&tally_line("MCP calls", s.mcp));
    }
    out.push_str("\n\nWhich rules decided, most used first:\n");
    let mut rules: Vec<_> = s.by_rule.iter().collect();
    rules.sort_by(|a, b| b.1.1.cmp(&a.1.1).then(a.0.cmp(b.0)));
    for (rule, (d, n, first)) in rules {
        out.push_str(&format!("  {:<6} {:>6}  {rule}", d.as_str(), n));
        if examples {
            out.push_str(&format!("   e.g. {}", crate::util::one_line(first, 70)));
        }
        out.push('\n');
    }
    if !s.by_mcp.is_empty() {
        out.push_str(
            "\nMCP tools, most used first (an `mcp` rule in your policy can allow the reads):\n",
        );
        let mut tools: Vec<_> = s.by_mcp.iter().collect();
        tools.sort_by(|a, b| b.1.total().cmp(&a.1.total()).then(a.0.cmp(b.0)));
        for (name, t) in tools.iter().take(MCP_SHOWN) {
            out.push_str(&format!(
                "  {:>6}  {name}   allowed {}, asked {}, blocked {}\n",
                t.total(),
                t.allow,
                t.ask,
                t.deny
            ));
        }
        if tools.len() > MCP_SHOWN {
            out.push_str(&format!("  and {} more\n", tools.len() - MCP_SHOWN));
        }
    }
    out.push_str("\nNext:\n");
    if !examples {
        out.push_str(
            "  openpet replay --examples    one call for each rule (keep it to yourself)\n",
        );
    }
    out.push_str(
        "  openpet explain \"COMMAND\"    why a call is allowed, asked about or blocked\n",
    );
    out.push_str("  openpet replay --packs git   what a rule pack would add (`openpet packs`)\n");
    out.push_str("  openpet install              turn the guard on for this project\n");
    out.push_str("  openpet mode watch-only      log what it would do first, block nothing\n");
    out
}

const MCP_SHOWN: usize = 25;

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "openpet-replay-{name}-{}",
            crate::util::now_unix_ms()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reads_claude_tool_calls_once() {
        let root = tmp("claude");
        let dir = root.join("projects").join("p");
        fs::create_dir_all(&dir).unwrap();
        let line = r#"{"type":"assistant","sessionId":"s1","cwd":"/w","message":{"content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"cargo test"}}]}}"#;
        // The same message logged twice counts once.
        fs::write(dir.join("a.jsonl"), format!("{line}\n{line}\n")).unwrap();
        let calls = read_claude(&root, 3650);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target.subject, "cargo test");
        assert_eq!(calls[0].cwd, "/w");
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn reads_codex_function_calls() {
        let root = tmp("codex");
        let dir = root.join("sessions").join("2026");
        fs::create_dir_all(&dir).unwrap();
        let text = [
            r#"{"type":"session_meta","payload":{"cwd":"/w"}}"#,
            r#"{"type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"git\",\"status\"]}"}}"#,
        ]
        .join("\n");
        fs::write(dir.join("r.jsonl"), text).unwrap();
        let calls = read_codex(&root, 3650);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].tool, "shell");
        assert_eq!(calls[0].target.subject, "git status");
        assert_eq!(calls[0].cwd, "/w");
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn scores_with_the_policy() {
        let calls = vec![
            Call {
                source: "file",
                session: "s".into(),
                cwd: "/w".into(),
                tool: "Bash".into(),
                target: Target::of("Bash", &serde_json::json!({"command": "cargo test"})),
            },
            Call {
                source: "file",
                session: "s".into(),
                cwd: "/w".into(),
                tool: "Bash".into(),
                target: Target::of(
                    "Bash",
                    &serde_json::json!({"command": "git push origin main"}),
                ),
            },
            Call {
                source: "file",
                session: "s".into(),
                cwd: "/w".into(),
                tool: "Read".into(),
                target: Target::of("Read", &serde_json::json!({"file_path": "/w/README.md"})),
            },
        ];
        let s = score(&Policy::builtin(), &Paths::new("/h".into()), &calls);
        assert_eq!((s.all.allow, s.all.ask, s.all.deny), (2, 1, 0));
        assert_eq!(s.shell.total(), 2);
        assert_eq!(s.by_rule["publish"].1, 1);
    }

    #[test]
    fn report_fits_a_narrow_window_and_says_what_next() {
        let calls = vec![Call {
            source: "file",
            session: "s".into(),
            cwd: "/w".into(),
            tool: "Bash".into(),
            target: Target::of("Bash", &serde_json::json!({"command": "cargo test"})),
        }];
        let s = score(&Policy::builtin(), &Paths::new("/h".into()), &calls);
        let text = report(&calls, "test", &s, false);
        let wide: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("calls") && l.chars().count() > 80)
            .collect();
        assert!(wide.is_empty(), "{wide:?}");
        assert!(text.contains("allowed"), "{text}");
        assert!(text.contains("Next:"), "{text}");
        assert!(text.contains("openpet replay --examples"), "{text}");
        // Asked for examples already: don't suggest them again.
        let text = report(&calls, "test", &s, true);
        assert!(!text.contains("openpet replay --examples"), "{text}");
    }

    #[test]
    fn nothing_found_says_where_it_looked() {
        let root = tmp("empty");
        let claude = root.join("claude");
        fs::create_dir_all(claude.join("projects").join("p")).unwrap();
        // An old session: outside the window.
        let old = claude.join("projects").join("p").join("old.jsonl");
        fs::write(&old, "{}\n").unwrap();
        let long_ago = SystemTime::now() - Duration::from_secs(400 * 86_400);
        File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        let text = nothing_found(&claude, &root.join("codex"), 30);
        assert!(
            text.contains("No tool calls found from the last 30 days"),
            "{text}"
        );
        assert!(text.contains("no sessions from the last 30 days"), "{text}");
        assert!(text.contains("Codex"), "{text}");
        assert!(text.contains("not found"), "{text}");
        assert!(text.contains("--days 90"), "{text}");
        assert!(text.contains("--calls FILE"), "{text}");
        // In the window but with no tool calls.
        let text = nothing_found(&claude, &root.join("codex"), 3650);
        assert!(text.contains("1 session file with no tool calls"), "{text}");
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn why_shows_nothing_of_the_call() {
        let paths = Paths::new("/nonexistent/openpet".into());
        let policy = Policy::builtin();
        for (tool, c) in [
            (
                "PowerShell",
                "Get-ChildItem | /home/me/zeus-secret/tool.exe zeus",
            ),
            ("PowerShell", r"ls | C:\zeus\tool.exe"),
            ("Bash", "/opt/zeus/run --token=zeus"),
            ("Bash", "git log --output=zeus"),
            ("Bash", "grep -ezeussecret x"),
            ("Bash", "cat /zeus/x"),
            ("Bash", "zeus=1 zeus zeus"),
            ("Bash", "cat $zeus"),
            ("Bash", "cd /zeus && ls"),
            ("Bash", "awk '{zeus|x}' zeus"),
        ] {
            let call = Call {
                source: "test",
                session: "s".into(),
                cwd: "/w".into(),
                tool: tool.into(),
                target: Target::of(tool, &serde_json::json!({"command": c})),
            };
            let scope = Scope::new(&paths, "/w");
            let why = why(&policy, &call, &scope).unwrap_or_default();
            assert!(!why.is_empty(), "{c}");
            assert!(!why.contains("zeus"), "{c}: {why}");
        }
    }

    #[test]
    fn scores_mcp_calls_from_history() {
        let root = tmp("mcp");
        let dir = root.join("projects").join("p");
        fs::create_dir_all(&dir).unwrap();
        let line = |id: &str, name: &str| {
            format!(
                r#"{{"type":"assistant","sessionId":"s1","cwd":"/w","message":{{"content":[{{"type":"tool_use","id":"{id}","name":"{name}","input":{{"owner":"o","repo":"r"}}}}]}}}}"#
            )
        };
        fs::write(
            dir.join("a.jsonl"),
            [
                line("1", "mcp__github__get_issue"),
                line("2", "mcp__github__get_issue"),
                line("3", "mcp__github__create_issue"),
                line("4", "Bash"),
            ]
            .join("\n"),
        )
        .unwrap();
        let calls = read_claude(&root, 3650);
        assert_eq!(calls.len(), 4);
        let reads = "[[rule]]\nid = \"gh\"\ndecision = \"allow\"\nmcp = { server = \"github\" }\nreason = \"r\"\n";
        let p = Policy::parse(&format!("{}\n{reads}", crate::policy::DEFAULT_POLICY)).unwrap();
        let s = score(&p, &Paths::new("/h".into()), &calls);
        assert_eq!((s.mcp.allow, s.mcp.ask, s.mcp.deny), (2, 1, 0));
        assert_eq!(s.by_mcp["github/get_issue"].allow, 2);
        assert_eq!(s.by_rule["mcp-writes"].1, 1);
        let text = report(&calls, "test", &s, false);
        assert!(text.contains("MCP calls"), "{text}");
        assert!(
            text.contains("github/get_issue   allowed 2, asked 0, blocked 0"),
            "{text}"
        );
        fs::remove_dir_all(root).ok();
    }
}
