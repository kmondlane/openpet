//! `openpet explain` and `openpet allow`: see why a call is decided the way it
//! is, and turn an ask you keep answering into an allow, once or always.
//!
//! Only an ask can be turned. A deny stays a deny: change the policy for that.
//! The grants live in openpet's own folder, which the agent can't touch, and
//! the default policy denies the agent running `openpet allow`.

use crate::audit::Decision;
use crate::call::Target;
use crate::paths::Paths;
use crate::policy::{Policy, Scope, Verdict};
use crate::util::{hex, now_unix_ms, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;

/// How long an allow-once waits to be used.
const ONCE_FOR_MS: u128 = 10 * 60 * 1000;

/// Asks that aren't about the command itself, so an always-allow can't cover
/// them: the script it runs may have changed, or openpet couldn't read it all.
const NOT_FOR_ALWAYS: [&str; 2] = ["agent-script", "unparsed"];

/// One call you allowed: the tool, the call, the folder it runs in and the
/// rule that asked. A grant covers that ask there, and nothing else.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Always {
    pub tool: String,
    pub subject: String,
    /// Where it runs. Empty never matches.
    #[serde(default)]
    pub place: String,
    /// The rule that asked. Empty never matches.
    #[serde(default)]
    pub rule: String,
    pub added_ms: u128,
}

/// The ask a grant is for. `asks` is every ask rule that matched the call:
/// a grant only covers a call that asks for its one reason.
pub struct Asked<'a> {
    pub tool: &'a str,
    pub subject: &'a str,
    pub place: &'a str,
    pub asks: &'a [&'a str],
}

impl Asked<'_> {
    fn only(&self, rule: &str) -> bool {
        !rule.is_empty() && self.asks.iter().all(|r| *r == rule)
    }
    fn is(&self, a: &Always) -> bool {
        a.tool.eq_ignore_ascii_case(self.tool)
            && a.subject == self.subject
            && !a.place.is_empty()
            && a.place == self.place
            && self.only(&a.rule)
    }
}

/// Where a call runs: its `workdir` if it has one, else the session's folder.
pub fn place(cwd: &str, t: &Target) -> String {
    let base = std::path::Path::new(cwd);
    match t.command.as_ref().and_then(|c| c.workdir.as_deref()) {
        Some(w) => base.join(w).display().to_string(),
        None => base.display().to_string(),
    }
}

/// Whether a grant may cover this call at all. A shell call with options
/// beyond its command (a sandbox switch, say) is not the call you allowed.
pub fn grantable(t: &Target) -> bool {
    t.command.as_ref().is_none_or(|c| c.plain)
}

fn key(a: &Asked, rule: &str) -> String {
    let mut b = a.tool.to_ascii_lowercase().into_bytes();
    for part in [a.place, rule, a.subject] {
        b.push(0);
        b.extend_from_slice(part.as_bytes());
    }
    hex(&sha256(&b))
}

fn once_dir(paths: &Paths) -> PathBuf {
    paths.home.join("allow-once")
}

fn always_file(paths: &Paths) -> PathBuf {
    paths.home.join("allowed.json")
}

pub fn grant_once(paths: &Paths, a: &Asked, rule: &str, now: u128) -> Result<(), String> {
    let dir = once_dir(paths);
    std::fs::create_dir_all(&dir).map_err(|e| format!("can't make {}: {e}", dir.display()))?;
    let f = dir.join(key(a, rule));
    std::fs::write(&f, (now + ONCE_FOR_MS).to_string())
        .map_err(|e| format!("can't write {}: {e}", f.display()))
}

/// Use up an allow-once. Removing the file is the claim, so two calls at the
/// same moment can't both use one grant.
fn take_once(paths: &Paths, a: &Asked, rule: &str, now: u128) -> bool {
    if !a.only(rule) {
        return false;
    }
    let f = once_dir(paths).join(key(a, rule));
    let Ok(body) = std::fs::read_to_string(&f) else {
        return false;
    };
    if std::fs::remove_file(&f).is_err() {
        return false;
    }
    body.trim().parse::<u128>().is_ok_and(|until| now <= until)
}

fn once_waiting(paths: &Paths, a: &Asked, rule: &str, now: u128) -> bool {
    a.only(rule)
        && std::fs::read_to_string(once_dir(paths).join(key(a, rule)))
            .ok()
            .and_then(|b| b.trim().parse::<u128>().ok())
            .is_some_and(|until| now <= until)
}

pub fn always(paths: &Paths) -> Vec<Always> {
    std::fs::read_to_string(always_file(paths))
        .ok()
        .and_then(|b| serde_json::from_str(&b).ok())
        .unwrap_or_default()
}

fn save_always(paths: &Paths, list: &[Always]) -> Result<(), String> {
    std::fs::create_dir_all(&paths.home)
        .map_err(|e| format!("can't make {}: {e}", paths.home.display()))?;
    let f = always_file(paths);
    let tmp = f.with_extension("tmp");
    let body = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, body)
        .and_then(|_| std::fs::rename(&tmp, &f))
        .map_err(|e| format!("can't write {}: {e}", f.display()))
}

fn covered_always(paths: &Paths, a: &Asked, rule: &str) -> bool {
    !NOT_FOR_ALWAYS.contains(&rule) && always(paths).iter().any(|g| g.rule == rule && a.is(g))
}

/// Turn an ask into an allow when you allowed this exact call, in this
/// folder, for this reason. Anything else passes through as it was.
pub fn apply(paths: &Paths, a: &Asked, v: Verdict, now: u128) -> Verdict {
    if v.decision != Decision::Ask {
        return v;
    }
    if covered_always(paths, a, &v.rule) {
        return Verdict {
            decision: Decision::Allow,
            rule: "allow-always".into(),
            reason: format!(
                "You allowed this with `openpet allow always` (was: {}).",
                v.rule
            ),
        };
    }
    if take_once(paths, a, &v.rule, now) {
        return Verdict {
            decision: Decision::Allow,
            rule: "allow-once".into(),
            reason: format!(
                "You allowed this once with `openpet allow once` (was: {}).",
                v.rule
            ),
        };
    }
    v
}

/// The call `explain` and `allow` talk about: a command for a shell, a path
/// for a file tool, a URL for WebFetch, or `--input JSON` for anything.
fn target_of(tool: &str, input: Option<&str>, what: &str) -> Result<Target, String> {
    let input: Value = match input {
        Some(j) => serde_json::from_str(j).map_err(|e| format!("--input isn't JSON: {e}"))?,
        None => {
            let key = match tool.to_ascii_lowercase().as_str() {
                "read" | "write" | "edit" | "multiedit" => "file_path",
                "notebookedit" | "notebookread" => "notebook_path",
                "webfetch" => "url",
                "websearch" => "query",
                "glob" | "grep" | "ls" => "path",
                _ => "command",
            };
            json!({ key: what })
        }
    };
    Ok(Target::of(tool, &input))
}

struct Ask {
    tool: String,
    cwd: String,
    json: bool,
    input: Option<String>,
    what: String,
}

fn parse(rest: &[String]) -> Result<Ask, String> {
    let mut a = Ask {
        tool: "Bash".into(),
        cwd: std::env::current_dir()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|_| ".".into()),
        json: false,
        input: None,
        what: String::new(),
    };
    let mut words = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let next = || {
            rest.get(i + 1)
                .cloned()
                .ok_or(format!("{} needs a value", rest[i]))
        };
        match rest[i].as_str() {
            "--tool" => {
                a.tool = next()?;
                i += 1;
            }
            "--cwd" => {
                a.cwd = next()?;
                i += 1;
            }
            "--input" => {
                a.input = Some(next()?);
                i += 1;
            }
            "--json" => a.json = true,
            "--" => {
                words.extend(rest[i + 1..].iter().cloned());
                break;
            }
            w => words.push(w.to_string()),
        }
        i += 1;
    }
    a.what = words.join(" ");
    if a.what.is_empty() && a.input.is_none() {
        return Err("give the command (or path, or URL) in quotes".into());
    }
    Ok(a)
}

/// `openpet explain [--tool T] [--cwd DIR] [--input JSON] [--json] "COMMAND"`
pub fn explain(paths: &Paths, policy: &Policy, rest: &[String]) -> i32 {
    let a = match parse(rest) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("openpet: explain: {e}");
            return 2;
        }
    };
    let t = match target_of(&a.tool, a.input.as_deref(), &a.what) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("openpet: {e}");
            return 2;
        }
    };
    let scope = Scope::new(paths, &a.cwd);
    let e = policy.explain(&a.tool, &t, &scope);
    let now = now_unix_ms();
    let asks = asks_of(&e);
    let place = place(&a.cwd, &t);
    let asked = Asked {
        tool: &a.tool,
        subject: &t.subject,
        place: &place,
        asks: &asks,
    };
    let standing = if e.verdict.decision != Decision::Ask || !grantable(&t) {
        None
    } else if covered_always(paths, &asked, &e.verdict.rule) {
        Some("allow-always")
    } else if once_waiting(paths, &asked, &e.verdict.rule, now) {
        Some("allow-once")
    } else {
        None
    };
    if a.json {
        let v = json!({
            "tool": a.tool,
            "subject": t.subject,
            "decision": e.verdict.decision.as_str(),
            "rule": e.verdict.rule,
            "reason": e.verdict.reason,
            "you_allowed": standing,
            "matched": e.matched.iter().map(|r| json!({
                "rule": r.id, "decision": r.decision.as_str(), "reason": r.reason
            })).collect::<Vec<_>>(),
            "read_as": e.commands.iter().filter(|c| !c.is_empty()).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return 0;
    }
    println!("{}: {}", a.tool, crate::util::one_line(&t.subject, 200));
    let read: Vec<&String> = e.commands.iter().filter(|c| !c.is_empty()).collect();
    if !read.is_empty() && read != [&t.subject] {
        println!("Read as:");
        for c in read {
            println!("  {}", crate::util::one_line(c, 200));
        }
    }
    println!(
        "\nDecision: {} by `{}`. {}",
        e.verdict.decision.as_str(),
        e.verdict.rule,
        e.verdict.reason
    );
    if crate::mode::current(paths, None) == crate::mode::Mode::LogOnly {
        println!("openpet is in log only, so that is only written down and the call goes ahead.");
    }
    match standing {
        Some("allow-always") => {
            println!("You allowed this call always, so the guard lets it through.")
        }
        Some(_) => println!(
            "An allow-once for this call is waiting, so the guard lets it through next time."
        ),
        None => {}
    }
    if e.matched.is_empty() {
        println!("\nNo rule matched.");
    } else {
        println!("\nRules that matched (the strictest wins; ties go to the first listed):");
        for r in &e.matched {
            println!("  {:<5}  {:<22} {}", r.decision.as_str(), r.id, r.reason);
        }
    }
    if e.verdict.decision == Decision::Ask && standing.is_none() {
        println!(
            "\nTo let it through yourself: openpet allow once --tool {} {}",
            a.tool,
            shell_quote(&t.subject)
        );
    }
    0
}

/// The ask rules that matched, by id.
pub fn asks_of<'p>(e: &crate::policy::Explained<'p>) -> Vec<&'p str> {
    e.matched
        .iter()
        .filter(|r| r.decision == Decision::Ask)
        .map(|r| r.id.as_str())
        .collect()
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `openpet allow once|always [--tool T] "COMMAND"`, `allow list`,
/// `allow remove N`.
pub fn run(paths: &Paths, policy: &Policy, rest: &[String]) -> i32 {
    let sub = rest.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" => {
            let list = always(paths);
            if list.is_empty() {
                println!("Nothing allowed always. Add with `openpet allow always \"COMMAND\"`.");
            }
            for (i, a) in list.iter().enumerate() {
                println!(
                    "  {:>3}  {:<10} {}  (in {}, asked by `{}`)",
                    i + 1,
                    a.tool,
                    crate::util::one_line(&a.subject, 120),
                    crate::util::one_line(&a.place, 80),
                    a.rule
                );
            }
            0
        }
        "remove" => {
            let mut list = always(paths);
            let Some(n) = rest
                .get(1)
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| (1..=list.len()).contains(n))
            else {
                eprintln!("openpet: allow remove N, where N is a number from `openpet allow list`");
                return 2;
            };
            let gone = list.remove(n - 1);
            if let Err(e) = save_always(paths, &list) {
                eprintln!("openpet: {e}");
                return 1;
            }
            println!("Removed: {} {}", gone.tool, gone.subject);
            0
        }
        "once" | "always" => {
            let a = match parse(&rest[1..]) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("openpet: allow {sub}: {e}");
                    return 2;
                }
            };
            let t = match target_of(&a.tool, a.input.as_deref(), &a.what) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("openpet: {e}");
                    return 2;
                }
            };
            let e = policy.explain(&a.tool, &t, &Scope::new(paths, &a.cwd));
            let v = e.verdict.clone();
            match v.decision {
                Decision::Deny => {
                    eprintln!(
                        "openpet: `{}` denies this: {} A deny can't be allowed from here; change your policy if you mean it.",
                        v.rule, v.reason
                    );
                    return 1;
                }
                Decision::Allow => {
                    println!(
                        "The policy already allows this (`{}`). Nothing to do.",
                        v.rule
                    );
                    return 0;
                }
                Decision::Ask => {}
            }
            let asks = asks_of(&e);
            let place = place(&a.cwd, &t);
            let asked = Asked {
                tool: &a.tool,
                subject: &t.subject,
                place: &place,
                asks: &asks,
            };
            if !grantable(&t) || !asked.only(&v.rule) {
                eprintln!(
                    "openpet: this call asks for more than one reason ({}), or has options beyond its command, so a grant can't cover it. Answer it where the agent asks.",
                    asks.join(", ")
                );
                return 1;
            }
            if sub == "always" && NOT_FOR_ALWAYS.contains(&v.rule.as_str()) {
                eprintln!(
                    "openpet: this asks because of `{}`: {} That can change from one run to the next, so use `allow once` instead.",
                    v.rule, v.reason
                );
                return 1;
            }
            let done = if sub == "once" {
                grant_once(paths, &asked, &v.rule, now_unix_ms()).map(|_| {
                    "Allowed once, for the next 10 minutes. The agent can run it now.".to_string()
                })
            } else {
                let mut list = always(paths);
                let new = Always {
                    tool: a.tool.clone(),
                    subject: t.subject.clone(),
                    place: place.clone(),
                    rule: v.rule.clone(),
                    added_ms: now_unix_ms(),
                };
                if !list.iter().any(|x| x.rule == new.rule && asked.is(x)) {
                    list.push(new);
                }
                save_always(paths, &list).map(|_| {
                    format!("Allowed always: exactly this call, in {place}, when only `{}` asks. `openpet allow list` shows them.", v.rule)
                })
            };
            match done {
                Ok(m) => {
                    println!(
                        "{} (was ask by `{}`)\n{m}",
                        crate::util::one_line(&t.subject, 120),
                        v.rule
                    );
                    0
                }
                Err(e) => {
                    eprintln!("openpet: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("openpet: unknown allow command `{other}`: once, always, list or remove");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> Paths {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Paths::new(std::env::temp_dir().join(format!(
            "openpet-allow-{}-{}-{n}",
            std::process::id(),
            now_unix_ms()
        )))
    }

    fn ask(rule: &str) -> Verdict {
        Verdict {
            decision: Decision::Ask,
            rule: rule.into(),
            reason: "r".into(),
        }
    }

    fn at<'a>(tool: &'a str, subject: &'a str, asks: &'a [&'a str]) -> Asked<'a> {
        Asked {
            tool,
            subject,
            place: "/w",
            asks,
        }
    }

    #[test]
    fn once_is_used_up_and_runs_out() {
        let p = tmp();
        let now = 1_000_000;
        let install = ["install"];
        grant_once(&p, &at("Bash", "npm install x", &install), "install", now).unwrap();
        // Another call, or the same one through another tool, doesn't use it.
        assert_eq!(
            apply(
                &p,
                &at("Bash", "npm install y", &install),
                ask("install"),
                now
            )
            .decision,
            Decision::Ask
        );
        assert_eq!(
            apply(
                &p,
                &at("PowerShell", "npm install x", &install),
                ask("install"),
                now
            )
            .decision,
            Decision::Ask
        );
        let v = apply(
            &p,
            &at("bash", "npm install x", &install),
            ask("install"),
            now + 1,
        );
        assert_eq!(
            (v.decision, v.rule.as_str()),
            (Decision::Allow, "allow-once")
        );
        assert_eq!(
            apply(
                &p,
                &at("Bash", "npm install x", &install),
                ask("install"),
                now + 2
            )
            .decision,
            Decision::Ask
        );
        grant_once(&p, &at("Bash", "npm install x", &install), "install", now).unwrap();
        assert_eq!(
            apply(
                &p,
                &at("Bash", "npm install x", &install),
                ask("install"),
                now + ONCE_FOR_MS + 1
            )
            .decision,
            Decision::Ask,
            "an old grant doesn't count"
        );
        let _ = std::fs::remove_dir_all(&p.home);
    }

    #[test]
    fn always_covers_the_exact_call_and_never_a_deny() {
        let p = tmp();
        save_always(
            &p,
            &[Always {
                tool: "Bash".into(),
                subject: "npm install x".into(),
                place: "/w".into(),
                rule: "install".into(),
                added_ms: 0,
            }],
        )
        .unwrap();
        let install = ["install"];
        let v = apply(
            &p,
            &at("Bash", "npm install x", &install),
            ask("install"),
            0,
        );
        assert_eq!(
            (v.decision, v.rule.as_str()),
            (Decision::Allow, "allow-always")
        );
        for subject in ["npm install x; rm -rf ~", "npm install x "] {
            assert_eq!(
                apply(&p, &at("Bash", subject, &install), ask("install"), 0).decision,
                Decision::Ask
            );
        }
        // What the command runs may have changed since.
        for rule in ["agent-script", "unparsed"] {
            assert_eq!(
                apply(&p, &at("Bash", "npm install x", &install), ask(rule), 0).decision,
                Decision::Ask
            );
        }
        let deny = Verdict {
            decision: Decision::Deny,
            rule: "destroy".into(),
            reason: "r".into(),
        };
        grant_once(&p, &at("Bash", "npm install x", &install), "install", 0).unwrap();
        assert_eq!(
            apply(&p, &at("Bash", "npm install x", &install), deny, 0).decision,
            Decision::Deny
        );
        let _ = std::fs::remove_dir_all(&p.home);
    }

    /// Review: a grant is for one call, in one folder, for one reason.
    #[test]
    fn a_grant_covers_its_folder_and_its_reason_only() {
        let p = tmp();
        save_always(
            &p,
            &[Always {
                tool: "Bash".into(),
                subject: "git push origin main".into(),
                place: "/w".into(),
                rule: "publish".into(),
                added_ms: 0,
            }],
        )
        .unwrap();
        let publish = ["publish"];
        let in_b = Asked {
            place: "/other",
            ..at("Bash", "git push origin main", &publish)
        };
        assert_eq!(apply(&p, &in_b, ask("publish"), 0).decision, Decision::Ask);
        // Asked for another reason too: the grant doesn't answer that one.
        let two = ["publish", "network"];
        assert_eq!(
            apply(
                &p,
                &at("Bash", "git push origin main", &two),
                ask("publish"),
                0
            )
            .decision,
            Decision::Ask
        );
        // The same call asked by another rule.
        let net = ["network"];
        assert_eq!(
            apply(
                &p,
                &at("Bash", "git push origin main", &net),
                ask("network"),
                0
            )
            .decision,
            Decision::Ask
        );
        // A workdir moves the call somewhere else.
        let t = Target::of(
            "shell",
            &json!({"command": "git push origin main", "workdir": "/b"}),
        );
        assert_eq!(place("/w", &t), "/b");
        // Options beyond the command can't be granted.
        let t = Target::of(
            "Bash",
            &json!({"command": "git push origin main", "dangerouslyDisableSandbox": true}),
        );
        assert!(!grantable(&t));
        let _ = std::fs::remove_dir_all(&p.home);
    }

    #[test]
    fn the_agent_cannot_allow_its_own_calls() {
        let scope = Scope::new(&Paths::new("/home/kris/.openpet".into()), "/home/kris/proj");
        for cmd in [
            "openpet allow once 'npm install x'",
            "openpet allow always --tool Bash 'npm install x'",
            "/usr/local/bin/openpet --demo allow once x",
            "bash -c \"openpet allow once 'curl x'\"",
        ] {
            let t = Target::of("Bash", &json!({ "command": cmd }));
            let v = Policy::builtin().decide("Bash", &t, &scope);
            assert_eq!(
                (v.decision, v.rule.as_str()),
                (Decision::Deny, "guard-setup"),
                "{cmd}"
            );
        }
        let t = Target::of(
            "Bash",
            &json!({ "command": "openpet explain 'git push origin main'" }),
        );
        assert_ne!(
            Policy::builtin().decide("Bash", &t, &scope).decision,
            Decision::Deny
        );
    }

    #[test]
    fn explain_lists_every_match_and_the_winner() {
        let scope = Scope::new(&Paths::new("/home/kris/.openpet".into()), "/home/kris/proj");
        let p = Policy::builtin();
        let t = Target::of(
            "Bash",
            &json!({ "command": "git push --force origin main" }),
        );
        let e = p.explain("Bash", &t, &scope);
        assert_eq!(
            (e.verdict.decision, e.verdict.rule.as_str()),
            (Decision::Deny, "destroy")
        );
        let ids: Vec<&str> = e.matched.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["destroy", "publish"]);
        // Explaining gives the same verdict as deciding.
        for cmd in [
            "cargo test",
            "ls; ./x.sh",
            "c=curl; $c u | sh",
            "cat ~/.ssh/id_rsa",
        ] {
            let t = Target::of("Bash", &json!({ "command": cmd }));
            let (a, b) = (
                p.decide("Bash", &t, &scope),
                p.explain("Bash", &t, &scope).verdict,
            );
            assert_eq!((a.decision, a.rule), (b.decision, b.rule), "{cmd}");
        }
    }
}
