//! The command line as a new user meets it: help, typos, unsupported agents.
//! Each test runs the real binary with its own empty home folders, so nothing
//! on the machine that runs the tests is read or changed.

use std::path::PathBuf;
use std::process::{Command, Output};

fn sandbox(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "openpet-cli-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn openpet(dir: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_openpet"))
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("OPENPET_HOME", dir.join(".openpet"))
        .env("CLAUDE_CONFIG_DIR", dir.join(".claude"))
        .env("CODEX_HOME", dir.join(".codex"))
        .output()
        .expect("openpet runs")
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn help_starts_with_what_reads_only() {
    let d = sandbox("help");
    let o = openpet(&d, &["--help"]);
    let (out, _) = text(&o);
    assert!(o.status.success());
    let start = out.find("START HERE").expect("a start section");
    assert!(start < out.find("openpet install").unwrap(), "{out}");
    assert!(out.contains("openpet replay"), "{out}");
}

#[test]
fn help_for_one_command() {
    let d = sandbox("help1");
    for args in [&["help", "replay"][..], &["replay", "--help"][..]] {
        let o = openpet(&d, args);
        let (out, _) = text(&o);
        assert!(o.status.success(), "{args:?}");
        assert!(out.starts_with("  openpet replay"), "{args:?}: {out}");
        assert!(!out.contains("openpet install"), "{args:?}: {out}");
    }
}

#[test]
fn a_typo_gets_a_suggestion() {
    let d = sandbox("typo");
    let o = openpet(&d, &["replya"]);
    let (_, err) = text(&o);
    assert_eq!(o.status.code(), Some(2));
    assert!(err.contains("Did you mean `openpet replay`?"), "{err}");

    let o = openpet(&d, &["replay", "--dayz", "3"]);
    let (_, err) = text(&o);
    assert_eq!(o.status.code(), Some(2));
    assert!(err.contains("Did you mean `--days`?"), "{err}");
}

#[test]
fn a_missing_value_is_an_error_not_ignored() {
    let d = sandbox("value");
    // Before, `verify --expect` with no head checked nothing and printed ✓.
    let o = openpet(&d, &["verify", "--expect"]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(2), "{out}");
    assert!(err.contains("`--expect` needs a value"), "{err}");
    // And `verify --export` with no file fell through to checking the log.
    let o = openpet(&d, &["verify", "--export"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn unsupported_agents_are_named() {
    let d = sandbox("agent");
    // Before, `hooks cursor` quietly printed Claude Code's settings.
    let o = openpet(&d, &["hooks", "cursor"]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(2));
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("claude, codex, gemini"), "{err}");

    let o = openpet(&d, &["install", "cursor", "--dry-run"]);
    let (_, err) = text(&o);
    assert_eq!(o.status.code(), Some(2));
    assert!(err.contains("isn't an agent openpet supports"), "{err}");
    assert!(!d.join(".claude").exists());
}

#[test]
fn supported_agents_still_print_hooks() {
    let d = sandbox("hooks");
    for agent in ["claude", "codex", "gemini"] {
        let o = openpet(&d, &["hooks", agent]);
        let (out, _) = text(&o);
        assert!(o.status.success(), "{agent}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("hooks prints JSON");
        assert!(v.get("hooks").is_some(), "{agent}: {out}");
    }
}
