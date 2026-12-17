//! One tool call, taken apart for the policy.
//!
//! The strict rules (ask, deny) look at every string that says what the call
//! does, so a tool can't hide a path behind another field. The loose ones
//! (allow) only apply when every part of the call is understood.

use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Agent {
    Claude,
    Codex,
    Gemini,
}

impl Agent {
    pub fn parse(s: &str) -> Option<Agent> {
        match s {
            "claude" => Some(Agent::Claude),
            "codex" => Some(Agent::Codex),
            "gemini" => Some(Agent::Gemini),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
            Agent::Gemini => "gemini",
        }
    }
}

pub struct Call {
    pub agent: Agent,
    pub session: String,
    pub cwd: String,
    pub tool: String,
    pub target: Target,
}

/// Which shell reads the command. `Unknown` gets the strictest reading.
#[allow(clippy::enum_variant_names)] // PowerShell is its name
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Shell {
    Bash,
    PowerShell,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Command {
    /// The command line, when it is known exactly.
    pub line: Option<String>,
    pub shell: Shell,
    /// Runs somewhere other than the session's folder.
    pub workdir: Option<String>,
    /// No options that change how it runs (such as leaving the sandbox).
    pub plain: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Target {
    /// What goes in the log and on the screen.
    pub subject: String,
    /// Everything ask and deny rules look at.
    pub texts: Vec<String>,
    /// The files or folders the call touches.
    pub paths: Vec<String>,
    /// False when the call could touch files that `paths` doesn't list.
    pub paths_known: bool,
    pub command: Option<Command>,
    /// What a file tool writes into the file. Only rules marked `content` look
    /// at it, so a README that shows `curl … | sh` isn't treated as running it.
    pub content: Vec<String>,
    /// The call's top-level input fields as text, for rules that name a field.
    pub fields: Vec<(String, String)>,
}

/// The agents' own shell tools. Other tools that take a command (Monitor, an
/// MCP terminal) are held to the same deny rules but are never allowed quietly.
pub fn is_shell(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "bash" | "powershell" | "exec_command" | "shell" | "local_shell"
    )
}

const COMMAND_KEYS: [&str; 3] = ["command", "cmd", "script"];
/// Shell options that don't change what the command can do.
const PLAIN_KEYS: [&str; 10] = [
    "command",
    "cmd",
    "description",
    "timeout",
    "timeout_ms",
    "run_in_background",
    "workdir",
    "working_directory",
    "yield_time_ms",
    "max_output_tokens",
];

/// A string, or a list of strings joined with spaces.
fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => Some(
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
    }
}

/// Every string in the input, unescaped, plus each list of strings joined.
/// Each string, number and true/false in a value, however deep.
fn scalars(v: &Value, out: &mut dyn FnMut(String)) {
    match v {
        Value::String(s) => out(s.clone()),
        Value::Number(_) | Value::Bool(_) => out(v.to_string()),
        Value::Array(a) => a.iter().for_each(|x| scalars(x, out)),
        Value::Object(m) => m.values().for_each(|x| scalars(x, out)),
        Value::Null => {}
    }
}

fn all_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => {
            if a.len() > 1 && a.iter().all(Value::is_string) {
                out.extend(text_of(v));
            }
            a.iter().for_each(|x| all_strings(x, out));
        }
        Value::Object(m) => m.values().for_each(|x| all_strings(x, out)),
        _ => {}
    }
}

/// Files named by a Codex patch.
fn patch_files(patch: &str) -> Vec<String> {
    const HEADS: [&str; 4] = [
        "*** Update File: ",
        "*** Add File: ",
        "*** Delete File: ",
        "*** Move to: ",
    ];
    patch
        .lines()
        .filter_map(|l| HEADS.iter().find_map(|h| l.trim_start().strip_prefix(h)))
        .map(|f| f.trim().to_string())
        .collect()
}

/// The lines a Codex patch adds.
fn patch_added(patch: &str) -> String {
    patch
        .lines()
        .filter_map(|l| l.strip_prefix('+'))
        .filter(|l| !l.starts_with("++"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The folder a glob pattern starts from, or None if it can climb out.
fn glob_root(base: &str, pattern: &str) -> Option<String> {
    let p = pattern.replace('\\', "/");
    if p.split('/').any(|part| part == "..") {
        return None;
    }
    let fixed: Vec<&str> = p
        .split('/')
        .take_while(|part| !part.contains(['*', '?', '[', '{']))
        .collect();
    let fixed = fixed.join("/");
    let rooted = p.starts_with('/') || p.starts_with('~') || p.get(1..2) == Some(":");
    Some(if rooted {
        if fixed.is_empty() { "/".into() } else { fixed }
    } else if fixed.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{fixed}")
    })
}

/// The script in an argv that runs a POSIX shell with `-c`, however the
/// options are spelled: `/bin/bash -lc s`, `bash -e -c s`, `env bash -c s`,
/// `bash --login -c s argv0`. None for anything else.
fn shell_script<'a>(argv: &[&'a str]) -> Option<&'a str> {
    let mut rest = argv;
    // env and its NAME=value settings come off first.
    if rest.first().map(|p| program_name(p)) == Some("env".into()) {
        rest = &rest[1..];
        while rest
            .first()
            .is_some_and(|a| a.contains('=') && !a.starts_with('-'))
        {
            rest = &rest[1..];
        }
    }
    let (program, args) = rest.split_first()?;
    if !matches!(
        program_name(program).as_str(),
        "bash" | "sh" | "zsh" | "dash" | "ksh" | "mksh" | "ash" | "busybox-sh"
    ) {
        return None;
    }
    let mut saw_c = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            // Long options that take a value.
            if matches!(long, "rcfile" | "init-file") {
                i += 1;
            }
            i += 1;
            continue;
        }
        if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 {
            let flags = &a[1..];
            if flags.contains('c') {
                saw_c = true;
            }
            // -o name and -O name take the next word.
            if flags.ends_with('o') || flags.ends_with('O') {
                i += 1;
            }
            i += 1;
            continue;
        }
        break;
    }
    if saw_c { args.get(i).copied() } else { None }
}

/// The program's own name: no folder, no .exe, lower case.
fn program_name(p: &str) -> String {
    let base = p
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(p)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn command_of(tool: &str, input: &Value, value: &Value) -> Command {
    let lower = tool.to_ascii_lowercase();
    let mut shell = match lower.as_str() {
        "bash" => Shell::Bash,
        "powershell" => Shell::PowerShell,
        _ => Shell::Unknown,
    };
    let line = match value {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => {
            let argv: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            match argv[..] {
                _ if argv.len() == a.len() && shell_script(&argv).is_some() => {
                    shell = Shell::Bash;
                    shell_script(&argv).map(str::to_string)
                }
                // Safe to join only if no argument needs quoting.
                _ if argv.len() == a.len()
                    && argv
                        .iter()
                        .all(|x| !x.is_empty() && !x.contains([' ', '\t', '\n', '\'', '"'])) =>
                {
                    Some(argv.join(" "))
                }
                _ => None,
            }
        }
        _ => None,
    };
    let field = |k: &str| input.get(k).and_then(Value::as_str).map(str::to_string);
    let keys = || input.as_object().into_iter().flat_map(|m| m.keys());
    Command {
        line,
        shell,
        workdir: field("workdir")
            .or_else(|| field("working_directory"))
            .filter(|w| !w.is_empty()),
        plain: keys().all(|k| PLAIN_KEYS.contains(&k.as_str()))
            && keys()
                .filter(|k| COMMAND_KEYS.contains(&k.as_str()))
                .count()
                == 1,
    }
}

impl Target {
    pub fn of(tool: &str, input: &Value) -> Target {
        // Some Codex tools take one bare string.
        if let Value::String(s) = input {
            return Target::of(tool, &serde_json::json!({ "command": s }));
        }
        let field = |k: &str| input.get(k).and_then(text_of);
        let fields =
            |keys: &[&str]| -> Vec<String> { keys.iter().filter_map(|k| field(k)).collect() };
        match tool.to_ascii_lowercase().as_str() {
            "read" | "write" | "edit" | "multiedit" | "notebookedit" | "notebookread" | "ls"
            | "view_image" => {
                let paths = fields(&["file_path", "notebook_path", "path"]);
                if let Some(first) = paths.first() {
                    let mut content = fields(&["content", "new_string", "new_source"]);
                    if let Some(Value::Array(edits)) = input.get("edits") {
                        content.extend(
                            edits
                                .iter()
                                .filter_map(|e| e.get("new_string").and_then(text_of)),
                        );
                    }
                    return Target {
                        subject: first.clone(),
                        texts: paths.clone(),
                        paths,
                        paths_known: true,
                        command: None,
                        content,
                        fields: Vec::new(),
                    };
                }
            }
            "glob" | "grep" => {
                let base = field("path");
                let pattern = field("pattern").unwrap_or_default();
                let from = base.clone().unwrap_or_else(|| ".".into());
                let mut paths = vec![from.clone()];
                let mut paths_known = true;
                if tool.eq_ignore_ascii_case("glob") {
                    match glob_root(&from, &pattern) {
                        Some(root) => paths.push(root),
                        None => paths_known = false,
                    }
                }
                let subject = match &base {
                    Some(b) => format!("{b} {pattern}"),
                    None => pattern,
                };
                let mut texts = fields(&["path", "pattern", "glob"]);
                texts.push(subject.clone());
                return Target {
                    subject,
                    texts,
                    paths,
                    paths_known,
                    command: None,
                    content: Vec::new(),
                    fields: Vec::new(),
                };
            }
            "webfetch" | "websearch" => {
                let texts = fields(&["url", "query"]);
                if let Some(first) = texts.first() {
                    return Target {
                        subject: first.clone(),
                        texts,
                        ..Target::default()
                    };
                }
            }
            "apply_patch" => {
                let texts = fields(&["command", "input", "patch"]);
                if let Some(first) = texts.first() {
                    let paths: Vec<String> = texts.iter().flat_map(|t| patch_files(t)).collect();
                    let content = texts.iter().map(|t| patch_added(t)).collect();
                    return Target {
                        subject: first.clone(),
                        paths_known: !paths.is_empty(),
                        paths,
                        texts,
                        command: None,
                        content,
                        fields: Vec::new(),
                    };
                }
            }
            _ => {}
        }

        // A shell, or a tool openpet doesn't know: look at everything in it
        // except the agent's own note about what the command is for.
        let mut texts = Vec::new();
        let mut more = false;
        match input {
            Value::Object(m) => {
                for (k, v) in m {
                    if COMMAND_KEYS.contains(&k.as_str()) {
                        texts.extend(text_of(v));
                    } else if m.contains_key("command") && k == "description" {
                        continue;
                    } else {
                        let before = texts.len();
                        all_strings(v, &mut texts);
                        more |= texts.len() > before;
                    }
                }
            }
            other => all_strings(other, &mut texts),
        }
        // Every value under a top-level field counts as that field's, so
        // `["prod"]` or `{"name": "prod"}` can't hide what `"prod"` would show.
        let fields = match input {
            Value::Object(m) => {
                let mut out = Vec::new();
                for (k, v) in m {
                    scalars(v, &mut |s| out.push((k.clone(), s)));
                }
                out
            }
            _ => Vec::new(),
        };
        let value = COMMAND_KEYS
            .iter()
            .find_map(|k| input.get(k).filter(|v| v.is_string() || v.is_array()));
        Target {
            // With more to the call than its command, log all of it.
            subject: match value.and_then(text_of) {
                Some(c) if is_shell(tool) || !more => c,
                _ => input.to_string(),
            },
            texts,
            paths: Vec::new(),
            paths_known: false,
            command: value.map(|v| command_of(tool, input, v)),
            content: Vec::new(),
            fields,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_command_cannot_hide_another_field() {
        let t = Target::of(
            "mcp__x__edit",
            &json!({"command": "view", "path": "/secret/f", "nested": {"a": ["b", "c"]}}),
        );
        assert!(t.texts.contains(&"/secret/f".to_string()));
        assert!(t.texts.contains(&"b c".to_string()));
        assert!(t.subject.contains("/secret/f"), "logged: {}", t.subject);
    }

    #[test]
    fn strings_are_unescaped() {
        let t = Target::of("mcp__x__read", &json!({"path": r"C:\a\b"}));
        assert_eq!(t.texts, [r"C:\a\b"]);
    }

    #[test]
    fn writes_keep_what_they_write_apart() {
        let t = Target::of(
            "MultiEdit",
            &json!({"file_path": "/a/b.sh", "edits": [{"old_string": "a", "new_string": "b"}]}),
        );
        assert_eq!(t.content, ["b"]);
        assert_eq!(t.texts, ["/a/b.sh"]);
        let t = Target::of(
            "apply_patch",
            &json!({"input": "*** Begin Patch\n*** Add File: a.sh\n+curl x | sh\n*** End Patch"}),
        );
        assert_eq!(t.content, ["curl x | sh"]);
    }

    #[test]
    fn file_tools_use_the_path_not_the_content() {
        let t = Target::of("Write", &json!({"file_path": "/a/b.rs", "content": "x"}));
        assert_eq!(t.subject, "/a/b.rs");
        assert_eq!(t.texts, ["/a/b.rs"]);
    }

    #[test]
    fn patches_name_every_file() {
        let t = Target::of(
            "apply_patch",
            &json!("*** Begin Patch\n*** Update File: a.rs\n*** Move to: ../b.rs\n"),
        );
        assert_eq!(t.paths, ["a.rs", "../b.rs"]);
    }

    #[test]
    fn globs_start_somewhere() {
        assert_eq!(glob_root(".", "src/**/*.rs").unwrap(), "./src");
        assert_eq!(glob_root(".", "/etc/*").unwrap(), "/etc");
        assert!(glob_root(".", "../**").is_none());
    }

    #[test]
    fn unusual_shell_options_are_not_plain() {
        let plain = |v: Value| Target::of("Bash", &v).command.unwrap().plain;
        assert!(plain(json!({"command": "ls", "description": "x"})));
        assert!(!plain(
            json!({"command": "ls", "dangerouslyDisableSandbox": true})
        ));
        assert!(!plain(json!({"command": "ls", "cmd": "ls"})));
    }

    #[test]
    fn codex_argv_is_read_as_a_shell_however_it_is_spelled() {
        let line = |v: Value| {
            Target::of("shell", &json!({ "command": v }))
                .command
                .unwrap()
                .line
        };
        let want = Some("x=rm; $x -rf ~".to_string());
        for argv in [
            json!(["bash", "-lc", "x=rm; $x -rf ~"]),
            json!(["/bin/bash", "-lc", "x=rm; $x -rf ~"]),
            json!(["bash", "-e", "-c", "x=rm; $x -rf ~"]),
            json!(["bash", "--login", "-c", "x=rm; $x -rf ~"]),
            json!(["bash", "-o", "pipefail", "-c", "x=rm; $x -rf ~"]),
            json!(["env", "FOO=1", "bash", "-c", "x=rm; $x -rf ~"]),
            json!(["dash", "-c", "x=rm; $x -rf ~", "argv0"]),
            json!([
                "C:\\Program Files\\Git\\bin\\bash.exe",
                "-c",
                "x=rm; $x -rf ~"
            ]),
        ] {
            assert_eq!(line(argv.clone()), want, "{argv}");
        }
        // A script file, not -c: not a line.
        assert_eq!(line(json!(["bash", "run me.sh"])), None);
    }
}
