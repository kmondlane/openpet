//! Cut a command line into its commands, for allow rules only.
//!
//! This is strict where `shellparse` is generous: it knows `;`, `&&`, `||`,
//! `|`, a new line, and a few redirections that write no file. Whatever else a
//! line holds stays in the pieces, and `shellwords` refuses it there. The
//! policy then needs every piece to be a command an allow rule lists.

use crate::call::Shell;

/// What comes after a command.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Join {
    /// `|`: what it prints goes to the next command.
    Pipe,
    /// `&&`: the next command only runs if this one worked.
    And,
    /// `;`, `||` or a new line: the next command may run whatever happened.
    Then,
}

#[derive(PartialEq, Debug)]
pub struct Step {
    pub text: String,
    /// `None` for the last command.
    pub next: Option<Join>,
}

/// Redirections that write no file.
fn harmless(shell: Shell) -> &'static [&'static str] {
    match shell {
        Shell::Bash => &[
            "2>&1",
            "2>/dev/null",
            "2> /dev/null",
            "1>/dev/null",
            "1> /dev/null",
            ">/dev/null",
            "> /dev/null",
        ],
        // `/dev/null` is an ordinary file name to PowerShell on Windows.
        Shell::PowerShell => &["2>&1", "2>$null", "2> $null", ">$null", "> $null"],
        Shell::Unknown => &["2>&1"],
    }
}

/// `echo` may print the last exit code, which is only ever a number.
fn exit_code_filled_in(text: &str, shell: Shell) -> String {
    let (says, code): (&[&str], &str) = match shell {
        Shell::Bash => (&["echo "], "$?"),
        Shell::PowerShell => (&["echo ", "Write-Output ", "Write-Host "], "$LASTEXITCODE"),
        Shell::Unknown => return text.to_string(),
    };
    if !says.iter().any(|w| text.starts_with(w)) {
        return text.to_string();
    }
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(code) {
        let after = &rest[i + code.len()..];
        // `$LASTEXITCODE2` is another variable.
        let ends = !after.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | ':'));
        out.push_str(&rest[..i]);
        out.push_str(if ends { "0" } else { code });
        rest = after;
    }
    out + rest
}

/// The commands on a line, or `None` when it uses something this doesn't know.
pub fn steps(line: &str, shell: Shell) -> Option<Vec<Step>> {
    let s: Vec<char> = line.trim().chars().collect();
    let mut out: Vec<Step> = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    let at = |i: usize| s.get(i).copied();
    while let Some(c) = at(i) {
        match c {
            '\'' | '"' => {
                // Up to the closing quote, as it stands. `shellwords` refuses
                // every escape that could make a shell end it elsewhere.
                cur.push(c);
                i += 1;
                loop {
                    let q = at(i)?;
                    i += 1;
                    cur.push(q);
                    if q == c {
                        break;
                    }
                    if q == '\\' && c == '"' && at(i) == Some('"') {
                        return None;
                    }
                }
            }
            // `\;` is not the end of a command.
            '\\' if shell != Shell::PowerShell => return None,
            '`' => return None,
            '>' | '1' | '2' if cur.is_empty() || cur.ends_with(' ') => {
                let rest: String = s[i..].iter().take(16).collect();
                let hit = harmless(shell).iter().find(|r| {
                    rest.strip_prefix(**r).is_some_and(|after| {
                        after.is_empty() || after.starts_with([' ', ';', '|', '&', '\n'])
                    })
                });
                match hit {
                    // Something has to be there to redirect.
                    Some(r) if !cur.trim().is_empty() => i += r.chars().count(),
                    Some(_) => return None,
                    None => {
                        cur.push(c);
                        i += 1;
                    }
                }
            }
            ';' | '\n' | '|' | '&' => {
                let twice = at(i + 1) == Some(c);
                let next = match (c, twice) {
                    ('&', true) => Join::And,
                    ('|', true) => Join::Then,
                    ('|', false) => Join::Pipe,
                    // `&` alone runs in the background; `;;` ends a case.
                    ('&', false) | (';', true) => return None,
                    _ => Join::Then,
                };
                i += if twice && c != '\n' { 2 } else { 1 };
                // `|&` also pipes errors in bash; leave it to the person.
                if next == Join::Pipe && at(i) == Some('&') {
                    return None;
                }
                let text = std::mem::take(&mut cur).trim().to_string();
                match (text.is_empty(), c) {
                    (false, _) => out.push(Step {
                        text,
                        next: Some(next),
                    }),
                    // An empty line does nothing, unless the line before it
                    // is waiting for its next command.
                    (true, '\n') => {}
                    (true, _) => return None,
                }
            }
            '\r' if at(i + 1) == Some('\n') => i += 1,
            c => {
                cur.push(c);
                i += 1;
            }
        }
    }
    let last = cur.trim().to_string();
    if last.is_empty() {
        // `a;` is fine, `a &&` isn't.
        match out.last_mut() {
            Some(step) if step.next == Some(Join::Then) => step.next = None,
            _ => return None,
        }
    } else {
        out.push(Step {
            text: last,
            next: None,
        });
    }
    for step in &mut out {
        step.text = exit_code_filled_in(&step.text, shell);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut(line: &str, shell: Shell) -> Option<Vec<(String, Option<Join>)>> {
        steps(line, shell).map(|v| v.into_iter().map(|s| (s.text, s.next)).collect())
    }

    #[test]
    fn a_line_is_cut_at_every_operator() {
        let got = cut(
            "cd src && git status 2>&1 | head -5; ls\n\npwd || true;",
            Shell::Bash,
        )
        .unwrap();
        let want = [
            ("cd src", Some(Join::And)),
            ("git status", Some(Join::Pipe)),
            ("head -5", Some(Join::Then)),
            ("ls", Some(Join::Then)),
            ("pwd", Some(Join::Then)),
            ("true", None),
        ];
        let want: Vec<_> = want.iter().map(|(t, j)| (t.to_string(), *j)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn operators_inside_quotes_are_text() {
        for c in ["echo 'a; b && c | d'", "echo \"a; b > c\""] {
            assert_eq!(cut(c, Shell::Bash).unwrap(), [(c.to_string(), None)]);
        }
    }

    #[test]
    fn only_harmless_redirections_come_off() {
        assert_eq!(cut("ls 2>/dev/null", Shell::Bash).unwrap()[0].0, "ls");
        assert_eq!(cut("ls 2>$null", Shell::PowerShell).unwrap()[0].0, "ls");
        // Left in the piece, where `shellwords` refuses the `>`.
        for (c, shell) in [
            ("ls > x", Shell::Bash),
            ("ls 2>/dev/nullx", Shell::Bash),
            ("ls 2>/dev/null/../x", Shell::Bash),
            ("ls 2>&1x", Shell::Bash),
            ("ls >> /dev/null", Shell::Bash),
            ("ls 2>/dev/null", Shell::PowerShell),
            ("ls 2>/dev/null", Shell::Unknown),
            ("ls 2>$null", Shell::Bash),
            ("ls 2>$nullx", Shell::PowerShell),
            ("ls 2>$null.x", Shell::PowerShell),
        ] {
            let left = cut(c, shell).is_none_or(|steps| steps[0].0.contains('>'));
            assert!(left, "{c:?}");
        }
    }

    #[test]
    fn only_echo_may_print_the_exit_code() {
        let one = |c: &str, shell| cut(c, shell).unwrap()[0].0.clone();
        assert_eq!(one("echo \"exit $?\"", Shell::Bash), "echo \"exit 0\"");
        assert_eq!(one("echo $LASTEXITCODE", Shell::PowerShell), "echo 0");
        for (c, shell) in [
            ("cat $?", Shell::Bash),
            ("echo $?", Shell::Unknown),
            ("echo $?", Shell::PowerShell),
            ("echo $LASTEXITCODE", Shell::Bash),
            ("echo $LASTEXITCODE2", Shell::PowerShell),
            ("cat $LASTEXITCODE", Shell::PowerShell),
        ] {
            assert!(one(c, shell).contains('$'), "{c:?}");
        }
    }

    #[test]
    fn what_it_does_not_know_is_refused() {
        for c in [
            "ls & x",
            "ls |& x",
            "ls &",
            "a && ",
            "a |",
            "&& a",
            "; a",
            "a;; b",
            "a | | b",
            r"echo \; x",
            r#"echo "a\"; x"#,
            "echo 'open",
            "2>&1 ls",
            "",
            "\n",
            "echo `x`",
        ] {
            assert!(cut(c, Shell::Bash).is_none(), "{c:?}");
        }
    }
}
