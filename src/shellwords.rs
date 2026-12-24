//! Split a command into words, but only when the shell would do nothing else
//! with it. Anything that chains, redirects, expands or substitutes gives
//! `None`, and the policy asks instead of guessing.

use crate::call::Shell;

pub fn words(line: &str, shell: Shell) -> Option<Vec<String>> {
    split(line, shell, false)
}

/// The words of a PowerShell cmdlet call. PowerShell hands `*.rs` and `a,b` to
/// a cmdlet as they are, so they may stand unquoted. (To a program it would
/// spread them over several arguments.) Whoever reads a path out of these words
/// has to refuse both.
pub fn cmdlet_words(line: &str) -> Option<Vec<String>> {
    split(line, Shell::PowerShell, true)
}

fn split(line: &str, shell: Shell, cmdlet: bool) -> Option<Vec<String>> {
    let line = line.trim_matches([' ', '\n', '\r', '\t']);
    let mut out: Vec<String> = Vec::new();
    let mut cur: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' | '?' | ',' if cmdlet => cur.get_or_insert_default().push(c),
            ' ' => out.extend(cur.take()),
            // PowerShell reads `'a''b'` its own way, so there a quote has to
            // start the word.
            '\'' | '"' if shell != Shell::Bash && cur.is_some() => return None,
            '\'' | '"' => {
                let word = cur.get_or_insert_default();
                loop {
                    let q = chars.next()?;
                    if q == c {
                        break;
                    }
                    // In double quotes bash keeps a backslash that stands
                    // before a letter, as in "C:\Users".
                    if c == '"'
                        && q == '\\'
                        && shell == Shell::Bash
                        && chars.clone().next().is_some_and(|n| {
                            n.is_ascii_alphanumeric() || matches!(n, '.' | '_' | '-')
                        })
                    {
                        word.push(q);
                        continue;
                    }
                    let special = q.is_control()
                        // PowerShell treats curly quotes as quotes.
                        || (shell != Shell::Bash && ('\u{2018}'..='\u{201f}').contains(&q))
                        || (c == '"' && matches!(q, '$' | '`' | '!'))
                        || (c == '"' && q == '\\' && shell != Shell::PowerShell);
                    if special {
                        return None;
                    }
                    word.push(q);
                }
            }
            _ => {
                let first = cur.is_none();
                let after_name = cur
                    .as_ref()
                    .and_then(|w| w.chars().last())
                    .is_some_and(|p| p.is_ascii_alphanumeric());
                let ok = match c {
                    'a'..='z' | 'A'..='Z' | '0'..='9' => true,
                    '_' | '.' | '/' | ':' | '+' | '-' | '^' | '%' => true,
                    // `=ls` is a lookup in zsh, `@x` is splatting in PowerShell.
                    '=' => !first,
                    '@' => shell == Shell::Bash || !first,
                    ',' => shell == Shell::Bash,
                    '\\' => shell == Shell::PowerShell,
                    // `HEAD~1` is a name; `~/x` and `a=~/x` are expansions.
                    '~' => after_name,
                    _ => false,
                };
                if !ok {
                    return None;
                }
                cur.get_or_insert_default().push(c);
            }
        }
    }
    out.extend(cur);
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_commands_split() {
        assert_eq!(
            words("  git  log 'a b' \"c\"d HEAD~1\n", Shell::Bash).unwrap(),
            ["git", "log", "a b", "cd", "HEAD~1"]
        );
        assert_eq!(
            words(r"cat src\a.rs", Shell::PowerShell).unwrap(),
            ["cat", r"src\a.rs"]
        );
    }

    #[test]
    fn cmdlets_take_wildcards_and_lists() {
        assert_eq!(
            cmdlet_words("Get-ChildItem -Filter *.rs -Include a,b").unwrap(),
            ["Get-ChildItem", "-Filter", "*.rs", "-Include", "a,b"]
        );
        for c in [
            "x (y)", "x $y", "x {y}", "x; y", "x | y", "x > y", "x @y", "x `y",
        ] {
            assert!(cmdlet_words(c).is_none(), "{c:?}");
        }
    }

    #[test]
    fn windows_paths_in_double_quotes() {
        assert_eq!(
            words(r#"cd "C:\Users\me""#, Shell::Bash).unwrap(),
            ["cd", r"C:\Users\me"]
        );
        for c in [
            r#"cd "a\$x""#,
            r#"cd "a\\b""#,
            r#"cd "a\"b""#,
            r#"cd "a\`b""#,
        ] {
            assert!(words(c, Shell::Bash).is_none(), "{c:?}");
        }
        assert!(words(r#"cd "C:\Users""#, Shell::Unknown).is_none());
    }

    #[test]
    fn anything_a_shell_would_act_on_is_refused() {
        for c in [
            "ls; x",
            "ls\nx",
            "ls\rx",
            "ls & x",
            "ls | x",
            "a > b",
            "a < b",
            "cat ~/x",
            "cat a?b",
            "cat a*",
            "cat [a]",
            "cat {a,b}",
            "echo $X",
            "echo `x`",
            "echo \"$X\"",
            "echo \"`x`\"",
            "echo 'open",
            "ls (x)",
            "cat a\\b",
            "ls # x",
            "cat =ls",
            "ls \u{a0}x",
            "",
        ] {
            assert!(words(c, Shell::Bash).is_none(), "{c:?}");
        }
        for c in ["cat @x", "cat a,b", "cat 'a''b'", "echo \u{201c}x\u{201d}"] {
            assert!(words(c, Shell::PowerShell).is_none(), "{c:?}");
        }
        assert!(words(r"cat a\b", Shell::Unknown).is_none());
    }
}
