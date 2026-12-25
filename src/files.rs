//! Looking at the files a command would reach, before it runs: what a wildcard
//! stands for, and what a search through a folder would read.

use crate::bashline::{ONE, STAR, is_wild, tame};
use crate::realpath::resolve;
use regex::{Regex, RegexBuilder};
use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Most files a wildcard may stand for.
const MAX_MATCHES: usize = 500;
/// Most entries looked at for one call. A bigger folder asks.
const MAX_ENTRIES: usize = 8000;
/// The same for a whole line, so that one can't keep the guard busy.
pub const MAX_LOOKED_AT: usize = 40_000;
/// What finding the place a word leads to counts for.
pub const PER_WORD: usize = 10;

/// Endings of files that hold source code or prose. Secrets live elsewhere.
const CODE: [&str; 44] = [
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "py", "pyi", "go", "java", "kt",
    "kts", "swift", "c", "h", "cc", "cpp", "hpp", "cs", "rb", "php", "scala", "ex", "exs", "erl",
    "lua", "dart", "vue", "svelte", "astro", "css", "scss", "less", "html", "sql", "graphql",
    "proto", "prisma", "md", "mdx", "rst",
];

/// Whether a file pattern only takes source files: `*.ts`, `src/**/*.{ts,tsx}`.
pub fn takes_only_code(glob: &str) -> bool {
    let name = glob.rsplit('/').next().unwrap_or(glob);
    let Some(ext) = name.strip_prefix("*.") else {
        return false;
    };
    let list = ext
        .strip_prefix('{')
        .and_then(|e| e.strip_suffix('}'))
        .unwrap_or(ext);
    list.split(',').all(|e| CODE.contains(&e))
}

fn pattern(part: &str) -> Option<Regex> {
    let mut re = String::from(r"\A");
    for c in part.chars() {
        match c {
            STAR => re.push_str(".*"),
            ONE => re.push('.'),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push_str(r"\z");
    // Case may or may not count; taking in more files is the safe side.
    RegexBuilder::new(&re)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .ok()
}

/// The paths a wildcard stands for when the command runs in `from`, written
/// the way bash would write them. With no match bash leaves the word as it is.
/// `None` when there are too many, when a folder can't be read, and for `**`,
/// which some shells read as every folder below. `left` is how many more
/// entries may be looked at for the whole line.
pub fn expand(word: &str, from: &Path, left: &Cell<usize>) -> Option<Vec<String>> {
    if word.contains([STAR, STAR].iter().collect::<String>().as_str()) {
        return None;
    }
    // A Windows program may take the `\` for a `/` and look in that folder.
    if cfg!(windows) && word.contains('\\') {
        return None;
    }
    let mut found: Vec<String> = vec![String::new()];
    let parts: Vec<&str> = word.split('/').collect();
    for (n, part) in parts.iter().enumerate() {
        let last = n + 1 == parts.len();
        let end = if last { "" } else { "/" };
        if !is_wild(part) {
            found
                .iter_mut()
                .for_each(|f| f.push_str(&format!("{part}{end}")));
            continue;
        }
        let re = pattern(part)?;
        let mut next = Vec::new();
        for f in &found {
            let dir = resolve(if f.is_empty() { "." } else { f }, from)?;
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => continue,
                Err(_) => return None,
            };
            for e in entries {
                spend(left)?;
                let e = e.ok()?;
                let name = e.file_name().to_str()?.to_string();
                // `*` skips hidden files; `.*` has to say the dot.
                if name.starts_with('.') && !part.starts_with('.') || !re.is_match(&name) {
                    continue;
                }
                if !last && !dir.join(&name).is_dir() {
                    continue;
                }
                next.push(format!("{f}{name}{end}"));
                if next.len() > MAX_MATCHES {
                    return None;
                }
            }
        }
        found = next;
    }
    // A literal part after a wildcard only counts where it exists.
    found.retain(|f| resolve(f, from).is_some_and(|p| p.symlink_metadata().is_ok()));
    if found.is_empty() {
        return Some(vec![tame(word)]);
    }
    found.sort();
    Some(found)
}

/// Count one more entry. `None` when the line has used up its share.
pub fn spend(left: &Cell<usize>) -> Option<()> {
    left.set(left.get().checked_sub(1)?);
    Some(())
}

/// Folders whose files are nobody else's business, whatever their names.
const PRIVATE: [&str; 8] = [
    ".aws", ".ssh", ".gnupg", ".kube", ".docker", ".config", ".azure", ".openpet",
];

/// Whether a folder has such a name. Case doesn't count on Windows and macOS.
pub fn is_private(name: &str) -> bool {
    PRIVATE.contains(&name.to_lowercase().as_str())
}

/// What a search leaves out: `--exclude-dir=…`.
pub type Skipped = Vec<String>;

/// Whether a search through everything in `dir` stays clear of files with
/// protected names. `denied` says which names those are, given the path below
/// `dir`. The answer is kept for this process, for replays of many calls.
pub fn search_is_clear(
    dir: &Path,
    skip: &[String],
    denied: &dyn Fn(&str) -> bool,
    left: &Cell<usize>,
) -> bool {
    static SEEN: Mutex<Option<HashMap<(PathBuf, Skipped), bool>>> = Mutex::new(None);
    let key = (dir.to_path_buf(), skip.to_vec());
    let known = |k| {
        let seen = SEEN.lock().ok()?;
        seen.as_ref()?.get(k).copied()
    };
    if let Some(answer) = known(&key) {
        return answer;
    }
    let had = left.get();
    let answer = look_through(dir, skip, denied, left);
    if !answer && left.get() == 0 && had < MAX_LOOKED_AT {
        // Ran out because of what came before it on the line.
        return false;
    }
    if let Ok(mut seen) = SEEN.lock() {
        seen.get_or_insert_default().insert(key, answer);
    }
    answer
}

fn look_through(
    dir: &Path,
    skip: &[String],
    denied: &dyn Fn(&str) -> bool,
    left_to_look: &Cell<usize>,
) -> bool {
    // Nothing there, nothing to read. A single file is judged by its name.
    if !dir.is_dir() {
        return true;
    }
    let mut left = vec![(dir.to_path_buf(), String::new())];
    let mut looked_at = 0;
    while let Some((at, below)) = left.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else {
            return false;
        };
        for e in entries {
            looked_at += 1;
            if looked_at > MAX_ENTRIES || spend(left_to_look).is_none() {
                return false;
            }
            let Ok(e) = e else { return false };
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(kind) = e.file_type() else {
                return false;
            };
            // `grep -r` doesn't follow links it comes across.
            if kind.is_symlink() {
                continue;
            }
            let path = format!("{below}/{name}");
            if kind.is_dir() {
                // What is in `.git` can be read by name without asking too.
                if name == ".git" || skip.contains(&name) {
                    continue;
                }
                if is_private(&name) {
                    return false;
                }
                left.push((e.path(), path));
            } else {
                let example = [".env.example", ".env.sample", ".env.template"];
                if !example.contains(&name.as_str()) && denied(&path) {
                    return false;
                }
            }
        }
    }
    true
}

/// Whether a sed script only prints or changes the text that passes through.
/// sed can also write files (`w`), read them (`r`) and run commands (`e`).
pub fn sed_only_prints(script: &str) -> bool {
    let s: Vec<char> = script.chars().collect();
    let mut i = 0;
    let at = |i: usize| s.get(i).copied();
    // Up to the next `end`, which a backslash or a [set] can hide.
    let part = |mut i: usize, end: char, regex: bool| -> Option<usize> {
        let mut open = 0;
        loop {
            match at(i)? {
                '\n' => return None,
                '\\' => i += 1,
                // `[]x]` and `[^]x]` hold a `]` that doesn't close them.
                '[' if regex
                    && (at(i + 1) == Some(']')
                        || at(i + 1) == Some('^') && at(i + 2) == Some(']')) =>
                {
                    return None;
                }
                '[' if regex => open += 1,
                ']' if regex => open -= 1,
                // Inside a [set] some versions end it here and some don't.
                c if c == end && open > 0 => return None,
                c if c == end => return Some(i + 1),
                _ => {}
            }
            i += 1;
        }
    };
    let digits = |mut i: usize| {
        while at(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        i
    };
    let address = |i: usize| -> Option<usize> {
        match at(i) {
            Some('$') => Some(i + 1),
            Some('/') => part(i + 1, '/', true),
            Some('+' | '~') => Some(digits(i + 1)),
            // `0~2` is every second line.
            Some(c) if c.is_ascii_digit() => match digits(i) {
                n if at(n) == Some('~') => Some(digits(n + 1)),
                n => Some(n),
            },
            _ => Some(i),
        }
    };
    let blanks = |mut i: usize| {
        while at(i) == Some(' ') {
            i += 1;
        }
        i
    };
    loop {
        while matches!(at(i), Some(' ' | ';' | '\n')) {
            i += 1;
        }
        if at(i).is_none() {
            return !s.is_empty();
        }
        let Some(mut next) = address(i) else {
            return false;
        };
        if at(next) == Some(',') {
            match address(next + 1) {
                Some(n) if n > next + 1 => next = n,
                _ => return false,
            }
        }
        i = blanks(next);
        if at(i) == Some('!') {
            i = blanks(i + 1);
        }
        match at(i) {
            Some('p' | 'd' | 'q' | '=' | 'n' | 'N' | 'g' | 'G' | 'h' | 'H' | 'x' | 'P' | 'D') => {
                i += 1;
            }
            Some('s') => {
                let Some(end) = at(i + 1).filter(char::is_ascii_punctuation) else {
                    return false;
                };
                if end == '\\' {
                    return false;
                }
                let Some(n) = part(i + 2, end, true).and_then(|n| part(n, end, false)) else {
                    return false;
                };
                i = n;
                while at(i).is_some_and(|c| c.is_ascii_digit() || "gpiI".contains(c)) {
                    i += 1;
                }
            }
            _ => return false,
        }
        i = blanks(i);
        if !matches!(at(i), None | Some(';' | '\n')) {
            return false;
        }
    }
}

/// Whether an awk program only prints. awk can also write files (`>`), run
/// commands (`system`, `|`), read other files and see the environment.
pub fn awk_only_prints(program: &str) -> bool {
    const REACHES_OUT: [&str; 9] = [
        "system", "getline", "ENVIRON", "ARGV", "ARGC", "SYMTAB", "FUNCTAB", "PROCINFO", "@",
    ];
    // Before the first action, `>` compares. After it, it may write a file.
    let actions = program.split_once('{').map_or("", |(_, a)| a);
    !REACHES_OUT.iter().any(|w| program.contains(w))
        && !program.replace("||", "").contains('|')
        && !actions.contains('>')
        && !program.trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sed_scripts() {
        for s in [
            "5p",
            "1,40p",
            "10,$p",
            "$p",
            "1,5p;9p",
            "/fn main/,/^}/p",
            "s/a/b/",
            "s/a/b/g;s|x|y|2",
            "s#/a/#/b/#gI",
            r"s/\x1b\[[0-9;]*m//g",
            r"s/a\/b/c/",
            "/^$/d",
            "/x/!d",
            "1d",
            "$!N",
            "=",
            "s/ *$//",
            "10q",
            "0~2p",
            "/a/,+3p",
            "s/[;w]/e/",
        ] {
            assert!(sed_only_prints(s), "{s}");
        }
        for s in [
            "",
            "1w x",
            "w x",
            "1,5w x",
            "s/a/b/w x",
            "s/a/b/e",
            "s/a/b/gw x",
            "s/a/b/ge",
            "e",
            "e id",
            "1e id",
            "r /etc/passwd",
            "1r x",
            "R x",
            "W x",
            "a hello",
            "i\\",
            "c x",
            "{p}",
            "1{p}",
            "p;e",
            "p\ne id",
            "s/a/b/;e",
            "s/a/b",
            "s/a",
            "sa",
            "s\\a\\b\\",
            "s/[/]/e/;e",
            "s/[/]w x/b/",
            "y/a/b/",
            "b",
            "ba",
            ":a",
            "#n",
            "p x",
            "pe",
            "s/[[:space:]/]/e;e/",
            "s/[^]/]/e/;e",
            "d w x",
            "s/a/b\nw x/",
            "/a/w x",
            "/a",
            "1,p",
            "F",
            "l",
            "z",
            "v",
        ] {
            assert!(!sed_only_prints(s), "{s:?}");
        }
    }

    #[test]
    fn awk_programs() {
        for s in [
            "{print $1}",
            "NR>=10 && NR<=20",
            "NR>5 {print}",
            "/x/ || /y/ {print $1, $NF}",
            "{s+=$1} END {print s}",
            "{printf \"%s %d\", $1, NR}",
            "!seen[$0]++",
        ] {
            assert!(awk_only_prints(s), "{s}");
        }
        for s in [
            "",
            "{print > \"x\"}",
            "{print >> \"x\"}",
            "{system(\"id\")}",
            "{print | \"sh\"}",
            "\"id\" | getline",
            "{print |& \"sh\"}",
            "BEGIN{while((getline l < \"x\")>0) print l}",
            "{print ENVIRON[\"X\"]}",
            "BEGIN{ARGV[1]=\"x\"}",
            "@load \"x\"",
            "{f=\"sys\"; @f()}",
            "/}/ {print > \"x\"}",
            "{print \"a|||\" ||| \"b\"}",
        ] {
            assert!(!awk_only_prints(s), "{s}");
        }
    }

    #[test]
    fn patterns_that_take_only_code() {
        for g in ["*.ts", "**/*.rs", "src/**/*.{ts,tsx}", "*.{js,jsx,mjs}"] {
            assert!(takes_only_code(g), "{g}");
        }
        for g in [
            "*",
            ".*",
            "*.env",
            "*.json",
            "*.{ts,env}",
            "*.ts*",
            "a.ts",
            "*.*",
            "*.pem",
            "!*.ts/",
            "*.{ts",
            "*.",
            "*.[tj]s",
            "*.yml",
            "*.toml",
            "",
        ] {
            assert!(!takes_only_code(g), "{g}");
        }
    }

    fn tree(name: &str, files: &[&str]) -> PathBuf {
        let d = std::env::temp_dir().join(format!("openpet-files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for f in files {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "").unwrap();
        }
        d.canonicalize().unwrap()
    }

    #[test]
    fn wildcards_become_the_files_there() {
        let d = tree(
            "glob",
            &[
                "a.rs",
                "b.rs",
                ".c.rs",
                "src/x/mod.rs",
                "src/y/mod.rs",
                "src/z.md",
            ],
        );
        let ex = |w: &str| {
            expand(
                &w.replace('*', &STAR.to_string())
                    .replace('?', &ONE.to_string()),
                &d,
                &Cell::new(1000),
            )
        };
        assert_eq!(ex("*.rs").unwrap(), ["a.rs", "b.rs"]);
        assert_eq!(ex("**/mod.rs"), None);
        let star = STAR.to_string();
        assert_eq!(expand(&star, &d, &Cell::new(3)), None);
        assert_eq!(ex(".*.rs").unwrap(), [".c.rs"]);
        assert_eq!(ex("./?.rs").unwrap(), ["./a.rs", "./b.rs"]);
        assert_eq!(
            ex("src/*/mod.rs").unwrap(),
            ["src/x/mod.rs", "src/y/mod.rs"]
        );
        assert_eq!(ex("src/*").unwrap(), ["src/x", "src/y", "src/z.md"]);
        assert_eq!(ex("no*pe").unwrap(), ["no*pe"]);
        assert_eq!(ex("none/*").unwrap(), ["none/*"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_search_is_clear_only_without_protected_files() {
        let denied = |p: &str| p.contains("/.env");
        for (n, files, want) in [
            (
                "ok",
                &["src/a.rs", ".github/x.yml", ".git/config", ".env.example"][..],
                true,
            ),
            ("env", &["src/deep/.env"], false),
            ("aws", &["x/.aws/config"], false),
            ("skip", &["node_modules/.env", "a"], true),
        ] {
            let d = tree(n, files);
            let skip = vec!["node_modules".to_string()];
            assert_eq!(
                search_is_clear(&d, &skip, &denied, &Cell::new(MAX_LOOKED_AT)),
                want,
                "{n}"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
        let many: Vec<String> = (0..MAX_ENTRIES + 1).map(|i| format!("f{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let d = tree("many", &many);
        assert!(!search_is_clear(
            &d,
            &[],
            &denied,
            &Cell::new(MAX_LOOKED_AT)
        ));
        let _ = std::fs::remove_dir_all(&d);
    }
}
