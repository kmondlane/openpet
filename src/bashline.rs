//! Read a bash line exactly, for allow rules only.
//!
//! Where `shellparse` guesses generously so that deny rules see as much as
//! possible, this reads a small part of bash and refuses the rest. What it
//! accepts is turned into the commands bash would run, word for word: quotes
//! and escapes undone, variables the line itself sets to plain text filled in,
//! and `for` loops over known words written out. Wildcards stay marked, since
//! what they become depends on the files there.
//!
//! An `Err` says what stopped it, in words that show nothing of the line.

use std::collections::BTreeMap;

pub type Refused = &'static str;

/// How two commands are joined.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sep {
    Pipe,
    And,
    Or,
    /// `;` or a new line.
    Then,
}

/// Unquoted `*` and `?` in a word that is otherwise literal text.
pub const STAR: char = '\u{E000}';
pub const ONE: char = '\u{E001}';

/// Whether a word still holds a wildcard.
pub fn is_wild(w: &str) -> bool {
    w.contains([STAR, ONE])
}

/// The word with its wildcards as plain characters, which is what bash uses
/// when nothing matches.
pub fn tame(w: &str) -> String {
    w.replace(STAR, "*").replace(ONE, "?")
}

#[derive(Clone, PartialEq, Debug)]
enum Piece {
    /// Text as typed. Only this can be a keyword or name a variable: to bash,
    /// `"x"=a` and `\x=a` are commands.
    Bare(String),
    /// Text that was quoted or escaped.
    Text(String),
    Wild(char),
    Var {
        name: String,
        quoted: bool,
    },
    /// `$?` or `${PIPESTATUS[0]}`: always a number.
    Status,
}

type Word = Vec<Piece>;

#[derive(Debug)]
struct Item {
    words: Vec<Word>,
    next: Option<Sep>,
}

/// One command as bash would run it.
#[derive(Clone, PartialEq, Debug)]
pub struct Command {
    pub words: Vec<String>,
    /// Whether it reads what another command prints.
    pub piped: bool,
}

/// A line, cut up but with its variables not yet filled in.
pub struct Line {
    items: Vec<Item>,
}

/// Words that start or shape a compound command, `for` aside.
const KEYWORDS: [&str; 16] = [
    "if", "then", "else", "elif", "fi", "while", "until", "do", "case", "esac", "select",
    "function", "time", "coproc", "[[", "in",
];

/// Most commands a line may come to once its loops are written out.
const MAX_COMMANDS: usize = 300;
/// Most steps taken to write them out, counting ones that run nothing.
const MAX_STEPS: usize = 5000;
/// Most words in all of them. Each may be a file to look up.
const MAX_WORDS: usize = 4000;
/// Longest line, and longest text a variable may hold.
const MAX_LINE: usize = 64 * 1024;
const MAX_VALUE: usize = 4096;

impl Line {
    pub fn read(line: &str) -> Result<Line, Refused> {
        if line.len() > MAX_LINE {
            return Err("a very long line");
        }
        if line.contains([STAR, ONE]) {
            return Err("an unusual character");
        }
        let mut r = Reader {
            s: line.trim_matches([' ', '\t', '\n']).chars().collect(),
            i: 0,
        };
        r.items().map(|items| Line { items })
    }

    /// The first command, when it stands alone (not in a pipe) and is plain.
    pub fn first(&self) -> Option<Vec<String>> {
        let first = self.items.first()?;
        if first.next == Some(Sep::Pipe) {
            return None;
        }
        first
            .words
            .iter()
            .map(|w| {
                w.iter()
                    .map(|p| match p {
                        Piece::Bare(t) | Piece::Text(t) => Some(t.as_str()),
                        _ => None,
                    })
                    .collect()
            })
            .collect()
    }

    /// Whether the line stops when its first command fails: only `&&` and `|`
    /// follow it, outside of loops.
    pub fn stops_with_the_first(&self) -> bool {
        let mut depth = 0;
        for item in &self.items {
            match word_of(item) {
                Some("for") => depth += 1,
                Some("done") => depth -= 1,
                _ => {}
            }
            if depth == 0 && matches!(item.next, Some(Sep::Or | Sep::Then)) {
                return false;
            }
        }
        true
    }

    /// The commands bash would run, in order. `expand` gives the files a
    /// wildcard in a loop's list stands for.
    pub fn commands(
        &self,
        expand: &dyn Fn(&str) -> Result<Vec<String>, Refused>,
    ) -> Result<Vec<Command>, Refused> {
        let mut run = Run {
            vars: BTreeMap::new(),
            out: Vec::new(),
            steps: 0,
            words: 0,
            expand,
        };
        let end = run.list(&self.items, 0)?;
        if end != self.items.len() {
            return Err("a loop openpet can't follow");
        }
        Ok(run.out)
    }
}

/// An item's first word, when it is plain text without quotes.
fn word_of(item: &Item) -> Option<&str> {
    match &item.words.first()?[..] {
        [Piece::Bare(t)] => Some(t),
        _ => None,
    }
}

struct Reader {
    s: Vec<char>,
    i: usize,
}

impl Reader {
    fn at(&self, n: usize) -> Option<char> {
        self.s.get(self.i + n).copied()
    }

    fn starts(&self, text: &str) -> bool {
        text.chars().enumerate().all(|(n, c)| self.at(n) == Some(c))
    }

    fn items(&mut self) -> Result<Vec<Item>, Refused> {
        let mut items: Vec<Item> = Vec::new();
        let mut words: Vec<Word> = Vec::new();
        // A redirection alone isn't a command.
        let mut redirected = false;
        while let Some(c) = self.at(0) {
            match c {
                ' ' | '\t' => self.i += 1,
                '\\' if self.at(1) == Some('\n') => self.i += 2,
                '#' => {
                    while self.at(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                ';' | '\n' | '|' | '&' if !self.starts("&>") => {
                    let sep = match (c, self.at(1)) {
                        ('&', Some('&')) => Sep::And,
                        ('|', Some('|')) => Sep::Or,
                        ('&', _) => return Err("a command in the background (&)"),
                        ('|', Some('&')) => return Err("|&"),
                        (';', Some(';')) => return Err("case"),
                        ('|', _) => Sep::Pipe,
                        _ => Sep::Then,
                    };
                    self.i += if matches!(sep, Sep::And | Sep::Or) {
                        2
                    } else {
                        1
                    };
                    if words.is_empty() {
                        // An empty line, or one after `&&` or `|`.
                        if c == '\n' && !redirected {
                            continue;
                        }
                        return Err("syntax openpet doesn't know");
                    }
                    items.push(Item {
                        words: std::mem::take(&mut words),
                        next: Some(sep),
                    });
                    redirected = false;
                }
                '<' | '>' | '&' => {
                    self.redirection()?;
                    redirected = true;
                }
                _ => {
                    let start = self.i;
                    let w = self.word()?;
                    if self.i == start {
                        // Nothing taken: a lone carriage return, for one.
                        return Err("an unusual character");
                    }
                    // `2>` and the like: digits right before a redirection.
                    let number = self.s[start..self.i].iter().all(char::is_ascii_digit)
                        && matches!(self.at(0), Some('<' | '>'));
                    if number {
                        if !matches!(self.s[start..self.i], ['1' | '2']) {
                            return Err("a redirection");
                        }
                        self.redirection()?;
                        redirected = true;
                    } else {
                        words.push(w);
                    }
                }
            }
        }
        if words.is_empty() {
            match items.last_mut() {
                Some(last) if last.next == Some(Sep::Then) && !redirected => last.next = None,
                _ => return Err("syntax openpet doesn't know"),
            }
        } else {
            items.push(Item { words, next: None });
        }
        Ok(items)
    }

    /// A redirection that writes no file: to `/dev/null` or to `&1`, `&2`.
    fn redirection(&mut self) -> Result<(), Refused> {
        let ops = ["&>>", "&>", ">>", ">&", ">", "<"];
        let Some(op) = ops.iter().find(|op| self.starts(op)) else {
            return Err("a redirection");
        };
        self.i += op.len();
        let targets: &[&str] = if *op == ">&" {
            &["1", "2"]
        } else {
            while self.at(0) == Some(' ') {
                self.i += 1;
            }
            &["/dev/null"]
        };
        for t in targets {
            let end = self.at(t.len());
            if self.starts(t) && end.is_none_or(|c| " \t\r\n;|&".contains(c)) {
                self.i += t.len();
                return Ok(());
            }
        }
        Err(match (*op, self.at(0)) {
            ("<", Some('<')) => "a heredoc (<<)",
            ("<", Some('(')) => "<(…)",
            ("<", _) => "input from a file (<)",
            _ => "writes a file (>)",
        })
    }

    fn word(&mut self) -> Result<Word, Refused> {
        let mut w: Word = Vec::new();
        let text = |w: &mut Word, c: char| match w.last_mut() {
            Some(Piece::Text(t)) => t.push(c),
            _ => w.push(Piece::Text(c.to_string())),
        };
        let bare = |w: &mut Word, c: char| match w.last_mut() {
            Some(Piece::Bare(t)) => t.push(c),
            _ => w.push(Piece::Bare(c.to_string())),
        };
        let start = self.i;
        while let Some(c) = self.at(0) {
            let first = self.i == start;
            match c {
                ' ' | '\t' | '\n' | '\r' | ';' | '|' | '&' | '<' | '>' => break,
                '\'' => {
                    self.i += 1;
                    if !matches!(w.last(), Some(Piece::Text(_))) {
                        w.push(Piece::Text(String::new()));
                    }
                    loop {
                        let q = self.at(0).ok_or("an open quote")?;
                        self.i += 1;
                        if q == '\'' {
                            break;
                        }
                        text(&mut w, ordinary(q)?);
                    }
                }
                '"' => {
                    self.i += 1;
                    if !matches!(w.last(), Some(Piece::Text(_))) {
                        w.push(Piece::Text(String::new()));
                    }
                    loop {
                        let q = self.at(0).ok_or("an open quote")?;
                        match q {
                            '"' => {
                                self.i += 1;
                                break;
                            }
                            '\\' => match self.at(1).ok_or("an open quote")? {
                                '\n' => self.i += 2,
                                e @ ('$' | '`' | '"' | '\\') => {
                                    text(&mut w, e);
                                    self.i += 2;
                                }
                                _ => {
                                    text(&mut w, '\\');
                                    self.i += 1;
                                }
                            },
                            '`' => return Err("$(…) or backticks"),
                            '$' => {
                                let p = self.dollar(true)?;
                                w.push(p);
                            }
                            q => {
                                text(&mut w, ordinary(q)?);
                                self.i += 1;
                            }
                        }
                    }
                }
                '\\' => {
                    match self.at(1).ok_or("syntax openpet doesn't know")? {
                        '\n' => {}
                        e => text(&mut w, ordinary(e)?),
                    }
                    self.i += 2;
                }
                '$' => {
                    let p = self.dollar(false)?;
                    w.push(p);
                }
                '`' => return Err("$(…) or backticks"),
                '*' => {
                    w.push(Piece::Wild(STAR));
                    self.i += 1;
                }
                '?' => {
                    w.push(Piece::Wild(ONE));
                    self.i += 1;
                }
                // `[` and `]` on their own are the test command.
                '[' if first && matches!(self.at(1), Some(' ')) => {
                    bare(&mut w, c);
                    self.i += 1;
                }
                ']' => {
                    bare(&mut w, c);
                    self.i += 1;
                }
                '[' => return Err("a [wildcard]"),
                '{' if self.at(1) == Some('}') => {
                    bare(&mut w, '{');
                    bare(&mut w, '}');
                    self.i += 2;
                }
                '{' | '}' => return Err("{ }"),
                '(' | ')' => return Err("( )"),
                // `~/x` and `a=~/x` are the home folder; `HEAD~1` is a name.
                '~' => {
                    let after_name = matches!(w.last(), Some(Piece::Bare(t) | Piece::Text(t))
                        if t.ends_with(|c: char| c.is_ascii_alphanumeric()));
                    if !after_name {
                        return Err("~");
                    }
                    bare(&mut w, c);
                    self.i += 1;
                }
                // `=ls` is a lookup in zsh, `!x` a negation or history.
                '=' | '!' | '^' if first => return Err("syntax openpet doesn't know"),
                c if c.is_alphanumeric() || "_./:+-^%@,=!#".contains(c) => {
                    bare(&mut w, c);
                    self.i += 1;
                }
                _ => return Err("an unusual character"),
            }
        }
        Ok(w)
    }

    fn dollar(&mut self, quoted: bool) -> Result<Piece, Refused> {
        for status in ["$?", "${PIPESTATUS[0]}", "${PIPESTATUS[1]}"] {
            if self.starts(status) {
                self.i += status.len();
                return Ok(Piece::Status);
            }
        }
        let braced = self.at(1) == Some('{');
        self.i += if braced { 2 } else { 1 };
        let start = self.i;
        while self
            .at(0)
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            self.i += 1;
        }
        let name: String = self.s[start..self.i].iter().collect();
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(if !braced && self.at(0) == Some('(') {
                "$(…) or backticks"
            } else {
                "a variable openpet can't fill in"
            });
        }
        if braced {
            if self.at(0) != Some('}') {
                return Err("a variable openpet can't fill in");
            }
            self.i += 1;
        } else if self.at(0).is_some_and(|c| matches!(c, ':' | '[')) {
            // zsh reads `$f:h` and `$f[1]` as part of the variable.
            return Err("a variable openpet can't fill in");
        }
        Ok(Piece::Var { name, quoted })
    }
}

fn ordinary(c: char) -> Result<char, Refused> {
    if c.is_control() && !matches!(c, '\n' | '\t') {
        return Err("an unusual character");
    }
    Ok(c)
}

/// Whether the line may set a variable of this name. Many names change what a
/// shell or a program does (`PATH`, `GLOBIGNORE`, `GIT_DIR`), and no list of
/// them is complete. So a name in capitals has to be one of the short ones
/// people use for their own values, and a small one none that zsh keeps.
fn may_be_set(name: &str) -> bool {
    const OWN: [&str; 52] = [
        "A", "B", "C", "D", "E", "F", "G", "I", "J", "K", "L", "M", "N", "P", "Q", "R", "S", "T",
        "V", "W", "X", "Y", "Z", "BASE", "BIN", "BRANCH", "COMMIT", "DEST", "DIR", "DIRS", "DOC",
        "DOCS", "FILE", "FILES", "FN", "ID", "LOG", "MSG", "NAME", "OUT", "PAT", "PR", "PROJ",
        "REF", "REPO", "ROOT", "SHA", "SP", "SRC", "TAG", "URL", "WT",
    ];
    // Tied to the ones in capitals, or set and read by the shell itself.
    const ZSH: [&str; 40] = [
        "aliases",
        "argv",
        "builtins",
        "cdpath",
        "commands",
        "compstate",
        "dirstack",
        "epochtime",
        "errnos",
        "fignore",
        "fpath",
        "functions",
        "functrace",
        "histchars",
        "history",
        "historywords",
        "jobdirs",
        "jobstates",
        "jobtexts",
        "keymaps",
        "langinfo",
        "mailpath",
        "manpath",
        "match",
        "mbegin",
        "mend",
        "modules",
        "nameddirs",
        "options",
        "parameters",
        "patchars",
        "path",
        "pipestatus",
        "prompt",
        "psvar",
        "reply",
        "signals",
        "status",
        "widgets",
        "watch",
    ];
    let small = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let own = if small {
        !ZSH.contains(&name)
            && !["dis_", "zle", "zsh", "module_", "sys", "term", "user"]
                .iter()
                .any(|p| name.starts_with(p))
    } else {
        OWN.contains(&name)
    };
    // One that is set already may be passed on to programs.
    own && std::env::var_os(name).is_none()
}

/// `NAME=text`, taken apart.
fn assignment(w: &Word) -> Option<(&str, Word)> {
    let Some(Piece::Bare(t)) = w.first() else {
        return None;
    };
    let (name, rest) = t.split_once('=')?;
    let plain = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !plain {
        return None;
    }
    let mut value = vec![Piece::Text(rest.to_string())];
    value.extend(w[1..].iter().cloned());
    Some((name, value))
}

struct Value {
    text: String,
    /// Set where an earlier command in the same `&&` list may have stopped the
    /// line from getting there: known only until that list ends.
    until_list_ends: Option<usize>,
}

struct Run<'a> {
    vars: BTreeMap<String, Value>,
    out: Vec<Command>,
    steps: usize,
    words: usize,
    expand: &'a dyn Fn(&str) -> Result<Vec<String>, Refused>,
}

impl Run<'_> {
    /// Run the items up to the end or a `done`. Gives the index it stopped at.
    fn list(&mut self, items: &[Item], depth: usize) -> Result<usize, Refused> {
        if depth > 4 {
            return Err("a loop openpet can't follow");
        }
        // Where this is in an and-or list, and what came before the command.
        let mut i = 0;
        let mut inside = false;
        let mut after_or = false;
        let mut before: Option<Sep> = None;
        while let Some(item) = items.get(i) {
            self.steps += 1;
            if self.steps > MAX_STEPS {
                return Err("a long loop");
            }
            let piped = before == Some(Sep::Pipe);
            let mut next = item.next;
            let first = word_of(item);
            if first == Some("done") {
                return Ok(i);
            }
            if first == Some("for") {
                if piped {
                    return Err("a loop openpet can't follow");
                }
                i = self.for_loop(items, i, depth)?;
                next = items[i].next;
            } else if item.words.iter().all(|w| assignment(w).is_some()) {
                if piped || next == Some(Sep::Pipe) {
                    return Err("a variable set in a pipe");
                }
                for w in &item.words {
                    let (name, value) = assignment(w).ok_or("a variable")?;
                    if !may_be_set(name) {
                        return Err("sets a variable that programs use");
                    }
                    let text = self.value(&value)?;
                    if after_or {
                        // It may or may not have been set.
                        self.vars.remove(name);
                    } else {
                        let until_list_ends = inside.then_some(depth);
                        self.vars.insert(
                            name.to_string(),
                            Value {
                                text,
                                until_list_ends,
                            },
                        );
                    }
                }
            } else {
                if first.is_some_and(|w| KEYWORDS.contains(&w)) {
                    return Err("if, while, case or [[");
                }
                let sets = first.is_some_and(|w| w.contains("+="));
                if sets || assignment(&item.words[0]).is_some() {
                    return Err("a variable set for one command");
                }
                if item.words[0]
                    .iter()
                    .any(|p| matches!(p, Piece::Var { .. } | Piece::Wild(_)))
                {
                    return Err("a command named by a variable or a wildcard");
                }
                let words = self.fill(&item.words)?;
                self.push(words, piped)?;
            }
            match next {
                Some(Sep::Then) | Some(Sep::Or) => {
                    self.vars.retain(|_, v| v.until_list_ends != Some(depth));
                    inside = next == Some(Sep::Or);
                    after_or = next == Some(Sep::Or);
                }
                Some(Sep::And) => inside = true,
                Some(Sep::Pipe) | None => {}
            }
            before = next;
            i += 1;
        }
        Ok(i)
    }

    fn push(&mut self, words: Vec<String>, piped: bool) -> Result<(), Refused> {
        self.words += words.len();
        if self.out.len() >= MAX_COMMANDS || self.words > MAX_WORDS {
            return Err("a long loop");
        }
        self.out.push(Command { words, piped });
        Ok(())
    }

    /// `for NAME in WORDS; do …; done`, one round per word. Gives the index of
    /// its `done`.
    fn for_loop(&mut self, items: &[Item], at: usize, depth: usize) -> Result<usize, Refused> {
        const CANT: Refused = "a loop openpet can't follow";
        let head = &items[at];
        let (name, list) = match &head.words[..] {
            [_, name, kw, list @ ..] if matches!(&kw[..], [Piece::Bare(t)] if t == "in") => {
                match &name[..] {
                    [Piece::Bare(n)] => (n.clone(), list),
                    _ => return Err(CANT),
                }
            }
            _ => return Err(CANT),
        };
        if head.next != Some(Sep::Then) || !may_be_set(&name) {
            return Err(CANT);
        }
        let mut values = Vec::new();
        for w in self.fill(list)? {
            if is_wild(&w) {
                values.extend((self.expand)(&w)?);
            } else {
                values.push(w);
            }
        }
        // Find the end even when there is nothing to go through.
        let mut nest = 0;
        let mut end = at + 1;
        loop {
            match items.get(end).ok_or(CANT)? {
                item if word_of(item) == Some("for") => nest += 1,
                // `do for x in …` starts an inner loop too.
                item if word_of(item) == Some("do")
                    && matches!(item.words.get(1).map(|w| &w[..]), Some([Piece::Bare(t)]) if t == "for") =>
                {
                    return Err(CANT);
                }
                item if word_of(item) == Some("done") => {
                    if nest == 0 {
                        if item.words.len() != 1 {
                            return Err(CANT);
                        }
                        break;
                    }
                    nest -= 1;
                }
                _ => {}
            }
            end += 1;
        }
        let body: Vec<Item> = items[at + 1..end]
            .iter()
            .enumerate()
            .map(|(n, item)| Item {
                words: item.words[usize::from(n == 0)..].to_vec(),
                next: item.next,
            })
            .collect();
        if items.get(at + 1).and_then(word_of) != Some("do") {
            return Err(CANT);
        }
        // `do` on a line of its own leaves an empty first item.
        let body = match &body[..] {
            [first, rest @ ..] if first.words.is_empty() => rest,
            body => body,
        };
        if body.is_empty() || body.last().is_some_and(|b| b.next != Some(Sep::Then)) {
            return Err(CANT);
        }
        let mut changed: Vec<String> = vec![name.clone()];
        for item in body {
            changed.extend(
                item.words
                    .iter()
                    .filter_map(|w| assignment(w).map(|(n, _)| n.to_string())),
            );
        }
        for v in values {
            self.vars.insert(
                name.clone(),
                Value {
                    text: v,
                    until_list_ends: None,
                },
            );

            let ended = self.list(body, depth + 1)?;

            if ended != body.len() {
                return Err(CANT);
            }
        }
        // How often it ran, and what it left behind, is not worth knowing.
        self.vars.retain(|k, _| !changed.contains(k));
        Ok(end)
    }

    /// The text a variable is set to. Wildcards don't expand there.
    fn value(&self, w: &Word) -> Result<String, Refused> {
        let mut out = String::new();
        for p in w {
            match p {
                Piece::Bare(t) | Piece::Text(t) => out.push_str(t),
                Piece::Wild(c) => out.push_str(&tame(&c.to_string())),
                Piece::Var { name, .. } => out.push_str(&self.var(name)?.text),
                Piece::Status => return Err("a variable openpet can't fill in"),
            }
            if out.len() > MAX_VALUE {
                return Err("a very long variable");
            }
        }
        Ok(out)
    }

    fn var(&self, name: &str) -> Result<&Value, Refused> {
        self.vars
            .get(name)
            .ok_or("a variable openpet can't fill in")
    }

    fn fill(&self, words: &[Word]) -> Result<Vec<String>, Refused> {
        let mut out: Vec<String> = Vec::new();
        for w in words {
            let mut text = String::new();
            for p in w {
                match p {
                    Piece::Bare(t) | Piece::Text(t) => text.push_str(t),
                    Piece::Wild(c) => text.push(*c),
                    Piece::Var { name, quoted } => {
                        let v = &self.var(name)?.text;
                        // Unquoted, bash splits it and expands it again.
                        if !quoted
                            && (v.is_empty()
                                || v.contains(|c: char| c.is_whitespace() || "*?[\\".contains(c)))
                        {
                            return Err("a variable openpet can't fill in");
                        }
                        text.push_str(v);
                    }
                    // Only printed. As a file name or an option it could be
                    // something else than the number written here.
                    Piece::Status if out.first().is_some_and(|c| c == "echo") => text.push('0'),
                    Piece::Status => return Err("a variable openpet can't fill in"),
                }
            }
            out.push(text);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(line: &str) -> Result<Vec<String>, Refused> {
        let expand = |w: &str| match w {
            w if w.starts_with("src/") => Ok(vec!["src/a.rs".into(), "src/b.rs".into()]),
            w => Ok(vec![tame(w)]),
        };
        Line::read(line)?
            .commands(&expand)
            .map(|v| v.iter().map(|c| tame(&c.words.join("␣"))).collect())
    }

    fn is(line: &str, want: &[&str]) {
        assert_eq!(run(line).unwrap(), want, "{line:?}");
    }

    fn refused(lines: &[&str]) {
        for l in lines {
            assert!(run(l).is_err(), "{l:?} gave {:?}", run(l));
        }
    }

    #[test]
    fn quotes_and_escapes_as_bash_reads_them() {
        is(r#"grep -n "a\|b" x"#, &[r"grep␣-n␣a\|b␣x"]);
        is(r#"echo "a \"b\" \$c \\ \d""#, &[r#"echo␣a "b" $c \ \d"#]);
        is(r"find . -name \*.rs", &["find␣.␣-name␣*.rs"]);
        is("echo a\\\n b", &["echo␣a␣b"]);
        is(r"echo a\;b 'c;d'\''e'", &["echo␣a;b␣c;d'e"]);
        is("echo \"it's\" '' \"a!=b\"", &["echo␣it's␣␣a!=b"]);
        is("# say it\necho x # really\n", &["echo␣x"]);
        is("echo a#b HEAD~1", &["echo␣a#b␣HEAD~1"]);
    }

    #[test]
    fn redirections_that_write_nothing_come_off() {
        for r in [
            "2>&1",
            "2>/dev/null",
            "> /dev/null 2>&1",
            "&>/dev/null",
            ">/dev/null",
            "< /dev/null",
            "2>>/dev/null",
            ">&2",
        ] {
            is(&format!("ls a {r}"), &["ls␣a"]);
            is(&format!("ls a {r} | wc"), &["ls␣a", "wc"]);
        }
        is("ls a2>/dev/null", &["ls␣a2"]);
        refused(&[
            "ls > x",
            "ls 2>x",
            "ls 2>/dev/null/../x",
            "ls 2>/dev/nullx",
            "ls 3>&1",
            "ls >&x",
            "ls 2>&1x",
            "cat < x",
            "cat <<E\nx\nE",
            "cat <<< x",
            "cat <(ls)",
            "> /dev/null",
            "ls | > /dev/null",
            "ls >| x",
            "ls <> x",
            "ls 12>/dev/null",
            "ls &>x",
        ]);
    }

    #[test]
    fn variables_set_on_the_line_are_filled_in() {
        is("f=src/a.rs; cat $f", &["cat␣src/a.rs"]);
        is("D=src && cat \"$D/a b\" ${D}x", &["cat␣src/a b␣srcx"]);
        is("a=x b=y; echo $a$b", &["echo␣xy"]);
        is("a=x; b=$a/y; echo $b", &["echo␣x/y"]);
        is("p='a b*'; echo \"$p\"", &["echo␣a b*"]);
        is("ls && f=x && cat $f", &["ls", "cat␣x"]);
        is("echo \"exit $? ${PIPESTATUS[0]}\"", &["echo␣exit 0 0"]);
    }

    /// Bash uses an empty text for a variable that didn't get set, so
    /// `$f/etc/passwd` would be another file.
    #[test]
    fn a_variable_that_may_not_be_set_is_refused() {
        refused(&[
            "cat $f",
            "ls && f=x; cat $f",
            "ls || f=x; cat $f",
            "ls || f=x && cat $f",
            "f=y; ls || f=x; cat $f",
            "f=y; ls && f=x; cat $f",
            "f=x | cat $f",
            "ls | f=x; cat $f",
            "f=x cat $f",
            "for i in a; do f=x; done; cat $f",
            "for f in; do ls; done; cat $f",
            "for f in a; do ls; done; cat $f",
            "f='a b'; cat $f",
            "f='*'; cat $f",
            "f=; cat $f/x",
            "f=$(ls); cat $f",
            "f=~/x; cat $f",
            "f=a; cat $f:h",
            "f=a; cat ${f%a}",
            "f=a; cat ${#f}",
            "cat $1",
            "cat $@",
            "cat $?",
            "x=$?; cat $x",
            // Not assignments to bash, so `$x` stays empty.
            "'x=a'; cat $x",
            "\"x\"=a; cat $x",
            "\\x=a; cat $x",
            "x\"=\"a; cat $x",
            "for 'x' in a; do cat $x; done",
            "for x 'in' a; do cat $x; done",
        ]);
    }

    #[test]
    fn variables_that_programs_use_cannot_be_set() {
        refused(&[
            "PATH=x; ls",
            "IFS=x; ls",
            "GIT_DIR=x; git status",
            "HOME=x; ls",
            "path=x; ls",
            "BASH_ENV=x; ls",
            "PAGER=x; git log",
            "RUSTC_WRAPPER=x; cargo test",
            "PATH+=x; ls",
            "for PATH in x; do ls; done",
            "GLOBIGNORE=x; cat docs/*",
            "for GLOBIGNORE in x; do ls *; done",
            "MAIL=x; ls",
            "PS4=x; set -x; ls",
            "histchars=x; ls",
            "FOOBAR=x; ls",
            "c=ls; $c",
            "l* x",
        ]);
    }

    #[test]
    fn loops_are_written_out() {
        is(
            "for f in a b; do echo \"== $f\"; cat $f; done",
            &["echo␣== a", "cat␣a", "echo␣== b", "cat␣b"],
        );
        is(
            "for f in src/*.rs\ndo\n  wc -l \"$f\"\ndone | sort",
            &["wc␣-l␣src/a.rs", "wc␣-l␣src/b.rs", "sort"],
        );
        is(
            "cd x && for i in 1 2; do g=$i; echo $g; done",
            &["cd␣x", "echo␣1", "echo␣2"],
        );
        is(
            "for a in 1 2; do\nfor b in x; do echo $a$b; done\ndone; ls",
            &["echo␣1x", "echo␣2x", "ls"],
        );
        refused(&[
            "for f in a; do cat $f",
            "for f in a; cat $f; done",
            "for f in $(ls); do cat $f; done",
            "for ((i=0;i<3;i++)); do ls; done",
            "for f; do ls; done",
            "for f in a; do ls & done",
            "ls | for f in a; do cat; done",
            "while true; do ls; done; done",
            "for f in a; do ls; done x",
            "for f in a; do done",
            "done",
            "do ls",
            "for f in 'a b'; do cat $f; done",
        ]);
        let many = format!("for f in {}; do ls; done", "a ".repeat(400));
        assert!(run(&many).is_err());
    }

    #[test]
    fn what_it_does_not_know_is_refused() {
        refused(&[
            "ls &",
            "ls & ls",
            "ls |& cat",
            "a;; b",
            "&& a",
            "a &&",
            "a |",
            "a || ",
            "; a",
            "(ls)",
            "{ ls; }",
            "echo {a,b}",
            "echo `x`",
            "echo $(x)",
            "echo \"$(x)\"",
            "echo \"`x`\"",
            "cat ~/x",
            "cat a:~/x",
            "echo $'x'",
            "cat [ab]",
            "=ls",
            "!ls",
            "f() { ls; }",
            "echo 'open",
            "echo \"open",
            "ls \u{a0}x",
            "a\u{E000}b",
            "",
            "# x",
            "ls \\",
        ]);
    }

    #[test]
    fn hostile_lines_end_quickly() {
        refused(&["ls\rx", "\r", "ls \r", "a\u{0}b"]);
        // Doubles its text each round.
        let grow = format!("x=a; for i in {}; do x=\"$x$x\"; done", "1 ".repeat(60));
        assert!(run(&grow).is_err());
        let nest = "for a in 1 2 3 4 5 6 7 8 9; do ".repeat(4) + "x=1; " + &"done; ".repeat(4);
        assert!(run(&nest).is_err());
        // Every mix of the characters that mean something gets an answer.
        let parts = [
            "a",
            " ",
            ";",
            "\n",
            "\r",
            "|",
            "&",
            "<",
            ">",
            "$",
            "{",
            "}",
            "(",
            ")",
            "'",
            "\"",
            "\\",
            "*",
            "?",
            "[",
            "]",
            "#",
            "=",
            "~",
            "!",
            "for x in ",
            "do ",
            "done",
            "`",
            "2",
            "x=",
            "$x",
        ];
        let mut n: u64 = 1;
        for _ in 0..20_000 {
            let mut line = String::new();
            for _ in 0..12 {
                n = n
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                line.push_str(parts[(n >> 33) as usize % parts.len()]);
            }
            let _ = run(&line);
        }
    }

    /// What the reader makes of a line where every command is `P`, sorted.
    #[cfg(unix)]
    fn shown(line: &str) -> Option<Vec<String>> {
        let commands = Line::read(line)
            .and_then(|l| l.commands(&|w| Ok(vec![tame(w)])))
            .ok()?;
        let mut out = Vec::new();
        for c in commands {
            if c.words[0] != "P" {
                return None;
            }
            out.push(
                c.words[1..]
                    .iter()
                    .map(|w| format!("<{}>", tame(w)))
                    .collect(),
            );
        }
        out.sort();
        Some(out)
    }

    /// The words bash passes to each `P` on the line, sorted, because the two
    /// ends of a pipe run at the same time. `None` when bash can't read it.
    #[cfg(unix)]
    fn in_bash(line: &str, dir: &std::path::Path) -> Option<Vec<String>> {
        let log = dir.with_extension("log");
        let _ = std::fs::remove_file(&log);
        std::fs::write(&log, "").unwrap();
        // P writes its words down, whatever its output is sent to, and works.
        let script = format!(
            "P() {{ local o=; for w in \"$@\"; do o=\"$o<$w>\"; done; printf '%s.\\n' \"${{o//$'\\n'/NEWLINE}}\" >> \"$LOG\"; }}\n{line}\n"
        );
        let run = std::process::Command::new("bash")
            .args(["-c", &script])
            .env("LOG", &log)
            .current_dir(dir)
            .output()
            .unwrap();
        if String::from_utf8_lossy(&run.stderr).contains("syntax error")
            || String::from_utf8_lossy(&run.stderr).contains("unexpected EOF")
        {
            return None;
        }
        let text = std::fs::read_to_string(&log).unwrap();
        let mut out: Vec<String> = text
            .lines()
            .map(|l| l.trim_end_matches('.').replace("NEWLINE", "\n"))
            .collect();
        out.sort();
        Some(out)
    }

    /// The reader against bash itself: every line it accepts gives the same
    /// words that bash passes to the commands.
    #[cfg(unix)]
    #[test]
    fn bash_agrees() {
        let dir = std::env::temp_dir().join(format!("openpet-bash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lines = [
            r#"P -n "a\|b" x"#,
            r#"P "a \"b\" \$c \\ \d" 'e"f' g\ h"#,
            r"P a\;b 'c;d'\''e' \*",
            "P a\\\n b # c",
            "P a#b HEAD~1 a:b x=y",
            "D=src && P \"$D/a b\" ${D}x; P \"$D\"'$D'",
            "p='a b*'; P \"$p\" && P \"\" ''",
            "for f in a 'b c'; do P \"== $f\"; g=\"$f\"; P \"$g\"; done; P end",
            "for a in 1 2; do\nfor b in x y; do P $a$b; done\ndone",
            "P a 2>&1 | P b; P c > /dev/null 2>&1 && P d",
            "P \"a!=b\" a!b '!x' {} ]",
            "P 'two\nlines' \"tab\there\"",
        ];
        for l in lines {
            let mine = shown(l).unwrap();
            assert_eq!(Some(mine), in_bash(l, &dir), "{l:?}");
        }
        // And lines nobody thought of: made up, kept when the reader takes them.
        let parts = [
            "P ",
            "P ",
            "P ",
            "a",
            "b ",
            " ",
            "; ",
            " && ",
            " || ",
            " | ",
            "\n",
            "'",
            "\"",
            "\\",
            "$x",
            "\"$x\"",
            "${x}",
            "x=",
            "; x=b; ",
            "x=a && ",
            "#",
            " # ",
            "~",
            "=",
            "*",
            "]",
            "{}",
            "!",
            "\\x=a; ",
            "'x'=b; ",
            "'done'; ",
            "for x in a b; do P $x",
            "for x in c 'd e'; do P \"$x\"",
            "; done",
            " 2>&1",
            " >/dev/null",
            "\\\n",
            "\\ ",
            "$?",
            ",",
            "%",
        ];
        let mut n: u64 = 7;
        let mut compared = 0;
        while compared < 500 {
            let mut line = String::from("P ");
            for _ in 0..9 {
                n = n
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                line.push_str(parts[(n >> 33) as usize % parts.len()]);
            }
            let Some(mine) = shown(&line) else { continue };
            // Where bash finds a mistake, it runs nothing.
            if let Some(theirs) = in_bash(&line, &dir) {
                // After `||` some commands don't run, but none runs that
                // the reader didn't show.
                let mut left = mine.clone();
                for t in &theirs {
                    let at = left.iter().position(|m| m == t);
                    left.remove(at.unwrap_or_else(|| panic!("{line:?}: {t:?} not in {mine:?}")));
                }
                assert!(left.is_empty() || line.contains("||"), "{line:?}: {left:?}");
                compared += 1;
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
