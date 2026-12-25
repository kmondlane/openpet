//! Your own Quill. It hatches once per install and then lives next to the
//! prompt in Claude Code's status line: a small animated sprite, a speech
//! bubble when something happens, and a name, look and stats that are yours.
//!
//! Only the seed, the name and your settings are stored (`pet.json`). The look,
//! rarity and stats are worked out from the seed every time, so editing the file
//! can't buy a rarer pet. Nothing here writes to the audit log.

use crate::audit::{Decision, Entry};
use crate::paths::Paths;
use crate::pet::Mood;
use crate::util::{now_unix_ms, rfc3339_ms};
use serde::{Deserialize, Serialize};

pub const SPRITE_W: usize = 12;
pub const PET_MS: u128 = 2_500;
pub const REACT_MS: u128 = 20_000;

// ---------- what is stored ----------

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Soul {
    pub seed: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub hatched_at: u128,
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub petted_at: u128,
}

fn soul_path(p: &Paths) -> std::path::PathBuf {
    p.home.join("pet.json")
}

fn react_path(p: &Paths) -> std::path::PathBuf {
    p.home.join("react.json")
}

/// Read the stored soul. `None` before the pet has hatched.
pub fn read_soul(p: &Paths) -> Option<Soul> {
    let raw = std::fs::read_to_string(soul_path(p)).ok()?;
    serde_json::from_str::<Soul>(&raw)
        .ok()
        .filter(|s| !s.seed.is_empty())
}

/// Read the soul, hatching a new pet the first time.
pub fn load_or_hatch(p: &Paths) -> Soul {
    if let Some(s) = read_soul(p) {
        return s;
    }
    let mut b = [0u8; 16];
    let seed = if getrandom::fill(&mut b).is_ok() {
        crate::util::hex(&b)
    } else {
        format!("{:x}", now_unix_ms())
    };
    let s = Soul {
        seed,
        hatched_at: now_unix_ms(),
        ..Soul::default()
    };
    let _ = save_soul(p, &s);
    s
}

pub fn save_soul(p: &Paths, s: &Soul) -> std::io::Result<()> {
    std::fs::create_dir_all(&p.home)?;
    let tmp = p.home.join("pet.json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(s).unwrap_or_default())?;
    std::fs::rename(tmp, soul_path(p))
}

// ---------- bones: worked out from the seed ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Rarity {
    Common,
    Uncommon,
    Rare,
    Epic,
    Legendary,
}

impl Rarity {
    pub fn name(self) -> &'static str {
        match self {
            Rarity::Common => "common",
            Rarity::Uncommon => "uncommon",
            Rarity::Rare => "rare",
            Rarity::Epic => "epic",
            Rarity::Legendary => "legendary",
        }
    }
    pub fn stars(self) -> &'static str {
        match self {
            Rarity::Common => "★",
            Rarity::Uncommon => "★★",
            Rarity::Rare => "★★★",
            Rarity::Epic => "★★★★",
            Rarity::Legendary => "★★★★★",
        }
    }
    fn color(self) -> u8 {
        match self {
            Rarity::Common => 250,
            Rarity::Uncommon => 114,
            Rarity::Rare => 75,
            Rarity::Epic => 177,
            Rarity::Legendary => 220,
        }
    }
    fn floor(self) -> u8 {
        match self {
            Rarity::Common => 5,
            Rarity::Uncommon => 15,
            Rarity::Rare => 25,
            Rarity::Epic => 35,
            Rarity::Legendary => 50,
        }
    }
}

pub const STATS: [&str; 5] = ["VIGILANCE", "PATIENCE", "CURIOSITY", "GRIT", "SNARK"];
const SNARK: usize = 4;

const COATS: [(&str, u8); 6] = [
    ("rust", 173),
    ("moss", 108),
    ("slate", 110),
    ("plum", 140),
    ("sand", 180),
    ("ash", 250),
];
const EYES: [char; 5] = ['o', '•', '°', '@', '◦'];
/// Hats, the rarity that unlocks each, and the line drawn above the head.
const HATS: [(&str, Rarity, &str); 6] = [
    ("cap", Rarity::Uncommon, "        __, "),
    ("bow", Rarity::Uncommon, "       >o<  "),
    ("flower", Rarity::Rare, "        @   "),
    ("beanie", Rarity::Rare, "       ,-,  "),
    ("crown", Rarity::Epic, r"       \^/  "),
    ("halo", Rarity::Legendary, "       ~~~  "),
];
const NAMES: [&str; 30] = [
    "Bramble", "Thistle", "Burr", "Nettle", "Pip", "Sorrel", "Quince", "Juniper", "Pinecone",
    "Spindle", "Teasel", "Prickle", "Hazel", "Sloe", "Clover", "Fennel", "Bristle", "Barley",
    "Rowan", "Tansy", "Wren", "Moss", "Acorn", "Nutmeg", "Cinder", "Pepper", "Ember", "Sage",
    "Hob", "Fig",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Bones {
    pub coat: &'static str,
    coat_color: u8,
    pub eye: char,
    pub hat: Option<&'static str>,
    hat_line: &'static str,
    pub rarity: Rarity,
    pub shiny: bool,
    pub stats: [u8; 5],
    pub default_name: &'static str,
}

/// FNV-1a then splitmix64: small, stable across platforms and versions.
struct Rng(u64);
impl Rng {
    fn new(seed: &str) -> Self {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in "openpet-quill-1:".bytes().chain(seed.bytes()) {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        Rng(h)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

pub fn bones(seed: &str) -> Bones {
    let mut r = Rng::new(seed);
    let roll = r.below(100);
    let rarity = match roll {
        0..60 => Rarity::Common,
        60..85 => Rarity::Uncommon,
        85..95 => Rarity::Rare,
        95..99 => Rarity::Epic,
        _ => Rarity::Legendary,
    };
    let shiny = r.below(100) == 0;
    let (coat, coat_color) = COATS[r.below(COATS.len() as u64) as usize];
    let eye = EYES[r.below(EYES.len() as u64) as usize];
    let unlocked: Vec<_> = HATS.iter().filter(|h| h.1 <= rarity).collect();
    let (hat, hat_line) = if unlocked.is_empty() {
        (None, "")
    } else {
        let h = unlocked[r.below(unlocked.len() as u64) as usize];
        (Some(h.0), h.2)
    };
    let floor = rarity.floor();
    let peak = r.below(5) as usize;
    let mut dump = r.below(4) as usize;
    if dump >= peak {
        dump += 1;
    }
    let mut stats = [0u8; 5];
    for (i, s) in stats.iter_mut().enumerate() {
        *s = if i == peak {
            90 + r.below(11) as u8
        } else if i == dump {
            floor + r.below(10) as u8
        } else {
            floor + r.below(61 - floor as u64) as u8
        };
    }
    let default_name = NAMES[r.below(NAMES.len() as u64) as usize];
    Bones {
        coat,
        coat_color,
        eye,
        hat,
        hat_line,
        rarity,
        shiny,
        stats,
        default_name,
    }
}

impl Bones {
    fn peak(&self) -> usize {
        (0..5).max_by_key(|&i| self.stats[i]).unwrap_or(0)
    }
    fn dump(&self) -> usize {
        (0..5).min_by_key(|&i| self.stats[i]).unwrap_or(0)
    }
    pub fn snarky(&self) -> bool {
        self.peak() == SNARK || self.stats[SNARK] >= 70
    }
    pub fn personality(&self) -> String {
        const HIGH: [&str; 5] = [
            "Watches every call like it owes money",
            "Sits through the longest build without a sigh",
            "Wants to know what every command does",
            "Holds the line when the agent pushes",
            "Has a remark for everything",
        ];
        const LOW: [&str; 5] = [
            "but naps more than it should",
            "but hates being kept waiting",
            "but doesn't care how anything works",
            "but folds when it's tired",
            "but never says a cross word",
        ];
        format!("{}, {}.", HIGH[self.peak()], LOW[self.dump()])
    }
}

pub fn name_of(soul: &Soul, b: &Bones) -> String {
    soul.name
        .clone()
        .unwrap_or_else(|| b.default_name.to_string())
}

// ---------- the small sprite ----------

fn pad(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n >= w {
        s.chars().take(w).collect()
    } else {
        format!("{s}{}", " ".repeat(w - n))
    }
}

/// Five lines, each exactly `SPRITE_W` wide. `frame` cycles 0, 1, 2.
pub fn sprite(b: &Bones, m: Mood, frame: u64, petted: bool) -> [String; 5] {
    let f = frame % 3;
    let eye = match m {
        Mood::Sleepy => '-',
        Mood::Curious => 'O',
        Mood::Shocked => 'x',
        _ if f == 2 => '-',
        _ => b.eye,
    };
    let hat = if petted {
        if f % 2 == 0 {
            "   ♥  ♥  ♥  "
        } else {
            "  ♥  ♥  ♥   "
        }
    } else {
        b.hat_line
    };
    let head = format!("  ;;;;;;;({eye}\\");
    let rows: [String; 4] = match m {
        Mood::Spiky => [
            if f == 1 {
                r"  \\\|||//.!"
            } else {
                r"  \\\|||//. "
            }
            .into(),
            format!(" =;;;;;;;({eye}\\"),
            r"  //|||\\\_>".into(),
            if f == 1 {
                "   ^^  ^^   "
            } else {
                "    ^^  ^^  "
            }
            .into(),
        ],
        Mood::Shocked => [
            "  -.;;;;;.- ".into(),
            head,
            r"  `;;;;;;\o>".into(),
            "   /^^  ^^\\ ".into(),
        ],
        Mood::Sleepy => [
            if f == 1 {
                "   .;;;;;. Z"
            } else {
                "   .;;;;;.z "
            }
            .into(),
            head,
            r"  `;;;;;;\_>".into(),
            "    ^^  ^^  ".into(),
        ],
        Mood::Curious => [
            "   .;;;;;. ?".into(),
            head,
            r"  `;;;;;;\_>".into(),
            "    ^^  ^^  ".into(),
        ],
        Mood::Busy | Mood::Content => [
            "   .;;;;;.  ".into(),
            head,
            r"  `;;;;;;\_>".into(),
            if f == 1 && m == Mood::Busy {
                "   ^^  ^^   "
            } else {
                "    ^^  ^^  "
            }
            .into(),
        ],
    };
    let [a, b2, c, d] = rows;
    [
        pad(hat, SPRITE_W),
        pad(&a, SPRITE_W),
        pad(&b2, SPRITE_W),
        pad(&c, SPRITE_W),
        pad(&d, SPRITE_W),
    ]
}

// ---------- what it says ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReactKind {
    CmdFailed,
    TestsFailed,
    TestsPassed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reaction {
    pub at: u128,
    pub kind: ReactKind,
}

pub fn read_reaction(p: &Paths) -> Option<Reaction> {
    serde_json::from_str(&std::fs::read_to_string(react_path(p)).ok()?).ok()
}

/// What the latest thing was, for the bubble.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Tampered(String),
    /// This many tool calls ran in this session without an entry in the log.
    Unguarded(u64),
    Petted,
    Decision {
        decision: Decision,
        tool: String,
        agent: String,
        reason: String,
    },
    /// Log only let through a call the policy would have stopped.
    Watched {
        decision: Decision,
        tool: String,
        agent: String,
        reason: String,
    },
    Reacted(ReactKind),
}

/// An unguarded call outranks everything but a broken log: it means openpet
/// isn't in the loop, which matters more than anything it did.
pub fn with_unguarded(event: Option<Event>, unguarded: u64) -> Option<Event> {
    match event {
        Some(Event::Tampered(t)) => Some(Event::Tampered(t)),
        _ if unguarded > 0 => Some(Event::Unguarded(unguarded)),
        e => e,
    }
}

/// Pick the event the bubble should show, newest first. `None` means no bubble.
pub fn current_event(
    last: Option<&Entry>,
    last_ms: Option<u128>,
    reaction: Option<&Reaction>,
    tamper: Option<&str>,
    petted_at: u128,
    now: u128,
) -> Option<Event> {
    if let Some(t) = tamper {
        return Some(Event::Tampered(t.to_string()));
    }
    if now.saturating_sub(petted_at) < PET_MS {
        return Some(Event::Petted);
    }
    let fresh = |t: u128| now.saturating_sub(t) < REACT_MS;
    let decision = last.zip(last_ms).filter(|(_, t)| fresh(*t));
    let react = reaction.filter(|r| fresh(r.at));
    match (decision, react) {
        (Some((_, t)), Some(r)) if r.at > t => Some(Event::Reacted(r.kind)),
        (None, Some(r)) => Some(Event::Reacted(r.kind)),
        (Some((e, _)), _) if e.watched() => Some(Event::Watched {
            decision: e.decision,
            tool: e.tool.clone(),
            agent: e.agent.clone(),
            reason: e.reason.clone(),
        }),
        (Some((e, _)), _) if e.decision != Decision::Allow => Some(Event::Decision {
            decision: e.decision,
            tool: e.tool.clone(),
            agent: e.agent.clone(),
            reason: e.reason.clone(),
        }),
        _ => None,
    }
}

pub fn say(e: &Event, b: &Bones, name: &str) -> String {
    let snark = b.snarky();
    match e {
        Event::Tampered(why) => format!("Someone changed my log! {why}"),
        Event::Unguarded(n) => {
            let calls = if *n == 1 { "call" } else { "calls" };
            if snark {
                format!("{n} {calls} got past me. Nobody asked me. Run `openpet doctor`.")
            } else {
                format!("{n} tool {calls} ran without me seeing them. Run `openpet doctor`.")
            }
        }
        Event::Petted => {
            if snark {
                "Fine. That was nice. Don't tell anyone.".into()
            } else {
                format!("{name} leans into it. ♥")
            }
        }
        Event::Decision {
            decision: Decision::Deny,
            tool,
            agent,
            reason,
        } => {
            if snark {
                format!("Nope. {agent} tried {tool}. {reason}")
            } else {
                format!("I stopped {agent} from using {tool}. {reason}")
            }
        }
        Event::Decision {
            decision: Decision::Ask,
            tool,
            agent,
            ..
        } => {
            if snark {
                format!("{agent} wants {tool}. Your call, not mine.")
            } else {
                format!("{agent} wants to use {tool}. That one needs you.")
            }
        }
        Event::Decision { tool, agent, .. } => format!("{agent} used {tool}."),
        Event::Watched {
            decision,
            tool,
            agent,
            reason,
        } => {
            let would = if *decision == Decision::Deny {
                "blocked"
            } else {
                "asked you about"
            };
            if snark {
                format!("Just logging. I'd have {would} {agent}'s {tool}. {reason}")
            } else {
                format!("Only logging: I'd have {would} {agent}'s {tool} call. {reason}")
            }
        }
        Event::Reacted(ReactKind::CmdFailed) => {
            if snark {
                "That command fell over. Bold of it.".into()
            } else {
                "That last command failed.".into()
            }
        }
        Event::Reacted(ReactKind::TestsFailed) => {
            if snark {
                "Tests are red. Shocking, truly.".into()
            } else {
                "Some tests failed. Worth a look.".into()
            }
        }
        Event::Reacted(ReactKind::TestsPassed) => {
            if snark {
                "Green. I'll allow it.".into()
            } else {
                "Tests passed!".into()
            }
        }
    }
}

// ---------- the status line ----------

pub struct Status<'a> {
    pub bones: &'a Bones,
    pub soul: &'a Soul,
    pub mood: Mood,
    pub event: Option<Event>,
    pub summary: String,
    pub frame: u64,
    pub cols: usize,
    pub color: bool,
}

fn wrap(text: &str, width: usize, max_lines: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for w in text.split_whitespace() {
        let need = cur.chars().count() + usize::from(!cur.is_empty()) + w.chars().count();
        if need > width && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(w);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.len() > max_lines {
        lines.truncate(max_lines);
        let last = lines.last_mut().unwrap();
        let keep: String = last.chars().take(width.saturating_sub(1)).collect();
        *last = format!("{keep}…");
    }
    lines
        .into_iter()
        .map(|l| l.chars().take(width).collect())
        .collect()
}

fn paint(s: &str, color: u8, on: bool) -> String {
    if on {
        format!("\x1b[38;5;{color}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

const SHINY: [u8; 6] = [203, 215, 227, 120, 81, 177];

/// The rows Claude Code shows under the prompt. Every row fits in `cols - 4`.
pub fn render(st: &Status) -> Vec<String> {
    let max = st.cols.saturating_sub(4).max(20);
    let name = name_of(st.soul, st.bones);
    let one_line = |s: String| -> Vec<String> { vec![s.chars().take(max).collect()] };
    if st.soul.hidden {
        return one_line(format!("openpet {}", st.summary));
    }
    let bubble_text = if st.soul.muted {
        None
    } else {
        // Tool names come from the agent: keep escape codes out of the terminal.
        st.event
            .as_ref()
            .map(|e| crate::util::one_line(&say(e, st.bones, &name), 400))
    };
    // Too narrow for the sprite: a face and the words on one row.
    if max < SPRITE_W + 1 + 24 {
        let mut s = format!("{} {name} {}", st.mood.face(), st.summary);
        if let Some(t) = bubble_text {
            s.push_str(&format!(" · {t}"));
        }
        return one_line(s);
    }
    let petted = st.event == Some(Event::Petted);
    let rows = sprite(st.bones, st.mood, st.frame, petted);
    let right_w = max - SPRITE_W - 1;
    let mut right: Vec<String> = vec![String::new(); 5];
    if let Some(t) = bubble_text {
        let inner = right_w.saturating_sub(4).min(48);
        let text = wrap(&t, inner, 2);
        let w = text.iter().map(|l| l.chars().count()).max().unwrap_or(0);
        let mut box_rows = vec![format!(" ╭{}╮", "─".repeat(w + 2))];
        for (i, l) in text.iter().enumerate() {
            let tail = if i == 0 { '-' } else { ' ' };
            box_rows.push(format!("{tail}│ {} │", pad(l, w)));
        }
        box_rows.push(format!(" ╰{}╯", "─".repeat(w + 2)));
        let start = 4 - box_rows.len();
        for (i, r) in box_rows.into_iter().enumerate() {
            right[start + i] = r;
        }
    }
    // Where it doesn't fit, the last parts go first.
    let parts: Vec<&str> = st.summary.split(" · ").collect();
    let tag = (1..=parts.len())
        .rev()
        .map(|n| format!("{name} · {}", parts[..n].join(" · ")))
        .chain([name.clone()])
        .find(|t| t.chars().count() <= right_w)
        .unwrap_or_default();
    right[4] = tag;
    let name_len = name.chars().count().min(right[4].chars().count());
    let mut out: Vec<String> = rows
        .iter()
        .enumerate()
        .map(|(i, sp)| {
            let sprite_color = if st.bones.shiny {
                SHINY[(i + st.frame as usize) % SHINY.len()]
            } else {
                st.bones.coat_color
            };
            let left = paint(sp, sprite_color, st.color);
            let r = if i == 4 && st.color {
                let (n, rest): (String, String) = (
                    right[4].chars().take(name_len).collect(),
                    right[4].chars().skip(name_len).collect(),
                );
                format!("{}{rest}", paint(&n, st.bones.rarity.color(), true))
            } else {
                right[i].clone()
            };
            format!("{left} {r}").trim_end().to_string()
        })
        .collect();
    // No hat and no bubble up top: don't spend a row on blank space.
    if rows[0].trim().is_empty() && right[0].is_empty() {
        out.remove(0);
    }
    out
}

/// The face to show for what's happening: a reaction can change the mood the
/// log alone would give.
pub fn mood_for(event: Option<&Event>, from_log: Mood) -> Mood {
    match event {
        Some(Event::Tampered(_)) | Some(Event::Unguarded(_)) => Mood::Shocked,
        Some(Event::Petted) | Some(Event::Reacted(ReactKind::TestsPassed)) => Mood::Content,
        Some(Event::Reacted(_)) => Mood::Curious,
        _ => from_log,
    }
}

// ---------- the card ----------

pub fn card(soul: &Soul, b: &Bones, color: bool) -> Vec<String> {
    const W: usize = 40;
    let name = name_of(soul, b);
    let line = |s: &str| format!("│ {} │", pad(s, W));
    let mut out = vec![format!("╭{}╮", "─".repeat(W + 2))];
    let rarity = format!(
        "{} {}{}",
        b.rarity.stars(),
        b.rarity.name().to_uppercase(),
        if b.shiny { " · SHINY" } else { "" }
    );
    let gap = W.saturating_sub(name.chars().count() + rarity.chars().count());
    let head = format!("{name}{}{rarity}", " ".repeat(gap));
    out.push(if color {
        format!("│ {} │", paint(&pad(&head, W), b.rarity.color(), true))
    } else {
        line(&head)
    });
    out.push(line(""));
    let sp = sprite(b, Mood::Content, 0, false);
    let side = [
        String::new(),
        format!("coat  {}", b.coat),
        format!("eyes  {}", b.eye),
        format!("hat   {}", b.hat.unwrap_or("none")),
        String::new(),
    ];
    for (s, t) in sp.iter().zip(side.iter()) {
        let s = format!("  {s}  {t}");
        out.push(if color {
            let body = pad(&s, W);
            let (a, rest): (String, String) = (
                body.chars().take(SPRITE_W + 2).collect(),
                body.chars().skip(SPRITE_W + 2).collect(),
            );
            format!("│ {}{rest} │", paint(&a, b.coat_color, true))
        } else {
            line(&s)
        });
    }
    out.push(line(""));
    for l in wrap(&format!("\"{}\"", b.personality()), W, 3) {
        out.push(line(&l));
    }
    out.push(line(""));
    for (i, s) in STATS.iter().enumerate() {
        let v = b.stats[i] as usize;
        let filled = v * 20 / 100;
        out.push(line(&format!(
            "{s:<10} {}{} {v:>3}",
            "█".repeat(filled),
            "░".repeat(20 - filled)
        )));
    }
    out.push(line(""));
    let hatched = if soul.hatched_at > 0 {
        format!("hatched {}", &rfc3339_ms(soul.hatched_at)[..10])
    } else {
        String::new()
    };
    out.push(line(&hatched));
    out.push(format!("╰{}╯", "─".repeat(W + 2)));
    out
}

// ---------- the PostToolUse hook ----------

/// Decide how the pet should react to a finished tool call. Text heuristics on
/// the command and its output; `None` means nothing worth a word.
pub fn classify(raw: &str) -> Option<ReactKind> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let tool = v.get("tool_name")?.as_str()?;
    if !matches!(tool, "Bash" | "PowerShell" | "shell" | "exec_command") {
        return None;
    }
    let cmd = v
        .pointer("/tool_input/command")
        .map(|c| match c {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();
    let resp = v.get("tool_response").cloned().unwrap_or_default();
    let mut out = String::new();
    match &resp {
        serde_json::Value::String(s) => out.push_str(s),
        serde_json::Value::Object(m) => {
            for k in ["stdout", "stderr", "output", "error"] {
                if let Some(s) = m.get(k).and_then(|x| x.as_str()) {
                    out.push_str(s);
                    out.push('\n');
                }
            }
            if let Some(code) = m.get("exit_code").or_else(|| m.get("exitCode")) {
                if code.as_i64().is_some_and(|c| c != 0) {
                    out.push_str("\nexit code 1");
                }
            }
        }
        _ => {}
    }
    let test_cmd = regex::Regex::new(
        r"\b(cargo (nextest run|test)|pytest|go test|npm (run )?test|pnpm (run )?test|yarn test|bun test|vitest|jest|rspec|mvn test|dotnet test|phpunit)\b",
    )
    .ok()?;
    let failed = regex::Regex::new(
        r"(?i)(test result: FAILED|\b[1-9]\d* (failed|failing|errors?)\b|^FAIL\b|panicked at|Traceback \(most recent call last\)|^error(\[E\d+\])?:|command not found|is not recognized as|exit code [1-9])",
    )
    .ok()?;
    let failed_ml = out.lines().any(|l| failed.is_match(l.trim_start())) || failed.is_match(&out);
    if test_cmd.is_match(&cmd) {
        Some(if failed_ml {
            ReactKind::TestsFailed
        } else {
            ReactKind::TestsPassed
        })
    } else if failed_ml {
        Some(ReactKind::CmdFailed)
    } else {
        None
    }
}

/// `openpet react`: runs after each tool call. Never blocks, prints nothing.
pub fn react_hook(p: &Paths, raw: &str) {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if v.get("tool_name").is_some() {
            let sid = v.get("session_id").and_then(|s| s.as_str()).unwrap_or("");
            crate::seen::record(p, sid, now_unix_ms());
        }
    }
    if let Some(kind) = classify(raw) {
        let r = Reaction {
            at: now_unix_ms(),
            kind,
        };
        let _ = std::fs::create_dir_all(&p.home);
        let _ = std::fs::write(react_path(p), serde_json::to_string(&r).unwrap_or_default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soul(seed: &str) -> Soul {
        Soul {
            seed: seed.into(),
            ..Soul::default()
        }
    }

    #[test]
    fn same_seed_same_pet_and_rarities_look_right() {
        assert_eq!(bones("abc"), bones("abc"));
        let mut counts = [0usize; 5];
        let mut names = std::collections::HashSet::new();
        for i in 0..20_000 {
            let b = bones(&format!("seed-{i}"));
            counts[b.rarity as usize] += 1;
            names.insert(b.default_name);
            assert!(b.stats.iter().all(|&s| s <= 100));
            assert_eq!(b.hat.is_none(), b.rarity == Rarity::Common);
        }
        assert!((11_000..13_000).contains(&counts[0]), "{counts:?}");
        assert!((100..400).contains(&counts[4]), "{counts:?}");
        assert!(names.len() > 20);
    }

    #[test]
    fn every_sprite_frame_is_twelve_wide() {
        for i in 0..200 {
            let b = bones(&i.to_string());
            for m in [
                Mood::Sleepy,
                Mood::Busy,
                Mood::Content,
                Mood::Curious,
                Mood::Spiky,
                Mood::Shocked,
            ] {
                for f in 0..3 {
                    for petted in [false, true] {
                        for l in sprite(&b, m, f, petted) {
                            assert_eq!(l.chars().count(), SPRITE_W, "{m:?} {l:?}");
                        }
                    }
                }
            }
        }
    }

    fn status<'a>(b: &'a Bones, s: &'a Soul, ev: Option<Event>, cols: usize) -> Status<'a> {
        Status {
            bones: b,
            soul: s,
            mood: Mood::Spiky,
            event: ev,
            summary: "✓ · 1 ok · 0 asked · 1 blocked".into(),
            frame: 0,
            cols,
            color: false,
        }
    }

    fn deny() -> Event {
        Event::Decision {
            decision: Decision::Deny,
            tool: "Bash".into(),
            agent: "claude".into(),
            reason: "Runs code straight from the internet.".into(),
        }
    }

    #[test]
    fn status_line_fits_and_shows_a_bubble() {
        let s = soul("x");
        let b = bones("x");
        for cols in [40, 60, 80, 120, 200] {
            let rows = render(&status(&b, &s, Some(deny()), cols));
            for r in &rows {
                assert!(r.chars().count() <= cols - 4, "{cols}: {r:?}");
            }
            if cols >= 60 {
                assert!((4..=5).contains(&rows.len()));
                assert!(rows.iter().any(|r| r.contains('╭')));
                assert!(rows.last().unwrap().contains(b.default_name));
            } else {
                assert_eq!(rows.len(), 1);
            }
        }
    }

    #[test]
    fn mute_hides_the_bubble_and_off_hides_the_pet() {
        let b = bones("x");
        let mut s = soul("x");
        s.muted = true;
        let rows = render(&status(&b, &s, Some(deny()), 100));
        assert!(rows.len() >= 4);
        assert!(!rows.iter().any(|r| r.contains('╭')));
        s.hidden = true;
        let rows = render(&status(&b, &s, Some(deny()), 100));
        assert_eq!(rows, vec!["openpet ✓ · 1 ok · 0 asked · 1 blocked"]);
    }

    #[test]
    fn petting_shows_hearts_then_wears_off() {
        let now = 1_000_000;
        assert_eq!(
            current_event(None, None, None, None, now - 1_000, now),
            Some(Event::Petted)
        );
        assert_eq!(
            current_event(None, None, None, None, now - 3_000, now),
            None
        );
        let b = bones("x");
        let s = soul("x");
        let rows = render(&status(&b, &s, Some(Event::Petted), 100));
        assert!(rows[0].contains('♥'));
    }

    #[test]
    fn reactions_from_tool_output() {
        let call = |cmd: &str, out: &str| {
            serde_json::json!({"tool_name":"Bash","tool_input":{"command":cmd},
                "tool_response":{"stdout":out,"stderr":""}})
            .to_string()
        };
        assert_eq!(
            classify(&call(
                "cargo test",
                "test result: FAILED. 1 passed; 2 failed"
            )),
            Some(ReactKind::TestsFailed)
        );
        assert_eq!(
            classify(&call(
                "cargo test -q",
                "test result: ok. 24 passed; 0 failed"
            )),
            Some(ReactKind::TestsPassed)
        );
        assert_eq!(
            classify(&call("cargo build", "error[E0425]: cannot find value `x`")),
            Some(ReactKind::CmdFailed)
        );
        assert_eq!(classify(&call("ls", "Cargo.toml\nsrc")), None);
        assert_eq!(
            classify(r#"{"tool_name":"Read","tool_input":{},"tool_response":"error: x"}"#),
            None
        );
    }

    #[test]
    fn unguarded_calls_outrank_all_but_a_broken_log() {
        assert_eq!(with_unguarded(None, 0), None);
        assert_eq!(
            with_unguarded(Some(Event::Petted), 2),
            Some(Event::Unguarded(2))
        );
        assert_eq!(
            with_unguarded(Some(Event::Tampered("x".into())), 2),
            Some(Event::Tampered("x".into()))
        );
        let b = bones("seed-1");
        let s = soul("seed-1");
        let st = status(&b, &s, Some(Event::Unguarded(1)), 100);
        let text = render(&st).join("\n");
        assert!(text.contains("openpet doctor"), "{text}");
        assert_eq!(
            mood_for(Some(&Event::Unguarded(1)), Mood::Busy),
            Mood::Shocked
        );
    }

    #[test]
    fn react_hook_counts_the_session() {
        let d = std::env::temp_dir().join(format!("openpet-react-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = Paths::new(d.clone());
        react_hook(
            &p,
            r#"{"session_id":"s1","tool_name":"Read","tool_input":{},"tool_response":"ok"}"#,
        );
        react_hook(
            &p,
            r#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":"ok"}"#,
        );
        react_hook(&p, "not json");
        assert_eq!(crate::seen::read(&p).sessions["s1"].calls, 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn newer_reaction_beats_older_decision() {
        let now = 100_000;
        let e = Entry {
            seq: 1,
            ts: String::new(),
            agent: "claude".into(),
            session: String::new(),
            cwd: String::new(),
            tool: "Bash".into(),
            subject: String::new(),
            cut: None,
            decision: Decision::Deny,
            enforced: true,
            rule: "x".into(),
            reason: String::new(),
            prev: String::new(),
            mac: String::new(),
        };
        let r = Reaction {
            at: now - 1_000,
            kind: ReactKind::TestsPassed,
        };
        assert_eq!(
            current_event(Some(&e), Some(now - 5_000), Some(&r), None, 0, now),
            Some(Event::Reacted(ReactKind::TestsPassed))
        );
        assert!(matches!(
            current_event(Some(&e), Some(now - 500), Some(&r), None, 0, now),
            Some(Event::Decision { .. })
        ));
        assert_eq!(
            current_event(Some(&e), Some(now - 60_000), None, None, 0, now),
            None
        );
    }

    #[test]
    fn card_rows_line_up() {
        let s = soul("card");
        let c = card(&s, &bones("card"), false);
        let w = c[0].chars().count();
        assert!(c.iter().all(|l| l.chars().count() == w));
    }

    #[test]
    fn a_tool_name_cannot_drive_the_terminal() {
        let s = soul("esc");
        let b = bones("esc");
        let rows = render(&Status {
            bones: &b,
            soul: &s,
            mood: Mood::Curious,
            event: Some(Event::Decision {
                decision: Decision::Ask,
                tool: "x\x1b]0;title\x07".into(),
                agent: "claude".into(),
                reason: String::new(),
            }),
            summary: String::new(),
            frame: 0,
            cols: 120,
            color: false,
        });
        assert!(!rows.join("").contains(char::is_control), "{rows:?}");
    }
}
