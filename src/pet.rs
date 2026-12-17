//! Quill, the hedgehog that watches your agent. Original art for openpet.

use crate::audit::{Decision, Entry};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mood {
    /// Nothing has happened for a while.
    Sleepy,
    /// Work is going through.
    Busy,
    /// Calm between calls.
    Content,
    /// The agent wants to do something that needs you.
    Curious,
    /// A call was blocked.
    Spiky,
    /// The log was edited, cut or broken.
    Shocked,
}

impl Mood {
    pub fn name(self) -> &'static str {
        match self {
            Mood::Sleepy => "sleepy",
            Mood::Busy => "watching",
            Mood::Content => "content",
            Mood::Curious => "curious",
            Mood::Spiky => "spiky",
            Mood::Shocked => "shocked",
        }
    }

    /// One-line face for status lines.
    pub fn face(self) -> &'static str {
        match self {
            Mood::Sleepy => "(-ᴥ-)zz",
            Mood::Busy => "(•ᴥ•)",
            Mood::Content => "(•ᴥ•)",
            Mood::Curious => "(•ᴥ•)?",
            Mood::Spiky => "(ò_ó)!!",
            Mood::Shocked => "(×_×)",
        }
    }
}

/// Seconds a reaction lasts before Quill settles down.
const REACT_SECS: f64 = 20.0;
const SLEEP_SECS: f64 = 90.0;

/// Pick a mood from the newest entry and how long ago it was written.
pub fn mood(last: Option<&Entry>, age_secs: f64, tampered: bool) -> Mood {
    if tampered {
        return Mood::Shocked;
    }
    let Some(e) = last else { return Mood::Sleepy };
    if age_secs > SLEEP_SECS {
        return Mood::Sleepy;
    }
    if age_secs > REACT_SECS {
        return Mood::Content;
    }
    match e.decision {
        // Only watched: it noticed, it didn't stop anything.
        _ if !e.enforced && e.decision != Decision::Allow => Mood::Curious,
        Decision::Deny => Mood::Spiky,
        Decision::Ask => Mood::Curious,
        Decision::Allow => Mood::Busy,
    }
}

/// ASCII art, five lines each. `tick` animates blinking and walking.
pub fn art(m: Mood, tick: u64) -> [&'static str; 5] {
    let blink = tick.is_multiple_of(14);
    let step = (tick / 2).is_multiple_of(2);
    match m {
        Mood::Sleepy => [
            r"                  z ",
            r"      .;;;;;;;.  z  ",
            r"   .;;;;;;;;;;;;.__ ",
            r"  ;;;;;;;;;;;;;( -  \",
            r"  `;;;;;;;;;;;;;\___>",
        ],
        Mood::Busy | Mood::Content => {
            let (eye_line, feet) = match (blink, step && m == Mood::Busy) {
                (true, true) => (r"  ;;;;;;;;;;;;;( -  \", r"     ^^      ^^      "),
                (true, false) => (r"  ;;;;;;;;;;;;;( -  \", r"      ^^      ^^     "),
                (false, true) => (r"  ;;;;;;;;;;;;;( o  \", r"     ^^      ^^      "),
                (false, false) => (r"  ;;;;;;;;;;;;;( o  \", r"      ^^      ^^     "),
            };
            [
                r"      .;;;;;;;.      ",
                r"   .;;;;;;;;;;;;.__  ",
                eye_line,
                r"  `;;;;;;;;;;;;;\__ _>",
                feet,
            ]
        }
        Mood::Curious => [
            r"      .;;;;;;;.    ? ",
            r"   .;;;;;;;;;;;;.__  ",
            r"  ;;;;;;;;;;;;;( O  \",
            r"  `;;;;;;;;;;;;;\__ o>",
            r"      ^^      ^^     ",
        ],
        Mood::Spiky => {
            if step {
                [
                    r"   \ \ | | / /   !! ",
                    r"  \\\\\|||/////.__  ",
                    r" ==;;;;;;;;;;;( O  \",
                    r"  //////|||\\\\\_ _>",
                    r"      ^^      ^^    ",
                ]
            } else {
                [
                    r"  \ \ \ | / / /  !! ",
                    r"  \\\\\|||/////.__  ",
                    r" ==;;;;;;;;;;;( O  \",
                    r"  //////|||\\\\\_ _>",
                    r"     ^^      ^^     ",
                ]
            }
        }
        Mood::Shocked => [
            r"     \  | | |  /    ",
            r"   -  .@@@@@@@.  -  ",
            r"  -- (@@ x  x @@) --",
            r"   -  `@@@@@@@'  -  ",
            r"     /  | | |  \    ",
        ],
    }
}

/// What Quill says about the newest entry.
pub fn say(m: Mood, last: Option<&Entry>, tamper_why: Option<&str>) -> String {
    let tool = last.map(|e| e.tool.as_str()).unwrap_or("");
    let agent = last.map(|e| e.agent.as_str()).unwrap_or("your agent");
    match m {
        Mood::Shocked => format!(
            "Someone changed my log! {}",
            tamper_why.unwrap_or("The record doesn't hold together.")
        ),
        Mood::Spiky => format!(
            "I stopped {agent} from using {tool}. {}",
            last.map(|e| e.reason.as_str()).unwrap_or("")
        ),
        Mood::Curious => format!("{agent} wants to use {tool}. That one needs you."),
        Mood::Busy => format!("{agent} is working. Last: {tool}."),
        Mood::Content => "All quiet. Everything is on the record.".into(),
        Mood::Sleepy => "Nothing to watch. Zz.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_five_lines_and_narrow() {
        for m in [
            Mood::Sleepy,
            Mood::Busy,
            Mood::Content,
            Mood::Curious,
            Mood::Spiky,
            Mood::Shocked,
        ] {
            for t in 0..30 {
                for line in art(m, t) {
                    assert!(line.chars().count() <= 22, "{m:?} {line:?}");
                }
            }
        }
    }

    #[test]
    fn tamper_beats_everything() {
        assert_eq!(mood(None, 0.0, true), Mood::Shocked);
        assert_eq!(mood(None, 0.0, false), Mood::Sleepy);
    }
}
