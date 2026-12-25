//! What openpet does about a call besides logging it.
//!
//! Log only is the default: every call is logged with what the policy would
//! have said, and the agent carries on under its own permission rules. Nothing
//! openpet meets, a bad policy or a crash included, holds a call up.
//!
//! Guard mode, which you turn on with `openpet mode guard`, carries the
//! decision out: openpet asks and blocks, and blocks what it can't judge or
//! record.

use crate::paths::Paths;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    LogOnly,
    Guard,
}

impl Mode {
    /// `None` for anything but a mode's own name. `watch-only` is what openpet
    /// 0.4.0 and older called logging without blocking.
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim() {
            "guard" => Some(Mode::Guard),
            "log-only" | "log" | "watch-only" | "watch" => Some(Mode::LogOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::LogOnly => "log-only",
            Mode::Guard => "guard",
        }
    }
}

/// The mode you chose with `openpet mode`, if you did.
pub fn chosen(paths: &Paths) -> Option<Mode> {
    Mode::parse(&std::fs::read_to_string(paths.mode()).ok()?)
}

/// The mode in force. A hook that `openpet install` wrote in guard mode says
/// `--mode guard`, which counts when no choice can be read from openpet's
/// folder: losing that file must not switch a guard off.
pub fn current(paths: &Paths, hook: Option<Mode>) -> Mode {
    chosen(paths).or(hook).unwrap_or(Mode::LogOnly)
}

fn choose(paths: &Paths, m: Mode) -> std::io::Result<()> {
    std::fs::create_dir_all(&paths.home)?;
    // In one step, so that a hook never reads half a word.
    let tmp = paths.home.join("mode.tmp");
    std::fs::write(&tmp, format!("{}\n", m.as_str()))?;
    std::fs::rename(tmp, paths.mode())
}

/// `openpet mode [log-only | guard]`.
pub fn run(paths: &Paths, rest: &[String]) -> i32 {
    let Some(word) = rest.first() else {
        match (current(paths, None), chosen(paths)) {
            (Mode::Guard, _) => println!(
                "guard: openpet asks and blocks as the policy says. `openpet mode log-only` stops that."
            ),
            (Mode::LogOnly, chosen) => println!(
                "log-only{}: every call is logged with what the policy would have said. openpet asks about nothing and blocks nothing. `openpet mode guard` turns asking and blocking on.",
                if chosen.is_none() {
                    " (the default)"
                } else {
                    ""
                }
            ),
        }
        return 0;
    };
    let Some(m) = Mode::parse(word) else {
        eprintln!("openpet: unknown mode `{word}`: log-only or guard");
        return 2;
    };
    if let Err(e) = choose(paths, m) {
        eprintln!("openpet: can't write {}: {e}", paths.mode().display());
        return 1;
    }
    match m {
        Mode::LogOnly => println!(
            "Log only: openpet asks about nothing and blocks nothing from now on. It still logs every call, with what the policy would have said.\nRun `openpet install` again wherever you installed it in guard mode, so that a missing openpet doesn't block calls either."
        ),
        Mode::Guard => println!(
            "Guarding: openpet asks and blocks as the policy says.\nRun `openpet install` again wherever you use it, so that calls are blocked when openpet can't run.\nWhile openpet only logged, nothing kept an agent out of its folder: check `openpet doctor` and `openpet allow list`."
        ),
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_only_unless_you_choose_guard() {
        let root = crate::realpath::tests::tmp("mode");
        let p = Paths::new(root.join("home"));
        assert_eq!((chosen(&p), current(&p, None)), (None, Mode::LogOnly));
        assert_eq!(run(&p, &["guard".into()]), 0);
        assert_eq!(current(&p, None), Mode::Guard);
        assert_eq!(run(&p, &["guard".into()]), 0);
        assert_eq!(run(&p, &["off".into()]), 2);
        assert_eq!(chosen(&p), Some(Mode::Guard));
        assert_eq!(run(&p, &["log-only".into()]), 0);
        assert_eq!(chosen(&p), Some(Mode::LogOnly));
        // What 0.4.0 left behind when it was told to watch only.
        std::fs::write(p.mode(), "watch-only\n").unwrap();
        assert_eq!(chosen(&p), Some(Mode::LogOnly));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A guard hook goes on guarding when the choice is lost, and a choice
    /// that can be read wins over the hook.
    #[test]
    fn a_guard_hook_survives_a_lost_choice() {
        let root = crate::realpath::tests::tmp("mode-hook");
        let p = Paths::new(root.join("home"));
        let hook = Some(Mode::Guard);
        assert_eq!(current(&p, hook), Mode::Guard);
        std::fs::create_dir_all(p.mode()).unwrap();
        assert_eq!(current(&p, hook), Mode::Guard);
        assert_eq!(current(&p, None), Mode::LogOnly);
        std::fs::remove_dir(p.mode()).unwrap();
        for lost in ["", "guar", "\0\0\0"] {
            std::fs::write(p.mode(), lost).unwrap();
            assert_eq!(current(&p, hook), Mode::Guard, "{lost:?}");
        }
        std::fs::write(p.mode(), "log-only").unwrap();
        assert_eq!(current(&p, hook), Mode::LogOnly);
        let _ = std::fs::remove_dir_all(&root);
    }
}
