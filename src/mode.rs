//! Watch-only mode: the guard logs what it would have decided, signed in the
//! same chain and marked as not enforced, and lets the call through. Use it to
//! see what a policy would do on live work before it blocks anything.
//!
//! openpet still guards itself while watching: the rules that keep the agent
//! out of openpet's folder and hook settings, and away from its controls, are
//! enforced either way, so the agent can't switch watching off or on.

use crate::paths::Paths;

/// Rules that hold even while watching.
pub const ALWAYS_ENFORCED: [&str; 4] = [
    "protect-openpet",
    "protect-hooks",
    "guard-setup",
    "pet-controls",
];

pub fn watching(paths: &Paths) -> bool {
    std::fs::read_to_string(paths.mode()).is_ok_and(|s| s.trim() == "watch-only")
}

/// Whether a decision by this rule is carried out right now.
pub fn enforced(watching: bool, rule: &str) -> bool {
    !watching || ALWAYS_ENFORCED.contains(&rule)
}

/// `openpet mode [guard | watch-only]`.
pub fn run(paths: &Paths, rest: &[String]) -> i32 {
    match rest.first().map(String::as_str) {
        None => {
            if watching(paths) {
                println!(
                    "watch-only: calls are logged with what openpet would decide, and nothing is blocked. `openpet mode guard` switches blocking back on."
                );
            } else {
                println!(
                    "guard: openpet blocks and asks as the policy says. `openpet mode watch-only` logs instead of blocking."
                );
            }
            0
        }
        Some("watch-only" | "watch") => {
            let done = crate::paths::make_private_dir(&paths.home)
                .and_then(|_| std::fs::write(paths.mode(), "watch-only\n"));
            match done {
                Ok(()) => {
                    println!(
                        "Watch-only: nothing is blocked from now on, and the log marks what would have been. openpet still protects its own folder, hooks and controls. Switch back with `openpet mode guard`."
                    );
                    0
                }
                Err(e) => {
                    eprintln!("openpet: can't write {}: {e}", paths.mode().display());
                    1
                }
            }
        }
        Some("guard") => match std::fs::remove_file(paths.mode()) {
            Ok(()) => {
                println!("Guarding: openpet blocks and asks again.");
                0
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("Already guarding.");
                0
            }
            Err(e) => {
                eprintln!("openpet: can't remove {}: {e}", paths.mode().display());
                1
            }
        },
        Some(other) => {
            eprintln!("openpet: unknown mode `{other}`: guard or watch-only");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_and_keeps_self_protection() {
        let root = crate::realpath::tests::tmp("mode");
        let p = Paths::new(root.join("home"));
        assert!(!watching(&p));
        assert_eq!(run(&p, &["watch-only".into()]), 0);
        assert!(watching(&p));
        assert!(!enforced(true, "destroy"));
        for r in ALWAYS_ENFORCED {
            assert!(enforced(true, r));
        }
        assert_eq!(run(&p, &["guard".into()]), 0);
        assert!(!watching(&p));
        assert_eq!(run(&p, &["guard".into()]), 0);
        assert_eq!(run(&p, &["off".into()]), 2);
        let _ = std::fs::remove_dir_all(&root);
    }
}
