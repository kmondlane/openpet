//! Where a path really leads: links, `..`, `~` and Windows short names
//! resolved, for files that exist and files about to be created.
//!
//! `None` means "can't tell", which callers must treat as outside the
//! workspace.

use crate::paths::home_dir;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Resolve `p` as seen from `base`.
pub fn resolve(p: &str, base: &Path) -> Option<PathBuf> {
    if p.is_empty() || p.contains('\0') {
        return None;
    }
    let mut full = match p.strip_prefix('~') {
        Some("") => home_dir(),
        Some(rest) if rest.starts_with(['/', '\\']) => home_dir().join(&rest[1..]),
        // `~someone` is another user's home.
        Some(_) => return None,
        None => PathBuf::from(p),
    };
    if cfg!(windows) {
        full = PathBuf::from(windows_spelling(full.to_str()?)?);
    }
    // On Windows this also resolves `..` and drops trailing dots and spaces,
    // the way Windows itself does.
    let full = std::path::absolute(base.join(full)).ok()?;
    if let Ok(real) = full.canonicalize() {
        return Some(plain(real));
    }
    // Not there yet: resolve what exists and keep the rest.
    let mut cur = PathBuf::new();
    for c in full.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(n) => {
                cur.push(n);
                match cur.symlink_metadata() {
                    // Fails for a link that leads nowhere: writing through it
                    // would create a file we can't place.
                    Ok(_) => cur = plain(cur.canonicalize().ok()?),
                    Err(e) if missing(&e) => {}
                    Err(_) => return None,
                }
            }
            other => cur.push(other.as_os_str()),
        }
    }
    Some(cur)
}

/// Whether `p` is spelled as the place it leads to: no links or short names on
/// the way, and `..` only at the start. A shell and the file system can
/// disagree about where `link/..` is, so a line may only move to a folder
/// spelled out like this. `base` has to be a real path itself.
pub fn is_spelled_out(p: &str, base: &Path) -> bool {
    let mut base = base.to_path_buf();
    let mut p = p;
    while let Some(rest) = p.strip_prefix("..") {
        base.pop();
        match rest.strip_prefix(['/', '\\']) {
            Some(rest) => p = rest,
            None if rest.is_empty() => p = ".",
            None => return false,
        }
    }
    let p = if p.is_empty() { "." } else { p };
    if p.split(['/', '\\']).any(|part| part == "..") {
        return false;
    }
    let spelled = if cfg!(windows) {
        windows_spelling(p)
    } else {
        Some(p.to_string())
    };
    let (Some(spelled), Some(real)) = (spelled, resolve(p, &base)) else {
        return false;
    };
    std::path::absolute(base.join(spelled))
        .is_ok_and(|full| within(&full, &real) && within(&real, &full))
}

fn missing(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
        // Windows: a name that no file can have, such as `*.rs`.
        || (cfg!(windows) && e.raw_os_error() == Some(123))
}

/// Accept `C:\x`, `C:/x`, Git Bash's `/c/x` and relative paths. Refuse network
/// paths (looking at one would contact the server), drive-relative paths,
/// device paths and alternate streams.
fn windows_spelling(p: &str) -> Option<String> {
    let s = p.replace('/', "\\");
    if s.starts_with("\\\\") {
        return None;
    }
    let b = s.as_bytes();
    let letter = |i: usize| b.get(i).is_some_and(u8::is_ascii_alphabetic);
    let s = if b.first() == Some(&b'\\') && letter(1) && matches!(b.get(2), None | Some(b'\\')) {
        format!("{}:\\{}", b[1] as char, s.get(3..).unwrap_or(""))
    } else {
        s
    };
    let b = s.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let rest = if drive { &s[2..] } else { &s[..] };
    let device = |part: &str| {
        let stem = part.split('.').next().unwrap_or("").trim_end();
        let stem = stem.to_ascii_lowercase();
        matches!(
            stem.as_str(),
            "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
        ) || (stem.len() == 4
            && stem.ends_with(|c: char| c.is_ascii_digit())
            && (stem.starts_with("com") || stem.starts_with("lpt")))
    };
    (!rest.contains(':') && !rest.split('\\').any(device)).then_some(s)
}

/// Drop the `\\?\` that Windows puts in front of resolved paths.
fn plain(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p,
    }
}

/// Is `p` the same as `dir`, or inside it? Both must come from `resolve`.
pub fn within(p: &Path, dir: &Path) -> bool {
    if cfg!(windows) {
        let fold = |x: &Path| PathBuf::from(x.to_string_lossy().to_lowercase());
        fold(p).starts_with(fold(dir))
    } else {
        p.starts_with(dir)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::fs;

    pub fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("openpet-path-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        plain(d.canonicalize().unwrap())
    }

    /// Make `link` lead to the folder `to`. A junction on Windows, which needs
    /// no special rights.
    pub fn link_dir(to: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(to, link).unwrap();
        #[cfg(windows)]
        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(to)
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    fn links_are_followed_even_for_new_files() {
        let d = tmp("links");
        let (ws, out) = (d.join("ws"), d.join("out"));
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&out).unwrap();
        link_dir(&out, &ws.join("link"));
        let r = resolve("link/new/file.txt", &ws).unwrap();
        assert!(within(&r, &out), "{r:?}");
        assert!(!within(&r, &ws), "{r:?}");
        // The same for a file that is already there.
        fs::write(out.join("old.txt"), "x").unwrap();
        let r = resolve("link/old.txt", &ws).unwrap();
        assert!(within(&r, &out) && !within(&r, &ws), "{r:?}");
        fs::remove_file(out.join("old.txt")).unwrap();
        // A link that leads nowhere can't be placed.
        fs::remove_dir(&out).unwrap();
        assert!(resolve("link/new.txt", &ws).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn dots_are_resolved_and_names_are_not_prefixes() {
        let d = tmp("dots");
        assert!(!within(&resolve("a/../../x", &d).unwrap(), &d));
        assert!(within(&resolve("a/../x", &d).unwrap(), &d));
        let sibling = PathBuf::from(format!("{}-other", d.display()));
        assert!(!within(&sibling, &d));
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn windows_spellings() {
        let base = Path::new(r"C:\w");
        let is = |p: &str, want: &str| {
            let r = resolve(p, base).unwrap();
            assert!(within(&r, Path::new(want)), "{p} -> {r:?}");
        };
        is("/c/w/x", r"C:\w\x");
        is("sub/x", r"C:\w\sub\x");
        is(r"c:\W\X", r"C:\w\x");
        for bad in [
            r"\\srv\share\x",
            "//srv/share",
            "C:x",
            "x.txt:stream",
            "CON",
        ] {
            assert!(
                resolve(bad, base).is_none_or(|r| !within(&r, base)),
                "{bad} looked like it was inside"
            );
        }
    }
}
