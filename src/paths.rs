//! Where openpet keeps its files. Everything lives under one folder that the
//! default policy puts off-limits to the agent.

use std::path::{Path, PathBuf};

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// `~/.openpet`. The hooks use this or `--home`, never `OPENPET_HOME`: a
/// project's settings can set variables, and so pick the policy.
pub fn default_home() -> PathBuf {
    home_dir().join(".openpet")
}

/// `OPENPET_HOME`, else `~/.openpet`. For commands you run yourself.
pub fn openpet_home() -> PathBuf {
    std::env::var_os("OPENPET_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(default_home)
}

/// Make a folder, and any above it that are missing, readable by you alone. The
/// log holds the commands the agent ran and backups hold your settings, and both
/// can hold tokens. A folder that's already there keeps its permissions.
pub fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

pub struct Paths {
    pub home: PathBuf,
}

impl Paths {
    pub fn new(home: PathBuf) -> Self {
        Paths { home }
    }
    pub fn from_env() -> Self {
        Paths::new(openpet_home())
    }
    pub fn log(&self) -> PathBuf {
        self.home.join("audit.jsonl")
    }
    pub fn key(&self) -> PathBuf {
        self.home.join("key")
    }
    /// Not `audit.lock`: guards up to 0.2 delete that one when it's old.
    pub fn lock(&self) -> PathBuf {
        self.home.join("log.lock")
    }
    pub fn policy(&self) -> PathBuf {
        self.home.join("policy.toml")
    }
    pub fn anchor(&self) -> PathBuf {
        self.home.join("anchor")
    }
    /// Tool calls the react hook saw finish, per session.
    pub fn seen(&self) -> PathBuf {
        self.home.join("seen.json")
    }
    /// Present (holding `watch-only`) while the guard only watches.
    pub fn mode(&self) -> PathBuf {
        self.home.join("mode")
    }
    /// The rule packs turned on, one name a line.
    pub fn packs(&self) -> PathBuf {
        self.home.join("packs")
    }
    /// Scripts the agent wrote, per session.
    pub fn written(&self) -> PathBuf {
        self.home.join("written.json")
    }
}

pub fn claude_dir() -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".claude"))
}

pub fn gemini_dir() -> PathBuf {
    home_dir().join(".gemini")
}

pub fn codex_dir() -> PathBuf {
    std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".codex"))
}
