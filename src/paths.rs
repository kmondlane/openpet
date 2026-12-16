//! Where openpet keeps its files. Everything lives under one folder that the
//! default policy puts off-limits to the agent.

use std::path::PathBuf;

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// `OPENPET_HOME`, else `~/.openpet`.
pub fn openpet_home() -> PathBuf {
    std::env::var_os("OPENPET_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".openpet"))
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
    pub fn lock(&self) -> PathBuf {
        self.home.join("audit.lock")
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
}

pub fn claude_dir() -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".claude"))
}

pub fn codex_dir() -> PathBuf {
    std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".codex"))
}
