//! Settings that belong to one person, kept in a private file outside the repository.
//! Everything here has a safe default, so a missing or damaged file never stops the app.

use crate::util::{self, expand_home, state_dir};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

const MAX_LIST: usize = 200;
const MAX_TEXT: usize = 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// Folders offered for a duplicate scan. Commas are not special, each entry is one folder.
    pub roots: Vec<String>,
    pub min_file_mb: u64,
    /// Folders (absolute or starting with ~) and name patterns such as `*.tmp` to leave out.
    pub exclude: Vec<String>,
    /// Copies here are always kept, like a master archive.
    pub reference: Vec<String>,
    pub similar: bool,
    /// Skip small files and folder matching. Much faster and lighter on very large drives.
    pub quick: bool,
    pub hash_cache: bool,
    pub remember_results: bool,
    /// auto, fast or slow. Slow reads one or two files at a time, which suits spinning disks.
    pub drive_speed: String,
    pub keep_rule: String,
    pub method: String,
    pub theme: String,
    pub large_file_mb: u64,
    pub old_after_days: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            roots: vec!["~/Downloads".into(), "~/Desktop".into(), "~/Documents".into()],
            min_file_mb: 1,
            exclude: Vec::new(),
            reference: Vec::new(),
            similar: false,
            quick: false,
            hash_cache: true,
            remember_results: true,
            drive_speed: "auto".into(),
            keep_rule: "best".into(),
            method: "trash".into(),
            theme: "auto".into(),
            large_file_mb: 100,
            old_after_days: 365,
        }
    }
}

fn pick(value: &mut String, allowed: &[&str], fallback: &str) {
    if !allowed.contains(&value.as_str()) {
        *value = fallback.to_string();
    }
}

fn tidy(list: &mut Vec<String>) {
    list.iter_mut().for_each(|s| *s = s.trim().to_string());
    list.retain(|s| !s.is_empty() && s.len() <= MAX_TEXT && !s.contains('\0'));
    list.truncate(MAX_LIST);
}

impl Config {
    pub fn path() -> PathBuf {
        std::env::var_os("DISKRELIEF_CONFIG").map(PathBuf::from).unwrap_or_else(|| state_dir().join("config.json"))
    }

    pub fn load() -> Config {
        let parsed = fs::read(Self::path()).ok().and_then(|data| serde_json::from_slice::<Config>(&data).ok());
        parsed.unwrap_or_default().cleaned()
    }

    /// Bring anything from a hand-edited file or the page back inside allowed values.
    pub fn cleaned(mut self) -> Config {
        tidy(&mut self.roots);
        tidy(&mut self.exclude);
        tidy(&mut self.reference);
        pick(&mut self.drive_speed, &["auto", "fast", "slow"], "auto");
        pick(&mut self.keep_rule, &["best", "oldest", "newest", "shortest"], "best");
        pick(&mut self.method, &["trash", "delete", "clone"], "trash");
        pick(&mut self.theme, &["auto", "light", "dark"], "auto");
        self.min_file_mb = self.min_file_mb.min(1 << 20);
        self.large_file_mb = self.large_file_mb.clamp(1, 1 << 20);
        self.old_after_days = self.old_after_days.clamp(1, 36_500);
        self
    }

    pub fn save(&self) -> std::io::Result<()> {
        util::write_private(&Self::path(), &serde_json::to_vec_pretty(self)?)
    }

    pub fn reference_paths(&self) -> Vec<PathBuf> {
        self.reference.iter().map(|r| expand_home(r)).collect()
    }
}
