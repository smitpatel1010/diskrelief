//! Everything that differs between macOS and Windows sits behind this module.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(not(any(target_os = "macos", windows)))]
compile_error!("DiskRelief runs on macOS only.");

use serde::{Deserialize, Serialize};

/// What a file looked like at a moment in time. Any difference means "changed since the scan".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
}

/// Physical sharing facts for a file on APFS.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloneInfo {
    pub clone_id: u64,
    /// Bytes deleting this file alone would free right now.
    pub private_size: u64,
    pub shares_all_blocks: bool,
    pub may_share_blocks: bool,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct DiskSpace {
    pub total: u64,
    pub free: u64,
}

/// A mounted drive the page can offer.
#[derive(Clone, Debug, Serialize)]
pub struct Volume {
    pub name: String,
    pub path: std::path::PathBuf,
    pub total: u64,
    pub free: u64,
}

/// What a look-alike comparison needs to know about a photo or video.
#[derive(Clone, Copy, Debug, Default)]
pub struct Media {
    /// 64-bit difference hash: which neighbouring pixels of a tiny grey copy are brighter.
    pub hash: u64,
    pub width: u32,
    pub height: u32,
    /// Seconds. Zero for photos.
    pub duration: f32,
}

pub fn mtime_ns(md: &std::fs::Metadata) -> i64 {
    md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos() as i64).unwrap_or(0)
}
