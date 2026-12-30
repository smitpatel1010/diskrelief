//! What the tool must never touch. Enforced at scan time and again right before any action.

use crate::util::{home, state_dir};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// How the walker should treat a directory it has found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirPolicy {
    Normal,
    /// Do not enter, and treat anything above it as not fully compared.
    Skip(&'static str),
    /// Rebuildable dependency tree: not entered and not compared, disclosed on the parent.
    Rebuildable,
    /// Enter so whole copies can be matched, but nothing inside is individually actionable.
    Opaque,
}

/// Library-style packages: the app owns the inside, so they are never scanned or acted on.
const LIBRARY_SUFFIXES: &[&str] = &[
    "photoslibrary",
    "aplibrary",
    "imovielibrary",
    "tvlibrary",
    "musiclibrary",
    "fcpbundle",
    "logicx",
    "band",
    "lrdata",
    "lrcat-data",
    "backupbundle",
    "sparsebundle",
    "vmwarevm",
    "pvm",
    "utm",
    "vdi",
    "qcow2",
];

/// Code bundles: whole copies can match, but single files inside are part of a signature.
const BUNDLE_SUFFIXES: &[&str] = &["app", "framework", "bundle", "kext", "plugin", "xpc", "appex"];

const SYSTEM_DIR_NAMES: &[&str] = &[
    ".Trash",
    ".Trashes",
    ".Spotlight-V100",
    ".fseventsd",
    ".DocumentRevisions-V100",
    ".TemporaryItems",
    ".MobileBackups",
    "Backups.backupdb",
    "$RECYCLE.BIN",
    "$Recycle.Bin",
    "System Volume Information",
    ".timemachine",
    ".PKInstallSandboxManager",
    "lost+found",
];

const REBUILDABLE_NAMES: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".gradle",
    "Pods",
    "DerivedData",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".turbo",
    ".parcel-cache",
];

const VCS_NAMES: &[&str] = &[".git", ".hg", ".svn"];

/// Noise files left by the OS. Excluded from folder comparison, removed with their folder.
pub fn is_junk_file(name: &OsStr) -> bool {
    let n = name.to_string_lossy();
    matches!(n.as_ref(), ".DS_Store" | "Thumbs.db" | "desktop.ini" | "Icon\r" | ".localized") || n.starts_with("._")
}

fn suffix(name: &OsStr) -> Option<String> {
    Path::new(name).extension().map(|e| e.to_string_lossy().to_ascii_lowercase())
}

fn is_in(list: &[&str], s: &str) -> bool {
    list.iter().any(|x| *x == s)
}

pub fn is_library_package(name: &OsStr) -> bool {
    suffix(name).map_or(false, |s| is_in(LIBRARY_SUFFIXES, &s))
}

pub fn is_bundle(name: &OsStr) -> bool {
    suffix(name).map_or(false, |s| is_in(BUNDLE_SUFFIXES, &s))
}

pub fn is_vcs_dir(name: &OsStr) -> bool {
    is_in(VCS_NAMES, &name.to_string_lossy())
}

#[cfg(target_os = "macos")]
const SYSTEM_ROOTS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/dev",
    "/cores",
    "/Library",
    "/private/var",
    "/private/etc",
    "/opt",
    "/.vol",
    "/nix",
];
#[cfg(windows)]
const SYSTEM_ROOTS: &[&str] = &[];
#[cfg(not(any(target_os = "macos", windows)))]
const SYSTEM_ROOTS: &[&str] = &["/usr", "/bin", "/sbin", "/etc", "/var", "/dev", "/proc", "/sys", "/boot"];

fn windows_roots() -> Vec<PathBuf> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for var in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA", "LOCALAPPDATA"] {
        if let Some(v) = std::env::var_os(var) {
            out.push(PathBuf::from(v));
        }
    }
    for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Some(v) = std::env::var_os(var) {
            out.push(PathBuf::from(v));
        }
    }
    out
}

/// Reason a path can never be scanned, regardless of how it was reached.
pub fn never_scan(path: &Path) -> Option<&'static str> {
    let text = path.to_string_lossy();
    if text.starts_with("/System/Volumes/Data/") {
        // Same files as the firmlinked paths; judge them by their usual names.
        let stripped = PathBuf::from(&text["/System/Volumes/Data".len()..]);
        return never_scan(&stripped);
    }
    if SYSTEM_ROOTS.iter().any(|root| path.starts_with(root)) {
        return Some("system location");
    }
    if windows_roots().iter().any(|root| path.starts_with(root)) {
        return Some("system or app-data location");
    }
    let home = home();
    if path.starts_with(state_dir()) {
        return Some("this tool's own data");
    }
    if let Ok(rel) = path.strip_prefix(&home) {
        let mut parts = rel.components();
        if let Some(Component::Normal(first)) = parts.next() {
            let first = first.to_string_lossy();
            if first == "Library" || first == "AppData" {
                return Some("app data and settings (never compared)");
            }
            if first.starts_with('.') {
                return Some("hidden tool folder in your home");
            }
            if first == "OneDrive" || first == "Dropbox" || first == "Google Drive" || first == "iCloud Drive" {
                return Some("cloud-synced folder");
            }
        }
    }
    None
}

/// Decide what the walker does with a directory.
pub fn dir_policy(path: &Path, name: &OsStr) -> DirPolicy {
    if let Some(reason) = never_scan(path) {
        return DirPolicy::Skip(reason);
    }
    let text = name.to_string_lossy();
    if is_in(SYSTEM_DIR_NAMES, &text) {
        return DirPolicy::Skip("system-managed folder");
    }
    if is_library_package(name) {
        return DirPolicy::Skip("library or virtual-disk package");
    }
    if is_in(REBUILDABLE_NAMES, &text) {
        return DirPolicy::Rebuildable;
    }
    if is_bundle(name) || is_vcs_dir(name) {
        return DirPolicy::Opaque;
    }
    DirPolicy::Normal
}

/// Why a path must not be deleted, or None if it may be. Runs at plan time and action time.
pub fn never_act(path: &Path) -> Option<String> {
    if !path.is_absolute() {
        return Some("not an absolute path".into());
    }
    let plain = crate::scan::plain_path(path.to_path_buf());
    if plain != path {
        return never_act(&plain);
    }
    if let Some(reason) = never_scan(path) {
        return Some(reason.to_string());
    }
    let home = home();
    if path == home || home.starts_with(path) {
        return Some("your home folder or one of its parents".into());
    }
    if path.parent() == Some(Path::new("/Volumes")) {
        return Some("a whole drive".into());
    }
    if path.starts_with("/Applications") {
        return Some("installed applications are removed with their own uninstaller".into());
    }
    let inside_home = path.strip_prefix(&home).ok().map_or(0, |r| r.components().count());
    if path.starts_with(&home) && inside_home == 1 {
        let top = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if is_in(&["Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Public"], &top) {
            return Some("a standard home folder".into());
        }
    }
    if !path.starts_with(&home) && path.components().count() < 3 {
        return Some("too close to the top of the disk".into());
    }
    let parts: Vec<_> = path.components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        if let Component::Normal(name) = part {
            if is_library_package(name) {
                return Some("inside a library package".into());
            }
            if is_bundle(name) {
                return Some("inside an app or bundle".into());
            }
            if is_vcs_dir(name) {
                return Some("inside version-control data".into());
            }
            if is_in(SYSTEM_DIR_NAMES, &name.to_string_lossy()) {
                return Some("inside a system-managed folder".into());
            }
        }
    }
    if let Some(name) = path.file_name() {
        if is_vcs_dir(name) {
            return Some("version-control data".into());
        }
    }
    // A parent swapped for a symlink would redirect the action somewhere unverified.
    if let Some(parent) = path.parent() {
        match parent.canonicalize() {
            Ok(real) if paths_agree(&real, parent) => {}
            Ok(_) => return Some("a parent folder is a symlink".into()),
            Err(_) => return Some("parent folder is unavailable".into()),
        }
    }
    None
}

fn paths_agree(real: &Path, given: &Path) -> bool {
    if real == given {
        return true;
    }
    // /tmp and /var are system symlinks into /private on macOS.
    real.strip_prefix("/private").map_or(false, |r| Path::new("/").join(r) == given)
}

/// A keeper must stay available after the action, so it must live somewhere stable.
pub fn keeper_problem(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    if text.contains("/Library/CloudStorage/") || text.contains("/Library/Mobile Documents/") {
        return Some("a cloud-synced copy cannot be the only keeper".into());
    }
    None
}
