//! Parallel directory walker. Reads metadata only; it never opens file contents.

use crate::platform;
use crate::protect::{self, DirPolicy};
use serde::Serialize;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};

pub const OPAQUE_ROOT: u8 = 1;
pub const OPAQUE: u8 = 2;
pub const INCOMPLETE: u8 = 4;
pub const REBUILDABLE: u8 = 8;
pub const SCAN_ROOT: u8 = 16;

pub const NO_PARENT: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Regular,
    Symlink,
    Dataless,
    Other,
}

pub struct Dir {
    pub parent: u32,
    pub name: Box<OsStr>,
    pub depth: u32,
    pub flags: u8,
    pub direct_alloc: u64,
    pub direct_count: u32,
    /// Files seen here, including any too small to keep. Decides whether a folder is empty.
    pub entries: u32,
}

pub struct FileEntry {
    pub dir: u32,
    pub name: Box<OsStr>,
    pub size: u64,
    pub alloc: u64,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u32,
    pub mtime_ns: i64,
    pub kind: Kind,
}

#[derive(Clone, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

#[derive(Default)]
pub struct Tree {
    pub dirs: Vec<Dir>,
    pub files: Vec<FileEntry>,
    pub skipped: Vec<Skipped>,
    /// Count of rebuildable trees left out of comparison.
    pub rebuildable: u64,
}

impl Tree {
    pub fn dir_path(&self, idx: u32) -> PathBuf {
        let mut parts: Vec<&OsStr> = Vec::new();
        let mut at = idx;
        loop {
            let d = &self.dirs[at as usize];
            parts.push(&d.name);
            if d.parent == NO_PARENT {
                break;
            }
            at = d.parent;
        }
        let mut out = PathBuf::new();
        for p in parts.iter().rev() {
            out.push(p);
        }
        out
    }

    pub fn file_path(&self, idx: u32) -> PathBuf {
        let f = &self.files[idx as usize];
        self.dir_path(f.dir).join(&*f.name)
    }
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    pub hashed: AtomicU64,
    pub to_hash: AtomicU64,
    /// How much of `to_hash` is settled, by reading it or by ruling it out early.
    pub settled: AtomicU64,
    pub cache_hits: AtomicU64,
    pub stage: Mutex<String>,
    pub cancel: AtomicBool,
}

impl Progress {
    pub fn set_stage(&self, s: &str) {
        *self.stage.lock().unwrap() = s.to_string();
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Honour protections and keep every file, for duplicate finding.
    Dupes,
    /// Measure everything readable on the volume, keeping only large files.
    Map,
}

const MAP_FILE_FLOOR: u64 = 50 * 1024 * 1024;

/// What a walk leaves out.
#[derive(Clone, Default)]
pub struct Filter {
    pub paths: Vec<PathBuf>,
    pub names: Vec<String>,
    /// Files below this are counted but not kept, which saves memory on huge drives.
    pub keep_min: u64,
}

impl Filter {
    /// Entries with a slash or a leading ~ are folders; anything else is a name pattern.
    pub fn from_patterns(patterns: &[String], keep_min: u64) -> Filter {
        let mut filter = Filter { keep_min, ..Filter::default() };
        for p in patterns {
            if p.contains('/') || p.contains('\\') || p.starts_with('~') {
                let path = crate::util::expand_home(p);
                filter.paths.push(path.canonicalize().unwrap_or(path));
            } else {
                filter.names.push(p.clone());
            }
        }
        filter
    }

    fn excludes(&self, path: &Path, name: &OsStr) -> bool {
        let text = name.to_string_lossy();
        self.names.iter().any(|n| crate::util::wildcard(n, &text)) || self.paths.iter().any(|p| path.starts_with(p))
    }
}

/// /System/Volumes/Data/Users/x and /Users/x are the same place; use the name people know.
pub fn plain_path(path: PathBuf) -> PathBuf {
    path.strip_prefix("/System/Volumes/Data").map(|p| PathBuf::from("/").join(p)).unwrap_or(path)
}

struct Queue {
    pending: Vec<(u32, PathBuf, u64)>,
    active: usize,
}

/// Remove roots nested inside other roots so nothing is seen twice.
pub fn normalise_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for r in roots {
        if let Ok(real) = r.canonicalize() {
            out.push(real);
        }
    }
    out.sort();
    out.dedup();
    let copy = out.clone();
    out.retain(|p| !copy.iter().any(|q| q != p && p.starts_with(q)));
    // Two names for one folder, such as a bind or firmlink, must not compare against each other.
    let mut seen = HashSet::new();
    out.retain(|p| match fs::metadata(p) {
        Ok(md) => {
            let (dev, ino, _) = quick_identity(&md);
            ino == 0 || seen.insert((dev, ino))
        }
        Err(_) => true,
    });
    out
}

pub fn walk(roots: &[PathBuf], threads: usize, mode: Mode, filter: &Filter, progress: &Progress) -> Tree {
    let tree = Mutex::new(Tree::default());
    let queue = Mutex::new(Queue { pending: Vec::new(), active: 0 });
    let wake = Condvar::new();
    let seen_links: Mutex<HashSet<(u64, u64)>> = Mutex::new(HashSet::new());

    {
        let usable = normalise_roots(roots);
        let mut t = tree.lock().unwrap();
        for root in roots {
            if !usable.iter().any(|u| root.canonicalize().is_ok_and(|real| real.starts_with(u))) {
                t.skipped.push(Skipped { path: root.display().to_string(), reason: "folder could not be opened".into() });
            }
        }
    }
    for root in normalise_roots(roots) {
        if mode == Mode::Dupes {
            if let Some(reason) = protect::never_scan(&root) {
                tree.lock().unwrap().skipped.push(Skipped { path: root.display().to_string(), reason: reason.to_string() });
                continue;
            }
        }
        let md = match fs::metadata(&root) {
            Ok(md) if md.is_dir() => md,
            _ => continue,
        };
        let mut t = tree.lock().unwrap();
        let idx = t.dirs.len() as u32;
        t.dirs.push(Dir {
            parent: NO_PARENT,
            name: root.as_os_str().into(),
            depth: 0,
            flags: SCAN_ROOT,
            direct_alloc: 0,
            direct_count: 0,
            entries: 0,
        });
        queue.lock().unwrap().pending.push((idx, root.clone(), device_of(&root, &md)));
    }

    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let item = {
                    let mut q = queue.lock().unwrap();
                    loop {
                        if progress.cancelled() {
                            wake.notify_all();
                            return;
                        }
                        if let Some(item) = q.pending.pop() {
                            q.active += 1;
                            break item;
                        }
                        if q.active == 0 {
                            wake.notify_all();
                            return;
                        }
                        q = wake.wait(q).unwrap();
                    }
                };
                let children = visit(item.0, &item.1, mode, filter, &tree, &seen_links, progress, item.2);
                let mut q = queue.lock().unwrap();
                q.active -= 1;
                q.pending.extend(children);
                wake.notify_all();
            });
        }
    });
    tree.into_inner().unwrap()
}

#[cfg(unix)]
fn device_of(_path: &Path, md: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::dev(md)
}
#[cfg(not(unix))]
fn device_of(_path: &Path, _md: &fs::Metadata) -> u64 {
    0
}

struct Found {
    name: OsString,
    md: fs::Metadata,
}

#[allow(clippy::too_many_arguments)]
fn visit(
    idx: u32,
    path: &Path,
    mode: Mode,
    filter: &Filter,
    tree: &Mutex<Tree>,
    seen_links: &Mutex<HashSet<(u64, u64)>>,
    progress: &Progress,
    root_dev: u64,
) -> Vec<(u32, PathBuf, u64)> {
    let reader = match fs::read_dir(path) {
        Ok(r) => r,
        Err(e) => {
            let mut t = tree.lock().unwrap();
            t.dirs[idx as usize].flags |= INCOMPLETE;
            t.skipped.push(Skipped { path: path.display().to_string(), reason: platform::explain(&e, path) });
            return Vec::new();
        }
    };

    let mut found = Vec::new();
    let mut has_vcs = false;
    let mut incomplete = false;
    for entry in reader {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                incomplete = true;
                continue;
            }
        };
        let name = entry.file_name();
        // The page and plans carry paths as text, so a name that is not text cannot be handled.
        if name.to_str().is_none() {
            let mut t = tree.lock().unwrap();
            t.skipped.push(Skipped { path: path.join(&name).display().to_string(), reason: "name is not valid text".into() });
            incomplete = true;
            continue;
        }
        if protect::is_vcs_dir(&name) {
            has_vcs = true;
        }
        match fs::symlink_metadata(entry.path()) {
            Ok(md) => found.push(Found { name, md }),
            Err(_) => incomplete = true,
        }
    }

    let mut subdirs = Vec::new();
    let mut files = Vec::new();
    let mut direct_alloc = 0u64;
    let mut skipped = Vec::new();
    let mut rebuildable = 0u64;
    let mut any_rebuildable = false;
    let mut any_skipped = false;
    let mut entries = 0u32;

    for f in found {
        let child = path.join(&f.name);
        let ft = f.md.file_type();
        if mode == Mode::Dupes && filter.excludes(&child, &f.name) {
            if ft.is_dir() {
                skipped.push(Skipped { path: child.display().to_string(), reason: "left out in your settings".into() });
            } else {
                entries += 1;
            }
            any_skipped = true;
            continue;
        }
        if ft.is_dir() {
            if device_of(&child, &f.md) != root_dev {
                skipped.push(Skipped { path: child.display().to_string(), reason: "different volume".into() });
                any_skipped = true;
                continue;
            }
            if platform::is_dataless(&f.md) {
                skipped.push(Skipped { path: child.display().to_string(), reason: "cloud folder not downloaded".into() });
                any_skipped = true;
                continue;
            }
            let policy = if mode == Mode::Dupes { protect::dir_policy(&child, &f.name) } else { DirPolicy::Normal };
            match policy {
                DirPolicy::Skip(reason) => {
                    skipped.push(Skipped { path: child.display().to_string(), reason: reason.to_string() });
                    any_skipped = true;
                }
                DirPolicy::Rebuildable => {
                    rebuildable += 1;
                    any_rebuildable = true;
                }
                DirPolicy::Opaque => subdirs.push((f.name, child, true)),
                DirPolicy::Normal => subdirs.push((f.name, child, false)),
            }
            continue;
        }
        let kind = if ft.is_symlink() {
            Kind::Symlink
        } else if !ft.is_file() {
            Kind::Other
        } else if platform::is_dataless(&f.md) {
            Kind::Dataless
        } else {
            Kind::Regular
        };
        if !protect::is_junk_file(&f.name) {
            entries += 1;
        }
        let alloc = platform::alloc_size(&f.md);
        let (dev, ino, nlink) = quick_identity(&f.md);
        let first_link = nlink <= 1 || seen_links.lock().unwrap().insert((dev, ino));
        if first_link {
            direct_alloc += alloc;
        }
        let keep = match mode {
            Mode::Dupes => kind != Kind::Regular || f.md.len() == 0 || f.md.len() >= filter.keep_min,
            Mode::Map => alloc >= MAP_FILE_FLOOR,
        };
        if keep {
            files.push(FileEntry {
                dir: idx,
                name: f.name.as_os_str().into(),
                size: f.md.len(),
                alloc: if first_link { alloc } else { 0 },
                dev,
                ino,
                nlink,
                mtime_ns: platform::mtime_ns(&f.md),
                kind,
            });
        }
        progress.files.fetch_add(1, Ordering::Relaxed);
        progress.bytes.fetch_add(alloc, Ordering::Relaxed);
    }
    progress.dirs.fetch_add(1, Ordering::Relaxed);

    let mut t = tree.lock().unwrap();
    let (parent_flags, depth) = {
        let d = &mut t.dirs[idx as usize];
        d.direct_alloc = direct_alloc;
        d.direct_count = files.len() as u32;
        d.entries = entries;
        if incomplete || any_skipped {
            d.flags |= INCOMPLETE;
        }
        if any_rebuildable {
            d.flags |= REBUILDABLE;
        }
        if has_vcs && mode == Mode::Dupes && d.flags & OPAQUE == 0 {
            d.flags |= OPAQUE_ROOT;
        }
        (d.flags, d.depth)
    };
    t.rebuildable += rebuildable;
    t.skipped.extend(skipped);
    t.files.extend(files);
    let inherited = if parent_flags & (OPAQUE | OPAQUE_ROOT) != 0 { OPAQUE } else { 0 };
    let mut out = Vec::with_capacity(subdirs.len());
    for (name, child, opaque) in subdirs {
        let child_idx = t.dirs.len() as u32;
        let flags = inherited | if opaque && inherited == 0 { OPAQUE_ROOT } else { 0 };
        t.dirs.push(Dir {
            parent: idx,
            name: name.as_os_str().into(),
            depth: depth + 1,
            flags,
            direct_alloc: 0,
            direct_count: 0,
            entries: 0,
        });
        out.push((child_idx, child, root_dev));
    }
    out
}

#[cfg(unix)]
fn quick_identity(md: &fs::Metadata) -> (u64, u64, u32) {
    use std::os::unix::fs::MetadataExt;
    (md.dev(), md.ino(), md.nlink() as u32)
}
/// Windows needs a handle per file for this, so it is resolved later for same-size candidates only.
#[cfg(not(unix))]
fn quick_identity(_md: &fs::Metadata) -> (u64, u64, u32) {
    (0, 0, 1)
}

/// Allocated bytes under a path, counting hard links once. Stays on one device.
pub fn measure(path: &Path, min_age_days: u32) -> u64 {
    let mut seen = HashSet::new();
    let mut total = 0;
    let cutoff = age_cutoff(min_age_days);
    let md = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(_) => return 0,
    };
    let dev = device_of(path, &md);
    measure_into(path, &md, dev, cutoff, &mut seen, &mut total);
    total
}

/// Whether anything at or under `path` changed since `cutoff`. Unpacked files keep old modified
/// dates, so status-change time counts too. Anything unreadable counts as changed.
pub fn changed_since(path: &Path, cutoff: std::time::SystemTime) -> bool {
    let Ok(md) = fs::symlink_metadata(path) else { return true };
    if crate::platform::changed_at(&md) >= cutoff {
        return true;
    }
    if !md.is_dir() {
        return false;
    }
    match fs::read_dir(path) {
        Ok(rd) => rd.flatten().any(|e| changed_since(&e.path(), cutoff)),
        Err(_) => true,
    }
}

pub fn age_cutoff(min_age_days: u32) -> Option<std::time::SystemTime> {
    (min_age_days > 0).then(|| std::time::SystemTime::now() - std::time::Duration::from_secs(min_age_days as u64 * 86_400))
}

fn measure_into(
    path: &Path,
    md: &fs::Metadata,
    dev: u64,
    cutoff: Option<std::time::SystemTime>,
    seen: &mut HashSet<(u64, u64)>,
    total: &mut u64,
) {
    if md.is_dir() {
        if device_of(path, md) != dev {
            return;
        }
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                let p = e.path();
                if let Ok(m) = fs::symlink_metadata(&p) {
                    measure_into(&p, &m, dev, cutoff, seen, total);
                }
            }
        }
        return;
    }
    if let Some(limit) = cutoff {
        if md.modified().map_or(true, |t| t > limit) {
            return;
        }
    }
    let (d, i, nlink) = quick_identity(md);
    if nlink > 1 && !seen.insert((d, i)) {
        return;
    }
    *total += platform::alloc_size(md);
}
