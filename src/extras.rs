//! Tidy-up finds worked out from the folder walk alone, with no file reads. None of these is
//! proven redundant the way a duplicate is, so nothing is preselected and removal is Trash only.

use crate::dupes::Options;
use crate::platform::{self, Stamp};
use crate::protect;
use crate::scan::{Kind, Progress, Tree, INCOMPLETE, NO_PARENT, OPAQUE, OPAQUE_ROOT, REBUILDABLE, SCAN_ROOT};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const LIMIT: usize = 5000;
const LEFTOVER_AGE_DAYS: i64 = 7;
const LEFTOVER_TYPES: &[&str] = &["crdownload", "part", "partial", "download", "tmp", "temp"];
/// Empty on purpose: tools rely on these existing.
const MEANT_TO_BE_EMPTY: &[&str] =
    &["__init__.py", ".gitkeep", ".keep", ".nojekyll", ".gitignore", ".npmignore", "py.typed", ".nomedia", "COLUMNS", "LOCK"];

#[derive(Clone, Serialize, Deserialize)]
pub struct Loose {
    pub path: PathBuf,
    pub stamp: Stamp,
    pub bytes: u64,
    pub removable: bool,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Extras {
    pub empty_files: Vec<Loose>,
    pub empty_folders: Vec<Loose>,
    pub broken_links: Vec<Loose>,
    pub leftovers: Vec<Loose>,
    pub forgotten: Vec<Loose>,
}

fn is_loose(tree: &Tree, dir: u32) -> bool {
    tree.dirs[dir as usize].flags & (OPAQUE | OPAQUE_ROOT) == 0
}

fn row(opts: &Options, path: PathBuf, stamp: Stamp, bytes: u64) -> Loose {
    Loose { removable: !opts.is_reference(&path) && protect::never_act(&path).is_none(), path, stamp, bytes }
}

fn file_row(tree: &Tree, opts: &Options, i: usize) -> Loose {
    let f = &tree.files[i];
    let stamp = Stamp { dev: f.dev, ino: f.ino, size: f.size, mtime_ns: f.mtime_ns };
    row(opts, tree.file_path(i as u32), stamp, f.alloc)
}

fn is_leftover(name: &str) -> bool {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    name.starts_with("~$") || LEFTOVER_TYPES.contains(&ext.as_str())
}

fn empty_folders(tree: &Tree, opts: &Options) -> Vec<Loose> {
    let n = tree.dirs.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|i| std::cmp::Reverse(tree.dirs[*i].depth));
    let mut empty = vec![true; n];
    for i in order {
        let d = &tree.dirs[i];
        empty[i] = empty[i] && d.entries == 0 && d.flags & (INCOMPLETE | REBUILDABLE | OPAQUE | OPAQUE_ROOT) == 0;
        if !empty[i] && d.parent != NO_PARENT {
            empty[d.parent as usize] = false;
        }
    }
    let mut out = Vec::new();
    for i in 0..n {
        let d = &tree.dirs[i];
        // Only the top of an empty branch; everything under it goes with it.
        let top = d.parent != NO_PARENT && (!empty[d.parent as usize] || tree.dirs[d.parent as usize].flags & SCAN_ROOT != 0);
        if empty[i] && top && d.flags & SCAN_ROOT == 0 {
            let path = tree.dir_path(i as u32);
            if let Ok(stamp) = platform::stamp(&path) {
                out.push(row(opts, path, stamp, 0));
            }
            if out.len() >= LIMIT {
                break;
            }
        }
    }
    out
}

pub fn find(tree: &Tree, opts: &Options, progress: &Progress) -> Extras {
    let mut x = Extras::default();
    // A stopped walk never saw inside some folders, so they would look empty.
    if progress.cancelled() {
        return x;
    }
    let now = crate::util::now_ns();
    let old_before = now - opts.old_days as i64 * 86_400 * 1_000_000_000;
    let leftover_before = now - LEFTOVER_AGE_DAYS * 86_400 * 1_000_000_000;
    for (i, f) in tree.files.iter().enumerate() {
        if !is_loose(tree, f.dir) {
            continue;
        }
        let name = f.name.to_string_lossy();
        match f.kind {
            Kind::Regular if f.size == 0 => {
                if !MEANT_TO_BE_EMPTY.contains(&name.as_ref()) && !protect::is_junk_file(&f.name) && x.empty_files.len() < LIMIT {
                    x.empty_files.push(file_row(tree, opts, i));
                }
            }
            Kind::Regular => {
                if is_leftover(&name) && f.mtime_ns < leftover_before && x.leftovers.len() < LIMIT {
                    x.leftovers.push(file_row(tree, opts, i));
                }
                if f.size >= opts.large_min && f.mtime_ns < old_before {
                    x.forgotten.push(file_row(tree, opts, i));
                }
            }
            Kind::Symlink if x.broken_links.len() < LIMIT => {
                let path = tree.file_path(i as u32);
                if std::fs::metadata(&path).is_err() {
                    x.broken_links.push(row(opts, path, Stamp { dev: f.dev, ino: f.ino, size: f.size, mtime_ns: f.mtime_ns }, f.alloc));
                }
            }
            _ => {}
        }
    }
    x.forgotten.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    x.forgotten.truncate(LIMIT);
    x.empty_folders = empty_folders(tree, opts);
    x
}
