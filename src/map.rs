//! "What is using my disk": whole-volume measurement with drill-down. Read-only.

use crate::platform;
use crate::scan::{self, plain_path as plain, Filter, Mode, Progress, Tree, NO_PARENT};
use serde::Serialize;
use std::path::PathBuf;

pub struct DiskMap {
    pub tree: Tree,
    pub totals: Vec<u64>,
    pub children: Vec<Vec<u32>>,
    pub root: u32,
}

#[derive(Serialize)]
pub struct Row {
    pub dir: Option<u32>,
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    /// Whether this file may be moved to the Trash from the map.
    pub removable: bool,
}

fn file_row(name: String, path: PathBuf, bytes: u64) -> Row {
    let path = plain(path);
    let removable = crate::protect::never_act(&path).is_none();
    Row { dir: None, name, path, bytes, removable }
}

#[derive(Serialize)]
pub struct Level {
    pub path: PathBuf,
    pub bytes: u64,
    pub parent: Option<u32>,
    pub rows: Vec<Row>,
    pub loose_files: u64,
    pub denied: u64,
}

pub fn build(root: Option<PathBuf>, threads: usize, progress: &Progress) -> DiskMap {
    let root = root.unwrap_or_else(platform::map_root);
    progress.set_stage("Measuring the disk");
    let tree = scan::walk(&[root], threads, Mode::Map, &Filter::default(), progress);
    let n = tree.dirs.len();
    let mut totals: Vec<u64> = tree.dirs.iter().map(|d| d.direct_alloc).collect();
    let mut children = vec![Vec::new(); n];
    let mut order: Vec<u32> = (0..n as u32).collect();
    order.sort_by_key(|i| std::cmp::Reverse(tree.dirs[*i as usize].depth));
    for i in order {
        let parent = tree.dirs[i as usize].parent;
        if parent != NO_PARENT {
            totals[parent as usize] += totals[i as usize];
            children[parent as usize].push(i);
        }
    }
    DiskMap { tree, totals, children, root: 0 }
}

impl DiskMap {
    pub fn level(&self, dir: u32, limit: usize) -> Option<Level> {
        let d = self.tree.dirs.get(dir as usize)?;
        let mut rows: Vec<Row> = self.children[dir as usize]
            .iter()
            .map(|c| Row {
                dir: Some(*c),
                name: self.tree.dirs[*c as usize].name.to_string_lossy().into_owned(),
                path: plain(self.tree.dir_path(*c)),
                bytes: self.totals[*c as usize],
                removable: false,
            })
            .collect();
        let mut listed = 0;
        for (i, f) in self.tree.files.iter().enumerate() {
            if f.dir == dir {
                listed += f.alloc;
                rows.push(file_row(f.name.to_string_lossy().into_owned(), self.tree.file_path(i as u32), f.alloc));
            }
        }
        rows.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        rows.truncate(limit);
        Some(Level {
            path: plain(self.tree.dir_path(dir)),
            bytes: self.totals[dir as usize],
            parent: (d.parent != NO_PARENT).then_some(d.parent),
            rows,
            loose_files: d.direct_alloc.saturating_sub(listed),
            denied: self.tree.skipped.len() as u64,
        })
    }

    /// Every file the map kept, which is everything big enough to be worth moving.
    pub fn file_rows(&self) -> Vec<Row> {
        self.largest_files(self.tree.files.len())
    }

    pub fn largest_files(&self, limit: usize) -> Vec<Row> {
        let mut ids: Vec<usize> = (0..self.tree.files.len()).collect();
        ids.sort_by_key(|i| std::cmp::Reverse(self.tree.files[*i].alloc));
        ids.truncate(limit);
        ids.into_iter()
            .map(|i| {
                let f = &self.tree.files[i];
                file_row(f.name.to_string_lossy().into_owned(), self.tree.file_path(i as u32), f.alloc)
            })
            .collect()
    }
}
