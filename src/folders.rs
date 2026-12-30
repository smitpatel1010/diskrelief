//! Duplicate folder detection from file content classes, with no extra disk reads.
//! Each folder gets a strict digest (names and structure) and a loose one (content only),
//! built bottom-up the way Git builds tree objects.

use crate::dupes::{order_members, Classes, FolderGroup, Member, Options, SimilarFolders};
use crate::platform::{self, Stamp};
use crate::protect;
use crate::scan::{Kind, Tree, INCOMPLETE, NO_PARENT, OPAQUE, OPAQUE_ROOT, REBUILDABLE, SCAN_ROOT};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Default)]
struct Agg {
    strict: [u8; 32],
    /// Sum modulo 2^256 of per-file hashes. Unlike XOR, equal pairs do not cancel.
    sum: [u64; 4],
    count: u32,
    bytes: u64,
    alloc: u64,
    junk: u64,
    /// Holds content found nowhere else, or was not fully read, so it cannot match.
    disqualified: bool,
    rebuildable: bool,
    has_data: bool,
}

fn add(sum: &mut [u64; 4], other: &[u64; 4]) {
    let mut carry = false;
    for i in 0..4 {
        let (a, c1) = sum[i].overflowing_add(other[i]);
        let (b, c2) = a.overflowing_add(carry as u64);
        sum[i] = b;
        carry = c1 || c2;
    }
}

fn limbs(hash: &blake3::Hash) -> [u64; 4] {
    let b = hash.as_bytes();
    let word = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    [word(0), word(1), word(2), word(3)]
}

fn class_hash(class: u32) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    h.update(b"F");
    h.update(&class.to_le_bytes());
    h.finalize()
}

pub struct Found {
    pub groups: Vec<FolderGroup>,
    pub similar: Vec<SimilarFolders>,
    pub covered: Vec<bool>,
}

fn name_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    name.as_encoded_bytes().to_vec()
}

/// The result when folder matching is turned off, as in quick mode.
pub fn none(files: usize) -> Found {
    Found { groups: Vec::new(), similar: Vec::new(), covered: vec![false; files] }
}

pub fn find(tree: &Tree, classes: &Classes, opts: &Options) -> Found {
    let n = tree.dirs.len();
    let mut child_dirs: Vec<Vec<u32>> = vec![Vec::new(); n];
    let mut child_files: Vec<Vec<u32>> = vec![Vec::new(); n];
    for (i, d) in tree.dirs.iter().enumerate() {
        if d.parent != NO_PARENT {
            child_dirs[d.parent as usize].push(i as u32);
        }
    }
    for (i, f) in tree.files.iter().enumerate() {
        child_files[f.dir as usize].push(i as u32);
    }

    let mut order: Vec<u32> = (0..n as u32).collect();
    order.sort_by_key(|i| std::cmp::Reverse(tree.dirs[*i as usize].depth));

    let mut aggs = vec![Agg::default(); n];
    for idx in &order {
        let idx = *idx as usize;
        let dir = &tree.dirs[idx];
        let mut acc = Agg { disqualified: dir.flags & INCOMPLETE != 0, rebuildable: dir.flags & REBUILDABLE != 0, ..Agg::default() };
        let mut entries: Vec<(Vec<u8>, u8, [u8; 32])> = Vec::new();

        for file in &child_files[idx] {
            let f = &tree.files[*file as usize];
            if protect::is_junk_file(&f.name) {
                acc.junk += f.alloc;
                continue;
            }
            let digest = match f.kind {
                Kind::Regular => {
                    if f.size == 0 {
                        blake3::hash(b"empty")
                    } else {
                        let class = classes.of_file[*file as usize];
                        if class == 0 || classes.peers.get(&class).copied().unwrap_or(0) < 2 {
                            acc.disqualified = true;
                        }
                        class_hash(class)
                    }
                }
                Kind::Symlink => {
                    let target = std::fs::read_link(tree.file_path(*file)).ok();
                    let mut h = blake3::Hasher::new();
                    h.update(b"L");
                    if let Some(t) = target {
                        h.update(t.as_os_str().as_encoded_bytes());
                    } else {
                        acc.disqualified = true;
                    }
                    h.finalize()
                }
                Kind::Dataless | Kind::Other => {
                    acc.disqualified = true;
                    continue;
                }
            };
            entries.push((name_bytes(&f.name), b'F', *digest.as_bytes()));
            add(&mut acc.sum, &limbs(&digest));
            acc.count += 1;
            acc.bytes += f.size;
            acc.alloc += f.alloc;
            acc.has_data |= f.size > 0;
        }

        for child in &child_dirs[idx] {
            let c = &aggs[*child as usize];
            acc.disqualified |= c.disqualified;
            acc.rebuildable |= c.rebuildable;
            acc.junk += c.junk;
            if c.count == 0 {
                continue; // Empty subfolders neither match nor block a match.
            }
            let (sum, count, bytes, alloc, has_data, strict) = (c.sum, c.count, c.bytes, c.alloc, c.has_data, c.strict);
            add(&mut acc.sum, &sum);
            acc.count += count;
            acc.bytes += bytes;
            acc.alloc += alloc;
            acc.has_data |= has_data;
            entries.push((name_bytes(&tree.dirs[*child as usize].name), b'D', strict));
        }

        if !acc.disqualified {
            entries.sort();
            let mut h = blake3::Hasher::new();
            for (name, kind, digest) in &entries {
                h.update(&[*kind]);
                h.update(&(name.len() as u64).to_le_bytes());
                h.update(name);
                h.update(digest);
            }
            acc.strict = *h.finalize().as_bytes();
        }
        aggs[idx] = acc;
    }

    let eligible = |i: usize| {
        let d = &tree.dirs[i];
        let a = &aggs[i];
        !a.disqualified && a.has_data && a.count >= 2 && a.bytes >= opts.min_folder && d.flags & OPAQUE == 0
    };

    let mut strict: HashMap<[u8; 32], Vec<u32>> = HashMap::new();
    for (i, a) in aggs.iter().enumerate() {
        if eligible(i) {
            strict.entry(a.strict).or_default().push(i as u32);
        }
    }
    let mut raw: Vec<(Vec<u32>, &'static str)> = Vec::new();
    let mut in_strict: HashSet<u32> = HashSet::new();
    for g in strict.into_values().filter(|g| g.len() > 1) {
        in_strict.extend(g.iter().copied());
        raw.push((g, "identical"));
    }
    let mut loose: HashMap<([u64; 4], u32, u64), Vec<u32>> = HashMap::new();
    for (i, a) in aggs.iter().enumerate() {
        if eligible(i) && !in_strict.contains(&(i as u32)) {
            loose.entry((a.sum, a.count, a.bytes)).or_default().push(i as u32);
        }
    }
    for g in loose.into_values().filter(|g| g.len() > 1) {
        // The sum is only a filter: confirm with the exact multiset of content classes.
        let mut by_set: HashMap<Vec<u32>, Vec<u32>> = HashMap::new();
        for d in g {
            let mut set = Vec::new();
            collect_classes(tree, classes, &child_dirs, &child_files, d, &mut set);
            set.sort_unstable();
            by_set.entry(set).or_default().push(d);
        }
        raw.extend(by_set.into_values().filter(|v| v.len() > 1).map(|v| (v, "same_files")));
    }

    raw.sort_by(|a, b| {
        let (x, y) = (&a.0[0], &b.0[0]);
        aggs[*y as usize].alloc.cmp(&aggs[*x as usize].alloc).then(tree.dirs[*x as usize].depth.cmp(&tree.dirs[*y as usize].depth))
    });

    // Report the top-most copies; a nested copy with a twin outside stays as a secondary group.
    let is_ancestor = |mut d: u32, of: u32| loop {
        d = tree.dirs[d as usize].parent;
        if d == NO_PARENT {
            return false;
        }
        if d == of {
            return true;
        }
    };
    let mut covered_dirs = vec![false; n];
    // Only exact matches hide their files: a same-content folder still needs a closer look,
    // so its files stay listed as ordinary duplicates.
    let mut hidden_dirs = vec![false; n];
    let mut groups = Vec::new();
    for (members, kind) in raw {
        let members: Vec<u32> = members.iter().copied().filter(|d| !members.iter().any(|o| o != d && is_ancestor(*d, *o))).collect();
        if members.len() < 2 {
            continue;
        }
        let fresh: Vec<u32> = members.iter().copied().filter(|d| !covered_dirs[*d as usize]).collect();
        if fresh.is_empty() {
            continue;
        }
        let rep = &aggs[members[0] as usize];
        let mut rows: Vec<Member> = members
            .iter()
            .map(|d| {
                let path = tree.dir_path(*d);
                let reference = covered_dirs[*d as usize];
                let root = tree.dirs[*d as usize].flags & SCAN_ROOT != 0;
                let kept = opts.is_reference(&path);
                let deletable = !reference && !root && !kept && protect::never_act(&path).is_none();
                let stamp = platform::stamp(&path).unwrap_or(Stamp { dev: 0, ino: 0, size: 0, mtime_ns: 0 });
                Member {
                    path,
                    stamp,
                    keeper: false,
                    deletable,
                    note: if kept {
                        Some("in a reference folder, always kept".into())
                    } else if reference {
                        Some("already part of a larger match".into())
                    } else if root {
                        Some("scan root, never removed".into())
                    } else {
                        None
                    },
                }
            })
            .collect();
        order_members(&mut rows);
        if !rows.iter().skip(1).any(|m| m.deletable) {
            continue;
        }
        for d in &fresh {
            mark_subtree(&child_dirs, *d, &mut covered_dirs);
            if kind == "identical" {
                mark_subtree(&child_dirs, *d, &mut hidden_dirs);
            }
        }
        let mut notes = Vec::new();
        if rep.rebuildable {
            notes.push("rebuildable folders such as node_modules were not compared".to_string());
        }
        if rep.junk > 0 {
            notes.push("system junk files such as .DS_Store were ignored and go with the folder".to_string());
        }
        if members.iter().any(|d| tree.dirs[*d as usize].flags & OPAQUE_ROOT != 0) {
            notes.push("this is a whole repository or app; it is compared and removed only as one unit".to_string());
        }
        let deletable_rows = rows.iter().skip(1).filter(|m| m.deletable).count() as u64;
        let by_path: HashMap<std::path::PathBuf, u32> = members.iter().map(|d| (tree.dir_path(*d), *d)).collect();
        let (reclaim, reclaim_min) = folder_savings(tree, &child_dirs, &child_files, &rows, &by_path, rep.alloc + rep.junk, deletable_rows);
        groups.push(FolderGroup {
            id: groups.len() as u32,
            kind: kind.to_string(),
            files: rep.count,
            size: rep.bytes,
            reclaim,
            reclaim_min,
            junk_bytes: rep.junk,
            notes,
            members: rows,
        });
    }
    groups.sort_by(|a, b| b.reclaim.cmp(&a.reclaim));
    for (i, g) in groups.iter_mut().enumerate() {
        g.id = i as u32;
    }

    let mut covered = vec![false; tree.files.len()];
    for (i, f) in tree.files.iter().enumerate() {
        covered[i] = hidden_dirs[f.dir as usize];
    }

    Found { similar: similar(tree, classes, &child_files, &aggs, &groups), groups, covered }
}

fn collect_classes(tree: &Tree, classes: &Classes, dirs: &[Vec<u32>], files: &[Vec<u32>], d: u32, out: &mut Vec<u32>) {
    for f in &files[d as usize] {
        let file = &tree.files[*f as usize];
        if !protect::is_junk_file(&file.name) && file.kind == Kind::Regular && file.size > 0 {
            out.push(classes.of_file[*f as usize]);
        }
    }
    for c in &dirs[d as usize] {
        collect_classes(tree, classes, dirs, files, *c, out);
    }
}

fn mark_subtree(dirs: &[Vec<u32>], d: u32, covered: &mut [bool]) {
    covered[d as usize] = true;
    for c in &dirs[d as usize] {
        mark_subtree(dirs, *c, covered);
    }
}

fn subtree_files(dirs: &[Vec<u32>], files: &[Vec<u32>], d: u32, out: &mut Vec<u32>) {
    out.extend(files[d as usize].iter().copied());
    for c in &dirs[d as usize] {
        subtree_files(dirs, files, *c, out);
    }
}

/// Upper bound from allocated blocks; lower bound from bytes private to the removable copies.
/// A folder made with Finder's Duplicate shares its blocks, so the two can differ widely.
fn folder_savings(
    tree: &Tree,
    dirs: &[Vec<u32>],
    files: &[Vec<u32>],
    rows: &[Member],
    index: &HashMap<std::path::PathBuf, u32>,
    alloc_each: u64,
    removable: u64,
) -> (u64, u64) {
    let upper = alloc_each * removable;
    let mut lower = 0u64;
    let mut known = false;
    for row in rows.iter().skip(1).filter(|m| m.deletable) {
        let Some(d) = index.get(&row.path) else { continue };
        let mut ids = Vec::new();
        subtree_files(dirs, files, *d, &mut ids);
        for id in ids.iter().take(20_000) {
            let f = &tree.files[*id as usize];
            if f.kind != Kind::Regular || f.nlink > 1 {
                continue;
            }
            if let Some(info) = platform::clone_info(&tree.file_path(*id)) {
                lower += info.private_size;
                known = true;
            }
        }
    }
    (upper, if known { lower.min(upper) } else { upper })
}

const SIMILAR_MIN: u64 = 10 << 20;
const POSTING_LIMIT: usize = 64;
const SIMILAR_THRESHOLD: f32 = 0.8;

/// Folders that largely overlap without being equal. Shown for review, never preselected.
fn similar(tree: &Tree, classes: &Classes, files: &[Vec<u32>], aggs: &[Agg], groups: &[FolderGroup]) -> Vec<SimilarFolders> {
    let mut direct = vec![0u64; tree.dirs.len()];
    let mut postings: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();
    for (d, ids) in files.iter().enumerate() {
        if tree.dirs[d].flags & (OPAQUE | OPAQUE_ROOT) != 0 {
            continue;
        }
        direct[d] = ids.iter().map(|f| tree.files[*f as usize].size).sum();
        if direct[d] < SIMILAR_MIN {
            continue;
        }
        let mut seen = HashSet::new();
        for f in ids {
            let class = classes.of_file[*f as usize];
            if class != 0 && classes.peers.get(&class).copied().unwrap_or(0) > 1 && seen.insert(class) {
                postings.entry(class).or_default().push((d as u32, tree.files[*f as usize].size));
            }
        }
    }
    let mut shared: HashMap<(u32, u32), u64> = HashMap::new();
    for list in postings.values().filter(|l| l.len() >= 2 && l.len() <= POSTING_LIMIT) {
        for (i, (a, size)) in list.iter().enumerate() {
            for (b, _) in &list[i + 1..] {
                *shared.entry(((*a).min(*b), (*a).max(*b))).or_default() += size;
            }
        }
    }
    let exact: HashSet<&std::path::Path> = groups.iter().flat_map(|g| g.members.iter().map(|m| m.path.as_path())).collect();
    let mut out: Vec<SimilarFolders> = shared
        .into_iter()
        .filter_map(|((a, b), bytes)| {
            let smaller = direct[a as usize].min(direct[b as usize]);
            let containment = bytes as f32 / smaller.max(1) as f32;
            if containment < SIMILAR_THRESHOLD || aggs[a as usize].strict == aggs[b as usize].strict {
                return None;
            }
            let (pa, pb) = (tree.dir_path(a), tree.dir_path(b));
            if exact.contains(pa.as_path()) && exact.contains(pb.as_path()) {
                return None;
            }
            Some(SimilarFolders { a: pa, b: pb, shared: bytes, containment, size_a: direct[a as usize], size_b: direct[b as usize] })
        })
        .collect();
    out.sort_by(|x, y| y.shared.cmp(&x.shared));
    out.truncate(100);
    out
}
