//! Duplicate file detection: size, identity, prefix, suffix, then progressive full hashing.
//! Each stage only reads files still tied with another, so unique files cost no reads.

use crate::cache::{self, Cache};
use crate::config::Config;
use crate::extras::{self, Extras};
use crate::folders;
use crate::platform::{self, Stamp};
use crate::protect;
use crate::scan::{self, Filter, Kind, Mode, Progress, Skipped, Tree, OPAQUE, OPAQUE_ROOT};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const PREFIX: usize = 16 * 1024;
const SUFFIX: usize = 16 * 1024;
const SUFFIX_MIN: u64 = 64 * 1024;
/// Hashing pauses at these offsets so large same-size files stop as soon as they differ.
const STEPS: [u64; 3] = [1 << 20, 8 << 20, 64 << 20];
const STEP_LATER: u64 = 256 << 20;

/// A spinning disk slows down badly when several files are read at once.
const SLOW_DRIVE_THREADS: usize = 2;

#[derive(Clone)]
pub struct Options {
    pub min_file: u64,
    pub min_folder: u64,
    pub threads: usize,
    /// Also compare photos and videos by appearance. Takes longer.
    pub similar: bool,
    /// Match whole folders, which needs every small file read too.
    pub folders: bool,
    pub filter: Filter,
    /// Copies under these folders are always kept.
    pub reference: Vec<PathBuf>,
    pub use_cache: bool,
    pub large_min: u64,
    pub old_days: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            min_file: 1 << 20,
            min_folder: 1 << 20,
            threads: crate::util::thread_count(),
            similar: false,
            folders: true,
            filter: Filter::default(),
            reference: Vec::new(),
            use_cache: false,
            large_min: 100 << 20,
            old_days: 365,
        }
    }
}

impl Options {
    /// Options from saved settings, tuned to the drive holding the first folder.
    pub fn from_config(config: &Config, roots: &[PathBuf]) -> Options {
        let mut opts = Options {
            min_file: config.min_file_mb << 20,
            min_folder: 1 << 20,
            similar: config.similar,
            folders: !config.quick,
            reference: config.reference_paths(),
            use_cache: config.hash_cache,
            large_min: config.large_file_mb << 20,
            old_days: config.old_after_days,
            ..Options::default()
        };
        let keep_min = if config.quick { opts.min_file } else { 0 };
        opts.filter = Filter::from_patterns(&config.exclude, keep_min);
        let slow = match config.drive_speed.as_str() {
            "slow" => true,
            "fast" => false,
            _ => roots.iter().any(|r| platform::rotational(r) == Some(true)),
        };
        if slow {
            opts.threads = SLOW_DRIVE_THREADS;
        }
        opts
    }

    /// Inside a reference folder, or holding one that would go with it.
    pub fn is_reference(&self, path: &Path) -> bool {
        self.reference.iter().any(|r| path.starts_with(r) || r.starts_with(path))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Member {
    pub path: PathBuf,
    pub stamp: Stamp,
    pub keeper: bool,
    /// False when this copy may only serve as a reference, such as a scan root.
    pub deletable: bool,
    pub note: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FileGroup {
    pub id: u32,
    pub size: u64,
    /// Upper estimate: blocks freed if every non-keeper goes.
    pub reclaim: u64,
    /// Lower estimate: bytes private to the non-keepers right now.
    pub reclaim_min: u64,
    pub already_shared: bool,
    pub members: Vec<Member>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FolderGroup {
    pub id: u32,
    /// "identical" or "same_files" (same content, different names or layout).
    pub kind: String,
    pub files: u32,
    pub size: u64,
    pub reclaim: u64,
    pub reclaim_min: u64,
    pub junk_bytes: u64,
    pub notes: Vec<String>,
    pub members: Vec<Member>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SimilarFolders {
    pub a: PathBuf,
    pub b: PathBuf,
    pub shared: u64,
    pub containment: f32,
    pub size_a: u64,
    pub size_b: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub scanned_bytes: u64,
    pub hashed_bytes: u64,
    pub seconds: f32,
    pub unreadable: u64,
    pub cloud_only: u64,
    pub rebuildable_trees: u64,
    pub cache_hits: u64,
    pub threads: u32,
    pub folders_compared: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub id: String,
    pub roots: Vec<PathBuf>,
    pub complete: bool,
    pub stats: Stats,
    pub files: Vec<FileGroup>,
    pub folders: Vec<FolderGroup>,
    pub similar: Vec<SimilarFolders>,
    /// Photos and videos that look alike but are not byte-identical.
    pub media: Vec<crate::similar::MediaGroup>,
    pub extras: Extras,
    pub skipped: Vec<SkipSummary>,
    pub finished_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SkipSummary {
    pub reason: String,
    pub count: u64,
    pub examples: Vec<String>,
}

fn summarise_skips(skipped: &[Skipped]) -> Vec<SkipSummary> {
    let mut map: HashMap<&str, SkipSummary> = HashMap::new();
    for s in skipped {
        let e = map.entry(&s.reason).or_insert_with(|| SkipSummary { reason: s.reason.clone(), count: 0, examples: Vec::new() });
        e.count += 1;
        if e.examples.len() < 5 {
            e.examples.push(s.path.clone());
        }
    }
    let mut out: Vec<_> = map.into_values().collect();
    out.sort_by(|a, b| b.count.cmp(&a.count));
    out
}

/// One physical file: every path sharing an inode is a single entry here.
struct Phys {
    file: u32,
    size: u64,
}

/// Content classes per file index. 0 means "no content" (symlink, unreadable, cloud-only, or not
/// reached because the scan was stopped).
pub struct Classes {
    pub of_file: Vec<u32>,
    pub peers: HashMap<u32, u32>,
    pub unreadable: Vec<bool>,
}

#[derive(Clone, Copy)]
struct Reads<'a> {
    tree: &'a Tree,
    progress: &'a Progress,
    cache: &'a Cache,
    /// Bytes of the current set already added to `settled`.
    credited: &'a Cell<u64>,
}

impl Reads<'_> {
    fn path(&self, p: &Phys) -> PathBuf {
        self.tree.file_path(p.file)
    }
    fn mtime(&self, p: &Phys) -> i64 {
        self.tree.files[p.file as usize].mtime_ns
    }
    fn cached(&self, p: &Phys) -> Option<[u8; 32]> {
        (p.size >= cache::MIN_SIZE).then(|| self.cache.hash(&self.path(p), p.size, self.mtime(p))).flatten()
    }
    fn settle(&self, bytes: u64) {
        self.progress.settled.fetch_add(bytes, Ordering::Relaxed);
        self.credited.set(self.credited.get() + bytes);
    }
}

fn read_at(file: &mut std::fs::File, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    file.seek(SeekFrom::Start(offset))?;
    let mut done = 0;
    while done < buf.len() {
        match file.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

fn sample(reads: Reads, p: &Phys, from_end: bool, len: usize, buf: &mut [u8]) -> Option<blake3::Hash> {
    let mut f = platform::open_read(&reads.path(p)).ok()?;
    let n = (len as u64).min(p.size) as usize;
    let offset = if from_end { p.size - n as u64 } else { 0 };
    let got = read_at(&mut f, offset, &mut buf[..n]).ok()?;
    reads.progress.hashed.fetch_add(got as u64, Ordering::Relaxed);
    (got == n).then(|| blake3::hash(&buf[..n]))
}

fn split<K: std::hash::Hash + Eq>(ids: Vec<usize>, mut key: impl FnMut(usize) -> Option<K>) -> (Vec<Vec<usize>>, Vec<usize>) {
    let mut map: HashMap<K, Vec<usize>> = HashMap::new();
    let mut failed = Vec::new();
    for id in ids {
        match key(id) {
            Some(k) => map.entry(k).or_default().push(id),
            None => failed.push(id),
        }
    }
    (map.into_values().filter(|v| v.len() > 1).collect(), failed)
}

/// Add one stretch of a file to its running hash. Files are opened per stretch, not held open:
/// one set can hold more same-size files than the system allows open at once.
fn hash_stretch(reads: Reads, p: &Phys, hasher: &mut blake3::Hasher, from: u64, to: u64, buf: &mut [u8]) -> bool {
    let Ok(mut file) = platform::open_read(&reads.path(p)) else { return false };
    if file.seek(SeekFrom::Start(from)).is_err() {
        return false;
    }
    let mut left = to - from;
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        match file.read(&mut buf[..want]) {
            Ok(0) => return false,
            Ok(n) => {
                hasher.update(&buf[..n]);
                left -= n as u64;
                reads.progress.hashed.fetch_add(n as u64, Ordering::Relaxed);
                reads.settle(n as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// Files with the same hash, together with that hash.
type Matched = Vec<([u8; 32], Vec<usize>)>;

/// Read every remaining file of a tied set in lockstep, splitting at each step. With `keep_all`,
/// a file left alone is still read to the end, because it may match a remembered hash.
/// Files not read to the end are never returned: a stopped scan must not call a shared opening
/// a match.
fn full_hash(reads: Reads, phys: &[Phys], set: Vec<usize>, keep_all: bool, buf: &mut [u8]) -> (Matched, Vec<usize>) {
    let size = phys[set[0]].size;
    let mut failed = Vec::new();
    let mut hashers: HashMap<usize, blake3::Hasher> = set.iter().map(|id| (*id, blake3::Hasher::new())).collect();
    let mut live: Vec<Vec<usize>> = vec![set];
    let mut offset = 0u64;
    let mut step = 0;
    while offset < size && !live.is_empty() {
        if reads.progress.cancelled() {
            return (Vec::new(), failed);
        }
        let end = STEPS.get(step).copied().unwrap_or(offset + STEP_LATER).min(size);
        step += 1;
        let mut next = Vec::new();
        for ids in live {
            let mut map: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
            for id in ids {
                let hasher = hashers.get_mut(&id).unwrap();
                if hash_stretch(reads, &phys[id], hasher, offset, end, buf) {
                    let hash = *hasher.finalize().as_bytes();
                    // Read to the end, so worth remembering even if nothing matched it. Otherwise
                    // every later scan would read this whole file again.
                    if end == size && size >= cache::MIN_SIZE {
                        let p = &phys[id];
                        reads.cache.remember_hash(&reads.path(p), size, reads.mtime(p), hash);
                    }
                    map.entry(hash).or_default().push(id);
                } else {
                    failed.push(id);
                }
            }
            next.extend(map.into_values().filter(|v| keep_all || v.len() > 1));
        }
        live = next;
        offset = end;
    }
    let done = live.into_iter().map(|ids| (*hashers[&ids[0]].finalize().as_bytes(), ids)).collect();
    (done, failed)
}

/// Files in `ids` proven equal, in groups of two or more, and files that could not be read.
fn refine(reads: Reads, phys: &[Phys], ids: Vec<usize>, buf: &mut [u8]) -> (Vec<Vec<usize>>, Vec<usize>) {
    let size = phys[ids[0]].size;
    // Everything here was hashed before and has not changed: no reads at all.
    if size >= cache::MIN_SIZE {
        let known: Option<Vec<[u8; 32]>> = ids.iter().map(|id| reads.cached(&phys[*id])).collect();
        if let Some(known) = known {
            reads.progress.cache_hits.fetch_add(ids.len() as u64, Ordering::Relaxed);
            let mut map: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
            for (id, hash) in ids.into_iter().zip(known) {
                map.entry(hash).or_default().push(id);
            }
            return (map.into_values().filter(|v| v.len() > 1).collect(), Vec::new());
        }
    }
    let mut failed = Vec::new();
    let (groups, bad) = split(ids, |id| sample(reads, &phys[id], false, PREFIX, buf).map(|h| *h.as_bytes()));
    failed.extend(bad);
    if size <= PREFIX as u64 {
        return (groups, failed);
    }
    let mut out = Vec::new();
    for ids in groups {
        let tied = if size > SUFFIX_MIN {
            let (g, bad) = split(ids, |id| sample(reads, &phys[id], true, SUFFIX, buf).map(|h| *h.as_bytes()));
            failed.extend(bad);
            g
        } else {
            vec![ids]
        };
        for ids in tied {
            let mut by_hash: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
            let mut unknown = Vec::new();
            for id in ids {
                match reads.cached(&phys[id]) {
                    Some(hash) => {
                        reads.progress.cache_hits.fetch_add(1, Ordering::Relaxed);
                        by_hash.entry(hash).or_default().push(id);
                    }
                    None => unknown.push(id),
                }
            }
            if !unknown.is_empty() {
                let (done, bad) = full_hash(reads, phys, unknown, !by_hash.is_empty(), buf);
                failed.extend(bad);
                for (hash, ids) in done {
                    by_hash.entry(hash).or_default().extend(ids);
                }
            }
            out.extend(by_hash.into_values().filter(|v| v.len() > 1));
        }
    }
    (out, failed)
}

/// Assign a content class to every readable regular file, reading as little as possible.
fn classify(tree: &mut Tree, opts: &Options, cache: &Cache, progress: &Progress) -> Classes {
    progress.set_stage("Comparing files");
    let n = tree.files.len();

    // Group by size first; Windows then needs a handle per candidate to learn file identity.
    let mut by_size: HashMap<u64, Vec<u32>> = HashMap::new();
    for (i, f) in tree.files.iter().enumerate() {
        if f.kind == Kind::Regular && f.size > 0 && !protect::is_junk_file(&f.name) {
            by_size.entry(f.size).or_default().push(i as u32);
        }
    }
    if cfg!(windows) {
        for ids in by_size.values().filter(|v| v.len() > 1) {
            for id in ids {
                let path = tree.file_path(*id);
                if let Ok(md) = std::fs::symlink_metadata(&path) {
                    if let Ok((dev, ino, nlink)) = platform::identity(&path, &md) {
                        let f = &mut tree.files[*id as usize];
                        (f.dev, f.ino, f.nlink) = (dev, ino, nlink);
                    }
                }
            }
        }
    }

    let mut phys = Vec::new();
    let mut phys_of: HashMap<(u64, u64), usize> = HashMap::new();
    let mut sets: Vec<Vec<usize>> = Vec::new();
    let mut of_file = vec![0u32; n];
    let mut next_class = 1u32;
    let mut peers: HashMap<u32, u32> = HashMap::new();
    let mut members_of_phys: Vec<Vec<u32>> = Vec::new();

    for (size, ids) in by_size {
        let mut local: Vec<usize> = Vec::new();
        for id in ids {
            let f = &tree.files[id as usize];
            let key = (f.dev, f.ino);
            let known = if f.ino == 0 { None } else { phys_of.get(&key).copied() };
            let at = match known {
                Some(at) if f.nlink > 1 => at,
                // One link, yet seen twice: another name for the same place. Comparing a file
                // with itself would offer to delete the only copy, so this name is left out.
                Some(_) => continue,
                None => {
                    let at = phys.len();
                    phys.push(Phys { file: id, size });
                    members_of_phys.push(Vec::new());
                    if f.ino != 0 {
                        phys_of.insert(key, at);
                    }
                    local.push(at);
                    at
                }
            };
            members_of_phys[at].push(id);
        }
        // Small files only matter for matching whole folders.
        if local.len() > 1 && (opts.folders || size >= opts.min_file) {
            sets.push(local);
        } else {
            for only in local {
                // Unique size, or several hard links to one inode: unique without any read.
                for id in &members_of_phys[only] {
                    of_file[*id as usize] = next_class;
                }
                peers.insert(next_class, members_of_phys[only].len() as u32);
                next_class += 1;
            }
        }
    }

    // Largest potential savings first, so an early stop still finds what matters.
    sets.sort_by_key(|s| std::cmp::Reverse(s.len() as u64 * phys[s[0]].size));
    let total: u64 = sets.iter().map(|s| s.len() as u64 * phys[s[0]].size).sum();
    progress.to_hash.store(total, Ordering::Relaxed);

    let results: Mutex<Vec<Vec<usize>>> = Mutex::new(Vec::new());
    let failures: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    let finished: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    let cursor = AtomicUsize::new(0);
    {
        let tree_ref: &Tree = tree;
        let phys_ref = &phys;
        let sets_ref = &sets;
        std::thread::scope(|scope| {
            for _ in 0..opts.threads {
                scope.spawn(|| {
                    let mut buf = vec![0u8; 1 << 20];
                    let credited = Cell::new(0u64);
                    let reads = Reads { tree: tree_ref, progress, cache, credited: &credited };
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        if i >= sets_ref.len() || progress.cancelled() {
                            return;
                        }
                        credited.set(0);
                        let (done, failed) = refine(reads, phys_ref, sets_ref[i].clone(), &mut buf);
                        if !done.is_empty() {
                            results.lock().unwrap().extend(done);
                        }
                        if !failed.is_empty() {
                            failures.lock().unwrap().extend(failed);
                        }
                        if !progress.cancelled() {
                            finished.lock().unwrap().push(i);
                            let whole = sets_ref[i].len() as u64 * phys_ref[sets_ref[i][0]].size;
                            progress.settled.fetch_add(whole.saturating_sub(credited.get()), Ordering::Relaxed);
                        }
                    }
                });
            }
        });
    }

    let mut unreadable = vec![false; n];
    for id in failures.into_inner().unwrap() {
        for file in &members_of_phys[id] {
            unreadable[*file as usize] = true;
        }
    }
    for ids in results.into_inner().unwrap() {
        let mut count = 0;
        for id in ids {
            for file in &members_of_phys[id] {
                of_file[*file as usize] = next_class;
                count += 1;
            }
        }
        peers.insert(next_class, count);
        next_class += 1;
    }
    // Everything else that was fully compared and found no match is unique. A set the scan never
    // finished stays class 0, which marks it as unknown rather than unique.
    for i in finished.into_inner().unwrap() {
        for id in &sets[i] {
            for file in &members_of_phys[*id] {
                let f = *file as usize;
                if of_file[f] == 0 && !unreadable[f] {
                    of_file[f] = next_class;
                    peers.insert(next_class, members_of_phys[*id].len() as u32);
                    next_class += 1;
                }
            }
        }
    }
    Classes { of_file, peers, unreadable }
}

/// Rank copies; the first is kept by default. Higher score means better keeper.
fn keeper_score(path: &Path) -> (i32, std::cmp::Reverse<usize>) {
    let text = path.to_string_lossy();
    let lower = text.to_lowercase();
    let mut score = 0;
    for bad in ["/downloads/", "/desktop/", "/tmp/", "/temp/", "/trash/", "\\downloads\\", "\\desktop\\", "\\temp\\"] {
        if lower.contains(bad) {
            score -= 10;
        }
    }
    for bad in [" copy", " (1)", " (2)", " (3)", ".bak", "backup", " - copy"] {
        if lower.contains(bad) {
            score -= 3;
        }
    }
    if protect::keeper_problem(path).is_some() {
        score -= 100;
    }
    (score, std::cmp::Reverse(text.len()))
}

pub fn order_members(members: &mut [Member]) {
    // Scoring lowercases the path, so it runs once per member rather than once per comparison.
    members.sort_by_cached_key(|m| (m.deletable, std::cmp::Reverse(keeper_score(&m.path)), m.stamp.mtime_ns, m.path.clone()));
    for (i, m) in members.iter_mut().enumerate() {
        m.keeper = i == 0;
    }
}

fn file_groups(tree: &Tree, classes: &Classes, opts: &Options, covered: &dyn Fn(u32) -> bool) -> Vec<FileGroup> {
    let mut by_class: HashMap<u32, Vec<u32>> = HashMap::new();
    for (i, class) in classes.of_file.iter().enumerate() {
        if *class != 0 && classes.peers.get(class).copied().unwrap_or(0) > 1 {
            let f = &tree.files[i];
            if f.size >= opts.min_file {
                by_class.entry(*class).or_default().push(i as u32);
            }
        }
    }
    let mut out = Vec::new();
    for ids in by_class.into_values() {
        // Copies inside a repo or an app are part of that whole, not loose files.
        let loose: Vec<u32> =
            ids.iter().copied().filter(|i| tree.dirs[tree.files[*i as usize].dir as usize].flags & (OPAQUE | OPAQUE_ROOT) == 0).collect();
        if loose.len() < 2 || loose.iter().all(|i| covered(*i)) {
            continue;
        }
        let mut seen = HashSet::new();
        let mut members = Vec::new();
        for id in &loose {
            let f = &tree.files[*id as usize];
            let path = tree.file_path(*id);
            let note = (f.nlink > 1).then(|| "hard-linked".to_string());
            let same_inode = !seen.insert((f.dev, f.ino));
            let reference = opts.is_reference(&path);
            let deletable = !reference && protect::never_act(&path).is_none();
            members.push(Member {
                path,
                stamp: Stamp { dev: f.dev, ino: f.ino, size: f.size, mtime_ns: f.mtime_ns },
                keeper: false,
                deletable,
                note: if reference {
                    Some("in a reference folder, always kept".into())
                } else if same_inode {
                    Some("same file as another entry".into())
                } else {
                    note
                },
            });
        }
        if seen.len() < 2 {
            continue;
        }
        order_members(&mut members);
        if !members.iter().skip(1).any(|m| m.deletable) {
            continue;
        }
        let (reclaim, reclaim_min, already_shared) = file_savings(tree, &loose, &members);
        out.push(FileGroup { id: 0, size: tree.files[loose[0] as usize].size, reclaim, reclaim_min, already_shared, members });
    }
    out
}

/// Space actually at stake, once hard links and APFS clones are accounted for.
fn file_savings(tree: &Tree, ids: &[u32], members: &[Member]) -> (u64, u64, bool) {
    let alloc = ids.iter().map(|i| tree.files[*i as usize].alloc).max().unwrap_or(0);
    let mut sets: HashSet<(u64, u64)> = HashSet::new();
    let mut lower = 0u64;
    let mut known = true;
    for (i, m) in members.iter().enumerate() {
        let key = match platform::clone_info(&m.path) {
            Some(info) => {
                if i != 0 {
                    lower += info.private_size;
                }
                if info.shares_all_blocks {
                    (0, info.clone_id)
                } else {
                    (m.stamp.dev, m.stamp.ino)
                }
            }
            None => {
                known = false;
                (m.stamp.dev, m.stamp.ino)
            }
        };
        sets.insert(key);
    }
    let upper = sets.len().saturating_sub(1) as u64 * alloc;
    let lower = if known { lower.min(upper) } else { upper };
    (upper, lower, sets.len() < 2)
}

pub fn run(roots: &[PathBuf], opts: &Options, progress: &Progress) -> ScanResult {
    let started = std::time::Instant::now();
    let roots: Vec<PathBuf> = roots.iter().cloned().map(scan::plain_path).collect();
    let roots = roots.as_slice();
    let mut opts = opts.clone();
    opts.reference = opts.reference.iter().map(|r| r.canonicalize().unwrap_or_else(|_| r.clone())).collect();
    let opts = &opts;
    progress.set_stage("Reading folders");
    let mut tree = scan::walk(roots, opts.threads, Mode::Dupes, &opts.filter, progress);
    let hashes = if opts.use_cache { Cache::open() } else { Cache::off() };
    let classes = classify(&mut tree, opts, &hashes, progress);
    let found = if opts.folders {
        progress.set_stage("Matching folders");
        folders::find(&tree, &classes, opts)
    } else {
        folders::none(tree.files.len())
    };
    let mut files = file_groups(&tree, &classes, opts, &|i| found.covered[i as usize]);
    files.sort_by(|a, b| b.reclaim.cmp(&a.reclaim).then(a.members[0].path.cmp(&b.members[0].path)));
    for (i, g) in files.iter_mut().enumerate() {
        g.id = i as u32;
    }
    let media = if opts.similar {
        progress.set_stage("Comparing photos and videos");
        crate::similar::find(&tree, &classes, opts, &hashes, progress)
    } else {
        Vec::new()
    };
    hashes.finish();
    progress.set_stage("Tidying up");
    let extras = extras::find(&tree, opts, progress);
    let stats = Stats {
        files: tree.files.len() as u64,
        dirs: tree.dirs.len() as u64,
        scanned_bytes: tree.files.iter().map(|f| f.alloc).sum(),
        hashed_bytes: progress.hashed.load(Ordering::Relaxed),
        seconds: started.elapsed().as_secs_f32(),
        unreadable: classes.unreadable.iter().filter(|u| **u).count() as u64,
        cloud_only: tree.files.iter().filter(|f| f.kind == Kind::Dataless).count() as u64,
        rebuildable_trees: tree.rebuildable,
        cache_hits: progress.cache_hits.load(Ordering::Relaxed),
        threads: opts.threads as u32,
        folders_compared: opts.folders,
    };
    progress.set_stage("Done");
    ScanResult {
        id: crate::util::new_id(),
        roots: scan::normalise_roots(roots),
        complete: !progress.cancelled() && stats.unreadable == 0,
        stats,
        files,
        folders: found.groups,
        similar: found.similar,
        media,
        extras,
        skipped: summarise_skips(&tree.skipped),
        finished_at: crate::util::now(),
    }
}
