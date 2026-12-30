//! The only module that changes the disk for duplicates. Everything here works from a plan,
//! re-proves it against the live filesystem, and journals each step before taking it.

use crate::clean;
use crate::dupes::{FileGroup, FolderGroup, ScanResult};
use crate::platform::{self, Stamp};
use crate::protect;
use crate::util::{self, new_id, now, state_dir};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Below this, even metadata writes get risky on APFS. A judgment call, not a documented limit.
pub const FREE_FLOOR: u64 = 500 << 20;
const MAX_CHANGED: u32 = 5;
const MAX_ERRORS_IN_A_ROW: u32 = 5;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// Move to Trash. Undoable, frees nothing until freed or emptied.
    Trash,
    /// Remove permanently after verification. Frees space now, cannot be undone.
    Delete,
    /// Replace with an APFS clone. Every path stays and blocks are shared.
    Clone,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    DupFile {
        target: PathBuf,
        keeper: PathBuf,
        target_stamp: Stamp,
        keeper_stamp: Stamp,
        bytes: u64,
    },
    DupDir {
        target: PathBuf,
        keeper: PathBuf,
        bytes: u64,
    },
    Clean {
        rule: String,
        paths: Option<Vec<PathBuf>>,
        bytes: u64,
    },
    /// Something you chose by eye, such as a look-alike photo or a large file. It is not proven
    /// to exist elsewhere, so this always goes to the Trash, whatever the plan's method says.
    UserTrash {
        target: PathBuf,
        stamp: Stamp,
        keeper: Option<PathBuf>,
        bytes: u64,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    pub id: String,
    pub created: u64,
    pub method: Method,
    pub actions: Vec<Action>,
    /// Things left out of the plan on purpose, and why.
    pub dropped: Vec<String>,
}

impl Plan {
    /// Switch a saved plan to another method. Sharing space works one file at a time, so a folder
    /// becomes the files inside it and every path stays.
    pub fn with_method(mut self, method: Method) -> Plan {
        self.method = method;
        if method == Method::Clone {
            let mut actions = Vec::new();
            for action in self.actions {
                match action {
                    Action::DupDir { target, keeper, .. } => clone_pairs(&keeper, &target, Path::new(""), &mut actions),
                    other => actions.push(other),
                }
            }
            self.actions = actions;
        }
        self
    }
}

#[derive(Default, Deserialize)]
pub struct Pick {
    pub group: u32,
    pub keeper: usize,
    /// Member indexes to remove.
    pub remove: Vec<usize>,
}

/// One tidy-up find, named by its list and position in the scan.
#[derive(Deserialize)]
pub struct ExtraPick {
    pub list: String,
    pub index: usize,
}

#[derive(Default, Deserialize)]
pub struct Selection {
    #[serde(default)]
    pub extras: Vec<ExtraPick>,
    #[serde(default)]
    pub files: Vec<Pick>,
    #[serde(default)]
    pub folders: Vec<Pick>,
    #[serde(default)]
    pub media: Vec<Pick>,
}

impl Action {
    pub fn bytes(&self) -> u64 {
        match self {
            Action::DupFile { bytes, .. }
            | Action::DupDir { bytes, .. }
            | Action::Clean { bytes, .. }
            | Action::UserTrash { bytes, .. } => *bytes,
        }
    }
    fn target(&self) -> Option<&Path> {
        match self {
            Action::DupFile { target, .. } | Action::DupDir { target, .. } | Action::UserTrash { target, .. } => Some(target),
            Action::Clean { .. } => None,
        }
    }
    fn keeper(&self) -> Option<&Path> {
        match self {
            Action::DupFile { keeper, .. } | Action::DupDir { keeper, .. } => Some(keeper),
            Action::UserTrash { keeper, .. } => keeper.as_deref(),
            Action::Clean { .. } => None,
        }
    }
}

/// Every removable copy in every group, keeping each group's default keeper. Folders matched only
/// by content are left out because deleting one may break anything that relies on paths.
pub fn default_selection(scan: &ScanResult) -> Selection {
    let pick = |group: u32, deletable: Vec<bool>| Pick {
        group,
        keeper: 0,
        remove: deletable.iter().enumerate().skip(1).filter(|(_, d)| **d).map(|(i, _)| i).collect(),
    };
    Selection {
        files: scan
            .files
            .iter()
            .filter(|g| !g.already_shared)
            .map(|g| pick(g.id, g.members.iter().map(|m| m.deletable).collect()))
            .collect(),
        folders: scan
            .folders
            .iter()
            .filter(|g| g.kind == "identical")
            .map(|g| pick(g.id, g.members.iter().map(|m| m.deletable).collect()))
            .collect(),
        media: Vec::new(),
        extras: Vec::new(),
    }
}

fn clone_pairs(keeper: &Path, target: &Path, rel: &Path, out: &mut Vec<Action>) {
    let Ok(rd) = fs::read_dir(target.join(rel)) else { return };
    for e in rd.flatten() {
        let rel = rel.join(e.file_name());
        let Ok(md) = fs::symlink_metadata(e.path()) else { continue };
        if md.is_dir() {
            clone_pairs(keeper, target, &rel, out);
        } else if md.is_file() && md.len() > 0 {
            let (t, k) = (target.join(&rel), keeper.join(&rel));
            if let (Ok(ts), Ok(ks)) = (platform::stamp(&t), platform::stamp(&k)) {
                if ts.size == ks.size {
                    out.push(Action::DupFile { target: t, keeper: k, target_stamp: ts, keeper_stamp: ks, bytes: ts.size });
                }
            }
        }
    }
}

fn file_actions(g: &FileGroup, pick: &Pick, actions: &mut Vec<Action>, dropped: &mut Vec<String>) {
    let Some(keeper) = g.members.get(pick.keeper) else { return };
    let share = g.reclaim / g.members.len().saturating_sub(1).max(1) as u64;
    for i in &pick.remove {
        let Some(m) = g.members.get(*i) else { continue };
        if *i == pick.keeper {
            dropped.push(format!("{}: is the keeper", m.path.display()));
        } else if !m.deletable {
            dropped.push(format!("{}: protected copy", m.path.display()));
        } else {
            actions.push(Action::DupFile {
                target: m.path.clone(),
                keeper: keeper.path.clone(),
                target_stamp: m.stamp,
                keeper_stamp: keeper.stamp,
                bytes: share,
            });
        }
    }
}

fn folder_actions(g: &FolderGroup, pick: &Pick, method: Method, actions: &mut Vec<Action>, dropped: &mut Vec<String>) {
    let Some(keeper) = g.members.get(pick.keeper) else { return };
    let share = g.reclaim / g.members.iter().skip(1).filter(|m| m.deletable).count().max(1) as u64;
    for i in &pick.remove {
        let Some(m) = g.members.get(*i) else { continue };
        if *i == pick.keeper {
            dropped.push(format!("{}: is the keeper", m.path.display()));
        } else if !m.deletable {
            dropped.push(format!("{}: protected copy", m.path.display()));
        } else if method == Method::Clone {
            if g.kind == "identical" {
                clone_pairs(&keeper.path, &m.path, Path::new(""), actions);
            } else {
                dropped.push(format!("{}: names differ, so it cannot be cloned file by file", m.path.display()));
            }
        } else {
            actions.push(Action::DupDir { target: m.path.clone(), keeper: keeper.path.clone(), bytes: share });
        }
    }
}

/// Drop anything unsafe. A keeper may never be removed by another action in the same plan, so
/// two copies can never each be judged redundant because of the other.
pub fn validate(actions: Vec<Action>, dropped: &mut Vec<String>) -> Vec<Action> {
    let victims: HashSet<PathBuf> = actions.iter().filter_map(|a| a.target().map(Path::to_path_buf)).collect();
    let kept_folders: Vec<PathBuf> =
        actions.iter().filter_map(|a| if let Action::DupDir { keeper, .. } = a { Some(keeper.clone()) } else { None }).collect();
    let mut kept = Vec::new();
    let mut seen = HashSet::new();
    for a in actions {
        let Some(target) = a.target() else {
            kept.push(a);
            continue;
        };
        if !seen.insert(target.to_path_buf()) {
            continue;
        }
        let by_eye = matches!(a, Action::UserTrash { .. });
        let problem = if let Some(why) = protect::never_act(target) {
            Some(why)
        } else if by_eye && kept_folders.iter().any(|k| target.starts_with(k)) {
            Some("inside a folder this plan keeps".to_string())
        } else if let Some(keeper) = a.keeper() {
            if let Some(why) = protect::keeper_problem(keeper) {
                Some(why)
            } else if target == keeper || target.starts_with(keeper) || keeper.starts_with(target) {
                Some("keeper and copy overlap".to_string())
            } else if keeper.ancestors().any(|p| victims.contains(p)) {
                Some("its keeper is also set for removal".to_string())
            } else {
                None
            }
        } else {
            None
        };
        match problem {
            Some(why) => dropped.push(format!("{}: {why}", target.display())),
            None => kept.push(a),
        }
    }
    kept
}

pub fn build_plan(scan: &ScanResult, sel: &Selection, method: Method) -> Plan {
    let mut actions = Vec::new();
    let mut dropped = Vec::new();
    for pick in &sel.folders {
        if let Some(g) = scan.folders.iter().find(|g| g.id == pick.group) {
            folder_actions(g, pick, method, &mut actions, &mut dropped);
        }
    }
    for pick in &sel.files {
        if let Some(g) = scan.files.iter().find(|g| g.id == pick.group) {
            file_actions(g, pick, &mut actions, &mut dropped);
        }
    }
    for pick in &sel.media {
        let Some(g) = scan.media.iter().find(|g| g.id == pick.group) else { continue };
        let Some(keeper) = g.members.get(pick.keeper) else { continue };
        for i in &pick.remove {
            let Some(m) = g.members.get(*i) else { continue };
            if *i == pick.keeper {
                dropped.push(format!("{}: is the keeper", m.path.display()));
            } else if !m.removable {
                dropped.push(format!("{}: protected copy", m.path.display()));
            } else {
                actions.push(Action::UserTrash {
                    target: m.path.clone(),
                    stamp: m.stamp,
                    keeper: Some(keeper.path.clone()),
                    bytes: m.alloc,
                });
            }
        }
    }
    for pick in &sel.extras {
        let x = &scan.extras;
        let list = match pick.list.as_str() {
            "empty_files" => &x.empty_files,
            "empty_folders" => &x.empty_folders,
            "broken_links" => &x.broken_links,
            "leftovers" => &x.leftovers,
            "forgotten" => &x.forgotten,
            _ => continue,
        };
        let Some(item) = list.get(pick.index) else { continue };
        if item.removable {
            actions.push(Action::UserTrash { target: item.path.clone(), stamp: item.stamp, keeper: None, bytes: item.bytes });
        } else {
            dropped.push(format!("{}: protected", item.path.display()));
        }
    }
    let actions = validate(actions, &mut dropped);
    Plan { id: new_id(), created: now(), method, actions, dropped }
}

pub fn plans_dir() -> PathBuf {
    state_dir().join("plans")
}
pub fn sessions_dir() -> PathBuf {
    state_dir().join("sessions")
}

pub fn save_plan(plan: &Plan) -> io::Result<()> {
    util::private_dir(&state_dir())?;
    util::write_private(&plans_dir().join(format!("{}.json", plan.id)), &serde_json::to_vec(plan)?)
}

pub fn load_plan(id: &str) -> io::Result<Plan> {
    if id.contains(['/', '\\', '.']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad plan id"));
    }
    let data = fs::read(plans_dir().join(format!("{id}.json")))?;
    Ok(serde_json::from_slice(&data)?)
}

pub struct Journal {
    file: Mutex<File>,
    pub id: String,
}

impl Journal {
    pub fn create(id: &str) -> io::Result<Journal> {
        util::private_dir(&state_dir())?;
        util::private_dir(&sessions_dir())?;
        let file = util::private_options().create(true).append(true).open(sessions_dir().join(format!("{id}.jsonl")))?;
        Ok(Journal { file: Mutex::new(file), id: id.to_string() })
    }

    /// Flushed to disk before the step it describes runs.
    pub fn log(&self, entry: Value) -> io::Result<()> {
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let mut f = self.file.lock().unwrap();
        f.write_all(&line)?;
        f.sync_data()
    }
}

fn read_all(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match f.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Compare two files byte for byte through descriptors that were checked against their stamps,
/// so a swap of the path after this point cannot change what was proven.
pub fn verify_same(a: &Path, a_stamp: &Stamp, b: &Path, b_stamp: &Stamp) -> Result<(), String> {
    let mut fa = platform::open_read(a).map_err(|e| format!("cannot read {}: {e}", a.display()))?;
    let mut fb = platform::open_read(b).map_err(|e| format!("cannot read {}: {e}", b.display()))?;
    let (sa, sb) = (platform::file_stamp(&fa).map_err(|e| e.to_string())?, platform::file_stamp(&fb).map_err(|e| e.to_string())?);
    if sa != *a_stamp || sb != *b_stamp {
        return Err("changed since the scan".into());
    }
    if sa.dev == sb.dev && sa.ino == sb.ino {
        return Err("both paths are the same file".into());
    }
    let (mut x, mut y) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = read_all(&mut fa, &mut x).map_err(|e| e.to_string())?;
        let m = read_all(&mut fb, &mut y).map_err(|e| e.to_string())?;
        if n != m || x[..n] != y[..m] {
            return Err("contents differ".into());
        }
        if n == 0 {
            return Ok(());
        }
    }
}

fn hash_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut f = platform::open_read(path)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = read_all(&mut f, &mut buf)?;
        if n == 0 {
            return Ok(*h.finalize().as_bytes());
        }
        h.update(&buf[..n]);
    }
}

fn inventory(root: &Path, out: &mut HashMap<(u64, [u8; 32]), u32>, links: &mut HashSet<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(root).map_err(|e| format!("{}: {e}", root.display()))?;
    for e in rd {
        let e = e.map_err(|e| e.to_string())?;
        let path = e.path();
        let md = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if md.is_dir() {
            if protect::is_library_package(&e.file_name()) {
                return Err(format!("{} is a library package", path.display()));
            }
            inventory(&path, out, links)?;
        } else if md.file_type().is_symlink() {
            links.insert(fs::read_link(&path).map_err(|e| e.to_string())?);
        } else if md.is_file() {
            if protect::is_junk_file(&e.file_name()) || md.len() == 0 {
                continue;
            }
            if platform::is_dataless(&md) {
                return Err(format!("{} is not downloaded", path.display()));
            }
            let hash = hash_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            *out.entry((md.len(), hash)).or_default() += 1;
        } else {
            return Err(format!("{} is a special file", path.display()));
        }
    }
    Ok(())
}

/// Re-read both folders now and confirm every file in `target` still exists in `keeper`.
pub fn verify_tree(keeper: &Path, target: &Path) -> Result<(), String> {
    // Two names for one folder, or a link into the other one, would pass every check below, then
    // remove the only copy.
    let real = |path: &Path| match (fs::symlink_metadata(path), path.canonicalize()) {
        (Ok(md), Ok(real)) if md.is_dir() => Ok((platform::stamp(path).map_err(|e| e.to_string())?, real)),
        (Ok(_), _) => Err(format!("{} is not a folder any more", path.display())),
        (Err(e), _) => Err(format!("{}: {e}", path.display())),
    };
    let ((k, k_real), (t, t_real)) = (real(keeper)?, real(target)?);
    if (k.dev, k.ino) == (t.dev, t.ino) {
        return Err("both paths are the same folder".into());
    }
    if k_real.starts_with(&t_real) || t_real.starts_with(&k_real) {
        return Err("one folder is inside the other".into());
    }
    let (mut kept, mut kept_links) = (HashMap::new(), HashSet::new());
    let (mut gone, mut gone_links) = (HashMap::new(), HashSet::new());
    inventory(keeper, &mut kept, &mut kept_links)?;
    inventory(target, &mut gone, &mut gone_links)?;
    if kept.is_empty() {
        return Err("keeper folder is empty".into());
    }
    for (key, count) in &gone {
        if kept.get(key).copied().unwrap_or(0) < *count {
            return Err("a file in this folder is not in the keeper".into());
        }
    }
    if !gone_links.is_subset(&kept_links) {
        return Err("a link in this folder is not in the keeper".into());
    }
    Ok(())
}

#[derive(Default, Serialize, Clone)]
pub struct Report {
    pub session: String,
    pub done: u32,
    pub skipped: Vec<String>,
    /// Measured change in the volume's free space. This is the only "freed" figure reported.
    pub freed_measured: i64,
    pub in_trash_bytes: u64,
    pub in_trash_items: u32,
    pub cloned: u32,
    pub halted: Option<String>,
    pub snapshots: usize,
}

#[derive(Default)]
pub struct Live {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub current: Mutex<String>,
}

fn private_bytes(path: &Path) -> u64 {
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        return crate::scan::measure(path, 0);
    }
    if let Some(info) = platform::clone_info(path) {
        return info.private_size;
    }
    fs::symlink_metadata(path).map(|m| platform::alloc_size(&m)).unwrap_or(0)
}

fn remove_permanently(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

enum Step {
    Done,
    Changed(String),
    Failed(String),
    Fatal(String),
}

fn run_file(target: &Path, keeper: &Path, ts: &Stamp, ks: &Stamp, method: Method, j: &Journal, report: &mut Report) -> io::Result<Step> {
    if let Some(why) = protect::never_act(target) {
        return Ok(Step::Failed(why));
    }
    if let Err(why) = verify_same(keeper, ks, target, ts) {
        return Ok(if why.contains("changed") { Step::Changed(why) } else { Step::Failed(why) });
    }
    match method {
        Method::Clone => {
            if let Some(why) = platform::clone_gate(keeper, target) {
                return Ok(Step::Failed(why));
            }
            let tmp = format!(".diskrelief-{}.tmp", new_id());
            let parent = target.parent().unwrap_or(Path::new("."));
            j.log(json!({"t":"clone_intent","target":target,"keeper":keeper,"tmp":parent.join(&tmp)}))?;
            let bytes = private_bytes(target);
            match platform::clone_replace(keeper, target, &tmp, ks, ts) {
                Ok(()) => {
                    j.log(json!({"t":"cloned","target":target,"keeper":keeper,"bytes":bytes}))?;
                    report.cloned += 1;
                    Ok(Step::Done)
                }
                Err(e) if e.to_string().contains("ROLLBACK FAILED") => Ok(Step::Fatal(e.to_string())),
                Err(e) => {
                    j.log(json!({"t":"clone_abandoned","target":target,"why":e.to_string()}))?;
                    Ok(Step::Failed(e.to_string()))
                }
            }
        }
        Method::Trash | Method::Delete => remove(target, keeper, method, j, report),
    }
}

fn remove(target: &Path, keeper: &Path, method: Method, j: &Journal, report: &mut Report) -> io::Result<Step> {
    if method == Method::Clone {
        return Ok(Step::Failed("sharing space never removes anything".into()));
    }
    let bytes = private_bytes(target);
    let stamp = platform::stamp(target)?;
    j.log(json!({"t":"intent","target":target,"keeper":keeper,"method":method}))?;
    match method {
        Method::Trash => match platform::trash(target) {
            Ok(landed) => {
                j.log(json!({"t":"trashed","target":target,"trash":landed,"bytes":bytes,"stamp":stamp}))?;
                report.in_trash_bytes += bytes;
                report.in_trash_items += 1;
            }
            Err(e) => return Ok(Step::Failed(e.to_string())),
        },
        Method::Delete | Method::Clone => {
            if let Err(e) = remove_permanently(target) {
                return Ok(Step::Failed(platform::explain(&e, target)));
            }
            j.log(json!({"t":"deleted","target":target,"bytes":bytes}))?;
        }
    }
    if fs::symlink_metadata(keeper).is_err() {
        return Ok(Step::Fatal(format!("keeper {} vanished during the run", keeper.display())));
    }
    Ok(Step::Done)
}

/// One existing folder on each drive this plan touches, plus the start-up disk for cleanups.
fn drives_touched(plan: &Plan) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let home = util::home();
    if plan.actions.iter().any(|a| a.target().is_none()) {
        if let Ok(s) = platform::stamp(&home) {
            seen.insert(s.dev);
        }
        out.push(home);
    }
    for target in plan.actions.iter().filter_map(Action::target) {
        let Some(parent) = target.parent() else { continue };
        if let Ok(s) = platform::stamp(parent) {
            if seen.insert(s.dev) {
                out.push(parent.to_path_buf());
            }
        }
    }
    out
}

fn free_on(drives: &[PathBuf]) -> Vec<Option<u64>> {
    drives.iter().map(|d| platform::disk_space(d).ok().map(|s| s.free)).collect()
}

/// Change in free space, counting only drives readable at both ends, so one unplugged part-way
/// through cannot show up as a huge loss.
fn freed_between(before: &[Option<u64>], after: &[Option<u64>]) -> i64 {
    before.iter().zip(after).filter_map(|(b, a)| Some((*a)? as i64 - (*b)? as i64)).sum()
}

/// Whether a tidy-up find is still what it was found to be. A folder's own date does not change
/// when something is added deeper inside, so its stamp alone is not enough.
fn still_as_found(target: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(target).map_err(|e| e.to_string())?;
    if md.file_type().is_symlink() && fs::metadata(target).is_ok() {
        return Err("the link works again".into());
    }
    if md.is_dir() {
        for e in fs::read_dir(target).map_err(|e| e.to_string())? {
            let e = e.map_err(|e| e.to_string())?;
            if e.file_type().map_err(|e| e.to_string())?.is_dir() {
                still_as_found(&e.path())?;
            } else if !protect::is_junk_file(&e.file_name()) {
                return Err("the folder is no longer empty".into());
            }
        }
    }
    Ok(())
}

pub fn execute(plan: &Plan, live: &Live) -> io::Result<Report> {
    // Two runs at once could each remove the copy the other one is keeping.
    let _lock = util::lock_runs()?;
    let drives = drives_touched(plan);
    let before = free_on(&drives);
    let journal = Journal::create(&plan.id)?;
    let mut report = Report { session: plan.id.clone(), ..Report::default() };

    // Only the drive being changed matters: a full start-up disk must not block an external one.
    let tightest = before.iter().flatten().min().copied();
    let all_verified = !plan.actions.is_empty() && plan.actions.iter().all(|a| a.target().is_some());
    if let Some(free) = tightest.filter(|f| all_verified && *f < FREE_FLOOR) {
        report.halted = Some(format!(
            "Only {} free, which is too little to work safely. Clear some caches or move a few files off that drive first.",
            crate::util::human(free)
        ));
        return Ok(report);
    }

    let mut order: Vec<&Action> = plan.actions.iter().collect();
    // Caches first: they free space with no verification, which makes the rest safer.
    order.sort_by_key(|a| (a.target().is_some(), std::cmp::Reverse(a.bytes())));
    live.total.store(order.len() as u64, Ordering::Relaxed);
    journal.log(json!({"t":"start","method":plan.method,"actions":order.len(),"free":before.iter().flatten().sum::<u64>(),"at":now()}))?;

    let (mut changed, mut errors_in_a_row) = (0u32, 0u32);
    for action in order {
        let step = match action {
            Action::DupFile { target, keeper, target_stamp, keeper_stamp, .. } => {
                *live.current.lock().unwrap() = target.display().to_string();
                let s = run_file(target, keeper, target_stamp, keeper_stamp, plan.method, &journal, &mut report)?;
                (target.display().to_string(), s)
            }
            Action::DupDir { target, keeper, .. } => {
                *live.current.lock().unwrap() = target.display().to_string();
                let s = if let Some(why) = protect::never_act(target) {
                    Step::Failed(why)
                } else if let Err(why) = verify_tree(keeper, target) {
                    Step::Changed(why)
                } else {
                    remove(target, keeper, plan.method, &journal, &mut report)?
                };
                (target.display().to_string(), s)
            }
            Action::UserTrash { target, stamp, keeper, .. } => {
                *live.current.lock().unwrap() = target.display().to_string();
                let s = if let Some(why) = protect::never_act(target) {
                    Step::Failed(why)
                } else if platform::stamp(target).ok().as_ref() != Some(stamp) {
                    Step::Changed("changed since it was chosen".into())
                } else if let Err(why) = still_as_found(target) {
                    Step::Changed(why)
                } else if keeper.as_ref().map_or(false, |k| fs::symlink_metadata(k).is_err()) {
                    Step::Failed("the copy you chose to keep is gone".into())
                } else {
                    remove(target, keeper.as_deref().unwrap_or(target.parent().unwrap_or(target)), Method::Trash, &journal, &mut report)?
                };
                (target.display().to_string(), s)
            }
            Action::Clean { rule, paths, bytes } => {
                *live.current.lock().unwrap() = rule.clone();
                journal.log(json!({"t":"cleaning","rule":rule}))?;
                let mut to_trash = |path: &Path| {
                    let beside = path.parent().unwrap_or(path);
                    match remove(path, beside, Method::Trash, &journal, &mut report) {
                        Ok(Step::Done) => Ok(()),
                        Ok(Step::Changed(why) | Step::Failed(why) | Step::Fatal(why)) => Err(why),
                        Err(e) => Err(e.to_string()),
                    }
                };
                let s = match clean::run(rule, paths.as_deref(), &mut to_trash) {
                    Ok(out) => {
                        journal.log(json!({"t":"cleaned","rule":rule,"estimate":bytes,"errors":out.errors.len()}))?;
                        report.skipped.extend(out.errors);
                        Step::Done
                    }
                    Err(why) => Step::Failed(why),
                };
                (rule.clone(), s)
            }
        };
        live.done.fetch_add(1, Ordering::Relaxed);
        match step.1 {
            Step::Done => {
                report.done += 1;
                errors_in_a_row = 0;
            }
            Step::Changed(why) => {
                changed += 1;
                report.skipped.push(format!("{}: {why}", step.0));
                if changed >= MAX_CHANGED {
                    report.halted = Some("Stopped: several files changed since the scan. Scan again.".into());
                    break;
                }
            }
            Step::Failed(why) => {
                errors_in_a_row += 1;
                journal.log(json!({"t":"failed","target":step.0,"why":why}))?;
                report.skipped.push(format!("{}: {why}", step.0));
                if errors_in_a_row >= MAX_ERRORS_IN_A_ROW {
                    report.halted = Some("Stopped after repeated errors, leaving the rest untouched.".into());
                    break;
                }
            }
            Step::Fatal(why) => {
                journal.log(json!({"t":"fatal","why":why}))?;
                report.halted = Some(why);
                break;
            }
        }
    }

    let after = free_on(&drives);
    report.freed_measured = freed_between(&before, &after);
    report.snapshots = platform::local_snapshots().len();
    journal
        .log(json!({"t":"end","free":after.iter().flatten().sum::<u64>(),"freed":report.freed_measured,"done":report.done,"at":now()}))?;
    Ok(report)
}

#[derive(Serialize, Clone)]
pub struct SessionView {
    pub id: String,
    pub started: u64,
    pub actions: u64,
    pub freed_measured: i64,
    pub in_trash_items: u32,
    pub in_trash_bytes: u64,
    pub restorable: bool,
}

fn read_journal(id: &str) -> io::Result<Vec<Value>> {
    if id.contains(['/', '\\', '.']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad session id"));
    }
    let f = File::open(sessions_dir().join(format!("{id}.jsonl")))?;
    Ok(io::BufReader::new(f).lines().map_while(Result::ok).filter_map(|l| serde_json::from_str(&l).ok()).collect())
}

/// Whether the item in the Trash is the one that was put there. A drive gets a new device number
/// each time it is connected, so size and date stand in when only that number differs.
fn same_item(now: &Stamp, then: &Stamp) -> bool {
    now.ino == then.ino && (now.dev == then.dev || (now.size == then.size && now.mtime_ns == then.mtime_ns))
}

/// Items still sitting in the Trash from this session, verified by identity, and how many others
/// were put there but cannot be found now.
fn trashed_items(entries: &[Value]) -> (Vec<(PathBuf, PathBuf, u64)>, usize) {
    let gone: HashSet<&str> =
        entries.iter().filter(|e| e["t"] == "restored" || e["t"] == "freed").filter_map(|e| e["trash"].as_str()).collect();
    let waiting: Vec<&Value> =
        entries.iter().filter(|e| e["t"] == "trashed" && !e["trash"].as_str().is_some_and(|t| gone.contains(t))).collect();
    let found: Vec<_> = waiting
        .iter()
        .filter_map(|e| {
            let trash = e["trash"].as_str()?;
            let stamp: Stamp = serde_json::from_value(e["stamp"].clone()).ok()?;
            let now = platform::stamp(Path::new(trash)).ok()?;
            same_item(&now, &stamp)
                .then(|| (PathBuf::from(e["target"].as_str().unwrap_or("")), PathBuf::from(trash), e["bytes"].as_u64().unwrap_or(0)))
        })
        .collect();
    let missing = waiting.len() - found.len();
    (found, missing)
}

fn missing_note(missing: usize) -> Option<String> {
    (missing > 0).then(|| format!("{missing} not found in the Trash. If they were on an external drive, connect it and try again."))
}

pub fn sessions() -> Vec<SessionView> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(sessions_dir()) else { return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_suffix(".jsonl") else { continue };
        let Ok(entries) = read_journal(id) else { continue };
        let (items, _) = trashed_items(&entries);
        let start = entries.iter().find(|e| e["t"] == "start");
        let end = entries.iter().rev().find(|e| e["t"] == "end");
        out.push(SessionView {
            id: id.to_string(),
            started: start.and_then(|s| s["at"].as_u64()).unwrap_or(0),
            actions: end.and_then(|s| s["done"].as_u64()).unwrap_or(0),
            freed_measured: end.and_then(|s| s["freed"].as_i64()).unwrap_or(0),
            in_trash_items: items.len() as u32,
            in_trash_bytes: items.iter().map(|i| i.2).sum(),
            restorable: !items.is_empty(),
        });
    }
    out.sort_by(|a, b| b.started.cmp(&a.started));
    out
}

/// Put everything from a session back. Refuses to overwrite anything now at the original path.
pub fn undo(id: &str) -> io::Result<(u32, Vec<String>)> {
    let _lock = util::lock_runs()?;
    let entries = read_journal(id)?;
    let journal = Journal::create(id)?;
    let (items, missing) = trashed_items(&entries);
    let (mut restored, mut problems) = (0, Vec::from_iter(missing_note(missing)));
    for (target, trash, _) in items {
        if fs::symlink_metadata(&target).is_ok() {
            problems.push(format!("{}: something else is there now", target.display()));
            continue;
        }
        if let Some(parent) = target.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                problems.push(format!("{}: {e}", target.display()));
                continue;
            }
        }
        match fs::rename(&trash, &target) {
            Ok(()) => {
                journal.log(json!({"t":"restored","trash":trash,"target":target}))?;
                restored += 1;
            }
            Err(e) => problems.push(format!("{}: {}", target.display(), platform::explain(&e, &trash))),
        }
    }
    Ok((restored, problems))
}

/// Permanently delete only this session's items from the Trash, never the rest of the Trash.
pub fn free(id: &str) -> io::Result<(u32, i64, Vec<String>)> {
    let _lock = util::lock_runs()?;
    let entries = read_journal(id)?;
    let journal = Journal::create(id)?;
    let (items, missing) = trashed_items(&entries);
    // Each drive keeps its own Trash, so measure wherever these items actually are.
    let mut seen = HashSet::new();
    let drives: Vec<PathBuf> = items
        .iter()
        .filter_map(|(_, trash, _)| trash.parent().map(Path::to_path_buf))
        .filter(|p| platform::stamp(p).is_ok_and(|s| seen.insert(s.dev)))
        .collect();
    let before = free_on(&drives);
    let (mut freed, mut problems) = (0, Vec::from_iter(missing_note(missing)));
    for (_, trash, _) in items {
        let in_trash = trash.components().any(|c| {
            let n = c.as_os_str().to_string_lossy();
            n == ".Trash" || n == ".Trashes"
        });
        if !in_trash {
            problems.push(format!("{}: not in the Trash", trash.display()));
            continue;
        }
        match remove_permanently(&trash) {
            Ok(()) => {
                journal.log(json!({"t":"freed","trash":trash}))?;
                freed += 1;
            }
            Err(e) => problems.push(format!("{}: {}", trash.display(), platform::explain(&e, &trash))),
        }
    }
    Ok((freed, freed_between(&before, &free_on(&drives)), problems))
}

/// What one past run did, for the History page.
pub fn session_detail(id: &str) -> io::Result<Vec<Value>> {
    Ok(read_journal(id)?
        .into_iter()
        .filter(|e| matches!(e["t"].as_str(), Some("trashed" | "deleted" | "cloned" | "cleaned" | "restored" | "freed")))
        .take(2000)
        .map(|e| json!({"t":e["t"],"target":e["target"],"rule":e["rule"],"bytes":e["bytes"]}))
        .collect())
}

/// What a run was removing when it was cut short, if anything. Steps run one at a time, so only
/// the last one can be unfinished.
fn cut_short(entries: &[Value]) -> Option<(&str, String)> {
    let at = entries.iter().rposition(|e| e["t"] == "intent")?;
    if entries[at + 1..].iter().any(|e| matches!(e["t"].as_str(), Some("trashed" | "deleted" | "failed" | "noted" | "end"))) {
        return None;
    }
    let (target, keeper) = (entries[at]["target"].as_str()?, entries[at]["keeper"].as_str()?);
    let gone = fs::symlink_metadata(target).is_err();
    match entries[at]["method"].as_str()? {
        "trash" if gone => {
            Some((target, format!("Stopped while moving {target} to the Trash. Look for it there: History cannot put it back.")))
        }
        "delete" if gone => Some((target, format!("Stopped just after deleting {target}. Its copy is at {keeper}."))),
        "delete" => Some((target, format!("Stopped while deleting {target}, so part of it may be gone. Its copy is at {keeper}."))),
        _ => None,
    }
}

/// Deal with whatever a crash interrupted. For clone swaps, the temp file and the target hold the
/// same bytes on either side of the swap, so removing the temp once that is proven is always safe.
/// Anything else is only reported.
pub fn recover() -> Vec<String> {
    let mut notes = Vec::new();
    // A run in progress is not an interrupted one.
    let Ok(Some(_lock)) = util::try_lock_runs() else { return notes };
    let Ok(rd) = fs::read_dir(sessions_dir()) else { return notes };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_suffix(".jsonl") else { continue };
        let Ok(entries) = read_journal(id) else { continue };
        if let Some((target, note)) = cut_short(&entries) {
            notes.push(note);
            if let Ok(j) = Journal::create(id) {
                let _ = j.log(json!({"t":"noted","target":target}));
            }
        }
        for entry in entries.iter().filter(|e| e["t"] == "clone_intent") {
            let (Some(tmp), Some(target)) = (entry["tmp"].as_str(), entry["target"].as_str()) else { continue };
            let (tmp, target) = (Path::new(tmp), Path::new(target));
            if fs::symlink_metadata(tmp).is_err() {
                continue;
            }
            match (hash_file(tmp), hash_file(target)) {
                (Ok(a), Ok(b)) if a == b => {
                    let _ = fs::remove_file(tmp);
                    notes.push(format!("Finished an interrupted clone of {}", target.display()));
                }
                _ => notes.push(format!("Needs a look: {} and {} differ. Neither was removed.", tmp.display(), target.display())),
            }
        }
    }
    notes
}
