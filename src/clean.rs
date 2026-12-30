//! Evaluates the rule table and runs one rule at a time.

use crate::platform;
use crate::rules::{Kind, Rating, Rule, CACHE_DENY, NEVER_CLEAN, RULES};
use crate::scan::{age_cutoff, changed_since, measure};
use crate::util::{capture, home, thread_count, wildcard};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Clone, Serialize)]
pub struct Item {
    pub path: PathBuf,
    pub bytes: u64,
}

/// What a command says it would remove, from its own dry run.
#[derive(Clone, Serialize)]
pub struct Preview {
    pub bytes: u64,
    pub lines: Vec<PreviewLine>,
    pub hidden: usize,
}

#[derive(Clone, Serialize)]
pub struct PreviewLine {
    pub text: String,
    /// An old version of something installed, rather than a download.
    pub installed: bool,
}

#[derive(Clone, Serialize)]
pub struct RuleView {
    pub id: String,
    pub title: String,
    pub group: String,
    pub rating: Rating,
    pub bytes: u64,
    pub items: Vec<Item>,
    /// None when the rule can run. Otherwise, what the user needs to do first.
    pub blocked: Option<String>,
    pub actionable: bool,
    pub regenerates: String,
    pub advice: String,
    /// Plain statement of exactly what running this rule removes.
    pub removes: String,
    /// The exact command, when the owning tool does the cleaning.
    pub command: Option<String>,
    pub preview: Option<Preview>,
    /// Whether individual items can be left out.
    pub selectable: bool,
}

#[derive(Serialize)]
pub struct PeekRow {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    /// Bytes this rule would remove from here.
    pub bytes: u64,
    /// Bytes here in total. More than `bytes` means some of it stays.
    pub total: u64,
}

#[derive(Serialize)]
pub struct Peek {
    pub rows: Vec<PeekRow>,
    pub hidden: usize,
}

const PEEK_LIMIT: usize = 300;
const PREVIEW_LIMIT: usize = 500;
const PREVIEW_SECS: u64 = 60;

fn effective_age(rule: &Rule) -> u32 {
    if matches!(rule.kind, Kind::Installers | Kind::Artifacts | Kind::WholeFolders) {
        0
    } else {
        rule.min_age_days
    }
}

fn describe(rule: &Rule) -> String {
    let age = rule.min_age_days;
    match rule.kind {
        Kind::Contents if age > 0 => format!("Files inside these folders not changed in the last {age} day(s). The folders themselves stay."),
        Kind::Contents => "Everything inside these folders. The folders themselves stay.".to_string(),
        Kind::WholeFolders => format!("Everything inside these folders. A folder with anything changed in the last {age} day(s) is left out whole, so a waiting update is never split. The folders themselves stay."),
        Kind::KeepNewest(n) => format!("These whole folders. The newest {n} in each place are kept and are not listed here."),
        Kind::CacheSweep => format!("Files inside these folders not changed in the last {age} day(s). System caches and anything with its own rule are left out."),
        Kind::Command(_) if !rule.preview.is_empty() => "The tool's own cleanup command runs. This is what it reports it would remove right now.".to_string(),
        Kind::Command(_) => "The tool's own cleanup command runs, and the tool decides what goes. These are the folders it manages.".to_string(),
        Kind::Installers => "These exact files, moved to the Trash so you can still get them back.".to_string(),
        Kind::Artifacts => "These whole folders, removed permanently.".to_string(),
        Kind::Report => "Nothing. This item is only measured.".to_string(),
    }
}

/// List what is inside one item of a rule. `allowed` is the rule's current item list, so this
/// can never be used to browse anywhere else.
pub fn peek(rule_id: &str, path: &Path, allowed: &[PathBuf]) -> Result<Peek, String> {
    let rule = RULES.iter().find(|r| r.id == rule_id).ok_or("unknown rule")?;
    if !allowed.iter().any(|a| path.starts_with(a)) {
        return Err("That path is not part of this item.".into());
    }
    let age = effective_age(rule);
    let row = |path: PathBuf, is_dir: bool| PeekRow {
        name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
        bytes: measure(&path, age),
        total: measure(&path, 0),
        is_dir,
        path,
    };
    let md = fs::symlink_metadata(path).map_err(|e| platform::explain(&e, path))?;
    let mut rows = Vec::new();
    if md.is_dir() {
        for e in fs::read_dir(path).map_err(|e| platform::explain(&e, path))?.flatten() {
            let is_dir = e.file_type().map_or(false, |t| t.is_dir());
            rows.push(row(e.path(), is_dir));
        }
    } else {
        rows.push(row(path.to_path_buf(), false));
    }
    rows.sort_by(|a, b| b.total.cmp(&a.total).then(a.name.cmp(&b.name)));
    let hidden = rows.len().saturating_sub(PEEK_LIMIT);
    rows.truncate(PEEK_LIMIT);
    Ok(Peek { rows, hidden })
}

fn expand_vars(pattern: &str) -> Option<String> {
    let mut text = pattern.to_string();
    if let Some(rest) = text.strip_prefix('~') {
        text = format!("{}{rest}", home().display());
    }
    while let Some(start) = text.find('%') {
        let end = start + 1 + text[start + 1..].find('%')?;
        let value = std::env::var(&text[start + 1..end]).ok()?;
        text.replace_range(start..=end, &value);
    }
    Some(text)
}

/// Expand `~`, `%VAR%` and `*` within single path segments.
pub fn expand(pattern: &str) -> Vec<PathBuf> {
    let Some(text) = expand_vars(pattern) else {
        return Vec::new();
    };
    let mut at = vec![PathBuf::new()];
    for part in Path::new(&text).components() {
        let part = part.as_os_str();
        let name = part.to_string_lossy();
        if name.contains('*') {
            let mut next = Vec::new();
            for base in &at {
                if let Ok(rd) = fs::read_dir(base) {
                    for e in rd.flatten() {
                        if wildcard(&name, &e.file_name().to_string_lossy()) {
                            next.push(e.path());
                        }
                    }
                }
            }
            at = next;
        } else {
            for base in &mut at {
                base.push(part);
            }
        }
    }
    at.retain(|p| fs::symlink_metadata(p).is_ok());
    at.sort();
    at
}

fn find_tool(tool: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    for extra in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        dirs.push(PathBuf::from(extra));
    }
    for sub in [".cargo/bin", ".local/bin", "go/bin"] {
        dirs.push(home().join(sub));
    }
    if let Ok(rd) = fs::read_dir(home().join(".nvm/versions/node")) {
        dirs.extend(rd.flatten().map(|e| e.path().join("bin")));
    }
    let names = [tool.to_string(), format!("{tool}.exe"), format!("{tool}.cmd")];
    dirs.iter().flat_map(|d| names.iter().map(move |n| d.join(n))).find(|p| p.is_file())
}

/// A size as Homebrew prints it, such as "819.2MB". It counts in thousands.
fn parse_size(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at(text.find(|c: char| c.is_ascii_alphabetic())?);
    let scale = match unit {
        "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        _ => return None,
    };
    Some((number.parse::<f64>().ok()? * scale) as u64)
}

pub fn parse_preview(output: &str) -> Preview {
    let mut bytes = 0;
    let mut lines = Vec::new();
    for line in output.lines() {
        if let Some(rest) = line.split("approximately ").nth(1) {
            bytes = rest.split_whitespace().next().and_then(parse_size).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Would remove") {
            let text = rest.split_once(": ").map_or(rest, |(_, text)| text).trim().to_string();
            lines.push(PreviewLine { installed: text.contains("/Cellar/"), text });
        }
    }
    let hidden = lines.len().saturating_sub(PREVIEW_LIMIT);
    lines.truncate(PREVIEW_LIMIT);
    Preview { bytes, lines, hidden }
}

fn read_preview(rule: &Rule) -> Option<Preview> {
    let (tool, args) = rule.preview.split_first()?;
    let output = capture(Command::new(find_tool(tool)?).args(args), PREVIEW_SECS)?;
    Some(parse_preview(&output))
}

fn guard_status(rule: &Rule, running: &Option<Vec<String>>) -> Option<String> {
    if rule.guards.is_empty() {
        return None;
    }
    let Some(procs) = running else {
        return Some("Could not check whether the app is running".to_string());
    };
    for guard in rule.guards {
        let needle = guard.to_lowercase();
        if procs.iter().any(|p| p.to_lowercase().contains(&needle)) {
            let name = guard.trim_end_matches(".app");
            return Some(format!("Quit {name} first"));
        }
    }
    None
}

fn children_by_age(dir: &Path) -> Vec<(SystemTime, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let time = e.metadata().and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((time, e.path()));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

const ARTIFACTS: &[(&str, &str)] = &[
    ("node_modules", "package.json"),
    ("target", "Cargo.toml"),
    (".next", "package.json"),
    ("Pods", "Podfile"),
    (".build", "Package.swift"),
    (".venv", "pyproject.toml"),
    ("venv", "requirements.txt"),
];

fn is_tracked(parent: &Path, name: &str) -> Option<bool> {
    let out = Command::new("git").arg("-C").arg(parent).args(["ls-files", "--", name]).output().ok()?;
    if out.status.success() {
        return Some(!out.stdout.iter().all(|b| b.is_ascii_whitespace()));
    }
    String::from_utf8_lossy(&out.stderr).contains("not a git repository").then_some(false)
}

fn find_artifacts(dir: &Path, depth: u32, cutoff: SystemTime, out: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some((_, marker)) = ARTIFACTS.iter().find(|(n, _)| *n == name) {
            let matched = dir.join(marker).exists()
                || (name == ".venv" && e.path().join("pyvenv.cfg").exists())
                || (name == "venv" && e.path().join("pyvenv.cfg").exists());
            if matched && is_tracked(dir, &name) == Some(false) && !changed_since(&e.path(), cutoff) {
                out.push(e.path());
            }
            continue;
        }
        let path = e.path();
        let policy = crate::protect::dir_policy(&path, &e.file_name());
        if name.starts_with('.') || !matches!(policy, crate::protect::DirPolicy::Normal) {
            continue;
        }
        find_artifacts(&path, depth - 1, cutoff, out);
    }
}

fn rule_paths(rule: &Rule) -> Vec<PathBuf> {
    match rule.kind {
        Kind::WholeFolders => {
            let cutoff = age_cutoff(rule.min_age_days);
            rule.targets.iter().flat_map(|t| expand(t)).filter(|p| cutoff.map_or(true, |limit| !changed_since(p, limit))).collect()
        }
        Kind::KeepNewest(keep) => rule
            .targets
            .iter()
            .flat_map(|t| expand(t))
            // Only folders count, or a stray .DS_Store would take the place of one worth keeping.
            .flat_map(|d| children_by_age(&d).into_iter().filter(|(_, p)| is_real_dir(p)).skip(keep).map(|(_, p)| p))
            .collect(),
        Kind::CacheSweep => rule
            .targets
            .iter()
            .flat_map(|t| expand(t))
            .flat_map(|d| children_by_age(&d).into_iter().map(|(_, p)| p))
            .filter(|p| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                !CACHE_DENY.iter().any(|d| wildcard(d, &name))
            })
            .collect(),
        Kind::Installers => {
            let mut out = Vec::new();
            for dir in rule.targets.iter().flat_map(|t| expand(t)) {
                if let Ok(rd) = fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_lowercase();
                        let installer = [".dmg", ".pkg", ".mpkg", ".iso", ".xip", ".msi"].iter().any(|x| name.ends_with(x));
                        let local = e.metadata().map_or(false, |m| m.is_file() && !platform::is_dataless(&m));
                        if installer && local {
                            out.push(e.path());
                        }
                    }
                }
            }
            out
        }
        Kind::Artifacts => {
            let mut out = Vec::new();
            let cutoff = age_cutoff(rule.min_age_days).unwrap_or_else(SystemTime::now);
            find_artifacts(&home(), 7, cutoff, &mut out);
            out
        }
        _ => rule.targets.iter().flat_map(|t| expand(t)).collect(),
    }
}

fn view(rule: &Rule, running: &Option<Vec<String>>) -> RuleView {
    let age = effective_age(rule);
    let mut items: Vec<Item> =
        rule_paths(rule).into_iter().map(|path| Item { bytes: measure(&path, age), path }).filter(|i| i.bytes > 0).collect();
    items.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    let mut bytes = items.iter().map(|i| i.bytes).sum();
    let mut blocked = guard_status(rule, running);
    if let Kind::Command(argv) = rule.kind {
        if find_tool(argv[0]).is_none() {
            blocked = Some(format!("{} is not installed", argv[0]));
        }
    }
    let preview = read_preview(rule);
    if let Some(p) = &preview {
        items.clear();
        bytes = p.bytes;
    } else if !rule.preview.is_empty() && blocked.is_none() {
        blocked = Some("Could not check what this would remove".to_string());
    }
    let protected_view =
        rule.id == "trash" && matches!(fs::read_dir(home().join(".Trash")), Err(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied);
    RuleView {
        id: rule.id.to_string(),
        title: rule.title.to_string(),
        group: rule.group.to_string(),
        rating: rule.rating,
        bytes,
        items,
        blocked: if protected_view { Some("Needs Full Disk Access to measure".into()) } else { blocked },
        actionable: rule.rating != Rating::Report && !matches!(rule.kind, Kind::Report),
        regenerates: rule.regenerates.to_string(),
        advice: rule.advice.to_string(),
        removes: describe(rule),
        command: match rule.kind {
            Kind::Command(argv) => Some(argv.join(" ")),
            _ => None,
        },
        preview,
        selectable: !matches!(rule.kind, Kind::Command(_) | Kind::Report),
    }
}

/// Measure every rule. Read-only.
pub fn evaluate() -> Vec<RuleView> {
    let running = platform::running_processes();
    let results: Mutex<Vec<(usize, RuleView)>> = Mutex::new(Vec::new());
    let cursor = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..thread_count() {
            scope.spawn(|| loop {
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(rule) = RULES.get(i) else { return };
                let v = view(rule, &running);
                results.lock().unwrap().push((i, v));
            });
        }
    });
    let mut out = results.into_inner().unwrap();
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, v)| v).collect()
}

fn never_clean(path: &Path) -> bool {
    NEVER_CLEAN.iter().flat_map(|p| expand_vars(p)).any(|p| path.starts_with(p))
}

fn has_live_database(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else { return false };
    rd.flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n.ends_with("-wal") || n.ends_with("-shm")
    })
}

fn remove_entry(path: &Path) -> std::io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    if md.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// Delete inside `dir`, keeping the folder structure when an age limit applies.
fn clear(dir: &Path, cutoff: Option<SystemTime>, errors: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let path = e.path();
        let Ok(md) = fs::symlink_metadata(&path) else { continue };
        let result = match cutoff {
            None => remove_entry(&path),
            Some(limit) if md.is_dir() => {
                if !has_live_database(&path) {
                    clear(&path, Some(limit), errors);
                }
                Ok(())
            }
            Some(limit) => {
                if md.modified().map_or(false, |t| t < limit) {
                    fs::remove_file(&path)
                } else {
                    Ok(())
                }
            }
        };
        if let Err(err) = result {
            if errors.len() < 20 {
                errors.push(format!("{}: {}", path.display(), platform::explain(&err, &path)));
            }
        }
    }
}

pub struct Outcome {
    pub errors: Vec<String>,
    pub output: String,
}

/// Run one rule. `selected` narrows it to specific items; every one must still be something the
/// rule itself would offer right now, so a stale or edited plan cannot widen what gets removed.
/// `to_trash` moves one file to the Trash and records it, so it can be put back.
pub fn run(rule_id: &str, selected: Option<&[PathBuf]>, to_trash: &mut dyn FnMut(&Path) -> Result<(), String>) -> Result<Outcome, String> {
    let rule = RULES.iter().find(|r| r.id == rule_id).ok_or("unknown rule")?;
    if rule.rating == Rating::Report || matches!(rule.kind, Kind::Report) {
        return Err("this rule only reports size".into());
    }
    if let Some(reason) = guard_status(rule, &platform::running_processes()) {
        return Err(reason);
    }
    let mut out = Outcome { errors: Vec::new(), output: String::new() };
    if let Kind::Command(argv) = rule.kind {
        let tool = find_tool(argv[0]).ok_or_else(|| format!("{} is not installed", argv[0]))?;
        if !rule.preview.is_empty() && read_preview(rule).is_none() {
            return Err("Could not check what this would remove, so it did not run.".into());
        }
        let result = Command::new(tool).args(&argv[1..]).output().map_err(|e| e.to_string())?;
        out.output = String::from_utf8_lossy(&result.stdout).chars().take(2000).collect();
        // A failed owner command never falls back to deleting by hand.
        if !result.status.success() {
            return Err(format!(
                "{} failed: {}",
                argv.join(" "),
                String::from_utf8_lossy(&result.stderr).chars().take(400).collect::<String>()
            ));
        }
        return Ok(out);
    }
    let allowed = rule_paths(rule);
    let chosen: Vec<PathBuf> = match selected {
        Some(list) => list.iter().filter(|p| allowed.contains(p)).cloned().collect(),
        None => allowed,
    };
    let cutoff = age_cutoff(effective_age(rule));
    for path in chosen {
        if never_clean(&path) {
            out.errors.push(format!("{}: protected", path.display()));
            continue;
        }
        match rule.kind {
            Kind::Installers => {
                if let Err(why) = to_trash(&path) {
                    out.errors.push(format!("{}: {why}", path.display()));
                }
            }
            Kind::Artifacts => {
                if let Err(e) = remove_entry(&path) {
                    out.errors.push(format!("{}: {}", path.display(), platform::explain(&e, &path)));
                }
            }
            Kind::KeepNewest(_) => {
                if let Err(e) = remove_entry(&path) {
                    out.errors.push(format!("{}: {}", path.display(), platform::explain(&e, &path)));
                }
            }
            _ => {
                let md = fs::symlink_metadata(&path);
                if md.as_ref().map_or(false, |m| m.file_type().is_symlink()) {
                    out.errors.push(format!("{}: is a link, skipped", path.display()));
                } else if md.as_ref().map_or(false, |m| m.is_dir()) {
                    if has_live_database(&path) {
                        out.errors.push(format!("{}: has a live database, skipped", path.display()));
                    } else {
                        clear(&path, cutoff, &mut out.errors);
                    }
                } else if cutoff.is_none() || md.map_or(false, |m| m.modified().map_or(false, |t| Some(t) < cutoff)) {
                    if let Err(e) = fs::remove_file(&path) {
                        out.errors.push(format!("{}: {}", path.display(), platform::explain(&e, &path)));
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Build folders are aged by status-change time, which a test cannot set back, so this moves
    /// the cutoff instead.
    #[test]
    fn a_build_folder_is_stale_only_when_nothing_in_it_changed() {
        // Beside the test program: the system's own temporary folder is a protected place.
        let beside = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let dir = beside.join(format!("artifacts-{}", crate::util::random_hex(6)));
        let deep = dir.join("app/node_modules/x/lib/index.js");
        fs::create_dir_all(deep.parent().unwrap()).unwrap();
        fs::write(&deep, "x").unwrap();
        fs::write(dir.join("app/package.json"), "{}").unwrap();
        let long_ago = SystemTime::now() - Duration::from_secs(90 * 86_400);
        for old in ["app/node_modules", "app/node_modules/x"] {
            fs::File::open(dir.join(old)).unwrap().set_modified(long_ago).unwrap();
        }
        let find = |cutoff| {
            let mut out = Vec::new();
            find_artifacts(&dir.canonicalize().unwrap(), 7, cutoff, &mut out);
            out.len()
        };
        let hour = Duration::from_secs(3600);
        let (recent, stale) = (find(SystemTime::now() - hour), find(SystemTime::now() + hour));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!((recent, stale), (0, 1));
    }
}
