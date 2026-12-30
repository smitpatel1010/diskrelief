//! Local review UI, served from the binary on loopback only.
//! The page can only name plans and group numbers; raw paths never authorise a change.
//!
//! Who may talk to this server:
//! - The start link holds a one-time secret. Spending it sets a cookie and the link stops working,
//!   so a copy in browser history, terminal scrollback or a process list is useless afterwards.
//! - The page needs that cookie. Every API call also needs a second secret that only the page
//!   holds, sent in a header a cross-site request cannot set.
//! - Host and Origin are checked on everything, which stops DNS rebinding.

use crate::apply::{self, Action, ExtraPick, Live, Method, Plan, Report, Selection};
use crate::cache;
use crate::clean::{self, RuleView};
use crate::config::Config;
use crate::dupes::{self, Options, ScanResult};
use crate::map::{self, DiskMap};
use crate::platform;
use crate::scan::Progress;
use crate::util::{self, expand_home, human, state_dir};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PAGE: &str = include_str!("ui.html");
const ICON: &str = include_str!("icon.svg");
const MAX_BODY: usize = 4 << 20;
const MAX_HEAD: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_ROOTS: usize = 64;
const REQUEST_LIMIT: Duration = Duration::from_secs(15);
/// The page shows the biggest findings; the rest stay on the server, in exports and in the CLI.
const MAX_GROUPS: usize = 5000;
/// Results this big are slow to write and read back, so they are not remembered.
const MAX_REMEMBERED_GROUPS: usize = 100_000;
const API_POLICY: &str = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Default)]
struct App {
    /// Spent by the first visit to the start link.
    start_secret: Mutex<Option<String>>,
    session: String,
    api_token: String,
    port: u16,
    connections: AtomicUsize,
    config: Mutex<Config>,
    scanning: AtomicBool,
    progress: Mutex<Arc<Progress>>,
    scan: Mutex<Option<Arc<ScanResult>>>,
    rules_busy: AtomicBool,
    rules: Mutex<Option<Vec<RuleView>>>,
    map_busy: AtomicBool,
    map_progress: Mutex<Arc<Progress>>,
    map: Mutex<Option<Arc<DiskMap>>>,
    plans: Mutex<HashMap<String, Plan>>,
    applying: AtomicBool,
    live: Mutex<Arc<Live>>,
    report: Mutex<Option<Report>>,
    thumbs: Mutex<HashMap<(PathBuf, u32), Vec<u8>>>,
    thumbs_running: AtomicUsize,
}

const THUMB_SIZE: u32 = 240;
const PREVIEW_SIZE: u32 = 900;
const THUMB_CACHE: usize = 400;
const THUMB_WORKERS: usize = 3;

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let started = Instant::now();
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok()?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if data.len() > MAX_HEAD || started.elapsed() > REQUEST_LIMIT {
            return None;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if headers.contains_key("transfer-encoding") {
        return None;
    }
    let length: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if length > MAX_BODY {
        return None;
    }
    let mut body = data[head_end + 4..].to_vec();
    while body.len() < length {
        if started.elapsed() > REQUEST_LIMIT {
            return None;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let (path, query_text) = target.split_once('?').unwrap_or((&target, ""));
    let query = query_text.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect();
    Some(Request { method, path: path.to_string(), query, headers, body })
}

fn respond_with(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8], policy: &str, extra: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: {policy}\r\n{extra}\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn respond(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]) {
    respond_with(stream, status, kind, body, API_POLICY, "");
}

fn send_json(stream: &mut TcpStream, value: &Value) {
    respond(stream, "200 OK", "application/json", value.to_string().as_bytes());
}

fn fail(stream: &mut TcpStream, status: &str, why: &str) {
    respond(stream, status, "application/json", json!({"error":why}).to_string().as_bytes());
}

fn same_site(app: &App, req: &Request) -> bool {
    let host_ok =
        req.headers.get("host").is_some_and(|h| h == &format!("127.0.0.1:{}", app.port) || h == &format!("localhost:{}", app.port));
    let origin_ok = req
        .headers
        .get("origin")
        .map_or(true, |o| o == &format!("http://127.0.0.1:{}", app.port) || o == &format!("http://localhost:{}", app.port));
    host_ok && origin_ok
}

fn cookie_name(app: &App) -> String {
    // Cookies ignore ports, so the port goes in the name to keep two runs apart.
    format!("diskrelief_{}", app.port)
}

fn has_session(app: &App, req: &Request) -> bool {
    let wanted = cookie_name(app);
    req.headers.get("cookie").is_some_and(|text| {
        text.split(';')
            .filter_map(|c| c.trim().split_once('='))
            .any(|(k, v)| k == wanted && constant_eq(v.as_bytes(), app.session.as_bytes()))
    })
}

fn api_allowed(app: &App, req: &Request) -> bool {
    // An image tag cannot send a header, so thumbnails rely on the same-site cookie alone.
    if req.method == "GET" && req.path == "/api/thumb" {
        return has_session(app, req);
    }
    has_session(app, req) && req.headers.get("x-diskrelief-token").is_some_and(|t| constant_eq(t.as_bytes(), app.api_token.as_bytes()))
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The start link: trade the one-time secret for a cookie, then drop it from the address bar.
fn open_page(app: &App, req: &Request, stream: &mut TcpStream) {
    if let Some(given) = req.query.get("start") {
        let mut slot = app.start_secret.lock().unwrap();
        if slot.as_ref().is_some_and(|s| constant_eq(s.as_bytes(), given.as_bytes())) {
            *slot = None;
            let cookie = format!("Set-Cookie: {}={}; HttpOnly; SameSite=Strict; Path=/\r\nLocation: /\r\n", cookie_name(app), app.session);
            return respond_with(stream, "303 See Other", "text/plain", b"", API_POLICY, &cookie);
        }
    }
    if !has_session(app, req) {
        let text = "This link has already been used, or is not from this run. Stop DiskRelief and start it again for a new link.";
        return respond_with(stream, "403 Forbidden", "text/plain; charset=utf-8", text.as_bytes(), API_POLICY, "");
    }
    let nonce = util::random_hex(16);
    let page = PAGE.replace("__API_TOKEN__", &app.api_token).replace("__NONCE__", &nonce);
    let policy = format!("default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    respond_with(stream, "200 OK", "text/html; charset=utf-8", page.as_bytes(), &policy, "");
}

fn disk_status(app: &App) -> Value {
    let space = platform::disk_space(&util::home()).unwrap_or_default();
    let session_totals = apply::sessions().iter().map(|s| s.freed_measured.max(0) as u64).sum::<u64>();
    json!({
        "total": space.total,
        "free": space.free,
        "fda": platform::full_disk_access(),
        "snapshots": platform::local_snapshots().len(),
        "platform": std::env::consts::OS,
        "clones": platform::supports_clone(),
        "floor": apply::FREE_FLOOR,
        "freed_ever": session_totals,
        "cache_bytes": cache::entries_on_disk(),
        "config_path": Config::path(),
        "version": env!("CARGO_PKG_VERSION"),
        "theme": app.config.lock().unwrap().theme,
    })
}

fn trimmed(scan: &ScanResult) -> Value {
    let reclaim_files: u64 = scan.files.iter().filter(|g| !g.already_shared).map(|g| g.reclaim).sum();
    let reclaim_folders: u64 = scan.folders.iter().map(|g| g.reclaim).sum();
    json!({
        "id": scan.id,
        "roots": scan.roots,
        "complete": scan.complete,
        "stats": scan.stats,
        "files": &scan.files[..scan.files.len().min(MAX_GROUPS)],
        "folders": &scan.folders[..scan.folders.len().min(MAX_GROUPS)],
        "file_groups": scan.files.len(),
        "folder_groups": scan.folders.len(),
        "similar": scan.similar,
        "media": &scan.media[..scan.media.len().min(MAX_GROUPS)],
        "extras": scan.extras,
        "skipped": scan.skipped,
        "reclaim_files": reclaim_files,
        "reclaim_folders": reclaim_folders,
        "finished_at": scan.finished_at,
    })
}

/// Spreadsheets run a cell starting with these as a formula, and file names are not trusted.
pub fn csv_cell(text: &str) -> String {
    let guarded = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{text}") } else { text.to_string() };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

fn export_csv(scan: &ScanResult) -> String {
    let mut out = String::from("kind,group,size_bytes,keep,path\n");
    for g in &scan.files {
        for m in &g.members {
            out.push_str(&format!("file,{},{},{},{}\n", g.id, g.size, m.keeper, csv_cell(&m.path.to_string_lossy())));
        }
    }
    for g in &scan.folders {
        for m in &g.members {
            out.push_str(&format!("folder,{},{},{},{}\n", g.id, g.size, m.keeper, csv_cell(&m.path.to_string_lossy())));
        }
    }
    for g in &scan.media {
        for m in &g.members {
            out.push_str(&format!("look_alike,{},{},{},{}\n", g.id, m.stamp.size, m.keeper, csv_cell(&m.path.to_string_lossy())));
        }
    }
    out
}

fn results_path() -> PathBuf {
    state_dir().join("last-scan.json")
}

fn remember(scan: &ScanResult) {
    if scan.files.len() + scan.folders.len() + scan.media.len() <= MAX_REMEMBERED_GROUPS {
        if let Ok(data) = serde_json::to_vec(scan) {
            let _ = util::write_private(&results_path(), &data);
        }
    }
}

fn recall() -> Option<ScanResult> {
    serde_json::from_slice(&std::fs::read(results_path()).ok()?).ok()
}

#[derive(Deserialize)]
struct ScanBody {
    roots: Vec<PathBuf>,
    min_file_mb: Option<u64>,
    similar: Option<bool>,
    quick: Option<bool>,
}

#[derive(Deserialize)]
struct PlanBody {
    method: Method,
    #[serde(default)]
    files: Vec<apply::Pick>,
    #[serde(default)]
    folders: Vec<apply::Pick>,
    #[serde(default)]
    media: Vec<apply::Pick>,
    #[serde(default)]
    extras: Vec<ExtraPick>,
    #[serde(default)]
    clean: Vec<CleanPick>,
    /// Large files picked from the disk map. Each must be a file the map actually found.
    #[serde(default)]
    large: Vec<PathBuf>,
    /// Every exact group, including those too many to show, with the recommended keepers.
    #[serde(default)]
    all_exact: bool,
}

#[derive(Deserialize)]
struct PeekBody {
    rule: String,
    path: PathBuf,
}

#[derive(Deserialize)]
struct RevealBody {
    path: PathBuf,
}

#[derive(Deserialize)]
struct CleanPick {
    rule: String,
    paths: Option<Vec<PathBuf>>,
}

#[derive(Deserialize)]
struct IdBody {
    id: String,
}

#[derive(Deserialize)]
struct MapBody {
    root: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ForgetBody {
    what: String,
}

fn start_scan(app: Arc<App>, body: ScanBody) -> Result<(), String> {
    if body.roots.is_empty() || body.roots.len() > MAX_ROOTS {
        return Err("Choose at least one folder.".into());
    }
    let roots: Vec<PathBuf> = body.roots.iter().map(|r| expand_home(&r.to_string_lossy())).collect();
    if let Some(bad) = roots.iter().find(|r| !r.is_dir()) {
        return Err(format!("{} does not exist or is not a folder.", bad.display()));
    }
    if app.scanning.swap(true, Ordering::SeqCst) {
        return Err("A scan is already running.".into());
    }
    let progress = Arc::new(Progress::default());
    *app.progress.lock().unwrap() = progress.clone();
    *app.scan.lock().unwrap() = None;
    let mut config = app.config.lock().unwrap().clone();
    if let Some(mb) = body.min_file_mb {
        config.min_file_mb = mb;
    }
    config.similar = body.similar.unwrap_or(config.similar);
    config.quick = body.quick.unwrap_or(config.quick);
    let config = config.cleaned();
    std::thread::spawn(move || {
        let opts = Options::from_config(&config, &roots);
        let result = dupes::run(&roots, &opts, &progress);
        if config.remember_results {
            remember(&result);
        }
        *app.scan.lock().unwrap() = Some(Arc::new(result));
        app.scanning.store(false, Ordering::SeqCst);
    });
    Ok(())
}

fn start_rules(app: Arc<App>) {
    if app.rules_busy.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let views = clean::evaluate();
        *app.rules.lock().unwrap() = Some(views);
        app.rules_busy.store(false, Ordering::SeqCst);
    });
}

fn start_map(app: Arc<App>, root: Option<PathBuf>) -> Result<(), String> {
    let root = root.map(|r| expand_home(&r.to_string_lossy()));
    if root.as_ref().is_some_and(|r| !r.is_dir()) {
        return Err("That folder does not exist.".into());
    }
    if app.map_busy.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let progress = Arc::new(Progress::default());
    *app.map_progress.lock().unwrap() = progress.clone();
    *app.map.lock().unwrap() = None;
    std::thread::spawn(move || {
        let built = map::build(root, util::thread_count(), &progress);
        *app.map.lock().unwrap() = Some(Arc::new(built));
        app.map_busy.store(false, Ordering::SeqCst);
    });
    Ok(())
}

fn make_plan(app: &App, body: PlanBody) -> Result<Value, String> {
    let scan = app.scan.lock().unwrap().clone();
    let mut selection = Selection { files: body.files, folders: body.folders, media: body.media, extras: body.extras };
    if let (true, Some(scan)) = (body.all_exact, scan.as_ref()) {
        let all = apply::default_selection(scan);
        selection.files = all.files;
        selection.folders = all.folders;
    }
    let mut plan = match scan.as_ref() {
        Some(scan) => apply::build_plan(scan, &selection, body.method),
        None => Plan { id: util::new_id(), created: util::now(), method: body.method, actions: Vec::new(), dropped: Vec::new() },
    };
    let views = app.rules.lock().unwrap().clone();
    for pick in body.clean {
        let views = views.as_ref().ok_or("Still measuring what can be cleared. Try again in a moment.")?;
        let view = views.iter().find(|v| v.id == pick.rule).ok_or("Unknown cleanup item.")?;
        let bytes = match &pick.paths {
            Some(paths) => view.items.iter().filter(|i| paths.contains(&i.path)).map(|i| i.bytes).sum(),
            None => view.bytes,
        };
        plan.actions.push(Action::Clean { rule: pick.rule, paths: pick.paths, bytes });
    }
    if !body.large.is_empty() {
        let built = app.map.lock().unwrap().clone().ok_or("Measure the disk first.")?;
        let known = built.file_rows();
        let mut picked = Vec::new();
        for path in body.large {
            let Some(row) = known.iter().find(|r| r.path == path) else {
                plan.dropped.push(format!("{}: not found by the disk map", path.display()));
                continue;
            };
            match platform::stamp(&path) {
                Ok(stamp) => picked.push(Action::UserTrash { target: path, stamp, keeper: None, bytes: row.bytes }),
                Err(e) => plan.dropped.push(format!("{}: {e}", path.display())),
            }
        }
        let mut dropped = Vec::new();
        plan.actions.extend(apply::validate(picked, &mut dropped));
        plan.dropped.extend(dropped);
    }
    let total: u64 = plan.actions.iter().map(Action::bytes).sum();
    let summary = json!({
        "id": plan.id,
        "actions": plan.actions.len(),
        "bytes": total,
        "human": human(total),
        "method": plan.method,
        "dropped": plan.dropped.iter().take(200).collect::<Vec<_>>(),
        "dropped_count": plan.dropped.len(),
    });
    app.plans.lock().unwrap().insert(plan.id.clone(), plan);
    Ok(summary)
}

fn start_apply(app: Arc<App>, id: &str) -> Result<(), String> {
    if app.applying.swap(true, Ordering::SeqCst) {
        return Err("Already working.".into());
    }
    let Some(plan) = app.plans.lock().unwrap().remove(id) else {
        app.applying.store(false, Ordering::SeqCst);
        return Err("That plan has expired. Review again.".into());
    };
    let live = Arc::new(Live::default());
    *app.live.lock().unwrap() = live.clone();
    *app.report.lock().unwrap() = None;
    std::thread::spawn(move || {
        let _ = apply::save_plan(&plan);
        let report = apply::execute(&plan, &live).unwrap_or_else(|e| Report {
            session: plan.id.clone(),
            halted: Some(e.to_string()),
            ..Report::default()
        });
        *app.report.lock().unwrap() = Some(report);
        // Sizes on screen are stale now.
        *app.rules.lock().unwrap() = None;
        app.applying.store(false, Ordering::SeqCst);
    });
    Ok(())
}

/// Thumbnails come only from files a scan found, addressed by group and member number.
fn thumb_path(app: &App, kind: &str, group: u32, member: usize) -> Option<PathBuf> {
    let scan = app.scan.lock().unwrap().clone()?;
    match kind {
        "file" => scan.files.iter().find(|g| g.id == group)?.members.get(member).map(|m| m.path.clone()),
        "media" => scan.media.iter().find(|g| g.id == group)?.members.get(member).map(|m| m.path.clone()),
        _ => None,
    }
}

fn thumb(app: &App, path: &PathBuf, size: u32) -> Option<Vec<u8>> {
    let key = (path.clone(), size);
    if let Some(data) = app.thumbs.lock().unwrap().get(&key) {
        return (!data.is_empty()).then(|| data.clone());
    }
    while app.thumbs_running.fetch_add(1, Ordering::SeqCst) >= THUMB_WORKERS {
        app.thumbs_running.fetch_sub(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(30));
    }
    let local = std::fs::symlink_metadata(path).map_or(false, |m| !platform::is_dataless(&m));
    let data = if local { platform::thumbnail(path, size) } else { None };
    app.thumbs_running.fetch_sub(1, Ordering::SeqCst);
    // An empty entry means it has no preview. A damaged video can take the full time limit to say so.
    let data = data.unwrap_or_default();
    let mut cache = app.thumbs.lock().unwrap();
    if cache.len() >= THUMB_CACHE {
        cache.clear();
    }
    cache.insert(key, data.clone());
    (!data.is_empty()).then_some(data)
}

fn forget(app: &App, what: &str) -> Result<(), String> {
    let remove = |path: PathBuf| match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    };
    match what {
        "cache" => remove(cache::path()),
        "results" => {
            *app.scan.lock().unwrap() = None;
            remove(results_path())
        }
        _ => Err("Unknown item.".into()),
    }
}

fn reply(stream: &mut TcpStream, result: Result<Value, String>) {
    match result {
        Ok(v) => send_json(stream, &v),
        Err(e) => fail(stream, "400 Bad Request", &e),
    }
}

fn handle(app: Arc<App>, mut stream: TcpStream) {
    let Some(req) = read_request(&mut stream) else { return };
    if !same_site(&app, &req) {
        return fail(&mut stream, "403 Forbidden", "This request did not come from DiskRelief.");
    }
    if req.method == "GET" && req.path == "/" {
        return open_page(&app, &req, &mut stream);
    }
    if req.method == "GET" && req.path == "/icon.svg" {
        return respond(&mut stream, "200 OK", "image/svg+xml", ICON.as_bytes());
    }
    if req.path == "/favicon.ico" {
        return respond(&mut stream, "204 No Content", "text/plain", b"");
    }
    if !api_allowed(&app, &req) {
        return fail(&mut stream, "403 Forbidden", "This page needs the link printed by DiskRelief.");
    }
    let route = (req.method.as_str(), req.path.as_str());
    match route {
        ("GET", "/api/status") => send_json(&mut stream, &disk_status(&app)),
        ("GET", "/api/volumes") => send_json(&mut stream, &json!(platform::volumes())),
        ("POST", "/api/pick-folder") => {
            let path = platform::pick_folder();
            send_json(&mut stream, &json!({"path": path}));
        }
        ("GET", "/api/config") => {
            let config = app.config.lock().unwrap().clone();
            send_json(&mut stream, &json!(config));
        }
        ("POST", "/api/config") => {
            let result = serde_json::from_slice::<Config>(&req.body).map_err(|e| e.to_string()).and_then(|c| {
                let c = c.cleaned();
                c.save().map_err(|e| e.to_string())?;
                *app.config.lock().unwrap() = c.clone();
                Ok(json!(c))
            });
            reply(&mut stream, result);
        }
        ("GET", "/api/rules") => {
            let cached = app.rules.lock().unwrap().clone();
            if cached.is_none() {
                start_rules(app.clone());
            }
            send_json(&mut stream, &json!({"busy": app.rules_busy.load(Ordering::SeqCst), "rules": cached}));
        }
        ("POST", "/api/rules/refresh") => {
            *app.rules.lock().unwrap() = None;
            start_rules(app.clone());
            send_json(&mut stream, &json!({"ok":true}));
        }
        ("POST", "/api/peek") => {
            let parsed = serde_json::from_slice::<PeekBody>(&req.body).map_err(|e| e.to_string());
            let views = app.rules.lock().unwrap().clone().unwrap_or_default();
            let result = parsed.and_then(|b| {
                let view = views.iter().find(|v| v.id == b.rule).ok_or("Measure again first.")?;
                let allowed: Vec<PathBuf> = view.items.iter().map(|i| i.path.clone()).collect();
                clean::peek(&b.rule, &b.path, &allowed).map(|p| json!(p))
            });
            reply(&mut stream, result);
        }
        ("POST", "/api/reveal") => {
            let result = serde_json::from_slice::<RevealBody>(&req.body).map_err(|e| e.to_string()).and_then(|b| {
                // Only ever a full path, so it cannot be read as an option by the opener.
                if !b.path.is_absolute() {
                    return Err("Not a full path.".to_string());
                }
                platform::reveal(&b.path);
                Ok(json!({"ok":true}))
            });
            reply(&mut stream, result);
        }
        ("GET", "/api/thumb") => {
            let group = req.query.get("g").and_then(|v| v.parse().ok());
            let member = req.query.get("m").and_then(|v| v.parse().ok());
            let kind = req.query.get("kind").cloned().unwrap_or_default();
            let size = if req.query.contains_key("large") { PREVIEW_SIZE } else { THUMB_SIZE };
            let path = group.zip(member).and_then(|(g, m)| thumb_path(&app, &kind, g, m));
            match path.and_then(|p| thumb(&app, &p, size)) {
                Some(png) => respond(&mut stream, "200 OK", "image/png", &png),
                None => fail(&mut stream, "404 Not Found", "no preview"),
            }
        }
        ("POST", "/api/scan") => {
            let parsed = serde_json::from_slice::<ScanBody>(&req.body).map_err(|e| e.to_string());
            let result = parsed.and_then(|b| start_scan(app.clone(), b)).map(|()| json!({"ok":true}));
            reply(&mut stream, result);
        }
        ("POST", "/api/scan/cancel") => {
            app.progress.lock().unwrap().cancel.store(true, Ordering::Relaxed);
            send_json(&mut stream, &json!({"ok":true}));
        }
        ("GET", "/api/scan") => {
            let p = app.progress.lock().unwrap().clone();
            let scanning = app.scanning.load(Ordering::SeqCst);
            let result = if req.query.contains_key("brief") { None } else { app.scan.lock().unwrap().clone() };
            let stage = p.stage.lock().unwrap().clone();
            send_json(
                &mut stream,
                &json!({
                    "scanning": scanning,
                    "stage": stage,
                    "files": p.files.load(Ordering::Relaxed),
                    "dirs": p.dirs.load(Ordering::Relaxed),
                    "bytes": p.bytes.load(Ordering::Relaxed),
                    "hashed": p.hashed.load(Ordering::Relaxed),
                    "to_hash": p.to_hash.load(Ordering::Relaxed),
                    "settled": p.settled.load(Ordering::Relaxed),
                    "cache_hits": p.cache_hits.load(Ordering::Relaxed),
                    "result": result.as_ref().map(|r| trimmed(r)),
                }),
            );
        }
        ("GET", "/api/export") => {
            let scan = app.scan.lock().unwrap().clone();
            match (scan, req.query.get("format").map(String::as_str)) {
                (Some(s), Some("json")) => respond(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&*s).unwrap_or_default()),
                (Some(s), _) => respond(&mut stream, "200 OK", "text/csv; charset=utf-8", export_csv(&s).as_bytes()),
                (None, _) => fail(&mut stream, "404 Not Found", "Run a scan first."),
            }
        }
        ("POST", "/api/forget") => {
            let result = serde_json::from_slice::<ForgetBody>(&req.body)
                .map_err(|e| e.to_string())
                .and_then(|b| forget(&app, &b.what))
                .map(|()| json!({"ok":true}));
            reply(&mut stream, result);
        }
        ("POST", "/api/map") => {
            let body = if req.body.is_empty() {
                Ok(MapBody { root: None })
            } else {
                serde_json::from_slice::<MapBody>(&req.body).map_err(|e| e.to_string())
            };
            let result = body.and_then(|b| start_map(app.clone(), b.root)).map(|()| json!({"ok":true}));
            reply(&mut stream, result);
        }
        ("GET", "/api/map") => {
            let p = app.map_progress.lock().unwrap().clone();
            let dir = req.query.get("dir").and_then(|d| d.parse().ok());
            let built = app.map.lock().unwrap().clone();
            let (level, largest) = match &built {
                Some(m) => (m.level(dir.unwrap_or(m.root), 60), m.largest_files(30)),
                None => (None, Vec::new()),
            };
            let stage = p.stage.lock().unwrap().clone();
            send_json(
                &mut stream,
                &json!({
                    "busy": app.map_busy.load(Ordering::SeqCst),
                    "stage": stage,
                    "files": p.files.load(Ordering::Relaxed),
                    "bytes": p.bytes.load(Ordering::Relaxed),
                    "level": level,
                    "largest": largest,
                }),
            );
        }
        ("POST", "/api/plan") => {
            let parsed = serde_json::from_slice::<PlanBody>(&req.body).map_err(|e| e.to_string());
            reply(&mut stream, parsed.and_then(|b| make_plan(&app, b)));
        }
        ("POST", "/api/apply") => {
            let parsed = serde_json::from_slice::<IdBody>(&req.body).map_err(|e| e.to_string());
            let result = parsed.and_then(|b| start_apply(app.clone(), &b.id)).map(|()| json!({"ok":true}));
            reply(&mut stream, result);
        }
        ("GET", "/api/apply") => {
            let live = app.live.lock().unwrap().clone();
            let current = live.current.lock().unwrap().clone();
            let report = app.report.lock().unwrap().clone();
            send_json(
                &mut stream,
                &json!({
                    "busy": app.applying.load(Ordering::SeqCst),
                    "done": live.done.load(Ordering::Relaxed),
                    "total": live.total.load(Ordering::Relaxed),
                    "current": current,
                    "report": report,
                }),
            );
        }
        ("GET", "/api/sessions") => send_json(&mut stream, &json!(apply::sessions())),
        ("POST", "/api/session") => {
            let result = serde_json::from_slice::<IdBody>(&req.body)
                .map_err(|e| e.to_string())
                .and_then(|b| apply::session_detail(&b.id).map(|d| json!(d)).map_err(|e| e.to_string()));
            reply(&mut stream, result);
        }
        ("POST", "/api/undo") | ("POST", "/api/free") => {
            let Ok(body) = serde_json::from_slice::<IdBody>(&req.body) else {
                return fail(&mut stream, "400 Bad Request", "bad request");
            };
            let result = if req.path == "/api/undo" {
                apply::undo(&body.id).map(|(n, problems)| json!({"count":n,"problems":problems}))
            } else {
                apply::free(&body.id).map(|(n, freed, problems)| json!({"count":n,"freed":freed,"problems":problems}))
            };
            reply(&mut stream, result.map_err(|e| e.to_string()));
        }
        _ => fail(&mut stream, "404 Not Found", "not found"),
    }
}

/// Counts a connection for as long as it lives.
struct Connection(Arc<App>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn serve(open_browser: bool) -> std::io::Result<()> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let port = listener.local_addr()?.port();
    let start = util::random_hex(32);
    let url = format!("http://127.0.0.1:{port}/?start={start}");
    let config = Config::load();
    let last = if config.remember_results { recall().map(Arc::new) } else { None };
    println!("DiskRelief is running at:\n\n  {url}\n\nThis link works once. Keep this window open. Press Ctrl+C to stop.");
    if open_browser {
        platform::open_url(&url);
    }
    let app = Arc::new(App {
        start_secret: Mutex::new(Some(start)),
        session: util::random_hex(32),
        api_token: util::random_hex(32),
        port,
        config: Mutex::new(config),
        scan: Mutex::new(last),
        ..App::default()
    });
    for stream in listener.incoming().flatten() {
        if app.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            app.connections.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let guard = Connection(app.clone());
        let app = app.clone();
        std::thread::spawn(move || {
            let _guard = guard;
            handle(app, stream);
        });
    }
    Ok(())
}
