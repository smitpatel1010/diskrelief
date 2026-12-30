//! Small helpers shared across the crate.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn now_ns() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}

/// Sortable, unique within this machine.
pub fn new_id() -> String {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    format!("{}-{:x}-{:x}", now(), std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed))
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// Where plans and journals live. Tests point this elsewhere with DISKRELIEF_STATE_DIR.
pub fn state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("DISKRELIEF_STATE_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("diskrelief");
        }
    }
    #[cfg(target_os = "macos")]
    {
        return home().join("Library/Application Support/diskrelief");
    }
    #[allow(unreachable_code)]
    home().join(".diskrelief")
}

/// Held for as long as a run may change the disk. The system drops it if the program stops.
pub struct RunLock(#[allow(dead_code)] fs::File);

fn lock_file() -> io::Result<fs::File> {
    private_dir(&state_dir())?;
    private_options().create(true).append(true).open(state_dir().join("lock"))
}

/// None when another run holds it.
pub fn try_lock_runs() -> io::Result<Option<RunLock>> {
    let file = lock_file()?;
    Ok(crate::platform::lock(&file, false)?.then(|| RunLock(file)))
}

/// Wait for any other run, in this program or another copy of it, to finish.
pub fn lock_runs() -> io::Result<RunLock> {
    if let Some(lock) = try_lock_runs()? {
        return Ok(lock);
    }
    eprintln!("Waiting for another DiskRelief run to finish.");
    let file = lock_file()?;
    crate::platform::lock(&file, true)?;
    Ok(RunLock(file))
}

/// Turn a leading `~` into the home folder.
pub fn expand_home(text: &str) -> PathBuf {
    match text.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') => {
            PathBuf::from(format!("{}{rest}", home().display()))
        }
        _ => PathBuf::from(text),
    }
}

/// Create a folder only this user can read. One that already exists is left as it is.
pub fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Open a new file only this user can read.
pub fn private_options() -> fs::OpenOptions {
    #[allow(unused_mut)]
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Replace a file in one step, readable only by this user. Paths are private information.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        private_dir(parent)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", random_hex(6)));
    let result = private_options().write(true).create_new(true).open(&tmp).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_data()
    });
    let result = result.and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Unpredictable text from the operating system, for secrets.
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    crate::platform::random_bytes(&mut buf).expect("the system random source failed");
    buf.iter().fold(String::with_capacity(bytes * 2), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

/// Run a command and keep its output, giving up after `limit_secs`.
pub fn capture(cmd: &mut Command, limit_secs: u64) -> Option<String> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (done, output) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        let _ = done.send(bytes);
    });
    match output.recv_timeout(Duration::from_secs(limit_secs)) {
        Ok(bytes) => child.wait().ok()?.success().then(|| String::from_utf8_lossy(&bytes).into_owned()),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

pub fn thread_count() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(2, 8)
}

/// Match `name` against a pattern where `*` matches any run of characters.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
