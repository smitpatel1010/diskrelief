use super::{CloneInfo, DiskSpace, Media, Stamp};
use std::ffi::OsString;
use std::ffi::{c_void, CStr, CString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::macos::fs::MetadataExt as _;
use std::os::raw::{c_char, c_int, c_uint};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: c_int = 3;
const IOPOL_SCOPE_PROCESS: c_int = 0;
const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: c_int = 1;

const SF_DATALESS: u32 = 0x4000_0000;
const UF_COMPRESSED: u32 = 0x20;
const UF_IMMUTABLE: u32 = 0x2;
const SF_IMMUTABLE: u32 = 0x2_0000;

const ATTR_BIT_MAP_COUNT: u16 = 5;
const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x8;
const ATTR_CMNEXT_CLONEID: u32 = 0x100;
const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x200;
const FSOPT_NOFOLLOW: c_uint = 0x1;
const FSOPT_ATTR_CMN_EXTENDED: c_uint = 0x20;
const EF_MAY_SHARE_BLOCKS: u64 = 0x1;
const EF_SHARES_ALL_BLOCKS: u64 = 0x40;

const CLONE_NOFOLLOW: u32 = 0x1;
const RENAME_SWAP: c_uint = 0x2;
const RENAME_NOFOLLOW_ANY: c_uint = 0x10;
const COPYFILE_METADATA: u32 = 0x7;
const COPYFILE_NOFOLLOW: u32 = (1 << 18) | (1 << 19);

#[repr(C)]
struct AttrList {
    bitmapcount: u16,
    reserved: u16,
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

extern "C" {
    fn setiopolicy_np(iotype: c_int, scope: c_int, policy: c_int) -> c_int;
    fn fclonefileat(src: c_int, dst_dir: c_int, dst: *const c_char, flags: u32) -> c_int;
    fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
    fn copyfile(from: *const c_char, to: *const c_char, state: *mut c_void, flags: u32) -> c_int;
    fn getattrlist(path: *const c_char, attrs: *mut c_void, buf: *mut c_void, size: usize, options: c_uint) -> c_int;
}

#[link(name = "Foundation", kind = "framework")]
extern "C" {}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> *mut c_void;
    fn sel_registerName(name: *const c_char) -> *mut c_void;
    fn objc_msgSend();
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

type Cf = *const c_void;

#[repr(C)]
struct Rect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFBooleanTrue: Cf;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFRelease(item: Cf);
    fn CFURLCreateFromFileSystemRepresentation(alloc: Cf, path: *const u8, len: isize, dir: u8) -> Cf;
    fn CFNumberCreate(alloc: Cf, kind: isize, value: *const c_void) -> Cf;
    fn CFNumberGetValue(number: Cf, kind: isize, value: *mut c_void) -> u8;
    fn CFDictionaryCreate(alloc: Cf, keys: *const Cf, values: *const Cf, n: isize, kc: *const c_void, vc: *const c_void) -> Cf;
    fn CFDictionaryGetValue(dict: Cf, key: Cf) -> Cf;
}

#[link(name = "ImageIO", kind = "framework")]
extern "C" {
    static kCGImageSourceCreateThumbnailFromImageAlways: Cf;
    static kCGImageSourceCreateThumbnailWithTransform: Cf;
    static kCGImageSourceThumbnailMaxPixelSize: Cf;
    static kCGImagePropertyPixelWidth: Cf;
    static kCGImagePropertyPixelHeight: Cf;
    fn CGImageSourceCreateWithURL(url: Cf, options: Cf) -> Cf;
    fn CGImageSourceCreateThumbnailAtIndex(source: Cf, index: usize, options: Cf) -> Cf;
    fn CGImageSourceCopyPropertiesAtIndex(source: Cf, index: usize, options: Cf) -> Cf;
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGColorSpaceCreateDeviceGray() -> Cf;
    fn CGBitmapContextCreate(data: *mut c_void, w: usize, h: usize, bits: usize, row: usize, space: Cf, info: u32) -> Cf;
    fn CGContextSetInterpolationQuality(context: Cf, quality: i32);
    fn CGContextDrawImage(context: Cf, rect: Rect, image: Cf);
}

/// Must run before any path is touched: without it, reading an evicted iCloud file
/// downloads it, which could fill a nearly full disk.
pub fn init_process() {
    unsafe {
        setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS, IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
        // Terminals often start with a limit of 256 open files.
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_cur.max(limit.rlim_max.min(10_240));
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

pub fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    File::open("/dev/urandom")?.read_exact(buf)
}

/// Take the only lock on this file, waiting for it if asked. False when someone else has it.
pub fn lock(file: &File, wait: bool) -> io::Result<bool> {
    let how = libc::LOCK_EX | if wait { 0 } else { libc::LOCK_NB };
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), how) } == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => return Ok(false),
            _ => return Err(e),
        }
    }
}

/// Whether the drive holding this path is a spinning disk, when macOS knows.
pub fn rotational(path: &Path) -> Option<bool> {
    let text = crate::util::capture(std::process::Command::new("/usr/sbin/diskutil").arg("info").arg(path), 10)?;
    let line = text.lines().find(|l| l.trim_start().starts_with("Solid State:"))?;
    Some(line.contains("No"))
}

/// The start-up disk and every other mounted drive.
pub fn volumes() -> Vec<super::Volume> {
    let mut out = Vec::new();
    let home = crate::util::home();
    if let Ok(space) = disk_space(&home) {
        out.push(super::Volume { name: "This Mac".into(), path: home.clone(), total: space.total, free: space.free });
    }
    let start = fs::metadata(&home).map(|m| m.dev()).ok();
    if let Ok(rd) = fs::read_dir("/Volumes") {
        for e in rd.flatten() {
            let path = e.path();
            // The start-up disk appears here too, as a link back to /.
            let is_start = fs::symlink_metadata(&path).map_or(true, |m| m.file_type().is_symlink());
            if is_start || fs::metadata(&path).map(|m| m.dev()).ok() == start {
                continue;
            }
            if let Ok(space) = disk_space(&path) {
                out.push(super::Volume { name: e.file_name().to_string_lossy().into_owned(), path, total: space.total, free: space.free });
            }
        }
    }
    out
}

/// Ask macOS to show its folder chooser. Returns None if it is cancelled.
pub fn pick_folder() -> Option<PathBuf> {
    let script = "POSIX path of (choose folder with prompt \"Choose a folder or drive\")";
    let out = crate::util::capture(std::process::Command::new("/usr/bin/osascript").arg("-e").arg(script), 600)?;
    let text = out.trim().trim_end_matches('/');
    (!text.is_empty()).then(|| PathBuf::from(text))
}

fn cstr(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

/// The later of the modified and status-change times. Only the second cannot be set back.
pub fn changed_at(md: &Metadata) -> std::time::SystemTime {
    let status = std::time::UNIX_EPOCH + std::time::Duration::from_secs(md.ctime().max(0) as u64);
    md.modified().map_or(status, |m| m.max(status))
}

pub fn is_dataless(md: &Metadata) -> bool {
    md.st_flags() & SF_DATALESS != 0
}

pub fn alloc_size(md: &Metadata) -> u64 {
    md.blocks() * 512
}

pub fn identity(_path: &Path, md: &Metadata) -> io::Result<(u64, u64, u32)> {
    Ok((md.dev(), md.ino(), md.nlink() as u32))
}

pub fn stamp(path: &Path) -> io::Result<Stamp> {
    let md = fs::symlink_metadata(path)?;
    Ok(Stamp { dev: md.dev(), ino: md.ino(), size: md.len(), mtime_ns: super::mtime_ns(&md) })
}

pub fn file_stamp(file: &File) -> io::Result<Stamp> {
    let md = file.metadata()?;
    Ok(Stamp { dev: md.dev(), ino: md.ino(), size: md.len(), mtime_ns: super::mtime_ns(&md) })
}

/// Open for reading without following a final symlink and without churning the page cache.
pub fn open_read(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1);
    }
    Ok(file)
}

pub fn disk_space(path: &Path) -> io::Result<DiskSpace> {
    let c = cstr(path)?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DiskSpace { total: st.f_blocks * st.f_bsize as u64, free: st.f_bavail * st.f_bsize as u64 })
}

pub fn clone_info(path: &Path) -> Option<CloneInfo> {
    let c = cstr(path).ok()?;
    let mut attrs = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
    };
    let mut buf = [0u8; 128];
    let rc = unsafe {
        getattrlist(
            c.as_ptr(),
            &mut attrs as *mut AttrList as *mut c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    if rc != 0 {
        return None;
    }
    // Layout: u32 length, attribute_set_t (5 u32), then values in ascending bit order.
    let word = |at: usize| u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
    let long = |at: usize| u64::from_ne_bytes(buf[at..at + 8].try_into().unwrap());
    let returned = word(20);
    let needed = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;
    if returned & needed != needed {
        return None;
    }
    let ext_flags = long(40);
    Some(CloneInfo {
        private_size: long(24),
        clone_id: long(32),
        shares_all_blocks: ext_flags & EF_SHARES_ALL_BLOCKS != 0,
        may_share_blocks: ext_flags & EF_MAY_SHARE_BLOCKS != 0,
    })
}

/// Move to the user's Trash and return where the item landed, so undo does not depend on Finder.
pub fn trash(path: &Path) -> io::Result<Option<PathBuf>> {
    let c = cstr(path)?;
    type MsgId = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgUrl = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, i8, *mut c_void) -> *mut c_void;
    type MsgTrash = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> i8;
    type MsgStr = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char;

    unsafe {
        let send = objc_msgSend as *const c_void;
        let msg_id: MsgId = std::mem::transmute(send);
        let msg_url: MsgUrl = std::mem::transmute(send);
        let msg_trash: MsgTrash = std::mem::transmute(send);
        let msg_str: MsgStr = std::mem::transmute(send);
        let sel = |s: &'static CStr| sel_registerName(s.as_ptr());

        let pool = objc_autoreleasePoolPush();
        let url_class = objc_getClass(c"NSURL".as_ptr());
        let manager_class = objc_getClass(c"NSFileManager".as_ptr());
        let url =
            msg_url(url_class, sel(c"fileURLWithFileSystemRepresentation:isDirectory:relativeToURL:"), c.as_ptr(), 0, std::ptr::null_mut());
        let manager = msg_id(manager_class, sel(c"defaultManager"));
        let mut result: *mut c_void = std::ptr::null_mut();
        let mut error: *mut c_void = std::ptr::null_mut();
        let ok = msg_trash(manager, sel(c"trashItemAtURL:resultingItemURL:error:"), url, &mut result, &mut error);
        let outcome = if ok != 0 {
            let landed = if result.is_null() {
                None
            } else {
                let p = msg_str(result, sel(c"fileSystemRepresentation"));
                (!p.is_null()).then(|| PathBuf::from(OsString::from_vec(CStr::from_ptr(p).to_bytes().to_vec())))
            };
            Ok(landed)
        } else {
            let mut text = String::from("could not move to Trash");
            if !error.is_null() {
                let desc = msg_id(error, sel(c"localizedDescription"));
                let p = msg_str(desc, sel(c"UTF8String"));
                if !p.is_null() {
                    text = CStr::from_ptr(p).to_string_lossy().into_owned();
                }
            }
            Err(io::Error::new(io::ErrorKind::Other, text))
        };
        objc_autoreleasePoolPop(pool);
        outcome
    }
}

pub fn supports_clone() -> bool {
    true
}

/// Why a file cannot take part in clone replacement, or None if it can.
pub fn clone_gate(keeper: &Path, target: &Path) -> Option<String> {
    let (k, t) = match (fs::symlink_metadata(keeper), fs::symlink_metadata(target)) {
        (Ok(k), Ok(t)) => (k, t),
        _ => return Some("file is missing".into()),
    };
    if !k.is_file() || !t.is_file() {
        return Some("not a regular file".into());
    }
    if k.dev() != t.dev() {
        return Some("files are on different volumes".into());
    }
    if k.ino() == t.ino() {
        return Some("same file".into());
    }
    if t.nlink() != 1 {
        return Some("target has hard links".into());
    }
    let flags = k.st_flags() | t.st_flags();
    if flags & SF_DATALESS != 0 {
        return Some("cloud placeholder".into());
    }
    if flags & (UF_IMMUTABLE | SF_IMMUTABLE) != 0 {
        return Some("file is locked".into());
    }
    let compressed = |md: &Metadata| md.st_flags() & UF_COMPRESSED != 0 || (md.len() > 8192 && md.blocks() * 512 < md.len() / 2);
    if compressed(&k) || compressed(&t) {
        return Some("file is compressed or sparse".into());
    }
    if t.uid() != unsafe { libc::getuid() } {
        return Some("file belongs to another user".into());
    }
    let (ki, ti) = match (clone_info(keeper), clone_info(target)) {
        (Some(k), Some(t)) => (k, t),
        _ => return Some("volume does not report clone data".into()),
    };
    if ki.clone_id == ti.clone_id && ti.shares_all_blocks {
        return Some("already cloned".into());
    }
    if ti.private_size == 0 {
        return Some("would free nothing".into());
    }
    None
}

fn xattrs(path: &Path) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let c = cstr(path)?;
    let opts = libc::XATTR_NOFOLLOW;
    let len = unsafe { libc::listxattr(c.as_ptr(), std::ptr::null_mut(), 0, opts) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut names = vec![0u8; len as usize];
    let len = unsafe { libc::listxattr(c.as_ptr(), names.as_mut_ptr() as *mut c_char, names.len(), opts) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    names.truncate(len as usize);
    let mut out = Vec::new();
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let cname = CString::new(name).unwrap();
        let size = unsafe { libc::getxattr(c.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0, 0, opts) };
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut value = vec![0u8; size as usize];
        let size = unsafe { libc::getxattr(c.as_ptr(), cname.as_ptr(), value.as_mut_ptr() as *mut c_void, value.len(), 0, opts) };
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        value.truncate(size as usize);
        out.push((name.to_vec(), value));
    }
    out.sort();
    Ok(out)
}

/// Replace `target` with an APFS clone of `keeper`. The caller has already byte-verified them.
/// `tmp_name` must be unique in the target's folder and already journaled by the caller.
/// The path never goes missing: the swap is atomic and is undone on any failure.
pub fn clone_replace(keeper: &Path, target: &Path, tmp_name: &str, keeper_expect: &Stamp, expect: &Stamp) -> io::Result<()> {
    let err = |m: &str| io::Error::new(io::ErrorKind::Other, m.to_string());
    let parent = target.parent().ok_or_else(|| err("target has no parent"))?;
    let tmp = parent.join(tmp_name);
    let ctmp = cstr(&tmp)?;
    let ctarget = cstr(target)?;
    let cname = CString::new(tmp_name)?;
    let parent_times = fs::metadata(parent).ok();

    let keeper_file = open_read(keeper)?;
    let dir = File::open(parent)?;
    if unsafe { fclonefileat(keeper_file.as_raw_fd(), dir.as_raw_fd(), cname.as_ptr(), CLONE_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let discard = |e: io::Error| {
        let _ = fs::remove_file(&tmp);
        e
    };

    // The clone holds what was verified only if the keeper has not been written to since.
    if file_stamp(&keeper_file).map_err(discard)? != *keeper_expect {
        return Err(discard(err("keeper changed before the swap")));
    }

    if unsafe { copyfile(ctarget.as_ptr(), ctmp.as_ptr(), std::ptr::null_mut(), COPYFILE_METADATA | COPYFILE_NOFOLLOW) } != 0 {
        return Err(discard(io::Error::last_os_error()));
    }

    let before = fs::symlink_metadata(target).map_err(discard)?;
    {
        use std::os::macos::fs::FileTimesExt;
        let mut times = fs::FileTimes::new();
        if let Ok(m) = before.modified() {
            times = times.set_modified(m);
        }
        if let Ok(a) = before.accessed() {
            times = times.set_accessed(a);
        }
        if let Ok(c) = before.created() {
            times = times.set_created(c);
        }
        let f = OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(discard)?;
        f.set_times(times).map_err(discard)?;
    }

    // Read everything back; any mismatch abandons this file with the original untouched.
    let after = fs::symlink_metadata(&tmp).map_err(discard)?;
    let same = after.len() == before.len()
        && after.mode() == before.mode()
        && after.uid() == before.uid()
        && after.gid() == before.gid()
        && after.st_flags() == before.st_flags()
        && super::mtime_ns(&after) == super::mtime_ns(&before);
    if !same {
        return Err(discard(err("metadata did not survive cloning")));
    }
    if xattrs(&tmp).map_err(discard)? != xattrs(target).map_err(discard)? {
        return Err(discard(err("extended attributes did not survive cloning")));
    }

    if stamp(target).map_err(discard)? != *expect {
        return Err(discard(err("target changed before the swap")));
    }
    if unsafe { renamex_np(ctmp.as_ptr(), ctarget.as_ptr(), RENAME_SWAP | RENAME_NOFOLLOW_ANY) } != 0 {
        return Err(discard(io::Error::last_os_error()));
    }

    // `tmp` now names the original inode. It must still be what we verified.
    let swapped_ok =
        stamp(&tmp).map(|s| s == *expect).unwrap_or(false) && fs::symlink_metadata(target).map(|m| m.len() == expect.size).unwrap_or(false);
    if !swapped_ok {
        if unsafe { renamex_np(ctmp.as_ptr(), ctarget.as_ptr(), RENAME_SWAP | RENAME_NOFOLLOW_ANY) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("ROLLBACK FAILED: the original is at {} and {} is a clone", tmp.display(), target.display()),
            ));
        }
        let _ = fs::remove_file(&tmp);
        return Err(err("file changed during the swap; restored the original"));
    }
    fs::remove_file(&tmp)?;

    if let Some(md) = parent_times {
        if let (Ok(m), Ok(d)) = (md.modified(), File::open(parent)) {
            let _ = d.set_times(fs::FileTimes::new().set_modified(m));
        }
    }
    Ok(())
}

/// Plain-English reason for an I/O failure, naming the macOS layer that refused.
pub fn explain(err: &io::Error, path: &Path) -> String {
    let p = path.to_string_lossy();
    match err.raw_os_error() {
        Some(libc::EPERM) if p.starts_with("/System") => "protected by macOS (SIP)".into(),
        Some(libc::EPERM) => "needs Full Disk Access for your terminal".into(),
        Some(libc::EACCES) => "permission denied".into(),
        Some(libc::EROFS) => "read-only volume".into(),
        Some(libc::EDEADLK) => "cloud file not downloaded (skipped, nothing fetched)".into(),
        Some(libc::ETIMEDOUT) => "cloud provider timed out".into(),
        Some(libc::ENOENT) => "no longer exists".into(),
        _ => err.to_string(),
    }
}

/// Listing ~/Library/Safari fails without Full Disk Access even though stat succeeds.
pub fn full_disk_access() -> Option<bool> {
    let home = crate::util::home();
    for probe in ["Library/Safari", ".Trash"] {
        match fs::read_dir(home.join(probe)) {
            Ok(_) => return Some(true),
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => return Some(false),
            Err(_) => continue,
        }
    }
    None
}

pub fn local_snapshots() -> Vec<String> {
    let out = std::process::Command::new("/usr/bin/tmutil").args(["listlocalsnapshots", "/"]).output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().filter(|l| l.contains("com.apple.TimeMachine")).map(str::to_string).collect(),
        Err(_) => Vec::new(),
    }
}

pub fn running_processes() -> Option<Vec<String>> {
    let out = std::process::Command::new("/bin/ps").args(["-axo", "comm="]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim().to_string()).collect())
}

pub fn open_url(url: &str) {
    let _ = std::process::Command::new("/usr/bin/open").arg(url).spawn();
}

pub fn reveal(path: &Path) {
    let _ = std::process::Command::new("/usr/bin/open").arg("-R").arg(path).spawn();
}

/// Run a helper with a time limit, so one unreadable file cannot stall a scan.
fn run_limited(cmd: &mut std::process::Command, limit_secs: u64) -> Option<std::process::ExitStatus> {
    use std::process::Stdio;
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(limit_secs);
    loop {
        if let Some(status) = child.try_wait().ok()? {
            return Some(status);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Quick Look renders photos and video frames. The result is a temporary PNG beside nothing of yours.
fn quick_look_png(path: &Path, size: u32) -> Option<(PathBuf, PathBuf)> {
    let dir = std::env::temp_dir().join(format!("diskrelief-{}", crate::util::random_hex(12)));
    crate::util::private_dir(&dir).ok()?;
    let status = run_limited(
        std::process::Command::new("/usr/bin/qlmanage").arg("-t").arg("-s").arg(size.to_string()).arg("-o").arg(&dir).arg(path),
        20,
    );
    let name = format!("{}.png", path.file_name()?.to_string_lossy());
    let png = dir.join(name);
    if status.is_some() && png.exists() {
        Some((dir, png))
    } else {
        let _ = fs::remove_dir_all(&dir);
        None
    }
}

pub fn thumbnail(path: &Path, size: u32) -> Option<Vec<u8>> {
    let (dir, png) = quick_look_png(path, size)?;
    let data = fs::read(png).ok();
    let _ = fs::remove_dir_all(dir);
    data
}

fn cf_i64(dict: Cf, key: Cf) -> u32 {
    let mut value = 0i64;
    unsafe {
        let n = CFDictionaryGetValue(dict, key);
        if !n.is_null() {
            CFNumberGetValue(n, 4, &mut value as *mut i64 as *mut c_void);
        }
    }
    value.max(0) as u32
}

/// Decode through ImageIO (JPEG, HEIC, PNG, RAW and more), shrink to 9x8 grey, and record which
/// neighbour is brighter. Resizing and recompressing barely change that pattern.
pub fn image_media(path: &Path) -> Option<Media> {
    let bytes = path.as_os_str().as_bytes();
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let result = (|| {
            let url = CFURLCreateFromFileSystemRepresentation(std::ptr::null(), bytes.as_ptr(), bytes.len() as isize, 0);
            if url.is_null() {
                return None;
            }
            let source = CGImageSourceCreateWithURL(url, std::ptr::null());
            CFRelease(url);
            if source.is_null() {
                return None;
            }
            let props = CGImageSourceCopyPropertiesAtIndex(source, 0, std::ptr::null());
            let (width, height) = if props.is_null() {
                (0, 0)
            } else {
                let dims = (cf_i64(props, kCGImagePropertyPixelWidth), cf_i64(props, kCGImagePropertyPixelHeight));
                CFRelease(props);
                dims
            };
            let max = 64i32;
            let number = CFNumberCreate(std::ptr::null(), 3, &max as *const i32 as *const c_void);
            let keys = [
                kCGImageSourceCreateThumbnailFromImageAlways,
                kCGImageSourceCreateThumbnailWithTransform,
                kCGImageSourceThumbnailMaxPixelSize,
            ];
            let values = [kCFBooleanTrue, kCFBooleanTrue, number];
            let options = CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                3,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options);
            CFRelease(options);
            CFRelease(number);
            CFRelease(source);
            if image.is_null() {
                return None;
            }
            let mut pixels = [0u8; 72];
            let space = CGColorSpaceCreateDeviceGray();
            let context = CGBitmapContextCreate(pixels.as_mut_ptr() as *mut c_void, 9, 8, 8, 9, space, 0);
            CFRelease(space);
            if context.is_null() {
                CFRelease(image);
                return None;
            }
            CGContextSetInterpolationQuality(context, 3);
            CGContextDrawImage(context, Rect { x: 0.0, y: 0.0, w: 9.0, h: 8.0 }, image);
            CFRelease(context);
            CFRelease(image);
            let mut hash = 0u64;
            for row in 0..8 {
                for col in 0..8 {
                    let at = row * 9 + col;
                    hash = (hash << 1) | (pixels[at] > pixels[at + 1]) as u64;
                }
            }
            Some(Media { hash, width, height, duration: 0.0 })
        })();
        objc_autoreleasePoolPop(pool);
        result
    }
}

fn read_u32(f: &mut File) -> Option<u32> {
    let mut b = [0u8; 4];
    f.read_exact(&mut b).ok()?;
    Some(u32::from_be_bytes(b))
}

fn read_u64(f: &mut File) -> Option<u64> {
    let mut b = [0u8; 8];
    f.read_exact(&mut b).ok()?;
    Some(u64::from_be_bytes(b))
}

/// Walk MP4/MOV boxes to moov/mvhd for the length. Only headers are read, however big the video.
fn box_duration(f: &mut File, start: u64, end: u64) -> Option<f32> {
    let mut at = start;
    while at + 8 <= end {
        f.seek(SeekFrom::Start(at)).ok()?;
        let mut size = read_u32(f)? as u64;
        let mut kind = [0u8; 4];
        f.read_exact(&mut kind).ok()?;
        let mut header = 8;
        if size == 1 {
            size = read_u64(f)?;
            header = 16;
        } else if size == 0 {
            size = end - at;
        }
        if size < header {
            return None;
        }
        if &kind == b"moov" {
            return box_duration(f, at + header, at + size);
        }
        if &kind == b"mvhd" {
            let version = read_u32(f)? >> 24;
            let (scale, length) = if version == 1 {
                read_u64(f)?;
                read_u64(f)?;
                (read_u32(f)?, read_u64(f)?)
            } else {
                read_u32(f)?;
                read_u32(f)?;
                (read_u32(f)?, read_u32(f)? as u64)
            };
            return (scale > 0).then(|| length as f32 / scale as f32);
        }
        at += size;
    }
    None
}

fn video_duration(path: &Path) -> Option<f32> {
    let mut f = open_read(path).ok()?;
    let end = f.metadata().ok()?.len();
    if let Some(seconds) = box_duration(&mut f, 0, end) {
        return Some(seconds);
    }
    // Other containers: fall back to Spotlight, which knows only indexed files.
    let out = std::process::Command::new("/usr/bin/mdls").args(["-raw", "-name", "kMDItemDurationSeconds"]).arg(path).output().ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// A video is compared by its length and the frame Quick Look shows for it.
pub fn video_media(path: &Path) -> Option<Media> {
    let duration = video_duration(path)?;
    let (dir, png) = quick_look_png(path, 128)?;
    let media = image_media(&png);
    let _ = fs::remove_dir_all(dir);
    let frame = media?;
    Some(Media { duration, ..frame })
}

pub fn map_root() -> PathBuf {
    PathBuf::from("/System/Volumes/Data")
}
