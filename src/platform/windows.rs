use super::{CloneInfo, DiskSpace, Stamp};
use std::ffi::{c_void, OsStr};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const PHCM_EXPOSE_PLACEHOLDERS: i8 = 2;

const FO_DELETE: u32 = 3;
const FOF_SILENT: u16 = 0x4;
const FOF_NOCONFIRMATION: u16 = 0x10;
const FOF_ALLOWUNDO: u16 = 0x40;
const FOF_NOERRORUI: u16 = 0x400;
const FOF_WANTNUKEWARNING: u16 = 0x4000;

#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Default)]
struct ByHandleInfo {
    attributes: u32,
    created: FileTime,
    accessed: FileTime,
    written: FileTime,
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}

#[repr(C)]
struct ShFileOp {
    hwnd: *mut c_void,
    func: u32,
    from: *const u16,
    to: *const u16,
    flags: u16,
    aborted: i32,
    mappings: *mut c_void,
    title: *const u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleInfo) -> i32;
    fn GetDiskFreeSpaceExW(dir: *const u16, free: *mut u64, total: *mut u64, all_free: *mut u64) -> i32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHFileOperationW(op: *mut ShFileOp) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlSetProcessPlaceholderCompatibilityMode(mode: i8) -> i8;
}

/// Ask for placeholders to show as what they are, so nothing triggers a cloud download.
pub fn init_process() {
    unsafe {
        RtlSetProcessPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS);
    }
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn changed_at(md: &Metadata) -> std::time::SystemTime {
    md.modified().unwrap_or_else(|_| std::time::SystemTime::now())
}

pub fn is_dataless(md: &Metadata) -> bool {
    md.file_attributes() & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0
}

/// Logical size rounded to a cluster. Compressed files read high, which is the safe direction
/// only for sorting, so the ledger always reports measured free space.
pub fn alloc_size(md: &Metadata) -> u64 {
    md.len().div_ceil(4096) * 4096
}

fn handle_info(path: &Path) -> io::Result<ByHandleInfo> {
    let file = OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let mut info = ByHandleInfo::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as *mut c_void, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

pub fn identity(path: &Path, _md: &Metadata) -> io::Result<(u64, u64, u32)> {
    let info = handle_info(path)?;
    Ok((info.volume_serial as u64, ((info.index_high as u64) << 32) | info.index_low as u64, info.links))
}

pub fn stamp(path: &Path) -> io::Result<Stamp> {
    let md = fs::symlink_metadata(path)?;
    let (dev, ino, _) = identity(path, &md)?;
    Ok(Stamp { dev, ino, size: md.len(), mtime_ns: super::mtime_ns(&md) })
}

pub fn file_stamp(file: &File) -> io::Result<Stamp> {
    let md = file.metadata()?;
    let mut info = ByHandleInfo::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as *mut c_void, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Stamp {
        dev: info.volume_serial as u64,
        ino: ((info.index_high as u64) << 32) | info.index_low as u64,
        size: md.len(),
        mtime_ns: super::mtime_ns(&md),
    })
}

pub fn open_read(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)
}

pub fn disk_space(path: &Path) -> io::Result<DiskSpace> {
    let p = wide(path.as_os_str());
    let (mut free, mut total, mut all) = (0u64, 0u64, 0u64);
    if unsafe { GetDiskFreeSpaceExW(p.as_ptr(), &mut free, &mut total, &mut all) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DiskSpace { total, free })
}

pub fn clone_info(_path: &Path) -> Option<CloneInfo> {
    None
}

/// FOF_WANTNUKEWARNING partly overrides FOF_NOCONFIRMATION: Windows still warns rather than
/// silently destroying an item too big for the Recycle Bin.
pub fn trash(path: &Path) -> io::Result<Option<PathBuf>> {
    let text = path.as_os_str().to_string_lossy();
    let plain = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let mut from: Vec<u16> = OsStr::new(plain).encode_wide().collect();
    from.extend([0, 0]);
    let mut op = ShFileOp {
        hwnd: std::ptr::null_mut(),
        func: FO_DELETE,
        from: from.as_ptr(),
        to: std::ptr::null(),
        flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT | FOF_WANTNUKEWARNING,
        aborted: 0,
        mappings: std::ptr::null_mut(),
        title: std::ptr::null(),
    };
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc != 0 || op.aborted != 0 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("Recycle Bin refused the item (code {rc})")));
    }
    Ok(None)
}

/// Not implemented: Windows is not supported, and the program refuses to start there.
pub fn lock(_file: &std::fs::File, _wait: bool) -> io::Result<bool> {
    Ok(true)
}

pub fn supports_clone() -> bool {
    false
}

pub fn clone_gate(_keeper: &Path, _target: &Path) -> Option<String> {
    Some("space-sharing clones are only available on macOS".into())
}

pub fn clone_replace(_k: &Path, _t: &Path, _tmp: &str, _ke: &Stamp, _e: &Stamp) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "clones are macOS-only"))
}

pub fn explain(err: &io::Error, _path: &Path) -> String {
    match err.raw_os_error() {
        Some(5) => "access denied (may need an administrator terminal)".into(),
        Some(32) => "file is in use".into(),
        Some(2) | Some(3) => "no longer exists".into(),
        Some(362) | Some(392) => "cloud file not downloaded (skipped)".into(),
        _ => err.to_string(),
    }
}

pub fn full_disk_access() -> Option<bool> {
    None
}

pub fn local_snapshots() -> Vec<String> {
    Vec::new()
}

pub fn running_processes() -> Option<Vec<String>> {
    let out = std::process::Command::new("tasklist").args(["/fo", "csv", "/nh"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim_start_matches('"').split('"').next())
            .map(|n| n.trim_end_matches(".exe").to_string())
            .collect(),
    )
}

pub fn open_url(url: &str) {
    let _ = std::process::Command::new("cmd").args(["/c", "start", "", url]).spawn();
}

pub fn reveal(path: &Path) {
    let _ = std::process::Command::new("explorer").arg(format!("/select,{}", path.display())).spawn();
}

/// Thumbnails and look-alike matching are not built for Windows yet.
pub fn thumbnail(_path: &Path, _size: u32) -> Option<Vec<u8>> {
    None
}

pub fn image_media(_path: &Path) -> Option<super::Media> {
    None
}

pub fn video_media(_path: &Path) -> Option<super::Media> {
    None
}

pub fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    const USE_SYSTEM_RNG: u32 = 2;
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, USE_SYSTEM_RNG) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::Other, "the system random source failed"))
    }
}

pub fn rotational(_path: &Path) -> Option<bool> {
    None
}

pub fn volumes() -> Vec<super::Volume> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let path = PathBuf::from(format!("{}:\\", letter as char));
        if let Ok(space) = disk_space(&path) {
            out.push(super::Volume { name: format!("Drive {}", letter as char), path, total: space.total, free: space.free });
        }
    }
    out
}

/// There is no chooser here yet, so folders are typed in.
pub fn pick_folder() -> Option<PathBuf> {
    None
}

pub fn map_root() -> PathBuf {
    let drive = std::env::var_os("SystemDrive").unwrap_or_else(|| "C:".into());
    let mut root = PathBuf::from(drive);
    root.push("\\");
    root
}
