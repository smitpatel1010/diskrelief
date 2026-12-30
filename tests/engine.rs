//! Attacks the comparison engine: exact boundaries, stopped scans, huge groups, remembered hashes
//! and the new finds. Everything runs on made-up files in a throwaway folder.

use diskrelief::apply;
use diskrelief::cache;
use diskrelief::config::Config;
use diskrelief::dupes::{self, Options, ScanResult};
use diskrelief::scan::{Filter, Progress};
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

static NEXT: AtomicU32 = AtomicU32::new(0);

fn sandbox() -> PathBuf {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let dir = base.join(format!("e{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    std::env::set_var("DISKRELIEF_STATE_DIR", base.join("engine-state"));
    dir.canonicalize().unwrap()
}

fn put(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut hash = blake3::hash(&[seed]);
    while out.len() < len {
        out.extend_from_slice(hash.as_bytes());
        hash = blake3::hash(hash.as_bytes());
    }
    out.truncate(len);
    out
}

fn age(path: &Path, days: u64) {
    let when = SystemTime::now() - Duration::from_secs(days * 86_400);
    fs::File::options().write(true).open(path).unwrap().set_modified(when).unwrap();
}

fn opts() -> Options {
    Options { min_file: 1, min_folder: 1, threads: 4, ..Options::default() }
}

fn scan_with(root: &Path, options: &Options) -> ScanResult {
    dupes::run(&[root.to_path_buf()], options, &Progress::default())
}

/// A file that takes no disk space, with chosen bytes at chosen offsets.
fn sparse(path: &Path, size: u64, marks: &[(u64, u8)]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut f = fs::File::create(path).unwrap();
    f.set_len(size).unwrap();
    for (at, byte) in marks {
        f.seek(SeekFrom::Start(*at)).unwrap();
        f.write_all(&[*byte]).unwrap();
    }
}

#[test]
fn one_changed_byte_is_found_at_every_size_boundary() {
    let root = sandbox();
    let sizes = [1, 100, 16_383, 16_384, 16_385, 65_536, 65_537, 1 << 20, (1 << 20) + 1, 8 << 20, (8 << 20) + 1];
    for (i, size) in sizes.iter().enumerate() {
        let data = bytes(i as u8, *size);
        let mut other = data.clone();
        other[size / 2] ^= 1;
        put(&root.join(format!("s{i}/a.bin")), &data);
        put(&root.join(format!("s{i}/copy/b.bin")), &data);
        put(&root.join(format!("s{i}/other/c.bin")), &other);
    }
    let result = scan_with(&root, &Options { folders: false, ..opts() });
    assert_eq!(result.files.len(), sizes.len());
    for g in &result.files {
        assert_eq!(g.members.len(), 2, "{:?}", g.members[0].path);
        assert!(g.members.iter().all(|m| !m.path.ends_with("c.bin")), "a file one byte different is not a copy");
    }
}

#[test]
fn a_difference_past_every_early_check_still_counts() {
    let root = sandbox();
    let size = 300 << 20;
    // Same opening and same ending; they differ only deep in the middle, past two read steps.
    sparse(&root.join("a/1.bin"), size, &[(0, 7), (290 << 20, 1), (size - 1, 9)]);
    sparse(&root.join("b/2.bin"), size, &[(0, 7), (290 << 20, 2), (size - 1, 9)]);
    sparse(&root.join("c/3.bin"), size, &[(0, 7), (290 << 20, 1), (size - 1, 9)]);
    let result = scan_with(&root, &Options { folders: false, ..opts() });
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.files[0].members.len(), 2);
    assert!(result.files[0].members.iter().all(|m| !m.path.ends_with("2.bin")));
}

#[test]
fn stopping_mid_file_never_calls_a_shared_opening_a_match() {
    let root = sandbox();
    let size = 3u64 << 30;
    sparse(&root.join("a.bin"), size, &[(0, 1), (size - (1 << 20), 1), (size - 1, 3)]);
    sparse(&root.join("b.bin"), size, &[(0, 1), (size - (1 << 20), 2), (size - 1, 3)]);
    let progress = Arc::new(Progress::default());
    let (p, r) = (progress.clone(), root.clone());
    let worker = std::thread::spawn(move || dupes::run(&[r], &Options { folders: false, ..opts() }, &p));
    while progress.hashed.load(Ordering::Relaxed) < 2 << 20 && !worker.is_finished() {
        std::thread::yield_now();
    }
    progress.cancel.store(true, Ordering::Relaxed);
    let result = worker.join().unwrap();
    assert!(result.files.is_empty(), "these two differ, and the scan never read that far");
    assert!(!result.complete);
}

#[test]
fn a_set_larger_than_the_open_file_limit_is_still_compared() {
    let root = sandbox();
    let data = bytes(1, 20_000);
    for i in 0..300 {
        put(&root.join(format!("many/f{i}.bin")), &data);
    }
    let bin = env!("CARGO_BIN_EXE_diskrelief");
    let script = format!("ulimit -n 64; exec '{bin}' dupes '{}' --min-mb 0 --json", root.display());
    let out = Command::new("/bin/sh").arg("-c").arg(script).env("DISKRELIEF_STATE_DIR", root.join("state")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let result: ScanResult = serde_json::from_str(text.lines().next().unwrap_or("")).unwrap();
    assert!(result.complete, "no file should fail to open");
    assert_eq!(result.files[0].members.len() + result.folders.len(), 300);
}

#[test]
fn a_very_large_group_is_handled_quickly() {
    let root = sandbox();
    let data = bytes(2, 40);
    for i in 0..6000 {
        put(&root.join(format!("d{}/f{i}.bin", i % 50)), &data);
    }
    let started = std::time::Instant::now();
    let result = scan_with(&root, &Options { folders: false, ..opts() });
    assert_eq!(result.files[0].members.len(), 6000);
    assert!(started.elapsed() < Duration::from_secs(30), "took {:?}", started.elapsed());
}

#[test]
fn hard_links_stay_one_file_alongside_a_real_copy() {
    let root = sandbox();
    let data = bytes(3, 4000);
    put(&root.join("a/one.bin"), &data);
    fs::create_dir_all(root.join("b")).unwrap();
    fs::hard_link(root.join("a/one.bin"), root.join("b/link.bin")).unwrap();
    put(&root.join("c/copy.bin"), &data);
    let result = scan_with(&root, &Options { folders: false, ..opts() });
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.files[0].members.len(), 3);
    assert!(result.files[0].members.iter().any(|m| m.note.as_deref() == Some("same file as another entry")));
}

#[test]
fn one_folder_under_two_names_is_never_its_own_duplicate() {
    let root = sandbox();
    put(&root.join("real/a.bin"), &bytes(4, 5000));
    put(&root.join("real/b.bin"), &bytes(5, 5000));
    assert!(apply::verify_tree(&root.join("real"), &root.join("real")).is_err());
    std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
    let result = dupes::run(&[root.join("real"), root.join("alias")], &opts(), &Progress::default());
    assert!(result.files.is_empty() && result.folders.is_empty());
}

#[test]
fn remembered_hashes_skip_reading_and_notice_changes() {
    let root = sandbox();
    let data = bytes(6, 2 << 20);
    put(&root.join("a/1.bin"), &data);
    put(&root.join("b/2.bin"), &data);
    // Same opening and ending, so it is read to the end, and matches nothing.
    let mut loner = data.clone();
    loner[3 << 19] ^= 1;
    put(&root.join("d/loner.bin"), &loner);
    let options = Options { folders: false, use_cache: true, ..opts() };
    let first = scan_with(&root, &options);
    assert_eq!(first.files.len(), 1);
    assert!(first.stats.hashed_bytes >= 6 << 20);

    let second = scan_with(&root, &options);
    assert_eq!(second.files.len(), 1, "a remembered match is still a match");
    assert_eq!(second.stats.hashed_bytes, 0, "nothing changed, so nothing is read");
    assert_eq!(second.stats.cache_hits, 3);

    // A new copy must match files it was never read alongside.
    put(&root.join("c/3.bin"), &data);
    let third = scan_with(&root, &options);
    assert_eq!(third.files[0].members.len(), 3);

    // Same size, different content: the old hash must not be trusted.
    let mut edited = data.clone();
    edited[1 << 20] ^= 1;
    put(&root.join("b/2.bin"), &edited);
    let later = SystemTime::now() + Duration::from_secs(5);
    fs::File::options().write(true).open(root.join("b/2.bin")).unwrap().set_modified(later).unwrap();
    let fourth = scan_with(&root, &options);
    assert_eq!(fourth.files[0].members.len(), 2);
    assert!(fourth.files[0].members.iter().all(|m| !m.path.ends_with("2.bin")));
}

#[test]
fn a_damaged_cache_is_ignored() {
    let root = sandbox();
    let state = root.join("state");
    fs::create_dir_all(&state).unwrap();
    let data = bytes(7, 2 << 20);
    put(&root.join("x/1.bin"), &data);
    put(&root.join("y/2.bin"), &data);
    let options = Options { folders: false, use_cache: true, ..opts() };
    assert_eq!(scan_with(root.join("x").parent().unwrap(), &options).files.len(), 1);
    let mut f = fs::OpenOptions::new().append(true).open(cache::path()).unwrap();
    f.write_all(b"{\"p\":\"half a line").unwrap();
    drop(f);
    assert_eq!(scan_with(&root, &options).files.len(), 1);
}

#[test]
fn reference_folders_always_keep_their_copy() {
    let root = sandbox();
    let data = bytes(8, 3000);
    put(&root.join("zz/archive/deep/down/master.bin"), &data);
    put(&root.join("a.bin"), &data);
    let options = Options { reference: vec![root.join("zz/archive")], folders: false, ..opts() };
    let result = scan_with(&root, &options);
    let m = &result.files[0].members;
    assert!(m[0].path.ends_with("master.bin") && m[0].keeper && !m[0].deletable);
    assert!(m[1].deletable);

    put(&root.join("zz/archive/other/master2.bin"), &data);
    fs::remove_file(root.join("a.bin")).unwrap();
    assert!(scan_with(&root, &options).files.is_empty(), "nothing here may be removed, so nothing to show");
}

#[test]
fn exclusions_leave_out_folders_and_names() {
    let root = sandbox();
    let data = bytes(9, 3000);
    put(&root.join("keep/a.bin"), &data);
    put(&root.join("keep/b.bin"), &data);
    put(&root.join("skipme/c.bin"), &data);
    put(&root.join("keep/d.tmpx"), &data);
    let filter = Filter::from_patterns(&[root.join("skipme").display().to_string(), "*.tmpx".into()], 0);
    let result = scan_with(&root, &Options { filter, folders: false, ..opts() });
    assert_eq!(result.files[0].members.len(), 2);
}

#[test]
fn quick_mode_keeps_only_big_files_but_empty_folders_stay_honest() {
    let root = sandbox();
    let big = bytes(10, 2 << 20);
    put(&root.join("a/big.bin"), &big);
    put(&root.join("b/big.bin"), &big);
    put(&root.join("c/small.txt"), b"not empty");
    fs::create_dir_all(root.join("d/really/empty")).unwrap();
    let filter = Filter { keep_min: 1 << 20, ..Filter::default() };
    let result = scan_with(&root, &Options { min_file: 1 << 20, filter, folders: false, ..Options::default() });
    assert_eq!(result.files.len(), 1);
    let empties: Vec<_> = result.extras.empty_folders.iter().map(|x| x.path.clone()).collect();
    assert_eq!(empties, vec![root.join("d")], "c holds a small file, so it is not empty");
}

#[test]
fn tidy_finds_are_right_and_never_preselected() {
    let root = sandbox();
    put(&root.join("work/empty.txt"), b"");
    put(&root.join("work/__init__.py"), b"");
    put(&root.join("work/old.crdownload"), b"partial");
    put(&root.join("work/new.crdownload"), b"partial");
    put(&root.join("work/old-big.bin"), &bytes(11, 3 << 20));
    put(&root.join("work/new-big.bin"), &bytes(12, 3 << 20));
    put(&root.join("repo/.git/config"), b"x");
    put(&root.join("repo/empty-in-repo.txt"), b"");
    fs::create_dir_all(root.join("work/hollow/inner")).unwrap();
    std::os::unix::fs::symlink(root.join("gone"), root.join("work/dead")).unwrap();
    age(&root.join("work/old.crdownload"), 30);
    age(&root.join("work/old-big.bin"), 800);
    let result = scan_with(&root, &Options { large_min: 1 << 20, ..opts() });
    let x = &result.extras;
    let names =
        |l: &[diskrelief::extras::Loose]| l.iter().map(|i| i.path.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>();
    assert_eq!(names(&x.empty_files), ["empty.txt"]);
    assert_eq!(names(&x.leftovers), ["old.crdownload"]);
    assert_eq!(names(&x.forgotten), ["old-big.bin"]);
    assert_eq!(names(&x.empty_folders), ["hollow"]);
    assert_eq!(names(&x.broken_links), ["dead"]);
    assert!(apply::default_selection(&result).extras.is_empty());

    // A pick is by list and position, and always goes to the Trash.
    let selection = apply::Selection {
        extras: vec![apply::ExtraPick { list: "forgotten".into(), index: 0 }, apply::ExtraPick { list: "nonsense".into(), index: 0 }],
        ..apply::Selection::default()
    };
    let plan = apply::build_plan(&result, &selection, apply::Method::Delete);
    assert_eq!(plan.actions.len(), 1);
    assert!(matches!(plan.actions[0], apply::Action::UserTrash { .. }));
}

#[test]
fn a_stopped_walk_never_reports_unvisited_folders_as_empty() {
    let root = sandbox();
    put(&root.join("a/b/c.txt"), b"here");
    let progress = Progress::default();
    progress.cancel.store(true, Ordering::Relaxed);
    let result = dupes::run(&[root], &opts(), &progress);
    assert!(result.extras.empty_folders.is_empty());
}

#[test]
fn pieces_of_close_fingerprints_always_overlap() {
    use diskrelief::similar::bands;
    for seed in 0..2000u32 {
        let hash = u64::from_le_bytes(blake3::hash(&seed.to_le_bytes()).as_bytes()[..8].try_into().unwrap());
        for distance in [5u32, 8] {
            let mut other = hash;
            for bit in 0..distance {
                let spot = blake3::hash(&(seed, bit).0.to_le_bytes()).as_bytes()[bit as usize] as u32 + bit * 7;
                other ^= 1u64 << (spot % 64);
            }
            let (a, b) = (bands(hash, distance), bands(other, distance));
            if (hash ^ other).count_ones() <= distance {
                assert!(a.iter().zip(&b).any(|(x, y)| x == y));
            }
        }
    }
}

#[test]
fn settings_survive_bad_input() {
    let root = sandbox();
    let bad = Config {
        drive_speed: "warp".into(),
        theme: "<script>".into(),
        method: "shred".into(),
        old_after_days: 0,
        exclude: vec!["  ".into(), "ok".into()],
        ..Config::default()
    }
    .cleaned();
    assert_eq!((bad.drive_speed.as_str(), bad.theme.as_str(), bad.method.as_str()), ("auto", "auto", "trash"));
    assert_eq!(bad.old_after_days, 1);
    assert_eq!(bad.exclude, ["ok"]);
    let file = root.join("private/sub/file.json");
    diskrelief::util::write_private(&file, b"{}").unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(file.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
}
