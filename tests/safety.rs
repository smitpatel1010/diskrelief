//! Runs against the real filesystem in a throwaway folder. Each test attacks one safety promise.

use diskrelief::apply::{self, Action, Live, Method, Pick, Selection};
use diskrelief::dupes::{self, Options, ScanResult};
use diskrelief::platform;
use diskrelief::protect;
use diskrelief::scan::Progress;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);

fn sandbox() -> PathBuf {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let dir = base.join(format!("t{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    std::env::set_var("DISKRELIEF_STATE_DIR", base.join("state"));
    dir.canonicalize().unwrap()
}

fn put(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

/// Deterministic bytes that do not compress or repeat, so sizes stay real.
fn bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut hash = blake3::hash(&[seed]);
    while out.len() < len {
        out.extend_from_slice(hash.as_bytes());
        hash = blake3::hash(hash.as_bytes());
    }
    out.truncate(len);
    out
}

fn opts() -> Options {
    Options { min_file: 1, min_folder: 1, threads: 4, ..Options::default() }
}

fn scan(root: &Path) -> ScanResult {
    dupes::run(&[root.to_path_buf()], &opts(), &Progress::default())
}

fn plan_all(result: &ScanResult, method: Method) -> apply::Plan {
    apply::build_plan(result, &apply::default_selection(result), method)
}

fn run(plan: &apply::Plan) -> apply::Report {
    apply::execute(plan, &Live::default()).unwrap()
}

#[test]
fn finds_real_duplicates_only() {
    let d = sandbox();
    let same = bytes(1, 300_000);
    put(&d.join("a/one.bin"), &same);
    put(&d.join("b/two.bin"), &same);
    // Same size, differs only in the middle: prefix and suffix agree, full hash must not.
    let mut near = same.clone();
    near[150_000] ^= 1;
    put(&d.join("c/near.bin"), &near);
    put(&d.join("c/other.bin"), &bytes(2, 12_345));
    let r = scan(&d);
    assert_eq!(r.files.len(), 1);
    let paths: Vec<_> = r.files[0].members.iter().map(|m| m.path.file_name().unwrap().to_owned()).collect();
    assert!(paths.contains(&"one.bin".into()) && paths.contains(&"two.bin".into()));
    assert_eq!(r.files[0].members.len(), 2);
}

#[test]
fn hard_links_and_symlinks_are_not_duplicates() {
    let d = sandbox();
    let data = bytes(3, 50_000);
    put(&d.join("x/a.bin"), &data);
    fs::create_dir_all(d.join("y")).unwrap();
    fs::hard_link(d.join("x/a.bin"), d.join("y/link.bin")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(d.join("x/a.bin"), d.join("y/sym.bin")).unwrap();
    assert!(scan(&d).files.is_empty(), "one physical file has no duplicates");
}

#[test]
fn identical_folders_report_top_most_only() {
    let d = sandbox();
    for side in ["left", "right"] {
        put(&d.join(side).join("album/1.bin"), &bytes(4, 40_000));
        put(&d.join(side).join("album/deep/2.bin"), &bytes(5, 40_000));
        put(&d.join(side).join("3.bin"), &bytes(6, 40_000));
    }
    let r = scan(&d);
    assert_eq!(r.folders.len(), 1, "children of a matched folder are not reported again");
    assert_eq!(r.folders[0].kind, "identical");
    assert_eq!(r.folders[0].files, 3);
    assert!(r.files.is_empty(), "files inside matched folders are not double counted");
}

#[test]
fn one_unique_file_disqualifies_a_folder() {
    let d = sandbox();
    for side in ["p", "q"] {
        put(&d.join(side).join("same.bin"), &bytes(7, 40_000));
    }
    put(&d.join("q/extra.bin"), &bytes(8, 40_000));
    assert!(scan(&d).folders.is_empty());
}

#[test]
fn renamed_copies_match_loosely_and_are_not_preselected() {
    let d = sandbox();
    put(&d.join("one/a.bin"), &bytes(9, 40_000));
    put(&d.join("one/b.bin"), &bytes(10, 40_000));
    put(&d.join("two/renamed-a.bin"), &bytes(9, 40_000));
    put(&d.join("two/sub/renamed-b.bin"), &bytes(10, 40_000));
    let r = scan(&d);
    assert_eq!(r.folders.len(), 1);
    assert_eq!(r.folders[0].kind, "same_files");
    assert!(apply::default_selection(&r).folders.is_empty());
}

#[test]
fn repeated_content_does_not_fool_the_loose_digest() {
    // {x,x,x,y} and {x,y,y,y} would collide under XOR with set containment.
    let d = sandbox();
    let (x, y) = (bytes(11, 40_000), bytes(12, 40_000));
    for (i, data) in [&x, &x, &x, &y].iter().enumerate() {
        put(&d.join(format!("a/f{i}.bin")), data);
    }
    for (i, data) in [&x, &y, &y, &y].iter().enumerate() {
        put(&d.join(format!("b/g{i}.bin")), data);
    }
    assert!(scan(&d).folders.is_empty());
}

#[test]
fn junk_files_do_not_block_a_match() {
    let d = sandbox();
    for side in ["m", "n"] {
        put(&d.join(side).join("a.bin"), &bytes(13, 40_000));
        put(&d.join(side).join("b.bin"), &bytes(43, 40_000));
    }
    put(&d.join("m/.DS_Store"), &bytes(14, 4_096));
    let r = scan(&d);
    assert_eq!(r.folders.len(), 1);
    assert_eq!(r.folders[0].kind, "identical");
}

#[test]
fn nested_copy_with_a_twin_outside_survives_as_secondary_group() {
    // G1 = {/a, /c} and G2 = {/a/x, /c/x, /b/x}: /b/x is a real copy and must not be lost.
    let d = sandbox();
    for side in ["a", "c"] {
        put(&d.join(side).join("x/f.bin"), &bytes(15, 40_000));
        put(&d.join(side).join("x/g.bin"), &bytes(44, 40_000));
        put(&d.join(side).join("y.bin"), &bytes(16, 40_000));
    }
    put(&d.join("b/x/f.bin"), &bytes(15, 40_000));
    put(&d.join("b/x/g.bin"), &bytes(44, 40_000));
    put(&d.join("b/z.bin"), &bytes(17, 40_000));
    let r = scan(&d);
    let secondary = r.folders.iter().find(|g| g.members.iter().any(|m| m.path.ends_with("b/x")));
    let secondary = secondary.expect("the copy at b/x must be reported");
    let b = secondary.members.iter().find(|m| m.path.ends_with("b/x")).unwrap();
    assert!(b.deletable);
    assert_eq!(secondary.members.iter().filter(|m| m.deletable).count(), 1);
}

#[test]
fn folder_is_never_a_copy_of_its_own_only_child() {
    let d = sandbox();
    put(&d.join("wrap/inner/f.bin"), &bytes(18, 40_000));
    put(&d.join("wrap/inner/g.bin"), &bytes(46, 40_000));
    put(&d.join("elsewhere/f.bin"), &bytes(18, 40_000));
    put(&d.join("elsewhere/g.bin"), &bytes(46, 40_000));
    let r = scan(&d);
    assert!(!r.folders.is_empty());
    for g in &r.folders {
        for a in &g.members {
            for b in &g.members {
                assert!(a.path == b.path || !a.path.starts_with(&b.path), "{:?} is inside {:?}", a.path, b.path);
            }
        }
    }
}

#[test]
fn a_keeper_can_never_be_a_victim() {
    let d = sandbox();
    put(&d.join("k/a.bin"), &bytes(19, 40_000));
    put(&d.join("v/a.bin"), &bytes(19, 40_000));
    let stamp = platform::stamp(&d.join("k/a.bin")).unwrap();
    let (x, y) = (d.join("k/a.bin"), d.join("v/a.bin"));
    // Two actions that would each keep the other: at least one must be refused.
    let actions = vec![
        Action::DupFile { target: x.clone(), keeper: y.clone(), target_stamp: stamp, keeper_stamp: stamp, bytes: 1 },
        Action::DupFile { target: y, keeper: x, target_stamp: stamp, keeper_stamp: stamp, bytes: 1 },
    ];
    let mut dropped = Vec::new();
    assert!(apply::validate(actions, &mut dropped).is_empty());
    assert_eq!(dropped.len(), 2);
}

#[test]
fn keeper_inside_a_folder_being_removed_is_refused() {
    let d = sandbox();
    put(&d.join("big/a.bin"), &bytes(20, 40_000));
    put(&d.join("twin/a.bin"), &bytes(20, 40_000));
    put(&d.join("loose/a.bin"), &bytes(20, 40_000));
    let s = platform::stamp(&d.join("big/a.bin")).unwrap();
    let actions = vec![
        Action::DupDir { target: d.join("big"), keeper: d.join("twin"), bytes: 1 },
        Action::DupFile { target: d.join("loose/a.bin"), keeper: d.join("big/a.bin"), target_stamp: s, keeper_stamp: s, bytes: 1 },
    ];
    let mut dropped = Vec::new();
    let kept = apply::validate(actions, &mut dropped);
    assert_eq!(kept.len(), 1);
    assert!(matches!(kept[0], Action::DupDir { .. }));
}

#[test]
fn delete_keeps_the_keeper_and_every_unique_byte() {
    let d = sandbox();
    let data = bytes(21, 80_000);
    put(&d.join("a/f.bin"), &data);
    put(&d.join("b/f2.bin"), &data);
    put(&d.join("c/f3.bin"), &data);
    put(&d.join("c/unique.bin"), &bytes(22, 80_000));
    let r = scan(&d);
    let report = run(&plan_all(&r, Method::Delete));
    assert_eq!(report.done, 2);
    let left = ["a/f.bin", "b/f2.bin", "c/f3.bin"].iter().filter(|p| d.join(p).exists()).count();
    assert_eq!(left, 1);
    assert!(d.join("c/unique.bin").exists());
}

#[test]
fn a_file_edited_after_the_scan_is_left_alone() {
    let d = sandbox();
    put(&d.join("a/f.bin"), &bytes(23, 80_000));
    put(&d.join("b/f.bin"), &bytes(23, 80_000));
    put(&d.join("z/g.bin"), &bytes(24, 80_000));
    let r = scan(&d);
    let plan = plan_all(&r, Method::Delete);
    let Action::DupFile { target, .. } = &plan.actions[0] else { panic!() };
    put(target, &bytes(25, 80_000));
    let report = run(&plan);
    assert_eq!(report.done, 0);
    assert_eq!(fs::read(target).unwrap(), bytes(25, 80_000));
}

#[test]
fn same_size_edit_that_preserves_mtime_is_caught_by_byte_compare() {
    // The fclones #84 data-loss case: stat alone cannot see this.
    let d = sandbox();
    let (a, b) = (d.join("a/f.bin"), d.join("b/f.bin"));
    put(&a, &bytes(26, 80_000));
    put(&b, &bytes(26, 80_000));
    put(&d.join("z/g.bin"), &bytes(27, 80_000));
    let r = scan(&d);
    let plan = plan_all(&r, Method::Delete);
    let Action::DupFile { target, .. } = &plan.actions[0] else { panic!() };
    let keep_time = fs::metadata(target).unwrap().modified().unwrap();
    let mut edited = bytes(26, 80_000);
    edited[40_000] ^= 1;
    fs::write(target, &edited).unwrap();
    let f = fs::OpenOptions::new().write(true).open(target).unwrap();
    f.set_modified(keep_time).unwrap();
    drop(f);
    let report = run(&plan);
    assert_eq!(report.done, 0);
    assert!(target.exists());
}

#[test]
fn a_folder_that_gained_a_file_is_left_alone() {
    let d = sandbox();
    for side in ["a", "b"] {
        put(&d.join(side).join("f.bin"), &bytes(28, 80_000));
        put(&d.join(side).join("g.bin"), &bytes(45, 80_000));
    }
    let r = scan(&d);
    let plan = plan_all(&r, Method::Delete);
    let Action::DupDir { target, .. } = plan.actions[0].clone() else { panic!("expected a folder action") };
    put(&target.join("new.txt"), b"written after the scan");
    assert_eq!(run(&plan).done, 0);
    assert!(target.join("new.txt").exists());
}

#[test]
fn a_keeper_that_vanished_stops_the_action() {
    let d = sandbox();
    put(&d.join("a/f.bin"), &bytes(29, 80_000));
    put(&d.join("b/f.bin"), &bytes(29, 80_000));
    put(&d.join("z/g.bin"), &bytes(30, 80_000));
    let r = scan(&d);
    let plan = plan_all(&r, Method::Delete);
    let Action::DupFile { target, keeper, .. } = plan.actions[0].clone() else { panic!() };
    fs::remove_file(&keeper).unwrap();
    assert_eq!(run(&plan).done, 0);
    assert!(target.exists(), "the last copy must survive");
}

#[test]
#[cfg(unix)]
fn a_parent_swapped_for_a_symlink_is_refused() {
    let d = sandbox();
    put(&d.join("real/f.bin"), &bytes(31, 80_000));
    std::os::unix::fs::symlink(d.join("real"), d.join("swapped")).unwrap();
    assert!(protect::never_act(&d.join("swapped/f.bin")).unwrap().contains("symlink"));
}

#[test]
fn protected_places_are_refused() {
    let home = diskrelief::util::home();
    for bad in [
        home.clone(),
        home.join("Documents"),
        home.join("Library/Keychains/login.keychain-db"),
        home.join(".ssh/id_rsa"),
        home.join(".claude/projects/x/memory/note.md"),
        home.join("Pictures/Photos Library.photoslibrary/database/Photos.sqlite"),
        home.join("Code/Project/.git/config"),
        home.join("Apps/Foo.app/Contents/Info.plist"),
    ] {
        assert!(protect::never_act(&bad).is_some(), "{bad:?} should be refused");
    }
    #[cfg(target_os = "macos")]
    for bad in ["/System/Library/Foo", "/Applications/Foo.app", "/usr/lib/x"] {
        assert!(protect::never_act(Path::new(bad)).is_some(), "{bad} should be refused");
    }
}

#[test]
fn files_inside_repos_and_apps_are_not_loose_duplicates() {
    let d = sandbox();
    let data = bytes(32, 40_000);
    put(&d.join("repo/.git/config"), b"x");
    put(&d.join("repo/lib.bin"), &data);
    put(&d.join("Foo.app/Contents/lib.bin"), &data);
    put(&d.join("plain/lib.bin"), &data);
    let r = scan(&d);
    assert!(r.files.is_empty(), "a single loose copy is not a duplicate group");
}

#[test]
fn whole_repo_copies_match_as_one_unit() {
    let d = sandbox();
    for side in ["one", "two"] {
        put(&d.join(side).join("proj/.git/config"), b"[core]");
        put(&d.join(side).join("proj/src/main.rs"), &bytes(33, 40_000));
    }
    put(&d.join("one/unique.bin"), &bytes(34, 4_000));
    put(&d.join("two/unique2.bin"), &bytes(35, 4_000));
    let r = scan(&d);
    assert_eq!(r.folders.len(), 1);
    assert!(r.folders[0].members.iter().all(|m| m.path.ends_with("proj")));
}

#[test]
fn rebuildable_folders_are_not_walked() {
    let d = sandbox();
    put(&d.join("p1/node_modules/x/index.js"), &bytes(36, 40_000));
    put(&d.join("p2/node_modules/x/index.js"), &bytes(36, 40_000));
    let r = scan(&d);
    assert_eq!(r.stats.rebuildable_trees, 2);
    assert!(r.files.is_empty());
}

#[test]
fn a_scan_root_is_never_offered_for_removal() {
    let d = sandbox();
    for side in ["r1", "r2"] {
        put(&d.join(side).join("f.bin"), &bytes(37, 40_000));
        put(&d.join(side).join("g.bin"), &bytes(47, 40_000));
    }
    let r = dupes::run(&[d.join("r1"), d.join("r2")], &opts(), &Progress::default());
    assert!(r.folders.iter().all(|g| g.members.iter().all(|m| !m.deletable)));
    assert!(apply::default_selection(&r).folders.iter().all(|p| p.remove.is_empty()));
}

#[test]
fn overlapping_roots_do_not_match_a_folder_against_itself() {
    let d = sandbox();
    put(&d.join("a/f.bin"), &bytes(38, 40_000));
    let r = dupes::run(&[d.clone(), d.join("a")], &opts(), &Progress::default());
    assert!(r.files.is_empty() && r.folders.is_empty());
}

#[test]
fn odd_names_survive() {
    let d = sandbox();
    let data = bytes(39, 40_000);
    let names = ["sp ace.bin", "quo'te\".bin", "new\nline.bin", "naïve-é.bin", "日本語.bin", "back\\slash.bin"];
    for n in names {
        put(&d.join("odd").join(n), &data);
    }
    let r = scan(&d);
    assert_eq!(r.files[0].members.len(), names.len());
    assert_eq!(run(&plan_all(&r, Method::Delete)).done as usize, names.len() - 1);
}

#[test]
fn empty_files_and_empty_folders_are_not_findings() {
    let d = sandbox();
    put(&d.join("a/empty1"), b"");
    put(&d.join("b/empty2"), b"");
    fs::create_dir_all(d.join("c/d/e")).unwrap();
    fs::create_dir_all(d.join("f/g/h")).unwrap();
    let r = scan(&d);
    assert!(r.files.is_empty() && r.folders.is_empty());
}

#[test]
fn plan_files_round_trip_and_reject_path_tricks() {
    let d = sandbox();
    put(&d.join("a/f.bin"), &bytes(40, 40_000));
    put(&d.join("b/f.bin"), &bytes(40, 40_000));
    let plan = plan_all(&scan(&d), Method::Trash);
    apply::save_plan(&plan).unwrap();
    assert_eq!(apply::load_plan(&plan.id).unwrap().actions.len(), plan.actions.len());
    assert!(apply::load_plan("../../etc/passwd").is_err());
}

#[test]
fn a_selection_cannot_remove_the_keeper() {
    let d = sandbox();
    put(&d.join("a/f.bin"), &bytes(41, 40_000));
    put(&d.join("b/g.bin"), &bytes(41, 40_000));
    put(&d.join("z/h.bin"), &bytes(42, 40_000));
    let r = scan(&d);
    let sel = Selection { files: vec![Pick { group: r.files[0].id, keeper: 0, remove: vec![0, 1] }], ..Selection::default() };
    let plan = apply::build_plan(&r, &sel, Method::Delete);
    assert_eq!(plan.actions.len(), 1);
    run(&plan);
    assert_eq!(["a/f.bin", "b/g.bin"].iter().filter(|p| d.join(p).exists()).count(), 1);
}

#[test]
fn a_user_pick_is_refused_in_protected_places_and_when_changed() {
    let d = sandbox();
    put(&d.join("big.bin"), &bytes(56, 4_000));
    let stamp = platform::stamp(&d.join("big.bin")).unwrap();
    let protected = diskrelief::util::home().join("Library/Keychains/x");
    let mut dropped = Vec::new();
    let kept = apply::validate(vec![Action::UserTrash { target: protected, stamp, keeper: None, bytes: 1 }], &mut dropped);
    assert!(kept.is_empty() && dropped.len() == 1);

    put(&d.join("big.bin"), &bytes(57, 4_001));
    let plan = apply::Plan {
        id: diskrelief::util::new_id(),
        created: 0,
        method: Method::Delete,
        actions: vec![Action::UserTrash { target: d.join("big.bin"), stamp, keeper: None, bytes: 1 }],
        dropped: Vec::new(),
    };
    assert_eq!(run(&plan).done, 0);
    assert!(d.join("big.bin").exists());
}

#[cfg(target_os = "macos")]
mod apfs {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn clones_already_sharing_blocks_show_no_saving() {
        let d = sandbox();
        put(&d.join("a/big.bin"), &bytes(50, 2_000_000));
        fs::create_dir_all(d.join("b")).unwrap();
        assert!(Command::new("cp").args(["-c"]).arg(d.join("a/big.bin")).arg(d.join("b/big.bin")).status().unwrap().success());
        let info = platform::clone_info(&d.join("b/big.bin")).expect("clone data on APFS");
        assert_eq!(info.private_size, 0, "a fresh clone has no private bytes");
        let r = dupes::run(&[d.join("a"), d.join("b")], &opts(), &Progress::default());
        assert!(r.files[0].already_shared);
        assert_eq!(r.files[0].reclaim, 0);
    }

    #[test]
    fn clone_replace_keeps_paths_bytes_and_metadata() {
        let d = sandbox();
        let data = bytes(51, 2_000_000);
        let (keeper, target) = (d.join("a/k.bin"), d.join("b/t.bin"));
        put(&keeper, &data);
        put(&target, &data);
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Command::new("xattr").args(["-w", "user.note", "keep me"]).arg(&target).status().unwrap().success());
        let old = fs::File::options().write(true).open(&target).unwrap();
        let when = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        old.set_modified(when).unwrap();
        drop(old);
        put(&d.join("z/other.bin"), &bytes(52, 1000));

        let r = dupes::run(&[d.join("a"), d.join("b"), d.join("z")], &opts(), &Progress::default());
        let mut plan = plan_all(&r, Method::Clone);
        let Action::DupFile { target: planned, .. } = &plan.actions[0] else { panic!() };
        let swapped_target = planned.clone();
        plan.method = Method::Clone;
        let report = run(&plan);
        assert_eq!(report.cloned, 1, "skipped: {:?}", report.skipped);

        let survivor = if swapped_target == target { &target } else { &keeper };
        assert_eq!(fs::read(&keeper).unwrap(), data);
        assert_eq!(fs::read(&target).unwrap(), data);
        let info = platform::clone_info(survivor).unwrap();
        assert_eq!(info.private_size, 0, "blocks are shared after the swap");
        let names: Vec<_> = fs::read_dir(survivor.parent().unwrap()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(names.len(), 1, "no temp file left behind: {names:?}");
        if swapped_target == target {
            assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o640);
            assert_eq!(fs::metadata(&target).unwrap().modified().unwrap(), when);
            let out = Command::new("xattr").args(["-p", "user.note"]).arg(&target).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "keep me");
        }
    }

    #[test]
    fn clone_gate_refuses_hard_links_and_locked_files() {
        let d = sandbox();
        put(&d.join("a"), &bytes(53, 500_000));
        put(&d.join("b"), &bytes(53, 500_000));
        fs::hard_link(d.join("b"), d.join("c")).unwrap();
        assert_eq!(platform::clone_gate(&d.join("a"), &d.join("b")).unwrap(), "target has hard links");
        fs::remove_file(d.join("c")).unwrap();
        assert!(platform::clone_gate(&d.join("a"), &d.join("b")).is_none());
        assert!(Command::new("chflags").arg("uchg").arg(d.join("b")).status().unwrap().success());
        assert_eq!(platform::clone_gate(&d.join("a"), &d.join("b")).unwrap(), "file is locked");
        Command::new("chflags").arg("nouchg").arg(d.join("b")).status().unwrap();
    }

    #[test]
    fn compressed_files_are_refused_for_cloning() {
        let d = sandbox();
        let text = vec![b'a'; 2_000_000];
        put(&d.join("src/x.txt"), &text);
        let made = Command::new("ditto").arg("--hfsCompression").arg(d.join("src")).arg(d.join("dst")).status().unwrap();
        assert!(made.success());
        put(&d.join("plain.txt"), &text);
        let why = platform::clone_gate(&d.join("plain.txt"), &d.join("dst/x.txt"));
        assert!(why.as_deref().map_or(false, |w| w.contains("compressed")), "got {why:?}");
    }

    #[test]
    fn trash_undo_and_free_work_on_this_session_only() {
        let d = sandbox();
        put(&d.join("a/keep.bin"), &bytes(54, 300_000));
        put(&d.join("b/copy.bin"), &bytes(54, 300_000));
        put(&d.join("c/other.bin"), &bytes(55, 300_000));
        let r = scan(&d);
        let plan = plan_all(&r, Method::Trash);
        let Action::DupFile { target, .. } = plan.actions[0].clone() else { panic!() };
        let report = run(&plan);
        assert_eq!(report.in_trash_items, 1);
        assert!(!target.exists());

        let (restored, problems) = apply::undo(&plan.id).unwrap();
        assert_eq!((restored, problems.len()), (1, 0), "{problems:?}");
        assert_eq!(fs::read(&target).unwrap(), bytes(54, 300_000));

        // Second round: free for real. Without Full Disk Access macOS may refuse this,
        // which must surface as a reported problem and leave the item restorable.
        let r2 = scan(&d);
        let plan2 = plan_all(&r2, Method::Trash);
        run(&plan2);
        let (freed, _, problems) = apply::free(&plan2.id).unwrap();
        if freed == 0 {
            assert!(!problems.is_empty());
            apply::undo(&plan2.id).unwrap();
        }
    }

    /// A small uncompressed picture of soft random blocks, so resizing keeps its structure.
    fn write_bmp(path: &Path, seed: u8) {
        let (w, h) = (640u32, 480u32);
        let row = (w * 3) as usize;
        let mut out = Vec::new();
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&(54 + row as u32 * h).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0]);
        out.extend_from_slice(&w.to_le_bytes());
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&[1, 0, 24, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&(row as u32 * h).to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        let blocks = bytes(seed, 64);
        let noise = bytes(seed.wrapping_add(100), (w * h) as usize);
        for y in 0..h {
            for x in 0..w {
                let n = noise[(y * w + x) as usize] / 6;
                let v = blocks[((y / 60) * 8 + (x / 80)) as usize].saturating_sub(n);
                out.extend_from_slice(&[v, v / 2, 255 - v]);
            }
        }
        put(path, &out);
    }

    fn sips(args: &[&str], from: &Path, to: &Path) {
        let ok = Command::new("sips").args(args).arg(from).arg("--out").arg(to).output().unwrap();
        assert!(ok.status.success());
    }

    #[test]
    fn resized_photos_match_but_exact_and_different_ones_do_not() {
        let d = sandbox();
        let src = d.join("src.bmp");
        write_bmp(&src, 60);
        write_bmp(&d.join("other.bmp"), 61);
        fs::create_dir_all(d.join("p")).unwrap();
        sips(&["-s", "format", "jpeg"], &src, &d.join("p/full.jpg"));
        sips(&["-s", "format", "jpeg", "-Z", "300"], &src, &d.join("p/small.jpg"));
        sips(&["-s", "format", "png", "-Z", "200"], &src, &d.join("p/tiny.png"));
        sips(&["-s", "format", "jpeg"], &d.join("other.bmp"), &d.join("p/different.jpg"));
        fs::remove_file(&src).unwrap();
        fs::remove_file(d.join("other.bmp")).unwrap();

        let a = platform::image_media(&d.join("p/full.jpg")).expect("decoded");
        assert_eq!((a.width, a.height), (640, 480));
        let o = Options { similar: true, ..opts() };
        let r = dupes::run(&[d.join("p")], &o, &Progress::default());
        assert_eq!(r.media.len(), 1, "one look-alike group");
        let names: Vec<_> = r.media[0].members.iter().map(|m| m.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(!names.contains(&"different.jpg".to_string()));
        assert_eq!(names[0], "full.jpg", "the largest version is suggested as the keeper");
        assert!(r.files.is_empty(), "look-alikes are never reported as exact duplicates");
        assert!(apply::default_selection(&r).media.is_empty(), "never selected automatically");
    }

    #[test]
    fn look_alike_removal_goes_to_trash_even_on_a_delete_plan() {
        let d = sandbox();
        let src = d.join("src.bmp");
        write_bmp(&src, 62);
        fs::create_dir_all(d.join("p")).unwrap();
        sips(&["-s", "format", "jpeg"], &src, &d.join("p/full.jpg"));
        sips(&["-s", "format", "jpeg", "-Z", "300"], &src, &d.join("p/small.jpg"));
        fs::remove_file(&src).unwrap();
        let o = Options { similar: true, ..opts() };
        let r = dupes::run(&[d.join("p")], &o, &Progress::default());
        let sel = Selection { media: vec![Pick { group: r.media[0].id, keeper: 0, remove: vec![1] }], ..Selection::default() };
        let plan = apply::build_plan(&r, &sel, Method::Delete);
        let report = run(&plan);
        assert_eq!(report.in_trash_items, 1);
        assert!(d.join("p/full.jpg").exists());
        apply::undo(&plan.id).unwrap();
        assert!(d.join("p/small.jpg").exists());
    }
}
