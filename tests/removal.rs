//! Every way a file can be removed, put back or left half-done, attacked one at a time.
//! Runs only on made-up files in a throwaway folder.

use diskrelief::apply::{self, Action, Live, Method, Pick, Plan, Selection};
use diskrelief::dupes::{self, Options, ScanResult};
use diskrelief::platform;
use diskrelief::protect;
use diskrelief::scan::Progress;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_diskrelief");
static NEXT: AtomicU32 = AtomicU32::new(0);

fn state() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("removal-state")
}

fn sandbox() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("r{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    std::env::set_var("DISKRELIEF_STATE_DIR", state());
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

fn options() -> Options {
    Options { min_file: 1, min_folder: 1, threads: 4, ..Options::default() }
}

fn scan(root: &Path) -> ScanResult {
    dupes::run(&[root.to_path_buf()], &options(), &Progress::default())
}

fn plan(actions: Vec<Action>, method: Method) -> Plan {
    Plan { id: diskrelief::util::new_id(), created: 0, method, actions, dropped: Vec::new() }
}

fn dup_file(target: &Path, keeper: &Path) -> Action {
    Action::DupFile {
        target: target.into(),
        keeper: keeper.into(),
        target_stamp: platform::stamp(target).unwrap(),
        keeper_stamp: platform::stamp(keeper).unwrap(),
        bytes: 1,
    }
}

fn dup_dir(target: &Path, keeper: &Path) -> Action {
    Action::DupDir { target: target.into(), keeper: keeper.into(), bytes: 1 }
}

fn run(plan: &Plan) -> apply::Report {
    apply::execute(plan, &Live::default()).unwrap()
}

/// Two identical folders of three files each, with a third unrelated file beside them.
fn twin_folders(d: &Path) -> (PathBuf, PathBuf) {
    for side in ["one", "two"] {
        for i in 0..3u8 {
            put(&d.join(side).join(format!("sub/f{i}.bin")), &bytes(100 + i, 500_000));
        }
    }
    put(&d.join("other.txt"), b"unrelated");
    (d.join("one"), d.join("two"))
}

fn cli(d: &Path, args: &[&str]) -> Output {
    let home = d.join("home");
    fs::create_dir_all(&home).unwrap();
    Command::new(BIN).args(args).env("HOME", &home).env("DISKRELIEF_STATE_DIR", d.join("cli-state")).output().unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn journal(id: &str) -> PathBuf {
    apply::sessions_dir().join(format!("{id}.jsonl"))
}

fn add_to_journal(id: &str, entry: Value) {
    apply::Journal::create(id).unwrap().log(entry).unwrap();
}

#[test]
fn a_saved_folder_plan_run_as_share_space_keeps_every_file() {
    let d = sandbox();
    let (one, two) = twin_folders(&d.join("data"));
    let found = text(&cli(&d, &["dupes", d.join("data").to_str().unwrap(), "--min-mb", "0"]));
    let id = found.lines().find_map(|l| l.strip_prefix("Preview it:  diskrelief apply ")).expect(&found).to_string();
    let out = text(&cli(&d, &["apply", &id, "--yes", "--method", "clone"]));
    for i in 0..3u8 {
        for side in [&one, &two] {
            assert_eq!(fs::read(side.join(format!("sub/f{i}.bin"))).ok(), Some(bytes(100 + i, 500_000)), "{out}");
        }
    }
    assert!(out.contains("Replaced with clones: 3"), "{out}");
}

#[test]
fn a_keeper_folder_swapped_for_a_link_to_the_copy_is_refused() {
    let d = sandbox();
    let (one, two) = twin_folders(&d);
    let p = plan(vec![dup_dir(&two, &one)], Method::Delete);
    fs::remove_dir_all(&one).unwrap();
    symlink(&two, &one).unwrap();
    let report = run(&p);
    assert_eq!(report.done, 0);
    assert_eq!(fs::read(two.join("sub/f0.bin")).unwrap(), bytes(100, 500_000));
}

#[test]
fn a_keeper_folder_reached_through_the_copy_is_refused() {
    let d = sandbox();
    for i in 0..3u8 {
        put(&d.join(format!("copy/inner/x/f{i}.bin")), &bytes(i, 50_000));
    }
    // "kept" is a real name for something that lives inside the copy.
    symlink(d.join("copy/inner"), d.join("kept")).unwrap();
    let report = run(&plan(vec![dup_dir(&d.join("copy"), &d.join("kept/x"))], Method::Delete));
    assert_eq!(report.done, 0);
    assert!(d.join("copy/inner/x/f0.bin").exists());
}

#[test]
fn two_runs_at_once_never_remove_both_copies() {
    for _ in 0..8 {
        let d = sandbox();
        put(&d.join("a.bin"), &bytes(7, 3_000_000));
        put(&d.join("b.bin"), &bytes(7, 3_000_000));
        let first = plan(vec![dup_file(&d.join("a.bin"), &d.join("b.bin"))], Method::Delete);
        let second = plan(vec![dup_file(&d.join("b.bin"), &d.join("a.bin"))], Method::Delete);
        std::thread::scope(|s| {
            s.spawn(|| run(&first));
            s.spawn(|| run(&second));
        });
        assert!(d.join("a.bin").exists() || d.join("b.bin").exists(), "both copies were removed");
    }
}

#[test]
fn a_reference_folder_inside_a_duplicate_folder_protects_it() {
    let d = sandbox();
    let (one, two) = twin_folders(&d);
    for side in [&one, &two] {
        let o = Options { reference: vec![side.join("sub")], ..options() };
        let r = dupes::run(&[d.clone()], &o, &Progress::default());
        let p = apply::build_plan(&r, &apply::default_selection(&r), Method::Delete);
        assert!(!p.actions.is_empty());
        for a in &p.actions {
            let Action::DupDir { target, .. } = a else { panic!("{a:?}") };
            assert!(!side.join("sub").starts_with(target), "reference {} would go with {}", side.display(), target.display());
        }
    }
}

#[test]
fn tidy_up_leaves_reference_folders_alone() {
    let d = sandbox();
    put(&d.join("master/empty.txt"), b"");
    let o = Options { reference: vec![d.join("master")], ..options() };
    let r = dupes::run(&[d.clone()], &o, &Progress::default());
    assert!(r.extras.empty_files.iter().all(|x| !x.removable));
}

#[test]
fn a_pick_inside_a_kept_folder_is_refused() {
    let d = sandbox();
    let (one, two) = twin_folders(&d);
    let inside = one.join("sub/f0.bin");
    let pick = Action::UserTrash { target: inside.clone(), stamp: platform::stamp(&inside).unwrap(), keeper: None, bytes: 1 };
    let mut dropped = Vec::new();
    let kept = apply::validate(vec![dup_dir(&two, &one), pick], &mut dropped);
    assert_eq!((kept.len(), dropped.len()), (1, 1), "{dropped:?}");
    assert!(matches!(kept[0], Action::DupDir { .. }));
}

#[test]
fn protected_places_stay_protected_under_their_other_names() {
    let home = diskrelief::util::home();
    let data = PathBuf::from("/System/Volumes/Data");
    let under = |p: &Path| data.join(p.strip_prefix("/").unwrap());
    assert!(protect::never_act(&under(&home)).is_some());
    assert!(protect::never_act(&under(&home.join("Documents"))).is_some());
    assert!(protect::never_act(&under(&home.join("Library/x"))).is_some());
}

#[test]
fn put_back_never_overwrites_a_new_file() {
    let d = sandbox();
    put(&d.join("a.bin"), &bytes(9, 100_000));
    put(&d.join("b.bin"), &bytes(9, 100_000));
    let p = plan(vec![dup_file(&d.join("b.bin"), &d.join("a.bin"))], Method::Trash);
    assert_eq!(run(&p).in_trash_items, 1);
    put(&d.join("b.bin"), b"newer work");
    let (restored, problems) = apply::undo(&p.id).unwrap();
    assert_eq!((restored, problems.len()), (0, 1));
    assert_eq!(fs::read(d.join("b.bin")).unwrap(), b"newer work");
    fs::remove_file(d.join("b.bin")).unwrap();
    assert_eq!(apply::undo(&p.id).unwrap().0, 1);
    assert_eq!(fs::read(d.join("b.bin")).unwrap(), bytes(9, 100_000));
}

/// Drives get a new device number each time they are connected, and so can the start-up disk.
#[test]
fn put_back_works_after_a_drive_is_reconnected() {
    let d = sandbox();
    let (one, two) = twin_folders(&d);
    put(&d.join("x.bin"), &bytes(10, 100_000));
    put(&d.join("y.bin"), &bytes(10, 100_000));
    let p = plan(vec![dup_dir(&two, &one), dup_file(&d.join("y.bin"), &d.join("x.bin"))], Method::Trash);
    assert_eq!(run(&p).in_trash_items, 2);
    let dev = platform::stamp(&d).unwrap().dev;
    let log = fs::read_to_string(journal(&p.id)).unwrap();
    fs::write(journal(&p.id), log.replace(&format!("\"dev\":{dev}"), "\"dev\":1")).unwrap();
    let (restored, problems) = apply::undo(&p.id).unwrap();
    assert_eq!(restored, 2, "{problems:?}");
    assert!(two.join("sub/f0.bin").exists() && d.join("y.bin").exists());
}

#[test]
fn put_back_says_when_an_item_is_no_longer_in_the_trash() {
    let d = sandbox();
    put(&d.join("a.bin"), &bytes(11, 100_000));
    put(&d.join("b.bin"), &bytes(11, 100_000));
    let p = plan(vec![dup_file(&d.join("b.bin"), &d.join("a.bin"))], Method::Trash);
    run(&p);
    let entry = fs::read_to_string(journal(&p.id))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|e| e["t"] == "trashed")
        .unwrap();
    // Taken out by hand, as Finder would.
    fs::rename(entry["trash"].as_str().unwrap(), d.join("b.bin")).unwrap();
    let (restored, problems) = apply::undo(&p.id).unwrap();
    assert_eq!((restored, problems.len()), (0, 1));
    assert_eq!(apply::undo(&p.id).unwrap().0, 0);
}

#[test]
fn free_never_deletes_outside_the_trash() {
    let d = sandbox();
    put(&d.join("precious.bin"), b"data");
    let id = diskrelief::util::new_id();
    let stamp = platform::stamp(&d.join("precious.bin")).unwrap();
    add_to_journal(&id, json!({"t":"trashed","target":d.join("x"),"trash":d.join("precious.bin"),"bytes":4,"stamp":stamp}));
    let (freed, _, problems) = apply::free(&id).unwrap();
    assert_eq!((freed, problems.len()), (0, 1));
    assert!(d.join("precious.bin").exists());
}

#[test]
fn a_folder_that_cannot_be_fully_deleted_leaves_the_kept_one_whole() {
    let d = sandbox();
    let (one, two) = twin_folders(&d);
    let locked = two.join("sub/f1.bin");
    assert!(Command::new("chflags").arg("uchg").arg(&locked).status().unwrap().success());
    let report = run(&plan(vec![dup_dir(&two, &one)], Method::Delete));
    Command::new("chflags").arg("nouchg").arg(&locked).status().unwrap();
    assert_eq!((report.done, report.skipped.len()), (0, 1));
    for i in 0..3u8 {
        assert_eq!(fs::read(one.join(format!("sub/f{i}.bin"))).unwrap(), bytes(100 + i, 500_000));
    }
}

/// Lay out what a crash in the middle of a clone swap leaves behind.
fn half_finished_clone(d: &Path, target: &[u8], tmp: &[u8]) -> (PathBuf, PathBuf) {
    let (t, x) = (d.join("t.bin"), d.join(".diskrelief-x.tmp"));
    put(&t, target);
    put(&x, tmp);
    let sessions = d.join("cli-state/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let line = json!({"t":"clone_intent","target":t,"keeper":d.join("k.bin"),"tmp":x});
    fs::write(sessions.join("1-1-1.jsonl"), format!("{line}\n")).unwrap();
    (t, x)
}

#[test]
fn an_interrupted_clone_is_finished_only_when_nothing_is_lost() {
    let d = sandbox();
    let (t, x) = half_finished_clone(&d, &bytes(20, 9_000), &bytes(20, 9_000));
    assert!(text(&cli(&d, &["recover"])).contains("Finished an interrupted clone"));
    assert!(t.exists() && !x.exists());

    let d = sandbox();
    let (t, x) = half_finished_clone(&d, &bytes(20, 9_000), &bytes(21, 9_000));
    assert!(text(&cli(&d, &["recover"])).contains("Neither was removed"));
    assert!(t.exists() && x.exists());
}

#[test]
fn recovery_leaves_a_run_in_progress_alone() {
    let d = sandbox();
    let (_, x) = half_finished_clone(&d, &bytes(20, 9_000), &bytes(20, 9_000));
    let lock = fs::File::create(d.join("cli-state/lock")).unwrap();
    assert!(platform::lock(&lock, true).unwrap());
    cli(&d, &["recover"]);
    assert!(x.exists());
    drop(lock);
    cli(&d, &["recover"]);
    assert!(!x.exists());
}

#[test]
fn a_move_to_trash_cut_short_is_reported_once() {
    let d = sandbox();
    let sessions = d.join("cli-state/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let gone = d.join("moved.bin");
    let lines = [json!({"t":"start","at":1}), json!({"t":"intent","target":gone,"keeper":d.join("k"),"method":"trash"})];
    fs::write(sessions.join("1-1-2.jsonl"), format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    let first = text(&cli(&d, &["recover"]));
    assert!(first.contains("moved.bin") && first.contains("Trash"), "{first}");
    assert!(!text(&cli(&d, &["recover"])).contains("moved.bin"));
}

#[test]
fn a_clone_is_abandoned_if_the_kept_file_changed_after_the_check() {
    let d = sandbox();
    let (k, t) = (d.join("k.bin"), d.join("t.bin"));
    put(&k, &bytes(30, 100_000));
    put(&t, &bytes(30, 100_000));
    let p = plan(vec![dup_file(&t, &k)], Method::Clone);
    put(&k, &bytes(31, 100_000));
    assert_eq!(run(&p).cloned, 0);
    assert_eq!(fs::read(&t).unwrap(), bytes(30, 100_000));
}

#[test]
fn a_mistyped_option_stops_the_command() {
    let d = sandbox();
    twin_folders(&d.join("data"));
    let data = d.join("data");
    let data = data.to_str().unwrap();
    for args in [
        &["dupes", data, "--refrence", data][..],
        &["dupes", data, "--reference"][..],
        &["clean", "--apply", "logs", "--dry-run"][..],
        &["apply", "1-1-1", "--method=delete"][..],
        &["free", "1-1-1", "--dry-run"][..],
    ] {
        let o = cli(&d, args);
        assert!(!o.status.success() && text(&o).contains("option"), "{args:?}: {}", text(&o));
    }
}

#[test]
fn picks_by_eye_never_leave_without_the_trash() {
    let d = sandbox();
    put(&d.join("big.bin"), &bytes(40, 10_000));
    let stamp = platform::stamp(&d.join("big.bin")).unwrap();
    let p = plan(vec![Action::UserTrash { target: d.join("big.bin"), stamp, keeper: None, bytes: 1 }], Method::Delete);
    assert_eq!(run(&p).in_trash_items, 1);
    assert_eq!(apply::undo(&p.id).unwrap().0, 1);
    assert!(d.join("big.bin").exists());
}

#[test]
fn an_empty_folder_that_gained_a_file_deep_inside_is_left_alone() {
    let d = sandbox();
    put(&d.join("keep.txt"), b"x");
    fs::create_dir_all(d.join("hollow/a/b")).unwrap();
    let r = scan(&d);
    assert_eq!(r.extras.empty_folders.len(), 1);
    let sel = Selection {
        extras: vec![serde_json::from_value(json!({"list":"empty_folders","index":0})).unwrap()],
        files: Vec::<Pick>::new(),
        ..Selection::default()
    };
    let p = apply::build_plan(&r, &sel, Method::Trash);
    put(&d.join("hollow/a/b/new.txt"), b"added later");
    assert_eq!(run(&p).done, 0);
    assert!(d.join("hollow/a/b/new.txt").exists());
}
