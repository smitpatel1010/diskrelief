//! Drives the real binary against a fake home folder, so no rule can touch the actual one.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_diskrelief");

fn fake_home(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("home-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn put(path: &Path, size: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![7u8; size]).unwrap();
}

fn age(path: &Path, days: u64) {
    let when = SystemTime::now() - Duration::from_secs(days * 86_400);
    fs::File::options().write(true).open(path).unwrap().set_modified(when).unwrap();
}

/// A stand-in for brew that logs each call, so no test can reach a real Homebrew.
fn fake_brew(home: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = home.join("bin/brew");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("#!/bin/sh\necho \"$*\" >> \"$HOME/brew-calls\"\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn brew_calls(home: &Path) -> String {
    fs::read_to_string(home.join("brew-calls")).unwrap_or_default()
}

fn diskrelief(home: &Path, args: &[&str]) -> Output {
    if !home.join("bin/brew").exists() {
        fake_brew(home, "");
    }
    Command::new(BIN)
        .args(args)
        .env("HOME", home)
        .env("PATH", format!("{}:/usr/bin:/bin", home.join("bin").display()))
        .env("DISKRELIEF_STATE_DIR", home.join("state"))
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn age_limits_keep_recent_logs() {
    let h = fake_home("logs");
    let (old, new) = (h.join("Library/Logs/app/old.log"), h.join("Library/Logs/app/new.log"));
    put(&old, 8192);
    put(&new, 8192);
    age(&old, 30);
    let o = diskrelief(&h, &["clean", "--apply", "logs"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(!old.exists());
    assert!(new.exists());
}

#[test]
fn sweep_honours_the_deny_list_and_recent_files() {
    let h = fake_home("sweep");
    let c = h.join("Library/Caches");
    let (plain, fresh, deny, playwright) = (
        c.join("com.example.app/blob"),
        c.join("com.example.app/fresh"),
        c.join("com.apple.Spotlight/index"),
        c.join("ms-playwright/chromium"),
    );
    for p in [&plain, &fresh, &deny, &playwright] {
        put(p, 8192);
    }
    for p in [&plain, &deny, &playwright] {
        age(p, 30);
    }
    let o = diskrelief(&h, &["clean", "--apply", "app_caches"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(!plain.exists());
    assert!(fresh.exists(), "touched in the last two days");
    assert!(deny.exists(), "breaks macOS features");
    assert!(playwright.exists(), "expensive to refetch");
}

#[test]
fn live_databases_stop_a_sweep_of_that_folder() {
    let h = fake_home("wal");
    let dir = h.join("Library/Caches/com.example.db");
    let (db, wal) = (dir.join("store.sqlite"), dir.join("store.sqlite-wal"));
    put(&db, 8192);
    put(&wal, 8192);
    age(&db, 30);
    age(&wal, 30);
    diskrelief(&h, &["clean", "--apply", "app_caches"]);
    assert!(db.exists() && wal.exists());
}

#[test]
fn nothing_outside_a_named_rule_is_touched() {
    let h = fake_home("scope");
    let keep = [
        h.join(".claude/projects/x/memory/note.md"),
        h.join("Library/Keychains/login.keychain-db"),
        h.join("Library/Application Support/Claude/vm_bundles/rootfs.img"),
        h.join("Library/Application Support/Slack/storage/data"),
        h.join("Documents/thesis.docx"),
        h.join("Library/Developer/Xcode/Archives/App.xcarchive/data"),
    ];
    for p in &keep {
        put(p, 8192);
        age(p, 400);
    }
    let rules = [
        "logs",
        "app_caches",
        "app_updates",
        "slack",
        "discord",
        "derived_data",
        "cargo_cache",
        "rustup_dl",
        "small_dev",
        "archives",
        "claude_vm",
        "trash",
    ];
    for r in rules {
        diskrelief(&h, &["clean", "--apply", r]);
    }
    for p in &keep {
        assert!(p.exists(), "{p:?} must survive");
    }
}

#[test]
fn report_only_rules_refuse_to_run() {
    let h = fake_home("report");
    let vm = h.join("Library/Application Support/Claude/vm_bundles/rootfs.img");
    put(&vm, 8192);
    let o = diskrelief(&h, &["clean", "--apply", "claude_vm"]);
    assert!(vm.exists());
    assert!(text(&o).contains("only reports size"), "{}", text(&o));
}

#[test]
fn unknown_rules_refuse_to_run() {
    let h = fake_home("unknown");
    let o = diskrelief(&h, &["clean", "--apply", "everything"]);
    assert!(text(&o).contains("unknown rule"), "{}", text(&o));
}

#[test]
fn symlinks_inside_caches_are_not_followed() {
    let h = fake_home("links");
    let outside = h.join("Documents/precious.txt");
    put(&outside, 8192);
    age(&outside, 30);
    let cache = h.join("Library/Logs/app");
    put(&cache.join("x.log"), 8192);
    age(&cache.join("x.log"), 30);
    #[cfg(unix)]
    std::os::unix::fs::symlink(h.join("Documents"), cache.join("sneaky")).unwrap();
    diskrelief(&h, &["clean", "--apply", "logs"]);
    assert!(outside.exists());
}

#[test]
fn stale_build_folders_need_a_project_and_no_tracked_files() {
    let h = fake_home("artifacts");
    let stale = h.join("Code/old/node_modules/x/index.js");
    put(&stale, 8192);
    put(&h.join("Code/old/package.json"), 10);
    age(&stale, 30);
    let fresh = h.join("Code/new/node_modules/x/index.js");
    put(&fresh, 8192);
    put(&h.join("Code/new/package.json"), 10);
    let orphan = h.join("Code/random/target/stuff");
    put(&orphan, 8192);
    age(&orphan, 30);

    let list = diskrelief(&h, &["clean"]);
    assert!(list.status.success());
    diskrelief(&h, &["clean", "--apply", "artifacts"]);
    assert!(fresh.exists(), "recent work stays");
    assert!(orphan.exists(), "no Cargo.toml, so this is not a build folder");
}

#[test]
fn dupes_then_apply_preview_changes_nothing() {
    let h = fake_home("preview");
    let (a, b) = (h.join("Work/a/f.bin"), h.join("Work/b/f.bin"));
    put(&a, 2 << 20);
    put(&b, 2 << 20);
    put(&h.join("Work/b/other.bin"), 3 << 20);
    let o = diskrelief(&h, &["dupes", h.join("Work").to_str().unwrap()]);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    let id = out.split("Plan ").nth(1).unwrap().split(' ').next().unwrap();
    let preview = diskrelief(&h, &["apply", id]);
    assert!(text(&preview).contains("Nothing changed"));
    assert!(a.exists() && b.exists());
}

#[test]
fn scanning_home_skips_library_and_hidden_tool_folders() {
    let h = fake_home("skip");
    put(&h.join("Library/x/f.bin"), 2 << 20);
    put(&h.join("Work/f.bin"), 2 << 20);
    put(&h.join(".config/f.bin"), 2 << 20);
    let o = diskrelief(&h, &["dupes", h.to_str().unwrap()]);
    assert!(text(&o).contains("Duplicate files: 0"), "{}", text(&o));
}

#[test]
fn installers_go_to_the_trash_and_come_back() {
    let h = fake_home("installers");
    let (image, note) = (h.join("Downloads/App.dmg"), h.join("Downloads/notes.txt"));
    put(&image, 8192);
    put(&note, 100);
    let out = text(&diskrelief(&h, &["clean", "--apply", "installers"]));
    assert!(!image.exists() && note.exists(), "{out}");
    let id = out.lines().find_map(|l| l.strip_prefix("Session ")).unwrap().split(':').next().unwrap().to_string();
    let back = text(&diskrelief(&h, &["undo", &id]));
    assert!(image.exists(), "{back}");
}

#[test]
fn a_cache_with_no_age_limit_is_emptied_but_its_folder_stays() {
    let h = fake_home("contents");
    let file = h.join(".rustup/downloads/part/x.tar");
    put(&file, 8192);
    let out = text(&diskrelief(&h, &["clean", "--apply", "rustup_dl"]));
    assert!(!file.exists(), "{out}");
    assert!(h.join(".rustup/downloads").exists());
}

#[test]
fn stray_files_do_not_use_up_the_newest_two() {
    let h = fake_home("newest");
    let dir = h.join("Library/Developer/Xcode/iOS DeviceSupport");
    for (name, days) in [("17.0", 30), ("18.0", 20), ("19.0", 10)] {
        put(&dir.join(name).join("symbols"), 8192);
        fs::File::open(dir.join(name)).unwrap().set_modified(SystemTime::now() - Duration::from_secs(days * 86_400)).unwrap();
    }
    put(&dir.join(".DS_Store"), 6000);
    let shown = text(&diskrelief(&h, &["clean", "--show", "device_support"]));
    assert!(shown.contains("DeviceSupport/17.0"), "{shown}");
    assert!(!shown.contains("DeviceSupport/18.0") && !shown.contains("DeviceSupport/19.0"), "{shown}");
}

#[test]
fn show_lists_contents_and_marks_what_stays() {
    let h = fake_home("show");
    let (old, new) = (h.join("Library/Logs/app/old.log"), h.join("Library/Logs/app/new.log"));
    put(&old, 8192);
    put(&new, 8192);
    age(&old, 30);
    let o = diskrelief(&h, &["clean", "--show", "logs"]);
    let out = text(&o);
    assert!(out.contains("not changed in the last 7 day(s)"), "{out}");
    assert!(out.contains("Library/Logs"), "{out}");
    assert!(out.contains("partly stays"), "{out}");
    assert!(old.exists() && new.exists(), "showing changes nothing");
}

#[test]
fn peek_cannot_browse_outside_a_rule() {
    let h = fake_home("peek");
    put(&h.join("Library/Logs/app/a.log"), 100);
    let allowed = [h.join("Library/Logs")];
    assert!(diskrelief::clean::peek("logs", &h.join("Library/Logs/app"), &allowed).is_ok());
    assert!(diskrelief::clean::peek("logs", &h.join("Documents"), &allowed).is_err());
}

#[test]
fn a_staged_update_is_never_split() {
    let h = fake_home("staged");
    let dir = h.join("Library/Caches/com.example.app.ShipIt");
    // Unpacked updates keep their build dates, so old timestamps do not mean an old download.
    let (bundle, state) = (dir.join("update.abc/App.app/Contents/MacOS/App"), dir.join("ShipItState.plist"));
    put(&bundle, 8192);
    put(&state, 100);
    age(&bundle, 90);
    let o = diskrelief(&h, &["clean", "--apply", "app_updates"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(bundle.exists() && state.exists(), "downloaded today, so all of it stays");
    let shown = text(&diskrelief(&h, &["clean", "--show", "app_updates"]));
    assert!(!shown.contains("ShipIt"), "{shown}");
}

#[test]
fn old_dates_do_not_hide_a_recent_change() {
    let h = fake_home("changed");
    let file = h.join("update/App.app/binary");
    put(&file, 100);
    age(&file, 90);
    let hour = Duration::from_secs(3600);
    assert!(diskrelief::scan::changed_since(&h.join("update"), SystemTime::now() - hour));
    assert!(!diskrelief::scan::changed_since(&h.join("update"), SystemTime::now() + hour));
}

const BREW_DRY_RUN: &str = r#"[ "$2" = "--dry-run" ] && {
  echo "Would remove: /opt/homebrew/Cellar/python@3.12/3.12.1 (4,000 files, 120MB)"
  echo "Would remove: $HOME/Library/Caches/Homebrew/old.tar.gz (5MB)"
  echo "==> This operation would free approximately 125MB of disk space."
}
exit 0"#;

#[test]
fn homebrew_lists_what_brew_reports_and_changes_nothing() {
    let h = fake_home("brew-show");
    fake_brew(&h, BREW_DRY_RUN);
    put(&h.join("Library/Caches/Homebrew/huge.bin"), 1 << 20);
    let out = text(&diskrelief(&h, &["clean", "--show", "homebrew"]));
    assert!(out.contains("old version  /opt/homebrew/Cellar/python@3.12/3.12.1"), "{out}");
    assert!(out.contains("old.tar.gz"), "{out}");
    assert!(!out.contains("huge.bin"), "brew would not remove this: {out}");
    assert_eq!(brew_calls(&h), "cleanup --dry-run\n");
}

#[test]
fn homebrew_runs_after_a_good_dry_run() {
    let h = fake_home("brew-run");
    fake_brew(&h, BREW_DRY_RUN);
    let o = diskrelief(&h, &["clean", "--apply", "homebrew"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(brew_calls(&h), "cleanup --dry-run\ncleanup\n");
}

#[test]
fn homebrew_never_runs_when_the_dry_run_fails() {
    let h = fake_home("brew-fail");
    fake_brew(&h, "exit 1");
    let o = diskrelief(&h, &["clean", "--apply", "homebrew"]);
    assert!(text(&o).contains("did not run"), "{}", text(&o));
    assert_eq!(brew_calls(&h), "cleanup --dry-run\n");
    let shown = text(&diskrelief(&h, &["clean", "--show", "homebrew"]));
    assert!(shown.contains("Could not check"), "{shown}");
}

#[test]
fn brew_summary_is_read_in_thousands() {
    let p = diskrelief::clean::parse_preview(
        "Would remove: /opt/homebrew/Cellar/a/1 (10 files, 1MB)\nWould remove (broken link): /x/y\nWarning: skipped\n==> This operation would free approximately 1.5GB of disk space.\n",
    );
    assert_eq!(p.bytes, 1_500_000_000);
    assert_eq!(p.lines.len(), 2);
    assert!(p.lines[0].installed && !p.lines[1].installed);
    assert_eq!(p.lines[1].text, "/x/y");
}
