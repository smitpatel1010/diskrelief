use diskrelief::apply::{self, Action, Live, Method};
use diskrelief::clean;
use diskrelief::config::Config;
use diskrelief::dupes::{self, Options};
use diskrelief::map;
use diskrelief::platform;
use diskrelief::rules::Rating;
use diskrelief::scan::Progress;
use diskrelief::server;
use diskrelief::util::{home, human, thread_count};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "diskrelief: find duplicates and free disk space safely

USAGE
  diskrelief ui                    Open the review screen in your browser (start here)
  diskrelief doctor                Show disk state and what can be freed. Changes nothing
  diskrelief map [PATH]            Show what is using space. Changes nothing
  diskrelief dupes PATH...         Find duplicate files and folders, and write a plan
    --min-mb N                  Smallest file to report (default 1)
    --similar                   Also find look-alike photos and videos (macOS)
    --quick                     Skip small files and folder matching. Best for huge drives
    --exclude PATTERN           Leave out a folder or a name like *.tmp. Can repeat
    --reference FOLDER          Always keep copies in this folder. Can repeat
    --slow-drive                Read two files at a time (automatic for spinning disks)
    --json                      Print the full result as JSON
  diskrelief clean                 List cleanup rules. Changes nothing
  diskrelief clean --show ID       List exactly what a rule would remove. Changes nothing
  diskrelief clean --apply ID...   Run the named rules (ids come from `diskrelief clean`)
  diskrelief apply PLAN            Preview a plan. Changes nothing without --yes
    --yes                       Carry it out
    --method trash|delete|clone trash (default) can be undone but frees nothing yet
                                delete frees space now and cannot be undone
                                clone keeps every path and shares blocks (macOS)
  diskrelief sessions              List past runs
  diskrelief undo SESSION          Restore a run's items from the Trash
  diskrelief free SESSION          Permanently delete only that run's items from the Trash
  diskrelief recover               Finish or report anything a crash interrupted
  diskrelief config                Show where your settings file is, and what it holds

Settings live in a private file outside any repository. See config.example.json.
Environment: DISKRELIEF_STATE_DIR moves all data, DISKRELIEF_CONFIG moves the settings file.
";

fn flag(args: &mut Vec<String>, name: &str) -> bool {
    match args.iter().position(|a| a == name) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    }
}

fn option(args: &mut Vec<String>, name: &str) -> Result<Option<String>, String> {
    let Some(i) = args.iter().position(|a| a == name) else { return Ok(None) };
    args.remove(i);
    if i < args.len() && !args[i].starts_with("--") {
        return Ok(Some(args.remove(i)));
    }
    Err(format!("the option {name} needs a value"))
}

/// A mistyped option must stop the command, not be ignored: it may have been there to protect
/// something.
fn no_options_left(args: &[String]) -> Result<(), String> {
    match args.iter().find(|a| a.starts_with('-')) {
        Some(a) => Err(format!("unknown option: {a}. Try `diskrelief help`.")),
        None => Ok(()),
    }
}

fn doctor() {
    let space = platform::disk_space(&home()).unwrap_or_default();
    println!("Disk: {} free of {}", human(space.free), human(space.total));
    match platform::full_disk_access() {
        Some(true) => println!("Full Disk Access: granted"),
        Some(false) => println!("Full Disk Access: not granted. Trash, Mail and Messages sizes cannot be read.\n  System Settings > Privacy & Security > Full Disk Access, add your terminal app."),
        None => {}
    }
    let snaps = platform::local_snapshots().len();
    if snaps > 0 {
        println!("Local snapshots: {snaps}. Space from deleted files may not return until they expire.");
    }
    let views = clean::evaluate();
    let sum = |r: Rating, ready: bool| -> u64 {
        views.iter().filter(|v| v.rating == r && v.actionable && v.blocked.is_none() == ready).map(|v| v.bytes).sum()
    };
    println!("\nSafe to clear now:     {}", human(sum(Rating::Safe, true)));
    println!("Worth a quick check:   {}", human(sum(Rating::Confirm, true)));
    println!("Waiting on you:        {} (quit an app first)\n", human(sum(Rating::Safe, false) + sum(Rating::Confirm, false)));
    print_rules(&views);
}

fn print_rules(views: &[clean::RuleView]) {
    let mut sorted: Vec<&clean::RuleView> = views.iter().filter(|v| v.bytes > 0).collect();
    sorted.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    for v in sorted {
        let tag = match v.rating {
            Rating::Safe => "safe",
            Rating::Confirm => "check",
            Rating::Report => "info",
        };
        let extra = v.blocked.as_deref().map(|b| format!("  [{b}]")).unwrap_or_default();
        println!("  {:>10}  {:<6} {:<16} {}{}", human(v.bytes), tag, v.id, v.title, extra);
    }
}

fn run_dupes(mut args: Vec<String>) -> Result<(), String> {
    let json_out = flag(&mut args, "--json");
    let mut config = Config::load();
    config.similar |= flag(&mut args, "--similar");
    config.quick |= flag(&mut args, "--quick");
    if flag(&mut args, "--slow-drive") {
        config.drive_speed = "slow".into();
    }
    if let Some(mb) = option(&mut args, "--min-mb")? {
        config.min_file_mb = mb.parse().map_err(|_| "--min-mb needs a number")?;
    }
    while let Some(p) = option(&mut args, "--exclude")? {
        config.exclude.push(p);
    }
    while let Some(p) = option(&mut args, "--reference")? {
        config.reference.push(p);
    }
    no_options_left(&args)?;
    if args.is_empty() {
        return Err("name at least one folder".into());
    }
    let roots: Vec<PathBuf> = args.iter().map(PathBuf::from).collect();
    let opts = Options::from_config(&config.cleaned(), &roots);
    let progress = Progress::default();
    let result = dupes::run(&roots, &opts, &progress);
    if json_out {
        println!("{}", serde_json::to_string(&result).map_err(|e| e.to_string())?);
    }
    let selection = apply::default_selection(&result);
    let plan = apply::build_plan(&result, &selection, Method::Trash);
    apply::save_plan(&plan).map_err(|e| e.to_string())?;
    if json_out {
        return Ok(());
    }
    let s = &result.stats;
    println!("Looked at {} files in {:.1}s, reading {}.", s.files, s.seconds, human(s.hashed_bytes));
    if !result.complete {
        println!("Some files could not be read, so results are partial.");
    }
    for skip in result.skipped.iter().take(6) {
        println!("  skipped {} ({})", skip.count, skip.reason);
    }
    if s.cloud_only > 0 {
        println!("  {} cloud files not downloaded were left alone", s.cloud_only);
    }
    println!("\nDuplicate folders: {}", result.folders.len());
    for g in result.folders.iter().take(15) {
        let label = if g.kind == "identical" { "identical" } else { "same files, different names" };
        println!("  {}  {} files, {label}", human(g.reclaim), g.files);
        for m in &g.members {
            println!("      {} {}", if m.keeper { "keep" } else { "    " }, m.path.display());
        }
    }
    println!("\nDuplicate files: {}", result.files.len());
    for g in result.files.iter().take(25) {
        let note = if g.already_shared { "  already sharing space, nothing to gain" } else { "" };
        println!("  {}{note}", human(g.reclaim));
        for m in &g.members {
            println!("      {} {}", if m.keeper { "keep" } else { "    " }, m.path.display());
        }
    }
    if !result.similar.is_empty() {
        println!("\nSimilar folders (review only): {}", result.similar.len());
        for s in result.similar.iter().take(10) {
            println!(
                "  {:.0}% overlap, {} shared\n      {}\n      {}",
                s.containment * 100.0,
                human(s.shared),
                s.a.display(),
                s.b.display()
            );
        }
    }
    if !result.media.is_empty() {
        println!("\nLook-alike photos and videos (not exact copies, so never removed automatically): {}", result.media.len());
        for g in result.media.iter().take(15) {
            println!("  {} {}, up to {}", g.members.len(), g.kind, human(g.reclaim));
            for m in &g.members {
                let size = if m.duration > 0.0 { format!("{:.0}s", m.duration) } else { format!("{}x{}", m.width, m.height) };
                println!("      {} {size}  {}", if m.keeper { "best" } else { "    " }, m.path.display());
            }
        }
    }
    let total: u64 = plan.actions.iter().map(Action::bytes).sum();
    println!(
        "\nPlan {} removes {} items for up to {}. Same-content folders with different names are not in it.",
        plan.id,
        plan.actions.len(),
        human(total)
    );
    println!("Preview it:  diskrelief apply {}", plan.id);
    Ok(())
}

fn run_apply(mut args: Vec<String>) -> Result<(), String> {
    let yes = flag(&mut args, "--yes");
    let method = option(&mut args, "--method")?;
    no_options_left(&args)?;
    let id = args.first().ok_or("name a plan")?;
    let mut plan = apply::load_plan(id).map_err(|e| format!("plan {id}: {e}"))?;
    if let Some(m) = method {
        plan = plan.with_method(match m.as_str() {
            "trash" => Method::Trash,
            "delete" => Method::Delete,
            "clone" => Method::Clone,
            _ => return Err("--method is trash, delete or clone".into()),
        });
    }
    let mut dropped = Vec::new();
    plan.actions = apply::validate(plan.actions, &mut dropped);
    let total: u64 = plan.actions.iter().map(Action::bytes).sum();
    println!("{} items, up to {}, method {:?}", plan.actions.len(), human(total), plan.method);
    for d in plan.dropped.iter().chain(&dropped).take(20) {
        println!("  left out: {d}");
    }
    if !yes {
        for a in plan.actions.iter().take(40) {
            match a {
                Action::DupFile { target, keeper, .. } | Action::DupDir { target, keeper, .. } => {
                    println!("  remove {}\n    keep {}", target.display(), keeper.display())
                }
                Action::UserTrash { target, .. } => println!("  move to Trash {}", target.display()),
                Action::Clean { rule, .. } => println!("  clean {rule}"),
            }
        }
        println!("\nNothing changed. Add --yes to carry this out.");
        return Ok(());
    }
    print_report(&apply::execute(&plan, &Live::default()).map_err(|e| e.to_string())?);
    Ok(())
}

fn print_report(r: &apply::Report) {
    println!("Session {}: {} done", r.session, r.done);
    println!("Freed now (measured): {}", human(r.freed_measured.max(0) as u64));
    if r.in_trash_items > 0 {
        println!(
            "Waiting in Trash: {} items, {}. Run `diskrelief free {}` to free them, or `diskrelief undo {}`.",
            r.in_trash_items,
            human(r.in_trash_bytes),
            r.session,
            r.session
        );
    }
    if r.cloned > 0 {
        println!("Replaced with clones: {}", r.cloned);
    }
    if r.snapshots > 0 {
        println!("{} local snapshots may be holding some space.", r.snapshots);
    }
    for s in r.skipped.iter().take(30) {
        println!("  skipped: {s}");
    }
    if let Some(h) = &r.halted {
        println!("{h}");
    }
}

fn show_rule(id: &str) -> Result<(), String> {
    let views = clean::evaluate();
    let v = views.iter().find(|v| v.id == id).ok_or("unknown rule")?;
    println!("{}: {}", v.title, human(v.bytes));
    println!("Removes: {}", v.removes);
    if let Some(c) = &v.command {
        println!("Command: {c}");
    }
    if !v.regenerates.is_empty() {
        println!("What to know: {}", v.regenerates);
    }
    if let Some(b) = &v.blocked {
        println!("Before running: {b}");
    }
    if let Some(p) = &v.preview {
        for line in &p.lines {
            println!("  {}  {}", if line.installed { "old version" } else { "download   " }, line.text);
        }
        if p.hidden > 0 {
            println!("  and {} more", p.hidden);
        }
    }
    let allowed: Vec<PathBuf> = v.items.iter().map(|i| i.path.clone()).collect();
    for item in &v.items {
        println!("\n{:>10}  {}", human(item.bytes), item.path.display());
        if let Ok(p) = clean::peek(id, &item.path, &allowed) {
            for row in p.rows.iter().take(25) {
                let note = if row.bytes == 0 && row.total > 0 {
                    "  (stays)"
                } else if row.bytes < row.total {
                    "  (partly stays)"
                } else {
                    ""
                };
                println!("{:>10}    {}{}{note}", human(row.bytes), row.name, if row.is_dir { "/" } else { "" });
            }
            if p.rows.len() > 25 || p.hidden > 0 {
                println!("            and {} more", p.rows.len().saturating_sub(25) + p.hidden);
            }
        }
    }
    Ok(())
}

fn run_clean(mut args: Vec<String>) -> Result<(), String> {
    if let Some(id) = option(&mut args, "--show")? {
        return show_rule(&id);
    }
    let apply = flag(&mut args, "--apply");
    no_options_left(&args)?;
    if !apply {
        print_rules(&clean::evaluate());
        println!("\nRun some with: diskrelief clean --apply ID ID");
        return Ok(());
    }
    if args.is_empty() {
        return Err("name the rules to run".into());
    }
    let actions = args.iter().map(|r| Action::Clean { rule: r.clone(), paths: None, bytes: 0 }).collect();
    let plan = apply::Plan {
        id: diskrelief::util::new_id(),
        created: diskrelief::util::now(),
        method: Method::Delete,
        actions,
        dropped: Vec::new(),
    };
    print_report(&apply::execute(&plan, &Live::default()).map_err(|e| e.to_string())?);
    Ok(())
}

fn run_map(args: Vec<String>) {
    let progress = Progress::default();
    let built = map::build(args.first().map(PathBuf::from), thread_count(), &progress);
    if let Some(level) = built.level(built.root, 25) {
        println!("{}: {}", level.path.display(), human(level.bytes));
        for row in &level.rows {
            println!("  {:>10}  {}", human(row.bytes), row.name);
        }
    }
    println!("\nLargest files:");
    for row in built.largest_files(20) {
        println!("  {:>10}  {}", human(row.bytes), row.path.display());
    }
}

fn main() -> ExitCode {
    if cfg!(not(target_os = "macos")) {
        eprintln!("DiskRelief runs on macOS only for now.");
        return ExitCode::FAILURE;
    }
    platform::init_process();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let command = args.remove(0);
    for note in apply::recover() {
        eprintln!("{note}");
    }
    if matches!(command.as_str(), "doctor" | "map" | "sessions" | "undo" | "free" | "recover" | "config") {
        if let Err(e) = no_options_left(&args) {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }
    let result: Result<(), String> = match command.as_str() {
        "ui" => server::serve(!flag(&mut args, "--no-open")).map_err(|e| e.to_string()),
        "doctor" => {
            doctor();
            Ok(())
        }
        "map" => {
            run_map(args);
            Ok(())
        }
        "dupes" => run_dupes(args),
        "clean" => run_clean(args),
        "apply" => run_apply(args),
        "sessions" => {
            for s in apply::sessions() {
                println!(
                    "{}  {} actions, freed {}, {} items in Trash",
                    s.id,
                    s.actions,
                    human(s.freed_measured.max(0) as u64),
                    s.in_trash_items
                );
            }
            Ok(())
        }
        "undo" => args.first().ok_or("name a session".to_string()).and_then(|id| {
            let (n, problems) = apply::undo(id).map_err(|e| e.to_string())?;
            println!("Restored {n} items.");
            problems.iter().for_each(|p| println!("  {p}"));
            Ok(())
        }),
        "free" => args.first().ok_or("name a session".to_string()).and_then(|id| {
            let (n, freed, problems) = apply::free(id).map_err(|e| e.to_string())?;
            println!("Removed {n} items. Freed {} (measured).", human(freed.max(0) as u64));
            problems.iter().for_each(|p| println!("  {p}"));
            Ok(())
        }),
        "recover" => Ok(()),
        "config" => {
            println!("Settings file: {}", Config::path().display());
            println!("{}", serde_json::to_string_pretty(&Config::load()).unwrap_or_default());
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(format!("unknown command: {other}. Try `diskrelief help`.")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
