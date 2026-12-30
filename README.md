# DiskRelief

**Find duplicate files and folders, see what fills your disk, and clear space safely.**

Everything runs on your own computer: no accounts, no telemetry, no AI and no uploads. Scanning only
reads, and nothing changes until you review it and confirm.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.webp">
  <img src="docs/images/overview-light.webp" alt="The Overview screen: free space, a bar showing what is used and what is safe to clear, and four places to start">
</picture>

## Contents

- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Your first clean-up](#your-first-clean-up)
- [What each section does](#what-each-section-does)
- [Scanning a large or external drive](#scanning-a-large-or-external-drive)
- [Removing files and getting them back](#removing-files-and-getting-them-back)
- [Command line](#command-line)
- [Settings](#settings)
- [Where your data lives](#where-your-data-lives)
- [Troubleshooting](#troubleshooting)
- [How duplicates are decided](#how-duplicates-are-decided)
- [Privacy and security](#privacy-and-security)
- [Development](#development)
- [Status](#status)

## Screenshots

These show made-up files on a small test disk. Light and dark follow your system, or use the button at the
bottom of the sidebar.

**Duplicates.** One copy in each group is kept, and you choose which.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/duplicates-dark.webp">
  <img src="docs/images/duplicates-light.webp" alt="A list of duplicate groups, each with one copy marked Keep and the others ticked for removal">
</picture>

**Look-alikes.** Compare a resized photo with the original before you decide.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/compare-dark.webp">
  <img src="docs/images/compare-light.webp" alt="Two versions of the same picture side by side, with their dimensions and file sizes">
</picture>

**Quick clean.** Every item says what it removes and how safe that is.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/quick-clean-dark.webp">
  <img src="docs/images/quick-clean-light.webp" alt="A list of caches with sizes, each labelled Safe or Check first">
</picture>

**Space map.** Bigger, brighter tiles hold more data. Click one to look inside.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/space-map-dark.webp">
  <img src="docs/images/space-map-light.webp" alt="A treemap of folders, where Movies takes the most space">
</picture>

## Quick start

### 1. Install what you need

You need macOS, Rust 1.83 or newer, and Apple's Command Line Tools.

```bash
xcode-select --install
```

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Check that Rust is ready:

```bash
cargo --version
```

### 2. Get the code and install it

```bash
git clone https://github.com/smitpatel1010/diskrelief.git
```

```bash
cd diskrelief
```

```bash
cargo install --path . --locked
```

The first build takes a minute or so.

### 3. Run it

```bash
diskrelief ui
```

If your terminal says `command not found`, open a new window. The Rust installer adds `~/.cargo/bin` to
your `PATH`, and windows opened earlier don't have it yet.

Your browser opens the DiskRelief screen. Keep the terminal window open while you use it, and press
**Ctrl+C** there to stop.

The link printed in the terminal **works once**, for security. Your open browser tab keeps working
until you stop DiskRelief. To open it again later, start it again for a new link.

### Let it see everything (optional)

Without Full Disk Access, DiskRelief can't measure the Trash, Mail or Messages. Everything else works.
To turn it on, open **System Settings > Privacy & Security > Full Disk Access**, add your terminal app,
then restart DiskRelief.

## Your first clean-up

1. **Open Overview.** It shows your free space and where the easiest wins are.
2. **Go to Quick clean.** Safe items are already ticked. Open **See exactly what goes** on anything you
   want to check, untick what you want to keep, then choose **Review**.
3. **Go to Duplicates.** Add folders with **Add** or **Choose…**, then select **Find duplicates**.
4. **Review the results.** In each group, one copy is marked **Keep** and the others are ticked. Use
   **Keep this** to change it, or **Prefer this folder** to apply a choice across every group.
5. **Choose Review, keep Move to Trash selected, then Continue.** Start with the Trash, because it can be
   undone.
6. **Open History** when you're happy. **Free this space** permanently deletes that run's items.
   **Put back** restores them.

Moving something to the Trash frees no space until you free it.

## What each section does

| Section | Use it to | Good to know |
| --- | --- | --- |
| **Overview** | See free space, where to start, and every mounted drive | Scan or map a drive straight from its row |
| **Quick clean** | Clear caches and leftovers from browsers, apps and developer tools | Most items are deleted at once and rebuild themselves. Installer files go to the Trash |
| **Duplicates** | Find exact files, exact folders, look-alike photos and videos, and overlapping folders | Search, filter by type or folder, sort, and export CSV or JSON |
| **Tidy up** | Find forgotten big files, unfinished downloads, empty files and folders, and broken links | Needs a duplicate scan first. Nothing is preselected, and everything goes to the Trash |
| **Space map** | See what fills any drive as a treemap, and drill into folders | Reads sizes only. Tick large files to move them to the Trash |
| **History** | See what each run did, put items back, or free them | **Free this space** touches only that run's items |
| **Settings** | Set excludes, reference folders, drive speed, theme and defaults | Also clears saved hashes and results |

Quick clean ratings:

- **Safe** rebuilds by itself, so you only lose time or a re-download.
- **Check first** is fine to remove, but look at the list. It's never ticked for you.
- **Your call** is measured only. DiskRelief tells you how to deal with it but won't remove it.

Press **1** to **7** to switch sections, **/** to search duplicates, and **?** for shortcuts.

## Scanning a large or external drive

1. Plug in the drive and open **Overview**, or choose **Add a drive…** in Duplicates.
2. Tick **Quick mode** for your first pass. It looks at big files only and skips folder matching.
3. Run **Find duplicates**. You can **Stop** at any time, and the next scan picks up finished work.
4. Run a full scan on the folders that matter, with Quick mode off.

| Feature | What it does |
| --- | --- |
| **Saved hashes** | Unchanged files are not read again, so repeat scans read only what changed |
| **Spinning disks** | Detected on macOS, then read two files at a time. Force it with **Drive speed** in Settings |
| **Reference folders** | Copies in a master archive are always kept and never offered for removal |
| **Leave out** | Skips folders, or names like `*.tmp` or `Backups*` |

A full scan needs about 330 bytes of memory per file, so 10 million files needs roughly 3 GB. Quick mode
needs far less.

Time Machine backups, system folders, app data, photo libraries and the inside of apps and repositories
are skipped or protected. **Left out of this scan**, under the results, shows what was skipped and why.

## Removing files and getting them back

| Method | Frees space | Can be undone | Use it when |
| --- | --- | --- | --- |
| **Move to Trash** | Not until you free it | Yes, from History | You want a safety net. This is the default |
| **Delete now** | Yes | No | You're sure, and the disk is too full for the Trash |
| **Share space** (macOS) | Yes | Every file stays in place | You want to keep every path, and the drive uses APFS |

Before a file is removed, it's compared byte by byte with the copy you're keeping. Before a folder is
removed, every file in both folders is read again and compared by its full fingerprint. If anything
changed since the scan, it's left alone.

If a folder syncs with iCloud Drive, Dropbox or similar, removing a copy removes it from your other
devices too.

**Put back** also works after an external drive has been unplugged. Connect the drive first.

Look-alikes, Tidy up finds and files picked from the Space map always go to the Trash, whichever method
is selected.

Space may not come back right away if Time Machine snapshots exist. DiskRelief tells you when they do.

## Command line

Everything below works without the browser.

### See what can be freed

These change nothing.

```bash
diskrelief doctor
```

```bash
diskrelief map /Volumes/Backup
```

```bash
diskrelief clean
```

```bash
diskrelief clean --show app_updates
```

### Find duplicates

This reports duplicates and saves a plan. It removes nothing.

```bash
diskrelief dupes ~/Pictures /Volumes/Backup --quick --reference /Volumes/Backup/Master
```

| Option | What it does |
| --- | --- |
| `--min-mb N` | Smallest file to report. The default is 1 |
| `--similar` | Also find look-alike photos and videos (macOS) |
| `--quick` | Skip small files and folder matching. Best for huge drives |
| `--exclude PATTERN` | Leave out a folder or a name like `*.tmp`. Can repeat |
| `--reference FOLDER` | Always keep copies in this folder. Can repeat |
| `--slow-drive` | Read two files at a time. Automatic for spinning disks |
| `--json` | Print the full result as JSON |

### Carry out a plan

`dupes` prints a plan ID. The first command previews it, and only `--yes` changes anything.

```bash
diskrelief apply PLAN_ID
```

```bash
diskrelief apply PLAN_ID --yes
```

```bash
diskrelief apply PLAN_ID --yes --method delete
```

`--method` takes `trash` (the default), `delete` or `clone`.

### Run cleanups

Take the IDs from `diskrelief clean`. This runs straight away, with no review step.

```bash
diskrelief clean --apply logs npm
```

### Undo and history

```bash
diskrelief sessions
```

```bash
diskrelief undo SESSION_ID
```

```bash
diskrelief free SESSION_ID
```

### Everything else

| Command | What it does |
| --- | --- |
| `diskrelief ui --no-open` | Print the link without opening a browser |
| `diskrelief recover` | Finish an interrupted space-sharing swap, and report anything else a crash cut short. This also runs on every start |
| `diskrelief config` | Show where your settings file is and what it holds |
| `diskrelief help` | List every command |

## Settings

Change these on the **Settings** page, or edit `config.json` by hand. Run `diskrelief config` to find
it, and see [config.example.json](config.example.json) for a sample. If the file is damaged, DiskRelief
falls back to safe defaults.

| Setting | Default | What it does |
| --- | --- | --- |
| `roots` | Downloads, Desktop, Documents | Folders offered for a scan |
| `min_file_mb` | `1` | Smallest file to report, in MB |
| `exclude` | none | Folders and name patterns to leave out |
| `reference` | none | Folders whose copies are always kept |
| `similar` | `false` | Look for look-alike photos and videos |
| `quick` | `false` | Big files only, no folder matching |
| `hash_cache` | `true` | Remember hashes so unchanged files aren't read again |
| `remember_results` | `true` | Keep the last scan after you close DiskRelief |
| `drive_speed` | `auto` | `auto`, `fast`, or `slow` for spinning disks |
| `keep_rule` | `best` | Copy kept on the review screen: `best`, `oldest`, `newest` or `shortest` |
| `method` | `trash` | Default removal: `trash`, `delete` or `clone` |
| `theme` | `auto` | `auto`, `light` or `dark` |
| `large_file_mb` | `100` | Size that counts as big in Tidy up |
| `old_after_days` | `365` | Days unchanged before a big file counts as forgotten |

Two optional environment variables move DiskRelief's files. See [.env.example](.env.example).

| Variable | What it does |
| --- | --- |
| `DISKRELIEF_STATE_DIR` | Keep all data in another folder |
| `DISKRELIEF_CONFIG` | Use a settings file somewhere else |

## Where your data lives

On macOS, everything is in `~/Library/Application Support/diskrelief`, readable only by your user.

| File | What it holds |
| --- | --- |
| `config.json` | Your settings |
| `hash-cache.jsonl` | File paths, sizes, dates and fingerprints. Never file contents |
| `last-scan.json` | Your last results |
| `plans/` | Saved plans |
| `sessions/` | History, needed for **Put back** |

Clear saved hashes and results from **Settings**.

### Uninstall

Free or put back anything waiting in History first, because this deletes the records that make
**Put back** work.

```bash
cargo uninstall diskrelief
```

```bash
rm -rf "$HOME/Library/Application Support/diskrelief"
```

Then delete the folder you cloned.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| **"This link has already been used"** | The link works once. Press Ctrl+C in the terminal and start DiskRelief again |
| **The page stopped responding** | DiskRelief stopped, or the terminal closed. Start it again. Your last results come back |
| **"Quit Brave first"**, or another app | Close that app, then choose **Measure again**. Its cache can't be cleared safely while it runs |
| **"brew is not installed"** | That tool isn't on this computer, so skip the item |
| **"Could not check what this would remove"** | The tool's dry run failed, so the cleanup won't run. Try the tool itself in a terminal |
| **"Only … free, which is too little to work safely"** | DiskRelief needs 500 MB free on the drive it's changing. Clear some caches, or move a few files off that drive, then try again |
| **"… not found in the Trash"** | The Trash was emptied, or the drive those items are on isn't connected. Connect it and try **Put back** again |
| **Free space didn't change** | Items in the Trash still use space, so free them in **History**. Time Machine snapshots can also hold space |
| **"Some files could not be read"** | Anything listed is still proven. Check permissions, or whether the drive disconnected |
| **A scan seems stuck at the start** | Look for a macOS permission prompt, which can be hidden behind other windows. Otherwise, stop and try again |
| **My folder isn't in the results** | Check **Left out of this scan**. Hidden tool folders, `Library`, repositories and `node_modules` are skipped or treated as one unit |
| **Linker error about an SDK while building** | Your Command Line Tools may be older than your newest SDK. See [.cargo/config.toml.example](.cargo/config.toml.example) |

## How duplicates are decided

An exact copy is decided by content, never by name or date.

1. Files of different sizes can't be identical, so only same-size files are opened.
2. Hard links to one file count as one file.
3. The first and last 16 KB are compared, which rules out most files cheaply.
4. Files still tied are hashed with BLAKE3 in steps, stopping as soon as they differ.
5. Right before a file is removed, it and its keeper are compared **byte by byte**. For a folder, every
   file on both sides is read again and its full BLAKE3 hash compared.

Folders match when everything inside matches. **Identical** folders have the same names and layout.
**Same files** folders have the same contents arranged differently, and are never preselected.

Look-alikes use a 64-bit visual fingerprint. Videos use one frame plus their length, so they can miss
matches or match wrongly. That's why they're never preselected and only go to the Trash.

## Privacy and security

DiskRelief makes no network connections of its own. It only runs a tool that may use the network, such as
`brew cleanup`, when you choose that cleanup.

The review screen is served on `127.0.0.1` for one run, behind a one-time link and per-run secrets. Read
[SECURITY.md](SECURITY.md) for the full model, its known limits and how to report a problem.

## Development

```bash
cargo test
```

The tests only touch made-up files. A few of those pass through your real Trash and are put back or
removed from it. Before you push, check that nothing personal would be published:

```bash
scripts/check-public.sh
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the project rules.

## Status

| Platform | State |
| --- | --- |
| macOS | 101 automated tests on APFS. Trash, put back, free and delete were also checked by hand on APFS, HFS+, exFAT and FAT32 disk images |
| Windows, Linux | Not supported. Some Windows code is in the repository, but it has never been run and the program refuses to start there |

DiskRelief is young. Keep a backup of anything irreplaceable, and start with **Move to Trash**.

## Inspiration

The feature set draws on what people like in dupeGuru, Czkawka, fclones, DaisyDisk, WizTree, Gemini,
BleachBit and Mole, working from their public documentation and behaviour. No code is copied.

## License

[MIT](LICENSE)
