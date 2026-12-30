# Security

DiskRelief deletes files, so its bugs can cost people their data. Please report anything that could
remove, expose or corrupt a file.

## Reporting a problem

Use GitHub's private vulnerability reporting on this repository, under Security > Report a
vulnerability. Please do not open a public issue for a security problem.

## What DiskRelief promises

**It stays on your computer.** It makes no network connections of its own, has no telemetry, no
accounts, no update check and no AI. The one thing it starts that may use the network is a tool you
already use (such as `brew cleanup`), and only when you choose that cleanup.

**Scanning changes nothing.** Only the apply step can remove files. It works from a reviewed plan
and checks every item against the disk again first.

**A copy is removed only after proof.** Each file is compared byte by byte with its keeper
immediately before removal, through file handles checked against what the scan saw. For a folder,
every file on both sides is read again and compared by size and full BLAKE3 hash. A remembered hash
is never enough on its own.

**A keeper cannot also be removed.** Only one run may change the disk at a time, so two runs cannot
each remove the copy the other is keeping. The same goes for protected places: system folders, app data,
photo libraries, keychains, version-control data and the inside of apps are refused at scan time and
again at action time.

**Judgment calls go to the Trash.** Look-alikes, tidy-up finds and files picked from the space map
are never permanently deleted by DiskRelief, whatever method is selected.

## The local web page

The review screen is served on `127.0.0.1` on a random port, for one run.

| Threat | Defence |
| --- | --- |
| Another website driving the server | Random token required in a custom header, plus Host and Origin checks |
| DNS rebinding | Host header must be exactly `127.0.0.1:port` or `localhost:port` |
| The start link leaking through history, scrollback or a process list | It works once, then is swapped for an `HttpOnly`, `SameSite=Strict` cookie |
| A hostile file name injecting script | All text is escaped, and the content security policy allows only one per-load script nonce |
| A hostile file name attacking a spreadsheet | Export prefixes cells that would run as formulas |
| The page naming arbitrary paths to delete | Plans refer to groups by number, and cleanups accept only paths the rule itself offers |
| Flooding the server | Connection, header, body and time limits |

All secrets come from the operating system's random source.

## Data on disk

History, plans, saved hashes, settings and remembered results contain file paths, so they are
written readable only by your user, in a folder only you can open. The hash cache never holds file
contents. You can clear it and the remembered results in Settings.

## Known limits

- **Malware running as you is out of scope.** It can already read and delete your files.
- **There is a gap between checking and removing.** It is tiny for a file, and longer for a large
  folder, which takes time to read. Another program that swaps a path or adds a file in that gap could change what is removed. Parent folders are checked for symlinks to narrow this, but
  the gap cannot be fully closed with path-based APIs.
- **Image decoding runs inside the process on macOS.** Look-alike matching uses Apple's ImageIO on
  files that may be untrusted. Videos and thumbnails use Quick Look in a separate process. Leave
  look-alike matching off for folders of files you do not trust.
- **Local users.** The start link is printed to your terminal and passed to your browser, so another
  user on the same computer could race to spend it. You would then see the link refused, and the
  server would reject you rather than let both in. Stop DiskRelief if that happens.
- **macOS only.** The Windows code has never been run, and the program refuses to start there.
- **There are no ready-made downloads.** Build from source.
