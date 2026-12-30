# Contributing

Bug reports, safety reviews and pull requests are all welcome.

## Before you start

```bash
cargo test
```

Tests only touch made-up files in `target/`. A few pass through your Trash. Never point a test or a demo at real personal files,
and never paste real file paths into an issue.

## Rules for changes

- **Dependencies stay few.** Each one is more code that runs next to people's files. Open an issue
  before adding one.
- **Anything that removes a file needs a test that tries to break it.** See `tests/removal.rs`.
- **Findings stay separate from actions.** Scanning must never change the disk.
- **Plain words in the interface.** Say what will happen to the person's files.
- **No network calls, telemetry or AI features.** That promise is the point of the project.

## Before you push

```bash
scripts/check-public.sh
```

This fails if a tracked file holds a home-folder path, an email address, a private key or anything
else that should not be public. Personal settings belong in the private settings file, never in
the repository. See `config.example.json` and `.env.example`.
