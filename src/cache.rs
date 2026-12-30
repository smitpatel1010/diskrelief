//! Remembers full hashes and picture fingerprints, so a second scan of a large drive, or one
//! resumed after stopping, reads only what changed. A hit needs the same path, size and modified
//! time. The cache only saves reading: a byte comparison still runs before anything is removed.

use crate::platform::Media;
use crate::util::{self, state_dir};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Below this, reading the file costs about as much as looking it up.
pub const MIN_SIZE: u64 = 1 << 20;
const FLUSH_EVERY: u32 = 256;

#[derive(Serialize, Deserialize)]
struct Line {
    p: PathBuf,
    s: u64,
    m: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    h: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    i: Option<(u64, u32, u32, f32)>,
}

#[derive(Clone, Copy, Default)]
struct Entry {
    size: u64,
    mtime: i64,
    hash: Option<[u8; 32]>,
    media: Option<Media>,
}

struct Writer {
    out: BufWriter<File>,
    unflushed: u32,
}

#[derive(Default)]
pub struct Cache {
    known: HashMap<PathBuf, Entry>,
    writer: Mutex<Option<Writer>>,
}

pub fn path() -> PathBuf {
    state_dir().join("hash-cache.jsonl")
}

fn parse_hash(text: &str) -> Option<[u8; 32]> {
    blake3::Hash::from_hex(text).ok().map(|h| *h.as_bytes())
}

fn read_all(file: &Path) -> (HashMap<PathBuf, Entry>, usize) {
    let mut known: HashMap<PathBuf, Entry> = HashMap::new();
    let mut lines = 0;
    let Ok(f) = File::open(file) else { return (known, 0) };
    // A crash can leave half a line at the end; it simply fails to parse and is ignored.
    for text in BufReader::new(f).lines().map_while(Result::ok) {
        let Ok(line) = serde_json::from_str::<Line>(&text) else { continue };
        lines += 1;
        let e = known.entry(line.p).or_default();
        if e.size != line.s || e.mtime != line.m {
            *e = Entry { size: line.s, mtime: line.m, ..Entry::default() };
        }
        if let Some(h) = line.h.as_deref().and_then(parse_hash) {
            e.hash = Some(h);
        }
        if let Some((hash, width, height, duration)) = line.i {
            e.media = Some(Media { hash, width, height, duration });
        }
    }
    (known, lines)
}

fn line_for(path: &Path, e: &Entry) -> Option<Vec<u8>> {
    let line = Line {
        p: path.to_path_buf(),
        s: e.size,
        m: e.mtime,
        h: e.hash.map(|h| blake3::Hash::from(h).to_hex().to_string()),
        i: e.media.map(|m| (m.hash, m.width, m.height, m.duration)),
    };
    let mut text = serde_json::to_vec(&line).ok()?;
    text.push(b'\n');
    Some(text)
}

fn ends_cleanly(file: &Path) -> bool {
    let Ok(mut f) = File::open(file) else { return true };
    let mut last = [0u8; 1];
    match f.seek(SeekFrom::End(-1)) {
        Ok(_) => f.read_exact(&mut last).is_err() || last[0] == b'\n',
        Err(_) => true,
    }
}

/// Drop superseded lines once they outnumber the live ones.
fn compact(file: &Path, known: &HashMap<PathBuf, Entry>) {
    let mut data = Vec::new();
    for (path, entry) in known {
        data.extend(line_for(path, entry).unwrap_or_default());
    }
    let _ = util::write_private(file, &data);
}

impl Cache {
    /// A cache that remembers nothing, for when the setting is off.
    pub fn off() -> Cache {
        Cache::default()
    }

    pub fn open() -> Cache {
        let file = path();
        let (known, lines) = read_all(&file);
        if lines > known.len() * 2 + 1000 {
            compact(&file, &known);
        }
        if util::private_dir(&state_dir()).is_err() {
            return Cache { known, writer: Mutex::new(None) };
        }
        let opened = util::private_options().create(true).append(true).open(&file);
        let writer = opened.ok().map(|mut f| {
            // A crash can leave half a line; without this the next entry would join it and be lost.
            if !ends_cleanly(&file) {
                let _ = f.write_all(b"\n");
            }
            Writer { out: BufWriter::new(f), unflushed: 0 }
        });
        Cache { known, writer: Mutex::new(writer) }
    }

    fn entry(&self, path: &Path, size: u64, mtime: i64) -> Option<&Entry> {
        self.known.get(path).filter(|e| e.size == size && e.mtime == mtime)
    }

    pub fn hash(&self, path: &Path, size: u64, mtime: i64) -> Option<[u8; 32]> {
        self.entry(path, size, mtime)?.hash
    }

    pub fn media(&self, path: &Path, size: u64, mtime: i64) -> Option<Media> {
        self.entry(path, size, mtime)?.media
    }

    fn append(&self, path: &Path, entry: Entry) {
        let mut guard = self.writer.lock().unwrap();
        let Some(w) = guard.as_mut() else { return };
        let Some(text) = line_for(path, &entry) else { return };
        let _ = w.out.write_all(&text);
        w.unflushed += 1;
        // Written as it goes, so stopping or crashing keeps the work already done.
        if w.unflushed >= FLUSH_EVERY {
            let _ = w.out.flush();
            w.unflushed = 0;
        }
    }

    pub fn remember_hash(&self, path: &Path, size: u64, mtime: i64, hash: [u8; 32]) {
        self.append(path, Entry { size, mtime, hash: Some(hash), media: None });
    }

    pub fn remember_media(&self, path: &Path, size: u64, mtime: i64, media: Media) {
        self.append(path, Entry { size, mtime, hash: None, media: Some(media) });
    }

    pub fn finish(&self) {
        if let Some(w) = self.writer.lock().unwrap().as_mut() {
            let _ = w.out.flush();
        }
    }
}

pub fn entries_on_disk() -> u64 {
    fs::metadata(path()).map(|m| m.len()).unwrap_or(0)
}
