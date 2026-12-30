//! Look-alike photos and videos. Unlike the duplicate engine this is a judgment, not a proof:
//! results are for review, nothing is preselected, and removal only ever goes to the Trash.

use crate::cache::Cache;
use crate::dupes::{Classes, Options};
use crate::platform::{self, Media, Stamp};
use crate::protect;
use crate::scan::{Kind as FileKind, Progress, Tree, OPAQUE, OPAQUE_ROOT};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const IMAGE_TYPES: &[&str] =
    &["jpg", "jpeg", "png", "heic", "heif", "tif", "tiff", "webp", "bmp", "gif", "dng", "cr2", "cr3", "nef", "arw"];
const VIDEO_TYPES: &[&str] = &["mp4", "mov", "m4v", "avi", "mkv", "webm", "mts"];
const MIN_IMAGE: u64 = 8 * 1024;
const MIN_VIDEO: u64 = 1 << 20;
/// Differing bits out of 64 that still count as the same picture.
const IMAGE_DISTANCE: u32 = 5;
const VIDEO_DISTANCE: u32 = 8;
const VIDEO_LENGTH_SLACK: f32 = 1.0;
const ASPECT_SLACK: f32 = 0.03;

#[derive(Clone, Serialize, Deserialize)]
pub struct MediaMember {
    pub path: PathBuf,
    pub stamp: Stamp,
    pub alloc: u64,
    pub width: u32,
    pub height: u32,
    pub duration: f32,
    pub keeper: bool,
    pub removable: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MediaGroup {
    pub id: u32,
    pub kind: String,
    pub reclaim: u64,
    pub members: Vec<MediaMember>,
}

struct Candidate {
    file: u32,
    video: bool,
}

struct Seen {
    file: u32,
    video: bool,
    media: Media,
}

fn file_type(name: &std::ffi::OsStr) -> Option<bool> {
    let ext = std::path::Path::new(name).extension()?.to_string_lossy().to_ascii_lowercase();
    if IMAGE_TYPES.contains(&ext.as_str()) {
        Some(false)
    } else if VIDEO_TYPES.contains(&ext.as_str()) {
        Some(true)
    } else {
        None
    }
}

fn aspect(m: &Media) -> f32 {
    m.width as f32 / m.height.max(1) as f32
}

fn alike(a: &Seen, b: &Seen) -> bool {
    if a.video != b.video {
        return false;
    }
    let portrait_flip = (aspect(&a.media) - aspect(&b.media)).abs() > ASPECT_SLACK * aspect(&a.media).max(0.01);
    if portrait_flip {
        return false;
    }
    let distance = (a.media.hash ^ b.media.hash).count_ones();
    if a.video {
        distance <= VIDEO_DISTANCE && (a.media.duration - b.media.duration).abs() <= VIDEO_LENGTH_SLACK
    } else {
        distance <= IMAGE_DISTANCE
    }
}

/// Slice a fingerprint into `distance + 1` pieces. Two fingerprints within `distance` bits differ
/// in at most `distance` pieces, so they share at least one piece exactly. That lets each picture
/// be compared only with those sharing a piece, not with every other picture on the drive.
pub fn bands(hash: u64, distance: u32) -> Vec<(u32, u64)> {
    let n = distance + 1;
    let width = 64 / n;
    (0..n)
        .map(|i| {
            let shift = i * width;
            let bits = if i == n - 1 { 64 - shift } else { width };
            let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
            (i, (hash >> shift) & mask)
        })
        .collect()
}

fn distance_for(video: bool) -> u32 {
    if video {
        VIDEO_DISTANCE
    } else {
        IMAGE_DISTANCE
    }
}

pub fn find(tree: &Tree, classes: &Classes, opts: &Options, cache: &Cache, progress: &Progress) -> Vec<MediaGroup> {
    // Byte-identical copies are the duplicate engine's job, so each content is measured once.
    let mut seen_class = HashSet::new();
    let mut list = Vec::new();
    for (i, f) in tree.files.iter().enumerate() {
        let Some(video) = file_type(&f.name) else { continue };
        let opaque = tree.dirs[f.dir as usize].flags & (OPAQUE | OPAQUE_ROOT) != 0;
        let big_enough = f.size >= if video { MIN_VIDEO } else { MIN_IMAGE };
        let class = classes.of_file[i];
        if f.kind == FileKind::Regular && !opaque && big_enough && class != 0 && seen_class.insert(class) {
            list.push(Candidate { file: i as u32, video });
        }
    }

    let cursor = AtomicUsize::new(0);
    let seen: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..opts.threads {
            scope.spawn(|| loop {
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(c) = list.get(i) else { return };
                if progress.cancelled() {
                    return;
                }
                let path = tree.file_path(c.file);
                let f = &tree.files[c.file as usize];
                let media = cache.media(&path, f.size, f.mtime_ns).or_else(|| {
                    let made = if c.video { platform::video_media(&path) } else { platform::image_media(&path) };
                    progress.hashed.fetch_add(f.size.min(1 << 20), Ordering::Relaxed);
                    if let Some(m) = made {
                        cache.remember_media(&path, f.size, f.mtime_ns, m);
                    }
                    made
                });
                // A flat or nearly flat picture hashes close to anything else that is flat.
                if let Some(media) = media.filter(|m| (8..=56).contains(&m.hash.count_ones())) {
                    seen.lock().unwrap().push(Seen { file: c.file, video: c.video, media });
                }
            });
        }
    });

    let mut seen = seen.into_inner().unwrap();
    let pixels = |s: &Seen| s.media.width as u64 * s.media.height as u64;
    seen.sort_by(|a, b| {
        pixels(b).cmp(&pixels(a)).then(tree.files[b.file as usize].size.cmp(&tree.files[a.file as usize].size)).then(a.file.cmp(&b.file))
    });

    // Each group is built around its best version, so a long chain of slightly different
    // pictures cannot pull unrelated ones together.
    let mut index: HashMap<(bool, u32, u64), Vec<u32>> = HashMap::new();
    for (i, s) in seen.iter().enumerate() {
        for (band, value) in bands(s.media.hash, distance_for(s.video)) {
            index.entry((s.video, band, value)).or_default().push(i as u32);
        }
    }
    let mut used = vec![false; seen.len()];
    let mut groups = Vec::new();
    for i in 0..seen.len() {
        if used[i] {
            continue;
        }
        let mut near: BTreeSet<usize> = BTreeSet::new();
        for (band, value) in bands(seen[i].media.hash, distance_for(seen[i].video)) {
            let list = &index[&(seen[i].video, band, value)];
            near.extend(list.iter().map(|j| *j as usize).filter(|j| *j > i));
        }
        let mut members = vec![i];
        for j in near {
            if !used[j] && alike(&seen[i], &seen[j]) {
                used[j] = true;
                members.push(j);
            }
        }
        if members.len() < 2 {
            continue;
        }
        let rows: Vec<MediaMember> = members
            .iter()
            .enumerate()
            .map(|(rank, at)| {
                let s = &seen[*at];
                let f = &tree.files[s.file as usize];
                let path = tree.file_path(s.file);
                MediaMember {
                    removable: !opts.is_reference(&path) && protect::never_act(&path).is_none(),
                    path,
                    stamp: Stamp { dev: f.dev, ino: f.ino, size: f.size, mtime_ns: f.mtime_ns },
                    alloc: f.alloc,
                    width: s.media.width,
                    height: s.media.height,
                    duration: s.media.duration,
                    keeper: rank == 0,
                }
            })
            .collect();
        groups.push(MediaGroup {
            id: 0,
            kind: if seen[i].video { "videos" } else { "photos" }.to_string(),
            reclaim: rows.iter().skip(1).map(|m| m.alloc).sum(),
            members: rows,
        });
    }
    groups.sort_by(|a, b| b.reclaim.cmp(&a.reclaim));
    for (i, g) in groups.iter_mut().enumerate() {
        g.id = i as u32;
    }
    groups
}
