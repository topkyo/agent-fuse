use crate::apfs::{clonefile_nofollow, force_remove_all, MAX_WALK_DEPTH, TMP_SEQ};
use crate::dataless::is_dataless_meta;
use crate::error::{AfuseError, ERR_EINVAL, ERR_ENOENT};
use crate::file_attr::{copy_attributes, is_compressed, private_size, probably_same, same_bytes, xattr_fingerprint};
use crate::fs_guard::{lock_guard_single_dir, TempPermGuard};
use crate::vault::{is_always_ignored_name, is_ignored_entry, TargetKind};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

const MIN_SHARE_BYTES: u64 = 4096;
const MAX_CANDIDATES: usize = 8;

/// Counts bytes read so a long merge can show real progress.
pub struct Meter<'a> {
    pub done: u64,
    pub total: u64,
    pub report: &'a mut dyn FnMut(u64, u64),
}

impl Meter<'_> {
    pub(crate) fn add(&mut self, n: u64) {
        self.done = self.done.saturating_add(n).min(self.total);
        (self.report)(self.done, self.total);
    }
}

/// Everything a version would store, plus what it would leave out.
#[derive(Debug, Default)]
pub(crate) struct TreeWalk {
    pub root: PathBuf,
    pub entries: BTreeMap<PathBuf, fs::Metadata>,
    pub left_out: Vec<String>,
    pub not_downloaded: u64,
}

impl TreeWalk {
    pub(crate) fn bytes(&self) -> u64 {
        self.files().map(|(_, m)| m.len()).sum()
    }
    pub(crate) fn files(&self) -> impl Iterator<Item = (&PathBuf, &fs::Metadata)> {
        self.entries.iter().filter(|(_, m)| m.file_type().is_file())
    }
    pub(crate) fn newest_file_ms(&self) -> Option<u128> {
        self.files().map(|(_, m)| (m.mtime().max(0) as u128) * 1000 + (m.mtime_nsec().max(0) as u128) / 1_000_000).max()
    }
}

fn err(e: std::io::Error, p: &Path) -> AfuseError {
    AfuseError::new(e.raw_os_error().unwrap_or(ERR_ENOENT), format!("cannot read {}: {}", p.display(), e))
}

pub(crate) fn walk_target(target: &Path, kind: TargetKind) -> Result<TreeWalk, AfuseError> {
    let mut out = TreeWalk::default();
    if kind == TargetKind::SingleFile {
        let m = fs::symlink_metadata(target).map_err(|e| err(e, target))?;
        out.root = target.parent().unwrap_or(Path::new("/")).to_path_buf();
        out.not_downloaded = u64::from(is_dataless_meta(&m));
        out.entries.insert(PathBuf::from(target.file_name().unwrap_or_default()), m);
        return Ok(out);
    }
    out.root = target.to_path_buf();
    walk_dir(target, Path::new(""), 0, &mut out)?;
    Ok(out)
}

fn walk_dir(cur: &Path, rel: &Path, depth: usize, out: &mut TreeWalk) -> Result<(), AfuseError> {
    if depth >= MAX_WALK_DEPTH {
        return Err(AfuseError::new(ERR_EINVAL, "directory nesting exceeded maximum depth limit"));
    }
    let _g = TempPermGuard::ensure(cur, 0o500);
    for item in fs::read_dir(cur).map_err(|e| err(e, cur))? {
        let item = item.map_err(|e| err(e, cur))?;
        let (name, p) = (item.file_name(), item.path());
        let text = name.to_string_lossy();
        if is_always_ignored_name(&text) {
            continue;
        }
        let m = fs::symlink_metadata(&p).map_err(|e| err(e, &p))?;
        let ft = m.file_type();
        let child = rel.join(&name);
        if is_ignored_entry(cur, &text, ft.is_dir()) || !(ft.is_dir() || ft.is_file() || ft.is_symlink()) {
            out.left_out.push(child.to_string_lossy().into_owned());
        } else if is_dataless_meta(&m) {
            out.not_downloaded += 1;
        } else {
            out.entries.insert(child.clone(), m);
            if ft.is_dir() {
                walk_dir(&p, &child, depth + 1, out)?;
            }
        }
    }
    Ok(())
}

/// Finds files with the same content in versions that are already in place.
#[derive(Default)]
pub(crate) struct ContentIndex {
    by_rel: HashMap<(u64, PathBuf), Vec<PathBuf>>,
    by_name: HashMap<(u64, OsString), Vec<PathBuf>>,
    by_size: HashMap<u64, Vec<PathBuf>>,
}

impl ContentIndex {
    pub(crate) fn add(&mut self, abs: PathBuf, rel: &Path, m: &fs::Metadata) {
        if m.len() < MIN_SHARE_BYTES || is_compressed(m) {
            return;
        }
        let push = |v: &mut Vec<PathBuf>| {
            if v.len() < MAX_CANDIDATES {
                v.push(abs.clone());
            }
        };
        push(self.by_rel.entry((m.len(), rel.to_path_buf())).or_default());
        push(self.by_name.entry((m.len(), rel.file_name().unwrap_or_default().to_os_string())).or_default());
        push(self.by_size.entry(m.len()).or_default());
    }

    pub(crate) fn add_tree(&mut self, w: &TreeWalk) {
        for (rel, m) in w.files() {
            self.add(w.root.join(rel), rel, m);
        }
    }

    pub(crate) fn twin(&self, file: &Path, rel: &Path, m: &fs::Metadata, exact: bool) -> Option<PathBuf> {
        if m.len() < MIN_SHARE_BYTES || is_compressed(m) {
            return None;
        }
        let name = rel.file_name().unwrap_or_default().to_os_string();
        let lists = [
            self.by_rel.get(&(m.len(), rel.to_path_buf())),
            self.by_name.get(&(m.len(), name)),
            self.by_size.get(&m.len()),
        ];
        let mut tried: Vec<&PathBuf> = Vec::new();
        for cand in lists.into_iter().flatten().flatten() {
            if cand == file || tried.contains(&cand) {
                continue;
            }
            tried.push(cand);
            if if exact { same_bytes(cand, file).unwrap_or(false) } else { probably_same(cand, file) } {
                return Some(cand.clone());
            }
        }
        None
    }
}

pub(crate) fn private_sizes(w: &TreeWalk) -> HashMap<PathBuf, u64> {
    w.files().map(|(rel, _)| (rel.clone(), private_size(&w.root.join(rel)))).collect()
}

fn same_attributes(a: &Path, b: &Path) -> Result<bool, AfuseError> {
    let (ma, mb) = (fs::symlink_metadata(a).map_err(|e| err(e, a))?, fs::symlink_metadata(b).map_err(|e| err(e, b))?);
    Ok(ma.permissions().mode() & 0o777 == mb.permissions().mode() & 0o777
        && (ma.mtime(), ma.mtime_nsec()) == (mb.mtime(), mb.mtime_nsec())
        && xattr_fingerprint(a)? == xattr_fingerprint(b)?)
}

/// Swaps a stored file for a clone of its twin. Any doubt leaves the stored file as it was.
fn share_with_twin(stored: &Path, twin: &Path) -> bool {
    let Some(parent) = stored.parent() else { return false };
    let Ok(_unlocked) = lock_guard_single_dir(parent) else { return false };
    let tmp = parent.join(format!(".afuse.tmp.share.{}.{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
    let ready = clonefile_nofollow(twin, &tmp).is_ok()
        && copy_attributes(stored, &tmp).is_ok()
        && same_attributes(stored, &tmp).unwrap_or(false);
    if ready && fs::rename(&tmp, stored).is_ok() {
        return true;
    }
    let _ = force_remove_all(&tmp);
    false
}

/// Makes a stored version share blocks with versions already in the index.
pub(crate) fn share_blocks(
    stored: &TreeWalk,
    original_private: &HashMap<PathBuf, u64>,
    index: &mut ContentIndex,
    meter: &mut Meter,
) {
    for (rel, m) in stored.files() {
        let abs = stored.root.join(rel);
        let own = original_private.get(rel).copied().unwrap_or(0);
        let twin = if own > 0 { index.twin(&abs, rel, m, true) } else { None };
        if !twin.map(|t| share_with_twin(&abs, &t)).unwrap_or(false) {
            index.add(abs, rel, m);
        }
        meter.add(m.len());
    }
}

/// Rebuilding files touches folder dates, so folders get their own dates, tags and modes back last.
pub(crate) fn restore_folder_attributes(original: &TreeWalk, stored_root: &Path) {
    for (rel, _) in original.entries.iter().rev().filter(|(_, m)| m.file_type().is_dir()) {
        let _ = copy_attributes(&original.root.join(rel), &stored_root.join(rel));
    }
    let _ = copy_attributes(&original.root, stored_root);
}

/// Byte-for-byte check of a stored version against its original. The reason is returned on any difference.
pub(crate) fn verify_same(original: &TreeWalk, stored: &TreeWalk, meter: &mut Meter) -> Result<(), String> {
    let single = original.entries.len() == 1 && stored.entries.len() == 1 && original.files().count() == 1;
    if !single && !original.entries.keys().eq(stored.entries.keys()) {
        return Err("the list of files differs".into());
    }
    for ((ra, ma), (rb, mb)) in original.entries.iter().zip(stored.entries.iter()) {
        let (a, b) = (original.root.join(ra), stored.root.join(rb));
        let (fa, fb) = (ma.file_type(), mb.file_type());
        let same = if fa.is_symlink() {
            fb.is_symlink() && fs::read_link(&a).ok() == fs::read_link(&b).ok()
        } else if fa.is_dir() {
            fb.is_dir() && ma.permissions().mode() & 0o777 == mb.permissions().mode() & 0o777
        } else {
            let same = fb.is_file() && same_bytes(&a, &b).unwrap_or(false) && same_attributes(&a, &b).unwrap_or(false);
            meter.add(ma.len());
            same
        };
        if !same {
            return Err(ra.to_string_lossy().into_owned());
        }
    }
    Ok(())
}
