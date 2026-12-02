use crate::apfs::{fsgetpath, MAX_WALK_DEPTH};
use crate::unicode_norm::{components_equal_casefold_nfd, path_starts_with_casefold_nfd};
use crate::vault::{is_always_ignored_name, is_ignored_entry};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

fn is_real_dir_non_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .unwrap_or(false)
}

fn read_file_prefix(path: &Path) -> ([u8; 16], u8) {
    let mut buf = [0u8; 16];
    let Ok(mut f) = fs::File::open(path) else { return (buf, 0) };
    let n = f.read(&mut buf).unwrap_or(0).min(16);
    (buf, n as u8)
}

fn is_severe_shrink(base_len: u64, cur_len: u64) -> bool {
    cur_len == 0 || (base_len >= 4 && cur_len < base_len && cur_len.saturating_mul(4) <= base_len)
}

fn is_corrupted_overwrite(tf: &TrackedFile, cur_meta: &fs::Metadata) -> bool {
    if cur_meta.ino() == tf.base_ino
        && cur_meta.len() == tf.base_len
        && cur_meta.mtime() == tf.base_mtime
        && cur_meta.mtime_nsec() == tf.base_mtime_nsec
    {
        return false;
    }
    if tf.base_prefix_len == 0 { return false; }
    let (cur_buf, cur_n) = read_file_prefix(&tf.path);
    if cur_n == 0 { return true; }
    let orig = &tf.base_prefix[..tf.base_prefix_len as usize];
    let cur = &cur_buf[..cur_n as usize];
    if !orig.contains(&0) && cur.contains(&0) { return true; }
    if cur.len() <= 4 && cur != &orig[..cur.len().min(orig.len())] { return true; }
    let head = orig.len().min(cur.len()).min(8);
    if head >= 2 {
        let any_pair = (0..head - 1).any(|i| orig[i] == cur[i] && orig[i + 1] == cur[i + 1]);
        if !any_pair { return true; }
    }
    false
}

fn collect_git_critical_paths(git_dir: &Path, out: &mut Vec<PathBuf>) {
    out.push(git_dir.to_path_buf());
    if !is_real_dir_non_symlink(git_dir) { return; }
    for sub in ["HEAD", "config", "index", "packed-refs"] {
        let p = git_dir.join(sub);
        if fs::symlink_metadata(&p).is_ok() { out.push(p); }
    }
    fn walk_sub(cur: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth >= MAX_WALK_DEPTH || !is_real_dir_non_symlink(cur) { return; }
        let Ok(rd) = fs::read_dir(cur) else { return };
        for entry in rd.flatten() {
            let p = entry.path();
            out.push(p.clone());
            if is_real_dir_non_symlink(&p) { walk_sub(&p, depth + 1, out); }
        }
    }
    for sub_dir in ["refs", "logs", "hooks", "info"] {
        let d = git_dir.join(sub_dir);
        if fs::symlink_metadata(&d).is_ok() {
            out.push(d.clone());
            if is_real_dir_non_symlink(&d) { walk_sub(&d, 1, out); }
        }
    }
    let objects_dir = git_dir.join("objects");
    if fs::symlink_metadata(&objects_dir).is_ok() {
        out.push(objects_dir.clone());
        if is_real_dir_non_symlink(&objects_dir) {
            if let Ok(rd) = fs::read_dir(&objects_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    out.push(p.clone());
                    if entry.file_name() == "pack" && is_real_dir_non_symlink(&p) {
                        walk_sub(&p, 2, out);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TrackedFile {
    pub(crate) path: PathBuf,
    pub(crate) base_len: u64,
    pub(crate) base_ino: u64,
    pub(crate) base_mtime: i64,
    pub(crate) base_mtime_nsec: i64,
    pub(crate) base_prefix: [u8; 16],
    pub(crate) base_prefix_len: u8,
}

impl TrackedFile {
    fn from_meta(path: PathBuf, m: &fs::Metadata) -> Self {
        let (base_prefix, base_prefix_len) = read_file_prefix(&path);
        Self {
            path,
            base_len: m.len(),
            base_ino: m.ino(),
            base_mtime: m.mtime(),
            base_mtime_nsec: m.mtime_nsec(),
            base_prefix,
            base_prefix_len,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct BaselineTrack {
    pub(crate) ws_canon: PathBuf,
    pub(crate) fsid: (i32, i32),
    pub(crate) is_single_file: bool,
    pub(crate) paths: Vec<(PathBuf, u64)>,
    pub(crate) nonempty_files: Vec<TrackedFile>,
    pub(crate) nonempty_inos: HashMap<u64, u64>,
    pub(crate) baseline_file_lens: HashMap<u64, u64>,
}

pub(crate) fn moved_into_ignored_or_git(ws_canon: &Path, canon_cur: &Path) -> bool {
    let mut cur_iter = canon_cur.components();
    for pre_comp in ws_canon.components() {
        let Some(c_comp) = cur_iter.next() else { return true };
        if !components_equal_casefold_nfd(Path::new(pre_comp.as_os_str()), Path::new(c_comp.as_os_str())) {
            return true;
        }
    }
    let rest: Vec<_> = cur_iter.collect();
    let mut cur_dir = ws_canon.to_path_buf();
    for (idx, c) in rest.iter().enumerate() {
        let raw = c.as_os_str().to_string_lossy();
        let lower = raw.to_ascii_lowercase();
        if lower == ".git" || is_always_ignored_name(&raw) { return true; }
        let next_path = cur_dir.join(c);
        let is_dir = idx + 1 < rest.len() || is_real_dir_non_symlink(&next_path);
        if is_dir
            && (matches!(lower.as_str(), "node_modules" | ".venv" | "deriveddata")
                || is_ignored_entry(&cur_dir, &raw, true))
        {
            return true;
        }
        cur_dir = next_path;
    }
    false
}

pub(crate) fn collect_baseline_track(ws: &Path, fsid: (i32, i32)) -> BaselineTrack {
    let ws_canon = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    if ws.is_file() {
        let (mut nonempty_files, mut nonempty_inos, mut baseline_file_lens) =
            (Vec::new(), HashMap::new(), HashMap::new());
        let mut ino = 0u64;
        if let Ok(m) = fs::symlink_metadata(ws) {
            ino = m.ino();
            if m.file_type().is_file() {
                baseline_file_lens.insert(ino, m.len());
                if m.len() > 0 {
                    nonempty_files.push(TrackedFile::from_meta(ws.to_path_buf(), &m));
                    nonempty_inos.insert(ino, m.len());
                }
            }
        }
        return BaselineTrack {
            ws_canon, fsid, is_single_file: true,
            paths: vec![(ws.to_path_buf(), ino)],
            nonempty_files, nonempty_inos, baseline_file_lens,
        };
    }
    let mut track = BaselineTrack {
        ws_canon, fsid, is_single_file: false,
        paths: Vec::new(), nonempty_files: Vec::new(),
        nonempty_inos: HashMap::new(), baseline_file_lens: HashMap::new(),
    };
    fn record_all_lens(cur: &Path, depth: usize, lens: &mut HashMap<u64, u64>) {
        if depth >= MAX_WALK_DEPTH { return; }
        let Ok(rd) = fs::read_dir(cur) else { return };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_always_ignored_name(&name) { continue; }
            let p = entry.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                let is_dir = m.file_type().is_dir() && !m.file_type().is_symlink();
                if is_ignored_entry(cur, &name, is_dir) { continue; }
                if is_dir {
                    record_all_lens(&p, depth + 1, lens);
                } else if m.file_type().is_file() {
                    lens.insert(m.ino(), m.len());
                }
            }
        }
    }
    fn walk(cur: &Path, depth: usize, out: &mut BaselineTrack) {
        if depth >= MAX_WALK_DEPTH { return; }
        let Ok(rd) = fs::read_dir(cur) else { return };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_always_ignored_name(&name) { continue; }
            let p = entry.path();
            if name == ".git" {
                let mut git_paths = Vec::new();
                collect_git_critical_paths(&p, &mut git_paths);
                for gp in git_paths {
                    if let Ok(gm) = fs::symlink_metadata(&gp) {
                        out.paths.push((gp.clone(), gm.ino()));
                        if gm.file_type().is_file() && gm.len() > 0 {
                            out.nonempty_inos.insert(gm.ino(), gm.len());
                            out.nonempty_files.push(TrackedFile::from_meta(gp, &gm));
                        }
                    }
                }
                continue;
            }
            if let Ok(m) = fs::symlink_metadata(&p) {
                let is_dir = m.file_type().is_dir() && !m.file_type().is_symlink();
                if is_ignored_entry(cur, &name, is_dir) { continue; }
                out.paths.push((p.clone(), m.ino()));
                if is_dir {
                    walk(&p, depth + 1, out);
                } else if m.file_type().is_file() && m.len() > 0 {
                    out.nonempty_inos.insert(m.ino(), m.len());
                    out.nonempty_files.push(TrackedFile::from_meta(p, &m));
                }
            }
        }
    }
    walk(ws, 0, &mut track);
    record_all_lens(ws, 0, &mut track.baseline_file_lens);
    track
}

pub(crate) fn collect_workspace_written_bytes(
    ws: &Path,
    is_single: bool,
    baseline_file_lens: &HashMap<u64, u64>,
) -> u64 {
    if is_single {
        return fs::symlink_metadata(ws)
            .map(|m| {
                if m.file_type().is_file() {
                    m.len().saturating_sub(baseline_file_lens.get(&m.ino()).copied().unwrap_or(0))
                } else { 0 }
            })
            .unwrap_or(0);
    }
    fn walk_delta(
        cur: &Path, depth: usize, base_lens: &HashMap<u64, u64>,
        seen_inos: &mut HashSet<u64>, total: &mut u64,
    ) {
        if depth >= MAX_WALK_DEPTH { return; }
        let Ok(rd) = fs::read_dir(cur) else { return };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_always_ignored_name(&name) { continue; }
            let p = entry.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                let is_dir = m.file_type().is_dir() && !m.file_type().is_symlink();
                if is_ignored_entry(cur, &name, is_dir) { continue; }
                if is_dir {
                    walk_delta(&p, depth + 1, base_lens, seen_inos, total);
                } else if m.file_type().is_file() && seen_inos.insert(m.ino()) {
                    let base = base_lens.get(&m.ino()).copied().unwrap_or(0);
                    *total = total.saturating_add(m.len().saturating_sub(base));
                }
            }
        }
    }
    let mut seen_inos = HashSet::new();
    let mut total = 0u64;
    walk_delta(ws, 0, baseline_file_lens, &mut seen_inos, &mut total);
    total
}

pub(crate) fn check_destruction_threshold(
    track: &BaselineTrack,
    threshold: usize,
) -> Option<(usize, usize)> {
    if track.is_single_file {
        if let Some((p, _)) = track.paths.first() {
            let intact = fs::symlink_metadata(p)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                .unwrap_or(false);
            if !intact { return Some((1, 0)); }
        }
    }
    let (mut missing, mut truncated, mut overwritten) = (0usize, 0usize, 0usize);
    for (p, ino) in &track.paths {
        if fs::symlink_metadata(p).is_err() {
            let was_in_git = p
                .strip_prefix(&track.ws_canon)
                .map(|rel| rel.components().any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git")))
                .unwrap_or(false);
            if !track.is_single_file && *ino > 0 {
                if let Ok(cur_p) = fsgetpath(track.fsid, *ino) {
                    let canon_cur = cur_p
                        .parent()
                        .and_then(|d| fs::canonicalize(d).ok())
                        .and_then(|cd| cur_p.file_name().map(|n| cd.join(n)))
                        .unwrap_or(cur_p);
                    if path_starts_with_casefold_nfd(&canon_cur, &track.ws_canon)
                        && (was_in_git || !moved_into_ignored_or_git(&track.ws_canon, &canon_cur))
                    {
                        if let Some(&base_len) = track.nonempty_inos.get(ino) {
                            if let Ok(cm) = fs::symlink_metadata(&canon_cur) {
                                if cm.file_type().is_file() && is_severe_shrink(base_len, cm.len()) {
                                    truncated += 1;
                                    if missing + truncated >= threshold { return Some((missing, truncated)); }
                                }
                            }
                        }
                        continue;
                    }
                }
            }
            missing += 1;
            if missing + truncated >= threshold { return Some((missing, truncated)); }
        }
    }
    for tf in &track.nonempty_files {
        if let Ok(m) = fs::symlink_metadata(&tf.path) {
            if m.file_type().is_file() {
                if is_severe_shrink(tf.base_len, m.len()) {
                    truncated += 1;
                    if missing + truncated >= threshold { return Some((missing, truncated)); }
                } else if !track.is_single_file && is_corrupted_overwrite(tf, &m) {
                    overwritten += 1;
                    if overwritten >= 3 && missing + truncated + overwritten >= threshold {
                        return Some((missing, truncated + overwritten));
                    }
                }
            }
        }
    }
    None
}
