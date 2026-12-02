//! Crash-safe preservation and orphan recovery for nested ignored subtrees
//! (e.g. `packages/web/node_modules`) across full and selective restores.

use crate::apfs::{force_remove_all, force_unlock, MAX_WALK_DEPTH, TMP_SEQ};
use crate::dataless::is_dataless_meta;
use crate::error::{AfuseError, ERR_EINVAL};
use crate::fs_guard::{prepare_ancestors_writable, UnlockedDirsGuard};
use crate::unicode_norm::path_starts_with_casefold_nfd;
use crate::vault::{is_always_ignored_name, is_ignored_entry};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

pub(crate) const KEEP_TMP_PREFIX: &str = ".afuse.tmp.keep.";
const KEEP_MANIFEST_FILE: &str = "manifest.tsv";

pub(crate) fn is_keep_stage_name(name: &str) -> bool {
    name.starts_with(KEEP_TMP_PREFIX)
}

fn escape_rel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape_rel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(ch) = it.next() {
        if ch == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_safe_rel(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            _ => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

fn is_real_dir_chain(root: &Path, rel: &Path, dir_guard: &mut UnlockedDirsGuard) -> bool {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {
                if dir_guard.unlock_if_needed(&cur).is_err() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn rel_under_any_target(rel: &Path, targets: &[PathBuf]) -> bool {
    targets.iter().any(|t| path_starts_with_casefold_nfd(rel, t))
}

fn rel_is_ancestor_of_any_target(rel: &Path, targets: &[PathBuf]) -> bool {
    targets.iter().any(|t| path_starts_with_casefold_nfd(t, rel))
}

struct PreservedSubtree {
    rel: PathBuf,
    staged: PathBuf,
}

pub struct NestedIgnoredGuard {
    ws: PathBuf,
    stage_root: PathBuf,
    pub stage_name: String,
    stage_created: bool,
    moved: Vec<PreservedSubtree>,
}

fn stage_preserved(
    dir: &Path,
    path: &Path,
    rel: PathBuf,
    stage_root: &Path,
    stage_created: &mut bool,
    guard: &mut UnlockedDirsGuard,
    moved: &mut Vec<PreservedSubtree>,
) -> Result<(), AfuseError> {
    if !*stage_created {
        fs::create_dir_all(stage_root)
            .map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
        *stage_created = true;
    }
    let item_name = format!("item-{}", moved.len());
    let staged = stage_root.join(&item_name);
    let mut mf = OpenOptions::new()
        .create(true)
        .append(true)
        .open(stage_root.join(KEEP_MANIFEST_FILE))
        .map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
    writeln!(mf, "{}\t{}", item_name, escape_rel(&rel.to_string_lossy()))
        .and_then(|_| mf.flush())
        .map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
    guard.unlock_if_needed(dir)?;
    force_unlock(path);
    fs::rename(path, &staged).map_err(|e| {
        AfuseError::new(e.raw_os_error().unwrap_or(1), format!("preserve live entry: {}", e))
    })?;
    moved.push(PreservedSubtree { rel, staged });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_and_move_nested(
    dir: &Path,
    rel_prefix: &Path,
    depth: usize,
    stage_root: &Path,
    stage_created: &mut bool,
    targets: Option<&[PathBuf]>,
    guard: &mut UnlockedDirsGuard,
    moved: &mut Vec<PreservedSubtree>,
) -> Result<(), AfuseError> {
    if depth >= MAX_WALK_DEPTH {
        return Err(AfuseError::new(ERR_EINVAL, "directory nesting exceeded maximum depth limit"));
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            if guard.unlock_if_needed(dir).is_err() {
                return Ok(());
            }
            match fs::read_dir(dir) {
                Ok(rd) => rd,
                Err(_) => return Ok(()),
            }
        }
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_always_ignored_name(&name_str) || name_str == ".git" {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let rel = rel_prefix.join(&name);
        if is_dataless_meta(&meta) {
            if targets.map(|ts| rel_under_any_target(&rel, ts)).unwrap_or(true) {
                stage_preserved(dir, &path, rel, stage_root, stage_created, guard, moved)?;
            }
            continue;
        }
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let ignored = is_ignored_entry(dir, &name_str, true);
        if depth == 0 && ignored {
            continue;
        }
        if depth >= 1 && ignored {
            if targets.map(|ts| !rel_under_any_target(&rel, ts)).unwrap_or(false) {
                continue;
            }
            stage_preserved(dir, &path, rel, stage_root, stage_created, guard, moved)?;
        } else {
            if let Some(ts) = targets {
                if !rel_under_any_target(&rel, ts) && !rel_is_ancestor_of_any_target(&rel, ts) {
                    continue;
                }
            }
            collect_and_move_nested(
                &path,
                &rel,
                depth + 1,
                stage_root,
                stage_created,
                targets,
                guard,
                moved,
            )?;
        }
    }
    Ok(())
}

impl NestedIgnoredGuard {
    pub fn preserve(ws: &Path) -> Result<Self, AfuseError> {
        Self::preserve_inner(ws, None)
    }

    pub fn preserve_for_targets(ws: &Path, targets: &[PathBuf]) -> Result<Self, AfuseError> {
        Self::preserve_inner(ws, Some(targets))
    }

    fn preserve_inner(ws: &Path, targets: Option<&[PathBuf]>) -> Result<Self, AfuseError> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_name = format!("{}{}.{}", KEEP_TMP_PREFIX, std::process::id(), seq);
        let stage_root = ws.join(&stage_name);
        let mut stage_created = false;
        let mut dir_guard = UnlockedDirsGuard::new();
        let mut moved = Vec::new();
        let res = collect_and_move_nested(
            ws,
            Path::new(""),
            0,
            &stage_root,
            &mut stage_created,
            targets,
            &mut dir_guard,
            &mut moved,
        );
        dir_guard.restore_all();
        if let Err(e) = res {
            let mut rollback = Self {
                ws: ws.to_path_buf(),
                stage_root,
                stage_name,
                stage_created,
                moved,
            };
            let _ = rollback.restore_back();
            return Err(e);
        }
        Ok(Self {
            ws: ws.to_path_buf(),
            stage_root,
            stage_name,
            stage_created,
            moved,
        })
    }

    pub fn restore_back(&mut self) -> Result<(), AfuseError> {
        let mut dir_guard = UnlockedDirsGuard::new();
        let items = std::mem::take(&mut self.moved);
        let mut first_err: Option<AfuseError> = None;
        for item in items {
            let parent_rel = item.rel.parent().unwrap_or(Path::new(""));
            if !parent_rel.as_os_str().is_empty()
                && !is_real_dir_chain(&self.ws, parent_rel, &mut dir_guard)
            {
                let _ = force_remove_all(&item.staged);
                continue;
            }
            let dst = self.ws.join(&item.rel);
            if fs::symlink_metadata(&dst).is_ok() {
                let _ = force_remove_all(&item.staged);
                continue;
            }
            if let Err(e) = prepare_ancestors_writable(&self.ws, &item.rel, false, &mut dir_guard) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                continue;
            }
            if let Err(e) = fs::rename(&item.staged, &dst) {
                if first_err.is_none() {
                    first_err = Some(AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()));
                }
            }
        }
        dir_guard.restore_all();
        if let Some(e) = first_err {
            return Err(AfuseError::new(
                e.code,
                format!(
                    "{} (preserved ignored subtrees kept safely in {})",
                    e.message,
                    self.stage_root.display()
                ),
            ));
        }
        if self.stage_created {
            let _ = fs::remove_file(self.stage_root.join(KEEP_MANIFEST_FILE));
            let _ = fs::remove_dir(&self.stage_root);
            self.stage_created = false;
        }
        Ok(())
    }
}

impl Drop for NestedIgnoredGuard {
    fn drop(&mut self) {
        if !self.moved.is_empty() {
            let _ = self.restore_back();
        } else if self.stage_created {
            let _ = fs::remove_file(self.stage_root.join(KEEP_MANIFEST_FILE));
            let _ = fs::remove_dir(&self.stage_root);
            self.stage_created = false;
        }
    }
}

fn keep_dir_has_remaining_payload(keep_dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(keep_dir) else {
        return true;
    };
    rd.flatten()
        .any(|e| e.file_name().to_string_lossy() != KEEP_MANIFEST_FILE)
}

/// Safely recovers crash-leftover `.afuse.tmp.keep.*` directories after a restore.
/// Recorded items whose parent directory chain exists are moved back; unmapped or
/// conflicting entries are preserved intact rather than deleted.
pub(crate) fn recover_orphan_keeps(ws: &Path) {
    let Ok(rd) = fs::read_dir(ws) else { return };
    let mut keep_dirs: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| is_keep_stage_name(&e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .filter(|p| {
            fs::symlink_metadata(p)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                .unwrap_or(false)
        })
        .collect();
    keep_dirs.sort();

    for keep_dir in keep_dirs {
        let manifest_path = keep_dir.join(KEEP_MANIFEST_FILE);
        if let Ok(raw) = fs::read_to_string(&manifest_path) {
            let mut dir_guard = UnlockedDirsGuard::new();
            for line in raw.lines() {
                let Some((item_name, esc_rel)) = line.split_once('\t') else { continue };
                let Some(item_clean) = parse_safe_rel(item_name) else { continue };
                let Some(rel) = parse_safe_rel(&unescape_rel(esc_rel)) else { continue };
                if item_clean.components().count() != 1 {
                    continue;
                }
                let staged = keep_dir.join(&item_clean);
                if fs::symlink_metadata(&staged).is_err() {
                    continue;
                }
                let parent_rel = rel.parent().unwrap_or(Path::new(""));
                if !parent_rel.as_os_str().is_empty()
                    && !is_real_dir_chain(ws, parent_rel, &mut dir_guard)
                {
                    continue;
                }
                let dst = ws.join(&rel);
                if fs::symlink_metadata(&dst).is_ok() {
                    continue;
                }
                if prepare_ancestors_writable(ws, &rel, false, &mut dir_guard).is_ok() {
                    let _ = fs::rename(&staged, &dst);
                }
            }
            dir_guard.restore_all();
        }
        if !keep_dir_has_remaining_payload(&keep_dir) {
            let _ = fs::remove_file(&manifest_path);
            let _ = fs::remove_dir(&keep_dir);
        }
    }
}
