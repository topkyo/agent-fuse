//! Tree restoration helpers: recursive readonly permission guards, Unicode NFD
//! path lookup, and selective path validation.

use crate::apfs::MAX_WALK_DEPTH;
use crate::error::{AfuseError, ERR_EINVAL};
pub(crate) use crate::fs_guard::HeteroStashGuard;
pub use crate::fs_guard::{
    force_unlock_tree_recursive, lock_guard_single_dir, prepare_ancestors_writable,
    UnlockedDirsGuard,
};
use crate::manifest::{compute_single_file_manifest, compute_tree_manifest};
pub(crate) use crate::restore_keep::{is_keep_stage_name, recover_orphan_keeps};
pub use crate::restore_keep::NestedIgnoredGuard;
use crate::unicode_norm::{components_equal_canonical, components_equal_casefold_nfd, to_nfd};
use crate::vault::{is_always_ignored_name, is_ignored_entry, is_ignored_name, TargetKind};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub fn same_disk_entry(a: &Path, b: &Path) -> bool {
    let Ok(ma) = fs::symlink_metadata(a) else { return false };
    let Ok(mb) = fs::symlink_metadata(b) else { return false };
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

pub fn align_ancestor_case(
    ws: &Path,
    rel: &Path,
    guard: &mut UnlockedDirsGuard,
) -> Result<(), AfuseError> {
    let mut cur = ws.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        let seg = comp.as_os_str();
        let Ok(rd) = fs::read_dir(&cur) else { break };
        let entries: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
        let target = cur.join(seg);
        if let Some(real_name) = entries.iter().find(|n| {
            n.as_os_str() != seg
                && components_equal_casefold_nfd(Path::new(n), Path::new(seg))
                && same_disk_entry(&cur.join(n), &target)
        }) {
            let live_ancestor = cur.join(real_name);
            if fs::symlink_metadata(&live_ancestor).map(|m| m.file_type().is_dir() && !m.file_type().is_symlink()).unwrap_or(false) {
                guard.unlock_if_needed(&cur)?;
                guard.unlock_if_needed(&live_ancestor)?;
                fs::rename(&live_ancestor, &target)
                    .map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
            }
        }
        cur = target;
    }
    Ok(())
}

/// Resolves a relative path inside `base` matching APFS NFD/NFC or case-insensitive equivalent names,
/// returning the exact on-disk directory entry relative path when present.
pub fn resolve_disk_rel_path(base: &Path, rel: &Path) -> Result<Option<PathBuf>, AfuseError> {
    let mut disk_cur = base.to_path_buf();
    let mut disk_rel = PathBuf::new();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return Ok(None);
        };
        let Ok(rd) = fs::read_dir(&disk_cur) else {
            return Ok(None);
        };
        let entries: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
        let matched = entries
            .iter()
            .find(|name| name.as_os_str() == *seg)
            .or_else(|| {
                entries
                    .iter()
                    .find(|name| components_equal_canonical(Path::new(name), Path::new(seg)))
            })
            .or_else(|| {
                let candidate = disk_cur.join(seg);
                entries.iter().find(|name| {
                    components_equal_casefold_nfd(Path::new(name), Path::new(seg))
                        && same_disk_entry(&disk_cur.join(name), &candidate)
                })
            });
        let Some(real_name) = matched else {
            return Ok(None);
        };
        disk_cur.push(real_name);
        disk_rel.push(real_name);
        if idx + 1 < comps.len() {
            let Ok(m) = fs::symlink_metadata(&disk_cur) else {
                return Ok(None);
            };
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                return Ok(None);
            }
        }
    }
    Ok(Some(disk_rel))
}

/// Normalizes top-level file names using NFD key comparison.
pub fn top_level_nfd_key(name: &std::ffi::OsStr) -> String {
    to_nfd(&name.to_string_lossy())
}

fn is_regular_non_symlink_file(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}

pub(crate) fn find_single_snap_file(ws: &Path, snap_tree: &Path) -> Option<PathBuf> {
    ws.file_name()
        .and_then(|n| resolve_disk_rel_path(snap_tree, Path::new(n)).ok().flatten())
        .map(|rel| snap_tree.join(rel))
        .filter(|p| is_regular_non_symlink_file(p))
        .or_else(|| {
            fs::read_dir(snap_tree)
                .ok()?
                .flatten()
                .map(|e| e.path())
                .find(|p| is_regular_non_symlink_file(p))
        })
}

pub(crate) fn workspace_differs_full(
    ws: &Path,
    kind: TargetKind,
    snap_tree: &Path,
    vault_hash: Option<&str>,
) -> bool {
    if kind == TargetKind::SingleFile {
        let Some(sf) = find_single_snap_file(ws, snap_tree) else { return true };
        let Ok((lw, _, _, _)) = compute_single_file_manifest(ws) else { return true };
        let Ok((ls, _, _, _)) = compute_single_file_manifest(&sf) else { return true };
        return lw != ls;
    }
    if !fs::symlink_metadata(ws).map(|m| !m.file_type().is_symlink() && m.file_type().is_dir()).unwrap_or(false) {
        return true;
    }
    let Ok((lw, _, _, _)) = compute_tree_manifest(ws) else { return true };
    if let Some(vh) = vault_hash {
        return lw != vh;
    }
    compute_tree_manifest(snap_tree).map(|t| t.0 != lw).unwrap_or(true)
}

pub(crate) fn selective_differs(
    ws: &Path,
    snap_tree: &Path,
    resolved: &[(Option<PathBuf>, Option<PathBuf>)],
) -> bool {
    for (snap_opt, live_opt) in resolved {
        match (snap_opt, live_opt) {
            (Some(sr), Some(lr)) if sr == lr => {
                let (sp, lp) = (snap_tree.join(sr), ws.join(lr));
                let (Ok(sm), Ok(lm)) = (fs::symlink_metadata(&sp), fs::symlink_metadata(&lp)) else { return true };
                let (sft, lft) = (sm.file_type(), lm.file_type());
                if sft.is_symlink() || lft.is_symlink() {
                    if !sft.is_symlink() || !lft.is_symlink() || fs::read_link(&sp).ok() != fs::read_link(&lp).ok() {
                        return true;
                    }
                } else if sft.is_file() && lft.is_file() {
                    if compute_single_file_manifest(&sp).map(|t| t.0).ok() != compute_single_file_manifest(&lp).map(|t| t.0).ok() {
                        return true;
                    }
                } else if sft.is_dir() && lft.is_dir() {
                    if compute_tree_manifest(&sp).map(|t| t.0).ok() != compute_tree_manifest(&lp).map(|t| t.0).ok() {
                        return true;
                    }
                } else {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

pub fn workspace_has_visible_files(ws: &Path) -> bool {
    let mut stack = vec![(ws.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth >= MAX_WALK_DEPTH { continue; }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_always_ignored_name(&name) { continue; }
            let p = entry.path();
            match fs::symlink_metadata(&p) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {
                    if !is_ignored_entry(&dir, &name, true) {
                        stack.push((p, depth + 1));
                    }
                }
                Ok(_) => return true,
                Err(_) => {}
            }
        }
    }
    false
}

pub fn validate_rel_restore_path(raw: &str) -> Result<PathBuf, AfuseError> {
    if raw.is_empty() || raw.trim().is_empty() || raw.contains('\0') {
        return Err(AfuseError::new(ERR_EINVAL, "selective restore path must be relative"));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(AfuseError::new(ERR_EINVAL, "selective restore rejects absolute paths"));
    }
    let mut raw_segs = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => raw_segs.push(seg),
            Component::CurDir => {}
            _ => return Err(AfuseError::new(ERR_EINVAL, "rejected '..' or root traversal")),
        }
    }
    let mut clean = PathBuf::new();
    let total = raw_segs.len();
    for (idx, seg) in raw_segs.into_iter().enumerate() {
        let s = seg.to_string_lossy();
        let is_non_leaf = idx + 1 < total;
        if is_always_ignored_name(&s) || (is_non_leaf && is_ignored_name(&s)) {
            return Err(AfuseError::new(ERR_EINVAL, "rejected internal or ignored segment"));
        }
        clean.push(seg);
    }
    if clean.as_os_str().is_empty() {
        return Err(AfuseError::new(ERR_EINVAL, "restore path resolves to workspace root"));
    }
    Ok(clean)
}
