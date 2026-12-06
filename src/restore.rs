use crate::apfs::{chmod_nofollow, force_remove_all, force_unlock, lstat_inode_mode, statfs_info};
use crate::error::{AfuseError, ERR_EINVAL, ERR_ENOENT};
use crate::manifest::{
    compute_single_file_manifest, compute_tree_manifest, count_project_files, SnapshotMeta,
};
use crate::restore_fast::{
    append_post_restore_head, compute_fast_receipt_hex, find_latest_primary,
    live_matches_snapshot_unlocked, prepare_restore_stage, stage_and_replace,
    take_pre_restore_unconditional, verify_root_inode, verify_selective_restored_paths,
    verify_snapshot_tree, workspace_differs_fast_check,
};
use crate::restore_tree::{
    align_ancestor_case, find_single_snap_file, is_keep_stage_name, lock_guard_single_dir,
    prepare_ancestors_writable, recover_orphan_keeps, resolve_disk_rel_path, same_disk_entry,
    selective_differs, top_level_nfd_key, validate_rel_restore_path, workspace_differs_full,
    HeteroStashGuard, NestedIgnoredGuard, UnlockedDirsGuard,
};
use crate::trash::{purge_trashed_counterparts, purge_trashed_selective_paths, TrashCleanupStatus};
use crate::unicode_norm::components_equal_casefold_nfd;
use crate::vault::{is_ignored_path, lock_vault, resolve_workspace_vault_recovery, TargetKind};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub snapshot_id: String,
    pub safety_snapshot_id: Option<String>,
    pub post_snapshot_id: Option<String>,
    pub root_inode_before: u64,
    pub root_inode_after: u64,
    pub tree_sha256: String,
    pub restored_files: u64,
    pub project_files: u64,
    pub elapsed_us: u128,
    pub selective: bool,
    pub restored_paths: usize,
    pub trash_cleanup: TrashCleanupStatus,
}

#[allow(clippy::too_many_arguments)]
fn finalize_restore_unlocked(
    ws: &Path, kind: TargetKind, ws_vault: &Path, meta: &SnapshotMeta,
    ino_before: u64, ino_after: u64, safety_id: Option<String>, should_append_post: bool,
    selective: bool, restored_paths: usize, vault_hash: Option<&str>,
    fast_receipt: bool, selective_ctx: Option<(&Path, &[(Option<PathBuf>, Option<PathBuf>)], &[PathBuf])>,
    t0: Instant,
) -> Result<RestoreReport, AfuseError> {
    let elapsed_us = t0.elapsed().as_micros();
    let (live_hash, live_files) = if let Some((snap_tree, resolved, _)) = selective_ctx {
        verify_selective_restored_paths(ws, snap_tree, resolved)?
    } else if fast_receipt && vault_hash.is_none() {
        compute_fast_receipt_hex(ws, kind)?
    } else if kind == TargetKind::SingleFile {
        let (h, f, _, _) = compute_single_file_manifest(ws)?;
        (h, f)
    } else {
        let (h, f, _, _) = compute_tree_manifest(ws)?;
        (h, f)
    };
    if let Some(expected) = vault_hash {
        if live_hash != expected {
            return Err(AfuseError::new(ERR_EINVAL, format!("post-restore Merkle mismatch: expected {}, got {}", expected, live_hash)));
        }
    }
    let post_snapshot_id = if !selective && should_append_post {
        Some(append_post_restore_head(ws, ws_vault, &meta.id)?)
    } else {
        None
    };
    let snap_dir = ws_vault.join("snapshots").join(&meta.id);
    let trash_cleanup = if selective {
        let clean_paths = selective_ctx.map(|x| x.2).unwrap_or(&[]);
        statfs_info(ws)
            .map(|fsi| purge_trashed_selective_paths(ws, ws_vault, &snap_dir, clean_paths, fsi.fsid))
            .unwrap_or(TrashCleanupStatus::NotInTrash)
    } else {
        let stat_p = if kind == TargetKind::SingleFile { ws.parent().unwrap_or(ws) } else { ws };
        statfs_info(stat_p)
            .map(|fsi| purge_trashed_counterparts(ws, kind, ws_vault, &snap_dir, meta, fsi.fsid))
            .unwrap_or(TrashCleanupStatus::NotInTrash)
    };
    Ok(RestoreReport {
        snapshot_id: meta.id.clone(), safety_snapshot_id: safety_id, post_snapshot_id,
        root_inode_before: ino_before, root_inode_after: ino_after,
        tree_sha256: live_hash, restored_files: live_files,
        project_files: count_project_files(ws, kind), elapsed_us,
        selective, restored_paths, trash_cleanup,
    })
}

fn restore_single_file_unlocked(
    ws: &Path, ws_vault: &Path, meta: &SnapshotMeta, snap_tree: &Path,
    vault_hash: Option<&str>, safety_backup: bool, fast_receipt: bool, t0: Instant,
) -> Result<RestoreReport, AfuseError> {
    let head = find_latest_primary(ws_vault);
    let target_is_head = head.as_ref().map(|h| h.id == meta.id).unwrap_or(false);
    let was_missing = !fs::symlink_metadata(ws)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false);
    let parent = ws.parent().ok_or_else(|| AfuseError::new(ERR_EINVAL, "missing parent directory"))?;
    let ino_before = if parent.is_dir() {
        lstat_inode_mode(parent)?.0
    } else {
        fs::create_dir_all(parent).map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
        0
    };
    let mut parent_guard = lock_guard_single_dir(parent)?;
    let mut hetero = HeteroStashGuard::stash_if_needed(ws, ws_vault, false, safety_backup)?;
    let cleared_hetero = hetero.cleared;
    let differs = !was_missing && !cleared_hetero && workspace_differs_full(ws, TargetKind::SingleFile, snap_tree, vault_hash);
    let live_eq_head = !was_missing && !cleared_hetero && head.as_ref().map(|h| live_matches_snapshot_unlocked(ws, ws_vault, h)).unwrap_or(false);
    let safety_id = if !was_missing && !cleared_hetero && differs && safety_backup && !live_eq_head {
        let sid = take_pre_restore_unconditional(ws, ws_vault)?;
        force_unlock(ws);
        sid
    } else {
        if !cleared_hetero && fs::symlink_metadata(ws).is_ok() { force_unlock(ws); }
        None
    };
    let snap_file = find_single_snap_file(ws, snap_tree)
        .ok_or_else(|| AfuseError::new(ERR_ENOENT, "snapshot file missing in tree"))?;
    stage_and_replace(parent, "file", &snap_file, ws)?;
    let _ = chmod_nofollow(ws, meta.root_mode & 0o777);
    hetero.commit();
    parent_guard.restore_all();
    let ino_after = verify_root_inode(parent, ino_before)?;
    let should_post = (was_missing || cleared_hetero || differs) && (!target_is_head || safety_id.is_some());
    finalize_restore_unlocked(ws, TargetKind::SingleFile, ws_vault, meta, ino_before, ino_after, safety_id, should_post, false, 0, vault_hash, fast_receipt, None, t0)
}

pub fn restore_snapshot(workspace: &Path, target_id: &str, safety_backup: bool) -> Result<RestoreReport, AfuseError> {
    restore_snapshot_opts_with_vault(workspace, None, target_id, safety_backup, false)
}

pub fn restore_snapshot_fast(workspace: &Path, target_id: &str, safety_backup: bool) -> Result<RestoreReport, AfuseError> {
    restore_snapshot_opts_with_vault(workspace, None, target_id, safety_backup, true)
}

pub fn restore_snapshot_with_vault(
    workspace: &Path, vault_override: Option<&Path>, target_id: &str, safety_backup: bool,
) -> Result<RestoreReport, AfuseError> {
    restore_snapshot_opts_with_vault(workspace, vault_override, target_id, safety_backup, false)
}

pub fn restore_snapshot_opts_with_vault(
    workspace: &Path, vault_override: Option<&Path>, target_id: &str, safety_backup: bool, fast: bool,
) -> Result<RestoreReport, AfuseError> {
    let (ws, ws_vault) = resolve_workspace_vault_recovery(workspace, vault_override)?;
    if !ws_vault.join("snapshots").is_dir() {
        return Err(AfuseError::new(ERR_ENOENT, "no snapshots exist for this workspace"));
    }
    let _guard = lock_vault(&ws_vault)?;
    let t0 = Instant::now();
    let (meta, snap_tree, vault_hash) = verify_snapshot_tree(&ws, &ws_vault, target_id)?;
    if meta.target_kind == TargetKind::SingleFile {
        return restore_single_file_unlocked(&ws, &ws_vault, &meta, &snap_tree, vault_hash.as_deref(), safety_backup, fast, t0);
    }
    let head = find_latest_primary(&ws_vault);
    let target_is_head = head.as_ref().map(|h| h.id == meta.id).unwrap_or(false);
    let was_missing = !fs::symlink_metadata(&ws)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .unwrap_or(false);
    let differs = if was_missing {
        true
    } else if fast && vault_hash.is_none() {
        workspace_differs_fast_check(&ws, &ws_vault, &meta)
    } else {
        workspace_differs_full(&ws, TargetKind::Directory, &snap_tree, vault_hash.as_deref())
    };
    let live_eq_head = !was_missing && head.as_ref().map(|h| live_matches_snapshot_unlocked(&ws, &ws_vault, h)).unwrap_or(false);
    let need_backup = safety_backup && !was_missing && differs && !live_eq_head;
    let (ino_before, safety_id, mut hetero) =
        prepare_restore_stage(&ws, &ws_vault, need_backup, safety_backup)?;
    let mut nested_guard = NestedIgnoredGuard::preserve(&ws)?;
    let mut snap_children: BTreeMap<String, (OsString, PathBuf)> = BTreeMap::new();
    for entry in fs::read_dir(&snap_tree).map_err(|e| AfuseError::new(1, e.to_string()))? {
        let entry = entry.map_err(|e| AfuseError::new(1, e.to_string()))?;
        let name = entry.file_name();
        if !is_ignored_path(&entry.path()) {
            snap_children.insert(top_level_nfd_key(&name), (name, entry.path()));
        }
    }
    let mut ws_children: Vec<(String, OsString)> = Vec::new();
    for entry in fs::read_dir(&ws).map_err(|e| AfuseError::new(1, e.to_string()))? {
        let entry = entry.map_err(|e| AfuseError::new(1, e.to_string()))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == nested_guard.stage_name || is_keep_stage_name(&name_str) { continue; }
        if name_str.starts_with(".afuse.tmp.") {
            let _ = force_remove_all(&entry.path());
        } else if !is_ignored_path(&entry.path()) {
            ws_children.push((top_level_nfd_key(&name), name));
        }
    }
    let mut ws_by_fold: std::collections::HashMap<String, Vec<OsString>> =
        std::collections::HashMap::with_capacity(ws_children.len());
    for (_, ws_name) in &ws_children {
        ws_by_fold
            .entry(top_level_nfd_key(ws_name).to_ascii_lowercase())
            .or_default()
            .push(ws_name.clone());
    }
    let mut handled_aliases: BTreeSet<OsString> = BTreeSet::new();
    for (nfd_k, (snap_name, snap_child)) in &snap_children {
        let fold_k = nfd_k.to_ascii_lowercase();
        if let Some(cands) = ws_by_fold.get(&fold_k) {
            for ws_name in cands {
                let is_alias = ws_name != snap_name
                    && (top_level_nfd_key(ws_name) == *nfd_k
                        || (components_equal_casefold_nfd(Path::new(ws_name), Path::new(snap_name))
                            && same_disk_entry(&ws.join(ws_name), &ws.join(snap_name))));
                if is_alias {
                    handled_aliases.insert(ws_name.clone());
                    let _ = force_remove_all(&ws.join(ws_name));
                }
            }
        }
        stage_and_replace(&ws, "new", snap_child, &ws.join(snap_name))
            .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
    }
    let mut snap_by_fold: std::collections::HashMap<String, Vec<&OsString>> =
        std::collections::HashMap::with_capacity(snap_children.len());
    for (nfd_k, (sn, _)) in &snap_children {
        snap_by_fold.entry(nfd_k.to_ascii_lowercase()).or_default().push(sn);
    }
    for (nfd_k, ws_name) in ws_children {
        if snap_children.contains_key(&nfd_k) || handled_aliases.contains(&ws_name) {
            continue;
        }
        let fold_k = nfd_k.to_ascii_lowercase();
        let points_to_restored = snap_by_fold
            .get(&fold_k)
            .map(|sns| sns.iter().any(|sn| same_disk_entry(&ws.join(&ws_name), &ws.join(sn))))
            .unwrap_or(false);
        if !points_to_restored {
            force_remove_all(&ws.join(ws_name))
                .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
        }
    }
    nested_guard.restore_back().map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
    recover_orphan_keeps(&ws);
    let _ = chmod_nofollow(&ws, meta.root_mode & 0o777);
    hetero.commit();
    let ino_after = verify_root_inode(&ws, ino_before)?;
    let should_post = (was_missing || differs) && (!target_is_head || safety_id.is_some());
    finalize_restore_unlocked(&ws, TargetKind::Directory, &ws_vault, &meta, ino_before, ino_after, safety_id, should_post, false, 0, vault_hash.as_deref(), fast, None, t0)
}

pub fn restore_snapshot_paths(
    workspace: &Path, target_id: &str, safety_backup: bool, rel_paths: &[String],
) -> Result<RestoreReport, AfuseError> {
    restore_snapshot_paths_with_vault(workspace, None, target_id, safety_backup, rel_paths)
}

pub fn restore_snapshot_paths_with_vault(
    workspace: &Path, vault_override: Option<&Path>, target_id: &str, safety_backup: bool, rel_paths: &[String],
) -> Result<RestoreReport, AfuseError> {
    if rel_paths.is_empty() {
        return restore_snapshot_with_vault(workspace, vault_override, target_id, safety_backup);
    }
    let mut clean_paths = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in rel_paths {
        let c = validate_rel_restore_path(raw)?;
        if seen.insert(c.clone()) { clean_paths.push(c); }
    }
    let (ws, ws_vault) = resolve_workspace_vault_recovery(workspace, vault_override)?;
    if !ws_vault.join("snapshots").is_dir() {
        return Err(AfuseError::new(ERR_ENOENT, "no snapshots exist for this workspace"));
    }
    let _guard = lock_vault(&ws_vault)?;
    let t0 = Instant::now();
    let (meta, snap_tree, vault_hash) = verify_snapshot_tree(&ws, &ws_vault, target_id)?;
    if meta.target_kind == TargetKind::SingleFile {
        if clean_paths.len() == 1
            && ws.file_name().map(|n| top_level_nfd_key(n) == top_level_nfd_key(clean_paths[0].as_os_str())).unwrap_or(false)
        {
            return restore_single_file_unlocked(&ws, &ws_vault, &meta, &snap_tree, vault_hash.as_deref(), safety_backup, true, t0);
        }
        return Err(AfuseError::new(ERR_EINVAL, "invalid selective path for single-file target"));
    }
    let ws_is_real_dir = fs::symlink_metadata(&ws)
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false);
    let mut resolved = Vec::with_capacity(clean_paths.len());
    for rel in &clean_paths {
        let snap_rel = resolve_disk_rel_path(&snap_tree, rel)?;
        let live_rel = if ws_is_real_dir { resolve_disk_rel_path(&ws, rel)? } else { None };
        if snap_rel.is_none() && live_rel.is_none() {
            return Err(AfuseError::new(ERR_ENOENT, "requested path does not exist in snapshot or workspace"));
        }
        let pair = (snap_rel, live_rel);
        if !resolved.contains(&pair) { resolved.push(pair); }
    }
    let mut preserve_targets = Vec::new();
    for (snap_rel_opt, live_rel_opt) in &resolved {
        if let Some(sr) = snap_rel_opt {
            if is_ignored_path(&snap_tree.join(sr)) {
                return Err(AfuseError::new(ERR_EINVAL, "rejected ignored directory target"));
            }
            preserve_targets.push(sr.clone());
        }
        if let Some(lr) = live_rel_opt {
            if is_ignored_path(&ws.join(lr)) {
                return Err(AfuseError::new(ERR_EINVAL, "rejected ignored directory target"));
            }
            preserve_targets.push(lr.clone());
        }
    }
    let touches_live = resolved.iter().any(|(_, live_opt)| live_opt.is_some());
    let effective_backup = safety_backup && touches_live && selective_differs(&ws, &snap_tree, &resolved);
    let mut dir_guard = UnlockedDirsGuard::new();
    if ws_is_real_dir { dir_guard.unlock_if_needed(&ws)?; }
    let (ino_before, safety_id, mut hetero) =
        prepare_restore_stage(&ws, &ws_vault, effective_backup, safety_backup)?;
    let mut nested_guard = NestedIgnoredGuard::preserve_for_targets(&ws, &preserve_targets)?;
    for (snap_rel_opt, live_rel_opt) in &resolved {
        if let Some(snap_rel) = snap_rel_opt {
            if let Some(live_rel) = live_rel_opt {
                if live_rel != snap_rel {
                    prepare_ancestors_writable(&ws, live_rel, false, &mut dir_guard)
                        .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
                    let _ = force_remove_all(&ws.join(live_rel));
                }
            }
            align_ancestor_case(&ws, snap_rel, &mut dir_guard)
                .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
            prepare_ancestors_writable(&ws, snap_rel, true, &mut dir_guard)
                .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
            let dst_item = ws.join(snap_rel);
            stage_and_replace(dst_item.parent().unwrap_or(&ws), "sel", &snap_tree.join(snap_rel), &dst_item)
                .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
        } else if let Some(live_rel) = live_rel_opt {
            prepare_ancestors_writable(&ws, live_rel, false, &mut dir_guard)
                .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
            let dst_item = ws.join(live_rel);
            if fs::symlink_metadata(&dst_item).is_ok() {
                force_remove_all(&dst_item)
                    .map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
            }
        }
    }
    nested_guard.restore_back().map_err(|e| attach_safety_snapshot_hint(e, safety_id.as_deref()))?;
    recover_orphan_keeps(&ws);
    dir_guard.restore_all();
    hetero.commit();
    let ino_after = verify_root_inode(&ws, ino_before)?;
    finalize_restore_unlocked(&ws, TargetKind::Directory, &ws_vault, &meta, ino_before, ino_after, safety_id, false, true, clean_paths.len(), None, true, Some((&snap_tree, &resolved, &clean_paths)), t0)
}

pub(crate) fn attach_safety_snapshot_hint(mut err: AfuseError, safety_id: Option<&str>) -> AfuseError {
    if let Some(sid) = safety_id.filter(|s| !s.is_empty()) {
        err.message = format!(
            "{} (safety snapshot '{}' saved; run 'afuse restore {}' to revert)",
            err.message, sid, sid
        );
    }
    err
}
