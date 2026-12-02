use crate::apfs::force_remove_all;
use crate::error::{AfuseError, ERR_EINVAL};
use crate::manifest::{
    compute_fast_fingerprint, count_project_files, read_verified_snap_meta, write_meta,
    SnapshotMeta, SnapshotOrigin,
};
use crate::meta::PIN_CONTAINS_DELETED;
use crate::restore_tree::find_single_snap_file;
use crate::rolling::{enforce_pre_delete_quota_unlocked, is_delete_pinned, PRE_DELETE_LABEL};
use crate::snapshot::list_snapshots_unlocked;
use crate::vault::{lock_vault, resolve_workspace_vault_recovery, TargetKind};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

pub(crate) const ORPHAN_MAX_AGE_SECS: u64 = 60;
pub(crate) const MAX_PRE_RESTORE_SNAPS: usize = 10;
pub(crate) const MAX_HETERO_BACKUPS: usize = 10;

pub(crate) fn is_primary_snapshot(m: &SnapshotMeta) -> bool {
    m.origin != SnapshotOrigin::BeforeRestore && m.label != "auto:pre-restore"
}

pub(crate) fn enforce_auto_snap_quota_unlocked(
    ws_vault: &Path,
    label: &str,
    origin: SnapshotOrigin,
) -> Result<(), AfuseError> {
    if origin == SnapshotOrigin::BeforeRestore || label == "auto:pre-restore" {
        for m in list_snapshots_unlocked(ws_vault)?
            .into_iter()
            .filter(|m| !is_primary_snapshot(m))
            .skip(MAX_PRE_RESTORE_SNAPS)
        {
            force_remove_all(&ws_vault.join("snapshots").join(&m.id))?;
        }
        return Ok(());
    }
    if label == PRE_DELETE_LABEL {
        return enforce_pre_delete_quota_unlocked(ws_vault);
    }
    if !label.starts_with("auto:") {
        return Ok(());
    }
    crate::retention::enforce_primary_retention_unlocked(ws_vault)
}

pub(crate) fn snap_tree_fast_fp(ws_vault: &Path, meta: &SnapshotMeta) -> Option<String> {
    if meta.tree_sha256.starts_with("fast:") {
        return Some(meta.tree_sha256.clone());
    }
    let tree_dir = ws_vault.join("snapshots").join(&meta.id).join("tree");
    if meta.target_kind == TargetKind::SingleFile {
        let ws = Path::new(&meta.workspace);
        let f = find_single_snap_file(ws, &tree_dir)?;
        return compute_fast_fingerprint(&f, TargetKind::SingleFile)
            .ok()
            .map(|x| x.0);
    }
    compute_fast_fingerprint(&tree_dir, TargetKind::Directory)
        .ok()
        .map(|x| x.0)
}

pub(crate) fn calibrate_legacy_meta_if_needed(snap_dir: &Path, meta: &mut SnapshotMeta) {
    let meta_p = snap_dir.join("meta.kv");
    let has_pf = fs::read_to_string(&meta_p)
        .map(|raw| raw.lines().any(|l| l.starts_with("project_files=")))
        .unwrap_or(false);
    if has_pf && meta.tree_sha256 != "fast" {
        return;
    }
    let tree_dir = snap_dir.join("tree");
    if !fs::symlink_metadata(&tree_dir)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .unwrap_or(false)
    {
        return;
    }
    let fp_target = if meta.target_kind == TargetKind::SingleFile {
        find_single_snap_file(Path::new(&meta.workspace), &tree_dir)
            .unwrap_or_else(|| tree_dir.clone())
    } else {
        tree_dir.clone()
    };
    meta.project_files = count_project_files(&fp_target, meta.target_kind);
    if meta.tree_sha256 == "fast" {
        if let Ok((fp, fc, lb)) = compute_fast_fingerprint(&fp_target, meta.target_kind) {
            meta.tree_sha256 = fp;
            meta.file_count = fc;
            meta.logical_bytes = lb;
        }
    }
    let _ = write_meta(&meta_p, meta);
}

pub(crate) fn dedup_and_calibrate_history_unlocked(ws_vault: &Path) -> Result<usize, AfuseError> {
    let mut all = list_snapshots_unlocked(ws_vault)?;
    for m in &mut all {
        calibrate_legacy_meta_if_needed(&ws_vault.join("snapshots").join(&m.id), m);
    }
    let mut prev_fp: Option<String> = None;
    let mut removed = 0usize;
    for m in all {
        let protected = m.origin == SnapshotOrigin::BeforeRestore
            || m.origin == SnapshotOrigin::RestoredFrom
            || m.label == "auto:pre-restore"
            || m.label == "auto:pro:pre-delete"
            || m.retention_pin.as_deref() == Some(PIN_CONTAINS_DELETED)
            || m.user_pinned;
        if protected {
            prev_fp = None;
            continue;
        }
        let cur_fp = snap_tree_fast_fp(ws_vault, &m);
        if m.label.starts_with("auto:") && prev_fp.is_some() && cur_fp == prev_fp {
            if force_remove_all(&ws_vault.join("snapshots").join(&m.id)).is_ok() {
                removed += 1;
            }
        } else if cur_fp.is_some() {
            prev_fp = cur_fp;
        }
    }
    Ok(removed)
}

pub(crate) fn cleanup_orphan_snapshots_unlocked(ws_vault: &Path, min_age_secs: u64) -> usize {
    let snaps_dir = ws_vault.join("snapshots");
    let Ok(rd) = fs::read_dir(&snaps_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut cleaned = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(dm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
            continue;
        }
        if read_verified_snap_meta(&p).is_ok() {
            continue;
        }
        let meta_p = p.join("meta.kv");
        let corrupt_zombie = fs::symlink_metadata(&meta_p).is_ok();
        let is_stale = corrupt_zombie
            || min_age_secs == 0
            || dm
                .modified()
                .ok()
                .and_then(|mt| now.duration_since(mt).ok())
                .map(|age| age.as_secs() >= min_age_secs)
                .unwrap_or(false);
        if is_stale && force_remove_all(&p).is_ok() {
            cleaned += 1;
        }
    }
    cleaned
}

pub(crate) fn prune_hetero_backups_unlocked(ws_vault: &Path, keep_max: usize) {
    let backup_root = ws_vault.join("hetero-backups");
    let Ok(rd) = fs::read_dir(&backup_root) else {
        return;
    };
    let mut items: Vec<(String, std::path::PathBuf)> = rd
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    items.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in items.into_iter().skip(keep_max) {
        let _ = force_remove_all(&path);
    }
    if keep_max == 0 {
        let _ = force_remove_all(&backup_root);
    }
}

pub(crate) fn is_prune_protected(m: &SnapshotMeta) -> bool {
    is_delete_pinned(m)
        || m.origin == SnapshotOrigin::BeforeRestore
        || m.origin == SnapshotOrigin::Initial
        || m.label == "auto:pre-restore"
        || m.label == "auto:pro:init"
}

pub(crate) fn prune_unlocked(
    ws_vault: &Path,
    keep_latest: usize,
    label_prefix: Option<&str>,
    orphan_min_age_secs: u64,
    all: bool,
) -> Result<(usize, usize), AfuseError> {
    if let Some(pfx) = label_prefix {
        if pfx.trim().is_empty() {
            return Err(AfuseError::new(
                ERR_EINVAL,
                "--label-prefix must not be empty",
            ));
        }
    }
    let mut removed = cleanup_orphan_snapshots_unlocked(ws_vault, orphan_min_age_secs);
    let hetero_keep = if keep_latest == 0 && label_prefix.is_none() && all {
        0
    } else {
        MAX_HETERO_BACKUPS
    };
    prune_hetero_backups_unlocked(ws_vault, hetero_keep);
    if !(keep_latest == 0 && label_prefix.is_none()) {
        removed += dedup_and_calibrate_history_unlocked(ws_vault)?;
    }
    let protect_special = keep_latest > 0 && label_prefix == Some("auto:");
    let mut skipped = 0usize;
    for m in list_snapshots_unlocked(ws_vault)?
        .into_iter()
        .filter(|m| label_prefix.map(|p| m.label.starts_with(p)).unwrap_or(true))
        .filter(|m| !protect_special || !is_prune_protected(m))
        .skip(keep_latest)
    {
        if !all && (m.origin == SnapshotOrigin::Manual || m.user_pinned) {
            skipped += 1;
            continue;
        }
        force_remove_all(&ws_vault.join("snapshots").join(&m.id))?;
        removed += 1;
    }
    Ok((removed, skipped))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneArgs {
    pub keep: usize,
    pub label_prefix: Option<String>,
    pub json: bool,
    pub all: bool,
}

pub fn parse_prune_args(args: &[String]) -> Result<PruneArgs, AfuseError> {
    let mut keep: Option<usize> = None;
    let mut out = PruneArgs { keep: 0, label_prefix: None, json: false, all: false };
    let mut i = 0usize;
    while i < args.len() {
        let next = args.get(i + 1);
        match args[i].as_str() {
            "--keep" => {
                let raw = next.ok_or_else(|| AfuseError::new(ERR_EINVAL, "--keep requires a non-negative integer"))?;
                keep = Some(raw.parse::<usize>().map_err(|_| {
                    AfuseError::new(ERR_EINVAL, format!("invalid --keep count '{}': expected non-negative integer", raw))
                })?);
                i += 2;
            }
            "--label-prefix" => {
                let pfx = next.ok_or_else(|| AfuseError::new(ERR_EINVAL, "--label-prefix requires a non-empty string"))?;
                if pfx.trim().is_empty() {
                    return Err(AfuseError::new(ERR_EINVAL, "--label-prefix must not be empty"));
                }
                out.label_prefix = Some(pfx.clone());
                i += 2;
            }
            "--json" => {
                out.json = true;
                i += 1;
            }
            "--all" => {
                out.all = true;
                i += 1;
            }
            other => {
                return Err(AfuseError::new(
                    ERR_EINVAL,
                    format!("unknown prune option '{}': expected --keep <N> [--label-prefix <P>] [--all] [--json]", other),
                ));
            }
        }
    }
    out.keep = keep.ok_or_else(|| {
        AfuseError::new(ERR_EINVAL, "prune requires explicit --keep <N> to prevent accidental snapshot deletion")
    })?;
    Ok(out)
}

pub fn prune_snapshots(workspace: &Path, keep_latest: usize) -> Result<usize, AfuseError> {
    prune_snapshots_filtered_with_vault(workspace, None, keep_latest, None)
}

pub fn prune_snapshots_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    keep_latest: usize,
) -> Result<usize, AfuseError> {
    prune_snapshots_filtered_with_vault(workspace, vault_override, keep_latest, None)
}

pub fn prune_snapshots_filtered(
    workspace: &Path,
    keep_latest: usize,
    label_prefix: Option<&str>,
) -> Result<usize, AfuseError> {
    prune_snapshots_filtered_with_vault(workspace, None, keep_latest, label_prefix)
}

pub fn prune_snapshots_filtered_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    keep_latest: usize,
    label_prefix: Option<&str>,
) -> Result<usize, AfuseError> {
    prune_snapshots_opts_with_vault(workspace, vault_override, keep_latest, label_prefix, false).map(|r| r.0)
}

pub fn prune_snapshots_opts_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    keep_latest: usize,
    label_prefix: Option<&str>,
    all: bool,
) -> Result<(usize, usize), AfuseError> {
    let (_ws, ws_vault) = resolve_workspace_vault_recovery(workspace, vault_override)?;
    if !ws_vault.exists() {
        return Ok((0, 0));
    }
    let guard = lock_vault(&ws_vault)?;
    let snaps_dir = ws_vault.join("snapshots");
    if !snaps_dir.is_dir() {
        if keep_latest == 0 {
            crate::relocate::atomic_retire_and_remove_vault(&ws_vault)?;
        }
        drop(guard);
        return Ok((0, 0));
    }
    let (removed, skipped) = prune_unlocked(&ws_vault, keep_latest, label_prefix, ORPHAN_MAX_AGE_SECS, all)?;
    let has_remaining_dirs = fs::read_dir(&snaps_dir)
        .map(|rd| rd.flatten().any(|e| e.path().is_dir()))
        .unwrap_or(false);
    let whole_vault = label_prefix.is_none() && (all || skipped == 0);
    if keep_latest == 0 && (whole_vault || !has_remaining_dirs) {
        crate::relocate::atomic_retire_and_remove_vault(&ws_vault)?;
    }
    drop(guard);
    Ok((removed, skipped))
}
