//! Which saved version the folder is standing on, how far along each one is, and comparing two of them.
use crate::diff::{diff_fast_unlocked, DiffReport};
use crate::error::{AfuseError, ERR_EINVAL, ERR_ENOENT};
use crate::manifest::{write_meta, SnapshotMeta};
use crate::meta::SnapshotOrigin;
use crate::prune::is_primary_snapshot;
use crate::restore_tree::find_single_snap_file;
use crate::retention::sanitize_note;
use crate::snapshot::{list_snapshots_unlocked, lock_vault_and_resolve, resolve_snapshot_id};
use crate::vault::{resolve_workspace_vault_recovery, TargetKind};
use std::path::{Path, PathBuf};

pub const STAGES: [&str; 3] = ["draft", "sent", "final"];

/// A version the user saved or pinned, as opposed to one saved in the background.
pub fn is_milestone(m: &SnapshotMeta) -> bool {
    is_primary_snapshot(m) && (m.origin == SnapshotOrigin::Manual || m.user_pinned)
}

fn stands_on(m: &SnapshotMeta) -> Option<String> {
    if is_milestone(m) {
        Some(m.id.clone())
    } else {
        m.based_on.clone()
    }
}

/// The user-saved version a new snapshot grows from. Older history never recorded it, so the answer stays unknown.
pub(crate) fn based_on_for_new(prior: &[SnapshotMeta], restored_from: Option<&str>) -> Option<String> {
    let base = match restored_from {
        Some(id) => prior.iter().find(|m| m.id == id),
        None => prior.iter().max_by_key(|m| m.created_ms),
    };
    base.and_then(stands_on)
}

/// Keeps the line unbroken when a version in the middle is deleted.
pub(crate) fn relink_after_delete(ws_vault: &Path, gone: &SnapshotMeta) -> Result<(), AfuseError> {
    for mut m in list_snapshots_unlocked(ws_vault)? {
        if m.based_on.as_deref() == Some(gone.id.as_str()) {
            m.based_on = gone.based_on.clone();
            write_meta(&ws_vault.join("snapshots").join(&m.id).join("meta.kv"), &m)?;
        }
    }
    Ok(())
}

/// Where the versions of a folder are kept, one directory per id with the files under `tree`. For reading only.
pub fn versions_dir(workspace: &Path) -> Option<PathBuf> {
    resolve_workspace_vault_recovery(workspace, None).ok().map(|(_, v)| v.join("snapshots"))
}

/// Sets how far along a version is (`none` clears it) and a one-line memo (empty clears it).
pub fn mark_snapshot_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    target: &str,
    stage: Option<&str>,
    memo: Option<&str>,
) -> Result<SnapshotMeta, AfuseError> {
    let stage = match stage {
        Some("none") => Some(None),
        Some(s) if STAGES.contains(&s) => Some(Some(s.to_string())),
        Some(_) => return Err(AfuseError::new(ERR_EINVAL, "stage must be draft, sent, final or none")),
        None => None,
    };
    let (_ws, ws_vault, _guard) = lock_vault_and_resolve(workspace, vault_override)?;
    let mut m = resolve_snapshot_id(&ws_vault, target)?;
    if let Some(s) = stage {
        m.stage = s;
    }
    if let Some(raw) = memo {
        m.memo = sanitize_note(raw);
    }
    write_meta(&ws_vault.join("snapshots").join(&m.id).join("meta.kv"), &m)?;
    Ok(m)
}

/// What turns version `from` into version `to`; neither the folder nor the versions are touched.
pub fn diff_versions_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    from: &str,
    to: &str,
) -> Result<DiffReport, AfuseError> {
    let (ws, ws_vault, _guard) = lock_vault_and_resolve(workspace, vault_override)?;
    let a = resolve_snapshot_id(&ws_vault, from)?;
    let b = resolve_snapshot_id(&ws_vault, to)?;
    let tree = ws_vault.join("snapshots").join(&b.id).join("tree");
    let side = if b.target_kind == TargetKind::SingleFile {
        find_single_snap_file(&ws, &tree).ok_or_else(|| AfuseError::new(ERR_ENOENT, "snapshot file missing in tree"))?
    } else {
        tree
    };
    diff_fast_unlocked(&side, &ws_vault, &a).map(|d| d.report)
}
