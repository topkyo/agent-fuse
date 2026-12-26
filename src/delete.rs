use crate::error::{AfuseError, ERR_EINVAL, ERR_ENOENT, ERR_EPERM};
use crate::meta::{is_valid_snapshot_id, read_verified_snap_meta, SnapshotMeta};
use crate::prune::is_primary_snapshot;
use crate::relocate::atomic_retire_and_remove_vault;
use crate::rolling::is_delete_pinned;
use crate::snapshot::{list_snapshots_unlocked, lock_vault_and_resolve};
use std::fs;
use std::path::Path;

fn refuse(msg: String) -> AfuseError {
    AfuseError::new(ERR_EPERM, msg)
}

pub fn delete_snapshot_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    snap_id: &str,
    force: bool,
) -> Result<SnapshotMeta, AfuseError> {
    if !is_valid_snapshot_id(snap_id) {
        return Err(AfuseError::new(
            ERR_EINVAL,
            "delete requires one exact full snapshot id (snap-...); 'latest', prefixes and paths are rejected",
        ));
    }
    let (_ws, ws_vault, _guard) = lock_vault_and_resolve(workspace, vault_override)?;
    let snap_dir = ws_vault.join("snapshots").join(snap_id);
    match fs::symlink_metadata(&snap_dir) {
        Err(_) => return Err(AfuseError::new(ERR_ENOENT, format!("snapshot '{}' not found", snap_id))),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            return Err(AfuseError::new(ERR_EINVAL, "snapshot entry is not a real directory; refusing to delete"))
        }
        Ok(_) => {}
    }
    let meta = read_verified_snap_meta(&snap_dir)?;
    if !force {
        if is_delete_pinned(&meta) {
            return Err(refuse(format!("'{}' is a pre-delete rescue anchor; pass --force to delete it", meta.id)));
        }
        if !is_primary_snapshot(&meta) {
            return Err(refuse(format!("'{}' is a pre-restore safety anchor; pass --force to delete it", meta.id)));
        }
        let primaries = list_snapshots_unlocked(&ws_vault)?.iter().filter(|m| is_primary_snapshot(m)).count();
        if primaries <= 1 {
            return Err(refuse(format!("'{}' is the last remaining snapshot of this target; pass --force to delete it", meta.id)));
        }
    }
    atomic_retire_and_remove_vault(&snap_dir)?;
    crate::lineage::relink_after_delete(&ws_vault, &meta)?;
    Ok(meta)
}
