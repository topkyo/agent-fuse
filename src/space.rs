use crate::error::AfuseError;
use crate::file_attr::clone_id;
use crate::meta::read_verified_snap_meta;
use crate::tree_dedup::{walk_target, TreeWalk};
use crate::vault::{resolve_workspace_vault_recovery, TargetKind};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// What the saved versions of one target really cost on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpaceUse {
    pub versions: usize,
    /// Real extra bytes. A file that was changed in place counts in full, so this never promises too much.
    pub extra_bytes: u64,
    /// What plain copies of every version would take.
    pub copy_bytes: u64,
}

/// Blocks of files not seen before; clones share one id, so shared data is counted once.
pub(crate) fn count_new_blocks(w: &TreeWalk, seen: &mut HashSet<u64>) -> u64 {
    w.files()
        .filter(|(rel, _)| clone_id(&w.root.join(rel)).map(|id| seen.insert(id)).unwrap_or(true))
        .map(|(_, m)| m.blocks() * 512)
        .sum()
}

/// Adds up the data blocks held by saved versions, counting shared blocks once and skipping what the live files hold.
pub fn space_use(workspace: &Path, vault: Option<&Path>) -> Result<SpaceUse, AfuseError> {
    let (ws, ws_vault) = resolve_workspace_vault_recovery(workspace, vault)?;
    let mut out = SpaceUse::default();
    let Ok(rd) = fs::read_dir(ws_vault.join("snapshots")) else { return Ok(out) };
    let mut seen = HashSet::new();
    if let Ok(m) = fs::symlink_metadata(&ws) {
        let kind = if m.is_dir() { TargetKind::Directory } else { TargetKind::SingleFile };
        count_new_blocks(&walk_target(&ws, kind)?, &mut seen);
    }
    for dir in rd.flatten().map(|e| e.path()) {
        if read_verified_snap_meta(&dir).is_err() {
            continue;
        }
        let stored = walk_target(&dir.join("tree"), TargetKind::Directory)?;
        out.versions += 1;
        out.copy_bytes += stored.bytes();
        out.extra_bytes += count_new_blocks(&stored, &mut seen);
    }
    Ok(out)
}
