use crate::apfs::{clear_immutable_nofollow, clonefile_nofollow, statfs_info, MAX_WALK_DEPTH};
use crate::error::{AfuseError, ERR_EEXIST, ERR_EINVAL, ERR_ENOENT, ERR_EXDEV};
use crate::restore_tree::find_single_snap_file;
use crate::snapshot::{lock_vault_and_resolve, resolve_snapshot_id};
use crate::unicode_norm::path_starts_with_casefold_nfd;
use crate::vault::TargetKind;
use crate::vault_policy::{lexical_normalize_path, reject_forbidden_workspace_paths};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ExportReport {
    pub snapshot_id: String,
    pub label: String,
    pub out_path: PathBuf,
    pub file_count: u64,
    pub elapsed_us: u64,
}

fn exdev(msg: String) -> AfuseError {
    AfuseError::new(ERR_EXDEV, msg)
}

fn validate_out_path(out_path: &Path, ws: &Path, ws_vault: &Path) -> Result<PathBuf, AfuseError> {
    if fs::symlink_metadata(out_path).is_ok() {
        return Err(AfuseError::new(ERR_EEXIST, format!("export destination already exists: {}", out_path.display())));
    }
    let abs = lexical_normalize_path(out_path)?;
    let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) else {
        return Err(AfuseError::new(ERR_EINVAL, "export destination must name a new entry"));
    };
    match fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(exdev(format!("export parent must not be a symlink: {}", parent.display())))
        }
        Ok(m) if m.file_type().is_dir() => {}
        _ => return Err(exdev(format!("export parent directory does not exist: {}", parent.display()))),
    }
    let (p_fs, v_fs) = (statfs_info(parent)?, statfs_info(ws_vault)?);
    if p_fs.fsid != v_fs.fsid || !p_fs.fstype.eq_ignore_ascii_case("apfs") {
        return Err(exdev("export destination must be on the same APFS volume as the vault".to_string()));
    }
    let canon = fs::canonicalize(parent).map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(ERR_ENOENT), e.to_string()))?.join(name);
    let ws_canon = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let vault_canon = fs::canonicalize(ws_vault).unwrap_or_else(|_| ws_vault.to_path_buf());
    if path_starts_with_casefold_nfd(&canon, &ws_canon) || path_starts_with_casefold_nfd(&canon, &vault_canon) {
        return Err(AfuseError::new(ERR_EINVAL, "export destination must be outside the guarded workspace and its vault"));
    }
    reject_forbidden_workspace_paths(&canon)
        .map_err(|_| AfuseError::new(ERR_EINVAL, "export destination hits a protected system or user root"))?;
    Ok(canon)
}

fn unlock_and_count(p: &Path, depth: usize, files: &mut u64) {
    clear_immutable_nofollow(p);
    let Ok(m) = fs::symlink_metadata(p) else { return };
    if m.file_type().is_symlink() || !m.file_type().is_dir() {
        *files += 1;
        return;
    }
    if depth >= MAX_WALK_DEPTH {
        return;
    }
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            unlock_and_count(&e.path(), depth + 1, files);
        }
    }
}

pub fn export_snapshot_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    target: &str,
    out_path: &Path,
) -> Result<ExportReport, AfuseError> {
    let (ws, ws_vault, _guard) = lock_vault_and_resolve(workspace, vault_override)?;
    let meta = resolve_snapshot_id(&ws_vault, target)?;
    let dest = validate_out_path(out_path, &ws, &ws_vault)?;
    let tree = ws_vault.join("snapshots").join(&meta.id).join("tree");
    let src = if meta.target_kind == TargetKind::SingleFile {
        find_single_snap_file(&ws, &tree)
            .ok_or_else(|| AfuseError::new(ERR_ENOENT, "snapshot single-file payload is missing"))?
    } else {
        tree
    };
    let t0 = Instant::now();
    clonefile_nofollow(&src, &dest)?;
    let mut file_count = 0u64;
    unlock_and_count(&dest, 0, &mut file_count);
    Ok(ExportReport {
        snapshot_id: meta.id,
        label: meta.label,
        out_path: dest,
        file_count,
        elapsed_us: t0.elapsed().as_micros() as u64,
    })
}
