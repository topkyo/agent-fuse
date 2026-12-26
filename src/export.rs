use crate::apfs::{clear_immutable_nofollow, statfs_info, MAX_WALK_DEPTH};
use crate::dataless::is_dataless_meta;
use crate::error::{AfuseError, ERR_EEXIST, ERR_EINVAL, ERR_ENOENT, ERR_EXDEV};
use crate::fs_guard::clonefile_readable;
use crate::restore_tree::{find_single_snap_file, validate_rel_restore_path};
use crate::snapshot::{lock_vault_and_resolve, resolve_snapshot_id};
use crate::unicode_norm::path_starts_with_casefold_nfd;
use crate::vault::TargetKind;
use crate::vault_policy::{lexical_normalize_path, reject_forbidden_workspace_paths};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

pub const MAX_CROSS_VOLUME_FILE_BYTES: u64 = 512 << 20;
const O_NOFOLLOW: i32 = 0x0100;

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

pub(crate) fn validate_out_path(out_path: &Path, ws: &Path, ws_vault: &Path) -> Result<PathBuf, AfuseError> {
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

pub(crate) fn unlock_and_count(p: &Path, depth: usize, files: &mut u64) {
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
    clonefile_readable(&src, &dest)?;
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

#[derive(Debug, Clone)]
pub struct ExportFileReport {
    pub snapshot_id: String,
    pub label: String,
    pub out_path: PathBuf,
    pub cloned: bool,
    pub readonly: bool,
    pub bytes: u64,
    pub elapsed_us: u64,
}

fn invalid(msg: &str) -> AfuseError {
    AfuseError::new(ERR_EINVAL, msg.to_string())
}

fn io_err(e: io::Error, what: &str) -> AfuseError {
    AfuseError::new(e.raw_os_error().unwrap_or(ERR_EINVAL), format!("{}: {}", what, e))
}

fn validate_rel_file(raw: &str) -> Result<PathBuf, AfuseError> {
    if raw.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(invalid("--file rejects '.' and '..' path segments"));
    }
    validate_rel_restore_path(raw)
}

fn resolve_tree_file(tree: &Path, rel: &Path) -> Result<(PathBuf, fs::Metadata), AfuseError> {
    let segs: Vec<_> = rel.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s),
        _ => None,
    }).collect();
    let mut cur = tree.to_path_buf();
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let m = fs::symlink_metadata(&cur)
            .map_err(|_| AfuseError::new(ERR_ENOENT, format!("'{}' not found in snapshot", rel.display())))?;
        if m.file_type().is_symlink() {
            return Err(invalid("snapshot path contains a symlink; refusing to follow it"));
        }
        if idx + 1 < segs.len() {
            if !m.file_type().is_dir() {
                return Err(AfuseError::new(ERR_ENOENT, format!("'{}' not found in snapshot", rel.display())));
            }
            continue;
        }
        if !m.file_type().is_file() {
            return Err(invalid("--file exports regular files only (not folders, links or devices)"));
        }
        if is_dataless_meta(&m) {
            return Err(invalid("file is an iCloud placeholder that was never downloaded; refusing to fetch it"));
        }
        return Ok((cur, m));
    }
    Err(invalid("--file requires a relative file path"))
}

fn validate_file_out(out_path: &Path, ws_vault: &Path) -> Result<(PathBuf, bool), AfuseError> {
    if fs::symlink_metadata(out_path).is_ok() {
        return Err(AfuseError::new(ERR_EEXIST, format!("export destination already exists: {}", out_path.display())));
    }
    let abs = lexical_normalize_path(out_path)?;
    let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) else {
        return Err(invalid("export destination must name a new file"));
    };
    match fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid("export parent must not be a symlink")),
        Ok(m) if m.file_type().is_dir() => {}
        _ => return Err(AfuseError::new(ERR_ENOENT, format!("export parent directory does not exist: {}", parent.display()))),
    }
    let canon = fs::canonicalize(parent).map_err(|e| io_err(e, "cannot resolve export parent"))?.join(name);
    let vault_root = ws_vault.parent().unwrap_or(ws_vault);
    let vault_canon = fs::canonicalize(vault_root).unwrap_or_else(|_| vault_root.to_path_buf());
    if path_starts_with_casefold_nfd(&canon, &vault_canon) {
        return Err(invalid("export destination must be outside the snapshot vault"));
    }
    reject_forbidden_workspace_paths(&canon)
        .map_err(|_| invalid("export destination hits a protected system, vault or user root"))?;
    let (p_fs, v_fs) = (statfs_info(parent)?, statfs_info(ws_vault)?);
    Ok((canon, p_fs.fsid == v_fs.fsid && p_fs.fstype.eq_ignore_ascii_case("apfs")))
}

pub(crate) fn copy_regular_stream(src: &Path, src_meta: &fs::Metadata, dest: &Path) -> Result<(), AfuseError> {
    let mut input = fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(src)
        .map_err(|e| io_err(e, "cannot open snapshot file"))?;
    let opened = input.metadata().map_err(|e| io_err(e, "cannot stat snapshot file"))?;
    if !opened.file_type().is_file() || opened.dev() != src_meta.dev() || opened.ino() != src_meta.ino() {
        return Err(invalid("snapshot file changed while opening; refusing to copy"));
    }
    let mut output = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(O_NOFOLLOW).open(dest)
        .map_err(|e| io_err(e, "cannot create export destination"))?;
    if let Err(e) = io::copy(&mut input, &mut output).and_then(|_| output.sync_all()) {
        let _ = fs::remove_file(dest);
        return Err(io_err(e, "copy failed"));
    }
    Ok(())
}

fn resolve_single_file_fallback(tree: &Path, rel: &Path, orig: AfuseError) -> Result<(PathBuf, fs::Metadata), AfuseError> {
    if rel.components().count() != 1 {
        return Err(orig);
    }
    let rd = fs::read_dir(tree).map_err(|_| orig.clone())?;
    let mut entries = Vec::with_capacity(2);
    for item in rd {
        let ent = item.map_err(|e| io_err(e, "cannot inspect snapshot tree"))?;
        entries.push(ent.path());
        if entries.len() > 1 {
            return Err(invalid("single-file snapshot tree must contain exactly one entry"));
        }
    }
    let Some(cand) = entries.pop() else {
        return Err(orig);
    };
    let m = fs::symlink_metadata(&cand).map_err(|_| orig)?;
    if m.file_type().is_symlink() {
        return Err(invalid("snapshot path contains a symlink; refusing to follow it"));
    }
    if !m.file_type().is_file() {
        return Err(invalid("--file exports regular files only (not folders, links or devices)"));
    }
    if is_dataless_meta(&m) {
        return Err(invalid("file is an iCloud placeholder that was never downloaded; refusing to fetch it"));
    }
    Ok((cand, m))
}

pub fn export_file_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    target: &str,
    rel_file: &str,
    out_path: &Path,
    readonly: bool,
) -> Result<ExportFileReport, AfuseError> {
    let rel = validate_rel_file(rel_file)?;
    let (_ws, ws_vault, _guard) = lock_vault_and_resolve(workspace, vault_override)?;
    let meta = resolve_snapshot_id(&ws_vault, target)?;
    let tree = ws_vault.join("snapshots").join(&meta.id).join("tree");
    let (src, src_meta) = match resolve_tree_file(&tree, &rel) {
        Ok(found) => found,
        Err(err) if err.code == ERR_ENOENT && meta.target_kind == TargetKind::SingleFile => {
            resolve_single_file_fallback(&tree, &rel, err)?
        }
        Err(err) => return Err(err),
    };
    let (dest, same_volume) = validate_file_out(out_path, &ws_vault)?;
    if !same_volume && src_meta.len() > MAX_CROSS_VOLUME_FILE_BYTES {
        return Err(exdev("cross-volume single-file export is limited to 512 MiB; save it on the same disk instead".into()));
    }
    let t0 = Instant::now();
    if same_volume {
        clonefile_readable(&src, &dest)?;
        clear_immutable_nofollow(&dest);
    } else {
        copy_regular_stream(&src, &src_meta, &dest)?;
    }
    let mode = if readonly { 0o400 } else { src_meta.mode() & 0o777 };
    if let Err(e) = fs::set_permissions(&dest, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&dest);
        return Err(io_err(e, "cannot set export permissions"));
    }
    Ok(ExportFileReport {
        snapshot_id: meta.id,
        label: meta.label,
        out_path: dest,
        cloned: same_volume,
        readonly,
        bytes: src_meta.len(),
        elapsed_us: t0.elapsed().as_micros() as u64,
    })
}
