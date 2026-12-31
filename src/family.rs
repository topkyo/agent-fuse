use crate::apfs::{chmod_nofollow, force_remove_all, fsgetpath, lstat_inode_mode, random_hex_suffix, statfs_info, TMP_SEQ};
use crate::error::{AfuseError, ERR_ENOENT};
use crate::export::{unlock_and_count, validate_out_path};
use crate::family_push::{apply_push, changed_paths, plan_push, PushPlan, Side};
use crate::family_record::{bad, copy_names, io, is_sensitive};
pub use crate::family_record::{CopyRecord, MAX_COPIES_PER_BATCH};
use crate::file_attr::private_size;
use crate::fs_guard::clonefile_readable;
use crate::manifest::SnapshotMeta;
use crate::restore_tree::find_single_snap_file;
use crate::snapshot::{create_snapshot_fast_dedup_unlocked, create_snapshot_fast_dedup_with_vault, resolve_snapshot_id};
use crate::tree_dedup::walk_target;
use crate::unicode_norm::{casefold_key, path_starts_with_casefold_nfd};
use crate::vault::validate_workspace_binding_with_vault;
use crate::vault::{lock_vault, prepare_live_workspace_vault_with, resolve_workspace_vault_recovery, TargetKind, VaultLock};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

const BASE_LABEL: &str = "auto:copies:base";
const BEFORE_PUSH_LABEL: &str = "auto:copies:before-update";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyState {
    Ok,
    Trashed,
    Missing,
}

#[derive(Debug, Clone)]
pub struct CopyStatus {
    pub record: CopyRecord,
    pub state: CopyState,
    pub changed_files: usize,
    pub behind_files: usize,
    pub own_bytes: u64,
    pub logical_bytes: u64,
    pub can_undo: bool,
}

#[derive(Debug, Clone)]
pub struct PushResult {
    pub record: CopyRecord,
    pub plan: PushPlan,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AddResult {
    pub copies: Vec<CopyRecord>,
    pub sensitive: Vec<String>,
    pub not_downloaded: u64,
}

struct Family {
    ws: PathBuf,
    ws_vault: PathBuf,
    dir: PathBuf,
    kind: TargetKind,
    vault: Option<PathBuf>,
    _lock: VaultLock,
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

impl Family {
    fn open(workspace: &Path, vault: Option<&Path>) -> Result<Self, AfuseError> {
        let (ws, ws_vault) = prepare_live_workspace_vault_with(workspace, vault)?;
        let lock = lock_vault(&ws_vault)?;
        let dir = ws_vault.join("family");
        for d in [&dir, &dir.join("copies"), &dir.join("bases")] {
            fs::create_dir_all(d).map_err(|e| io(e, d))?;
            let _ = chmod_nofollow(d, 0o700);
        }
        let kind = if ws.is_file() { TargetKind::SingleFile } else { TargetKind::Directory };
        Ok(Self { ws, ws_vault, dir, kind, vault: vault.map(Path::to_path_buf), _lock: lock })
    }

    fn copies_dir(&self) -> PathBuf {
        self.dir.join("copies")
    }

    fn records(&self) -> Vec<CopyRecord> {
        let mut out: Vec<CopyRecord> = fs::read_dir(self.copies_dir()).into_iter().flatten().flatten()
            .filter_map(|e| CopyRecord::read(&e.path())).collect();
        out.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then_with(|| a.id.cmp(&b.id)));
        out
    }

    fn record(&self, id: &str) -> Result<CopyRecord, AfuseError> {
        self.records().into_iter().find(|r| r.id == id).ok_or_else(|| AfuseError::new(ERR_ENOENT, format!("copy '{}' not found", id)))
    }

    /// The payload inside a stored tree: the folder itself, or its only file.
    fn payload(&self, tree: &Path) -> Result<PathBuf, AfuseError> {
        if self.kind == TargetKind::Directory {
            return Ok(tree.to_path_buf());
        }
        find_single_snap_file(&self.ws, tree).ok_or_else(|| AfuseError::new(ERR_ENOENT, "stored file is missing"))
    }

    fn base_root(&self, id: &str) -> Result<PathBuf, AfuseError> {
        self.payload(&self.dir.join("bases").join(id).join("tree"))
    }

    /// Bases are private clones, so cleaning up or deleting versions can never break a copy's link to its master.
    fn ensure_base(&self, m: &SnapshotMeta) -> Result<PathBuf, AfuseError> {
        let dest = self.dir.join("bases").join(&m.id);
        if !dest.is_dir() {
            let tmp = self.dir.join("bases").join(format!(".tmp.{}", random_hex_suffix()));
            fs::create_dir_all(&tmp).map_err(|e| io(e, &tmp))?;
            let made = clonefile_readable(&self.ws_vault.join("snapshots").join(&m.id).join("tree"), &tmp.join("tree"))
                .and_then(|_| fs::rename(&tmp, &dest).map_err(|e| io(e, &dest)));
            if let Err(e) = made {
                let _ = force_remove_all(&tmp);
                return Err(e);
            }
        }
        self.base_root(&m.id)
    }

    fn drop_unused_bases(&self) {
        let used: BTreeSet<String> = self.records().into_iter().flat_map(|r| [r.base, r.prev_base]).collect();
        for e in fs::read_dir(self.dir.join("bases")).into_iter().flatten().flatten() {
            if !used.contains(e.file_name().to_string_lossy().as_ref()) {
                let _ = force_remove_all(&e.path());
            }
        }
    }

    fn master_now(&self) -> Result<SnapshotMeta, AfuseError> {
        create_snapshot_fast_dedup_unlocked(&self.ws, &self.ws_vault, BASE_LABEL).map(|x| x.0)
    }

    /// Finds a copy after a rename or move, and follows it.
    fn locate(&self, rec: &mut CopyRecord) -> CopyState {
        let fits = |p: &Path| fs::symlink_metadata(p).map(|m| {
            if self.kind == TargetKind::Directory { m.file_type().is_dir() } else { m.file_type().is_file() }
        }).unwrap_or(false);
        let found = if fits(&rec.path) {
            rec.path.clone()
        } else {
            let Ok(p) = statfs_info(&self.ws_vault).and_then(|s| fsgetpath(s.fsid, rec.ino)) else {
                return CopyState::Missing;
            };
            p
        };
        let in_trash = |p: &Path| p.components().any(|c| {
            matches!(casefold_key(Path::new(c.as_os_str())).as_str(), ".trash" | ".trashes")
        });
        if in_trash(&found) {
            return CopyState::Trashed;
        }
        let Ok(target) = validate_workspace_binding_with_vault(&found, self.vault.as_deref()) else {
            return CopyState::Missing;
        };
        let found = target.canonical_path;
        if in_trash(&found) {
            return CopyState::Trashed;
        }
        if target.kind != self.kind || [&self.ws, &self.ws_vault].iter().any(|root| {
            path_starts_with_casefold_nfd(&found, root) || path_starts_with_casefold_nfd(root, &found)
        }) {
            return CopyState::Missing;
        }
        let ino = target.ino;
        if found != rec.path || ino != rec.ino {
            if found != rec.path {
                let _ = crate::relocate::relocate_workspace_vault_with(&rec.path, &found, self.vault.as_deref(), Some(ino));
                rec.name = found.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            }
            rec.path = found;
            rec.ino = ino;
            let _ = rec.write(&self.copies_dir());
        }
        CopyState::Ok
    }
}

/// Makes one independent copy per name from the master as it is now, or from an older version of it.
pub fn add_copies(workspace: &Path, vault: Option<&Path>, version: Option<&str>, dest_dir: &Path, names: &[String]) -> Result<AddResult, AfuseError> {
    let fam = Family::open(workspace, vault)?;
    let names = copy_names(names, &fam.ws, fam.kind)?;
    let mut dests = Vec::with_capacity(names.len());
    for n in &names {
        dests.push(validate_out_path(&dest_dir.join(n), &fam.ws, &fam.ws_vault)?);
    }
    let meta = match version {
        Some(v) => resolve_snapshot_id(&fam.ws_vault, v)?,
        None => fam.master_now()?,
    };
    let base = fam.ensure_base(&meta)?;
    let sensitive = walk_target(&base, fam.kind)?.files()
        .filter(|(rel, _)| is_sensitive(&rel.file_name().unwrap_or_default().to_string_lossy()))
        .map(|(rel, _)| rel.to_string_lossy().into_owned()).collect();
    let mut copies = Vec::with_capacity(names.len());
    for (name, dest) in names.into_iter().zip(dests) {
        clonefile_readable(&base, &dest)?;
        unlock_and_count(&dest, 0, &mut 0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let rec = CopyRecord {
            id: format!("copy-{}-{:04x}", now_ms(), seq & 0xffff), name, ino: lstat_inode_mode(&dest)?.0, path: dest,
            base: meta.id.clone(), created_ms: now_ms(), ..Default::default()
        };
        rec.write(&fam.copies_dir())?;
        copies.push(rec);
    }
    Ok(AddResult { copies, sensitive, not_downloaded: meta.dataless_skipped })
}

pub fn list_copies(workspace: &Path, vault: Option<&Path>) -> Result<Vec<CopyStatus>, AfuseError> {
    let known = resolve_workspace_vault_recovery(workspace, vault)?.1.join("family").is_dir();
    if !known {
        return Ok(Vec::new());
    }
    let fam = Family::open(workspace, vault)?;
    let master = Side::load(&fam.ws, fam.kind)?;
    let mut bases: BTreeMap<String, (Side, usize)> = BTreeMap::new();
    let mut out = Vec::new();
    for mut record in fam.records() {
        let state = fam.locate(&mut record);
        if !bases.contains_key(&record.base) {
            let mut side = Side::load(&fam.base_root(&record.base)?, fam.kind)?;
            side.respell(&master);
            let behind = changed_paths(&side, &master).len();
            bases.insert(record.base.clone(), (side, behind));
        }
        let (base, behind_files) = &bases[&record.base];
        let (mut changed_files, mut own_bytes, mut logical_bytes) = (0, 0, 0);
        if state == CopyState::Ok {
            let mut mine = Side::load(&record.path, fam.kind)?;
            mine.respell(base);
            changed_files = changed_paths(base, &mine).len();
            let w = walk_target(&record.path, fam.kind)?;
            logical_bytes = w.bytes();
            own_bytes = w.files().map(|(rel, _)| private_size(&w.root.join(rel))).sum();
        }
        out.push(CopyStatus { can_undo: !record.undo_snap.is_empty(), record, state, changed_files, behind_files: *behind_files, own_bytes, logical_bytes });
    }
    Ok(out)
}

/// Brings copies up to date with the master. Files a copy's owner changed are kept and listed. `ids` empty means all.
pub fn push_copies(workspace: &Path, vault: Option<&Path>, ids: &[String], dry_run: bool) -> Result<Vec<PushResult>, AfuseError> {
    let fam = Family::open(workspace, vault)?;
    let mut picked = Vec::new();
    if ids.is_empty() {
        picked = fam.records();
    }
    for id in ids {
        picked.push(fam.record(id)?);
    }
    let (next_id, next_root) = if dry_run {
        (String::new(), fam.ws.clone())
    } else {
        let m = fam.master_now()?;
        (m.id.clone(), fam.ensure_base(&m)?)
    };
    let next = Side::load(&next_root, fam.kind)?;
    let mut out = Vec::with_capacity(picked.len());
    for mut record in picked {
        let done = push_one(&fam, &mut record, &next_id, &next, dry_run);
        let (plan, error) = match done {
            Ok(p) => (p, None),
            Err(e) => (PushPlan::default(), Some(e.message)),
        };
        out.push(PushResult { record, plan, error });
    }
    fam.drop_unused_bases();
    Ok(out)
}

fn push_one(fam: &Family, rec: &mut CopyRecord, next_id: &str, next: &Side, dry_run: bool) -> Result<PushPlan, AfuseError> {
    match fam.locate(rec) {
        CopyState::Ok => {}
        CopyState::Trashed => return Err(AfuseError::new(ERR_ENOENT, "trashed")),
        CopyState::Missing => return Err(AfuseError::new(ERR_ENOENT, "missing")),
    }
    let mut base = Side::load(&fam.base_root(&rec.base)?, fam.kind)?;
    let mut copy = Side::load(&rec.path, fam.kind)?;
    base.respell(next);
    copy.respell(&base);
    copy.respell(next);
    let plan = plan_push(&base, next, &copy, None);
    if dry_run || rec.base == next_id {
        return Ok(plan);
    }
    // An update that changes nothing here leaves the last real one undoable.
    if !plan.changes.is_empty() {
        let undo = create_snapshot_fast_dedup_with_vault(&rec.path, fam.vault.as_deref(), BEFORE_PUSH_LABEL)?.0.id;
        apply_push(&plan, &base, next, &copy, &rec.path, fam.kind)?;
        rec.updated_ms = now_ms();
        rec.prev_base = rec.base.clone();
        rec.undo_snap = undo;
    }
    rec.base = next_id.to_string();
    rec.ino = lstat_inode_mode(&rec.path)?.0;
    rec.write(&fam.copies_dir())?;
    Ok(plan)
}

/// Takes back the last update of one copy. Anything edited after the update stays as it is.
pub fn undo_push(workspace: &Path, vault: Option<&Path>, id: &str) -> Result<PushResult, AfuseError> {
    let fam = Family::open(workspace, vault)?;
    let mut rec = fam.record(id)?;
    if rec.undo_snap.is_empty() || rec.prev_base.is_empty() {
        return Err(bad("this copy has no update to undo"));
    }
    if fam.locate(&mut rec) != CopyState::Ok {
        return Err(AfuseError::new(ERR_ENOENT, "the copy is no longer there"));
    }
    let copy_vault = resolve_workspace_vault_recovery(&rec.path, fam.vault.as_deref())?.1;
    let before_tree = copy_vault.join("snapshots").join(&rec.undo_snap).join("tree");
    let before_root = if fam.kind == TargetKind::Directory { before_tree } else {
        find_single_snap_file(&rec.path, &before_tree).ok_or_else(|| AfuseError::new(ERR_ENOENT, "the saved state is gone"))?
    };
    let before = Side::load(&before_root, fam.kind)?;
    let (mut pushed, mut older) = (Side::load(&fam.base_root(&rec.base)?, fam.kind)?, Side::load(&fam.base_root(&rec.prev_base)?, fam.kind)?);
    let mut copy = Side::load(&rec.path, fam.kind)?;
    pushed.respell(&before);
    older.respell(&pushed);
    copy.respell(&pushed);
    copy.respell(&before);
    let plan = plan_push(&pushed, &before, &copy, Some(&changed_paths(&older, &pushed)));
    apply_push(&plan, &pushed, &before, &copy, &rec.path, fam.kind)?;
    rec.base = std::mem::take(&mut rec.prev_base);
    rec.undo_snap = String::new();
    rec.ino = lstat_inode_mode(&rec.path)?.0;
    rec.write(&fam.copies_dir())?;
    fam.drop_unused_bases();
    Ok(PushResult { record: rec, plan, error: None })
}

/// Stores a copy as a version of its master, right below the current one, so single files can be picked from it.
pub fn pull_copy(workspace: &Path, vault: Option<&Path>, id: &str) -> Result<SnapshotMeta, AfuseError> {
    let fam = Family::open(workspace, vault)?;
    let mut rec = fam.record(id)?;
    if fam.locate(&mut rec) != CopyState::Ok {
        return Err(AfuseError::new(ERR_ENOENT, "the copy is no longer there"));
    }
    let newest = fam.master_now()?;
    crate::adopt::store_version(&fam.ws, &fam.ws_vault, &rec.path, fam.kind, &rec.name, newest.created_ms.saturating_sub(1), &mut |_| Ok(()))
}

/// Forgets the link only. The copy itself stays where it is.
pub fn forget_copy(workspace: &Path, vault: Option<&Path>, id: &str) -> Result<CopyRecord, AfuseError> {
    let fam = Family::open(workspace, vault)?;
    let rec = fam.record(id)?;
    let p = fam.copies_dir().join(format!("{}.kv", rec.id));
    fs::remove_file(&p).map_err(|e| io(e, &p))?;
    fam.drop_unused_bases();
    Ok(rec)
}
