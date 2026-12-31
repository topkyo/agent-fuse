use crate::apfs::{chmod_nofollow, lstat_inode_mode, TMP_SEQ};
use crate::error::{AfuseError, ERR_EINVAL, ERR_ENOENT};
use crate::family_record::LinkedCopies;
use crate::fs_guard::clonefile_readable;
use crate::manifest::{clone_filtered_tree, compute_fast_fingerprint, count_project_files, write_meta, SnapshotMeta, SnapshotOrigin};
use crate::prune::cleanup_orphan_snapshots_unlocked;
use crate::snapshot::{create_snapshot_fast_dedup_unlocked, list_snapshots_unlocked, SnapDirCleanup};
use crate::tree_dedup::{
    private_sizes, restore_folder_attributes, share_blocks, verify_same, walk_target, ContentIndex, Meter, TreeWalk,
};
use crate::unicode_norm::{path_eq_casefold_nfd, path_starts_with_casefold_nfd};
use crate::vault::{
    lock_vault, prepare_live_workspace_vault_with, resolve_workspace_vault_recovery,
    validate_workspace_binding_with_vault, TargetKind,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const SIDECAR: &str = "adopt.kv";
pub const MAX_VERSIONS_PER_MERGE: usize = 200;

/// One old version. `keep_reasons` lists why its original folder must stay where it is.
#[derive(Debug, Clone)]
pub struct AdoptItem {
    pub path: PathBuf,
    pub version_ms: u128,
    pub files: u64,
    pub logical_bytes: u64,
    pub reclaim_bytes: u64,
    pub keep_reasons: Vec<String>,
    pub snapshot_id: Option<String>,
    /// An older item whose snapshot predates this run must survive undo.
    pub reused: bool,
    pub failure: Option<String>,
}

/// Oldest first; the last entry is the version that stays in place and in use.
#[derive(Debug, Clone)]
pub struct AdoptReport {
    pub kind: TargetKind,
    pub items: Vec<AdoptItem>,
    pub reclaim_bytes: u64,
    /// What all given versions really take on disk now. Only filled in by a plan.
    pub occupied_bytes: u64,
    pub elapsed_us: u64,
}

struct Source {
    item: AdoptItem,
    walk: TreeWalk,
}

fn bad(msg: impl Into<String>) -> AfuseError {
    AfuseError::new(ERR_EINVAL, msg)
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

fn extension(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn load_sources(paths: &[PathBuf], vault: Option<&Path>) -> Result<(TargetKind, Vec<Source>), AfuseError> {
    if !(2..=MAX_VERSIONS_PER_MERGE).contains(&paths.len()) {
        return Err(bad(format!("choose between 2 and {} versions to merge", MAX_VERSIONS_PER_MERGE)));
    }
    let mut out: Vec<Source> = Vec::with_capacity(paths.len());
    let mut kind = TargetKind::Directory;
    let mut copies: Option<LinkedCopies> = None;
    for (i, raw) in paths.iter().enumerate() {
        let v = validate_workspace_binding_with_vault(raw, vault)?;
        if i == 0 {
            kind = v.kind;
        }
        let same_type = kind == TargetKind::Directory
            || out.first().map(|f| extension(&f.item.path) == extension(&v.canonical_path)).unwrap_or(true);
        if v.kind != kind || !same_type {
            return Err(bad("all versions must be folders, or files of the same type"));
        }
        if let Some(o) = out.iter().find(|o| {
            let (a, b) = (&o.item.path, &v.canonical_path);
            path_eq_casefold_nfd(a, b) || path_starts_with_casefold_nfd(a, b) || path_starts_with_casefold_nfd(b, a)
        }) {
            return Err(bad(format!("'{}' and '{}' are the same or inside each other", o.item.path.display(), v.canonical_path.display())));
        }
        let walk = walk_target(&v.canonical_path, kind)?;
        let mut keep_reasons = Vec::new();
        if !walk.left_out.is_empty() {
            keep_reasons.push(format!("left_out:{}", walk.left_out[0]));
        }
        if walk.not_downloaded > 0 {
            keep_reasons.push(format!("not_downloaded:{}", walk.not_downloaded));
        }
        let own_vault = resolve_workspace_vault_recovery(&v.canonical_path, vault)?.1;
        if copies.get_or_insert_with(|| LinkedCopies::load(own_vault.parent().unwrap_or(&own_vault))).contains(&v.canonical_path) {
            keep_reasons.push("linked_copy".into());
        }
        if list_snapshots_unlocked(&own_vault).map(|l| !l.is_empty()).unwrap_or(false) {
            keep_reasons.push("has_history".into());
        }
        out.push(Source {
            item: AdoptItem {
                version_ms: walk.newest_file_ms().unwrap_or(0).min(now_ms()),
                files: walk.files().count() as u64,
                logical_bytes: walk.bytes(),
                path: v.canonical_path,
                reclaim_bytes: 0,
                keep_reasons,
                snapshot_id: None,
                reused: false,
                failure: None,
            },
            walk,
        });
    }
    Ok((kind, out))
}

fn order_sources(sources: &mut [Source], ordered: bool) {
    if !ordered {
        sources.sort_by(|a, b| a.item.version_ms.cmp(&b.item.version_ms).then_with(|| {
            crate::adopt_scan::natural_cmp(&a.item.path.to_string_lossy(), &b.item.path.to_string_lossy())
        }));
    }
    if let Some(live) = sources.last_mut() {
        live.item.keep_reasons.clear();
    }
}

/// Read-only preview. `exact` compares every byte; otherwise large files are sampled and the result is an estimate.
pub fn plan_adoption(
    paths: &[PathBuf],
    vault: Option<&Path>,
    ordered: bool,
    exact: bool,
    report: &mut dyn FnMut(u64, u64),
) -> Result<AdoptReport, AfuseError> {
    let t0 = Instant::now();
    let (kind, mut sources) = load_sources(paths, vault)?;
    order_sources(&mut sources, ordered);
    let mut meter = Meter { done: 0, total: sources.iter().map(|s| s.item.logical_bytes).sum(), report };
    let mut index = ContentIndex::default();
    let mut seen = std::collections::HashSet::new();
    let occupied = sources.iter().map(|s| crate::space::count_new_blocks(&s.walk, &mut seen)).sum();
    let live = sources.pop().ok_or_else(|| bad("no versions given"))?;
    index.add_tree(&live.walk);
    meter.add(live.item.logical_bytes);
    let mut items = vec![live.item];
    for mut s in sources.into_iter().rev() {
        let private = private_sizes(&s.walk);
        for (rel, m) in s.walk.files() {
            let abs = s.walk.root.join(rel);
            let own = private.get(rel).copied().unwrap_or(0);
            if own > 0 && index.twin(&abs, rel, m, exact).is_some() {
                s.item.reclaim_bytes += own;
            } else {
                index.add(abs, rel, m);
            }
            meter.add(m.len());
        }
        if !s.item.keep_reasons.is_empty() {
            s.item.reclaim_bytes = 0;
        }
        items.push(s.item);
    }
    items.reverse();
    Ok(finish(kind, items, occupied, t0))
}

fn finish(kind: TargetKind, items: Vec<AdoptItem>, occupied_bytes: u64, t0: Instant) -> AdoptReport {
    let reclaim_bytes = items.iter().map(|i| i.reclaim_bytes).sum();
    AdoptReport { kind, items, reclaim_bytes, occupied_bytes, elapsed_us: t0.elapsed().as_micros() as u64 }
}

fn version_label(p: &Path, kind: TargetKind) -> String {
    let name = match kind {
        TargetKind::SingleFile => p.file_stem(),
        TargetKind::Directory => p.file_name(),
    };
    let name = name.unwrap_or_default().to_string_lossy().trim().to_string();
    if name.is_empty() || name.starts_with("auto:") { format!("_{}", name) } else { name }
}

/// Stores `src` as a past version of `ws` without touching `src`. The caller holds the vault lock.
pub(crate) fn store_version(
    ws: &Path,
    ws_vault: &Path,
    src: &Path,
    kind: TargetKind,
    label: &str,
    created_ms: u128,
    after_clone: &mut dyn FnMut(&TreeWalk) -> Result<(), AfuseError>,
) -> Result<SnapshotMeta, AfuseError> {
    let t0 = Instant::now();
    let id = format!("snap-{}-{:04x}", created_ms, TMP_SEQ.fetch_add(1, Ordering::Relaxed) & 0xffff);
    let dir = ws_vault.join("snapshots").join(&id);
    let tree = dir.join("tree");
    if fs::symlink_metadata(&dir).is_ok() {
        return Err(bad("version id already exists; try again"));
    }
    let mut cleanup = SnapDirCleanup::new(dir.clone());
    let (root_inode, _) = lstat_inode_mode(ws)?;
    let (_, src_mode) = lstat_inode_mode(src)?;
    let mut dataless_skipped = 0u64;
    let payload = if kind == TargetKind::SingleFile {
        fs::create_dir_all(&tree).map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
        let f = tree.join(ws.file_name().ok_or_else(|| bad("missing file name"))?);
        clonefile_readable(src, &f)?;
        f
    } else {
        dataless_skipped = clone_filtered_tree(src, &tree)?;
        tree.clone()
    };
    after_clone(&walk_target(&payload, kind)?)?;
    let (tree_sha256, file_count, logical_bytes) = compute_fast_fingerprint(&payload, kind)?;
    let source_fp = compute_fast_fingerprint(src, kind)?.0;
    let sidecar = dir.join(SIDECAR);
    let body = format!("source={}\nsource_fp={}\n", src.to_string_lossy().replace('\n', " "), source_fp);
    fs::write(&sidecar, body).map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(1), e.to_string()))?;
    let _ = chmod_nofollow(&sidecar, 0o600);
    let meta = SnapshotMeta {
        id,
        created_ms,
        label: label.to_string(),
        workspace: ws.to_string_lossy().into_owned(),
        root_inode,
        root_mode: src_mode & 0o777,
        file_count,
        project_files: count_project_files(&payload, kind),
        logical_bytes,
        tree_sha256,
        elapsed_us: t0.elapsed().as_micros(),
        target_kind: kind,
        summary: None,
        origin: SnapshotOrigin::Manual,
        retention_pin: None,
        restored_from_id: None,
        based_on: None,
        stage: None,
        memo: None,
        user_pinned: false,
        note: None,
        dataless_skipped,
    };
    write_meta(&dir.join("meta.kv"), &meta)?;
    cleanup.defuse();
    Ok(meta)
}

fn already_stored(ws_vault: &Path, all: &[SnapshotMeta], src: &Path, fp: &str) -> Option<SnapshotMeta> {
    let want = format!("source={}\nsource_fp={}\n", src.to_string_lossy().replace('\n', " "), fp);
    all.iter()
        .find(|m| fs::read_to_string(ws_vault.join("snapshots").join(&m.id).join(SIDECAR)).map(|s| s == want).unwrap_or(false))
        .cloned()
}

/// Stores every older version as history of the last one, then checks each against its original byte for byte.
/// Originals are never changed or removed here; items with a snapshot and no `keep_reasons` are safe to put in the Trash.
pub fn run_adoption(
    paths: &[PathBuf],
    vault: Option<&Path>,
    ordered: bool,
    report: &mut dyn FnMut(u64, u64),
) -> Result<AdoptReport, AfuseError> {
    let t0 = Instant::now();
    let (kind, mut sources) = load_sources(paths, vault)?;
    order_sources(&mut sources, ordered);
    let live = sources.pop().ok_or_else(|| bad("no versions given"))?;
    let (ws, ws_vault) = prepare_live_workspace_vault_with(&live.item.path, vault)?;
    let _guard = lock_vault(&ws_vault)?;
    cleanup_orphan_snapshots_unlocked(&ws_vault, 0);
    let mut meter = Meter { done: 0, total: sources.iter().map(|s| s.item.logical_bytes * 2).sum(), report };

    let live_label = version_label(&ws, kind);
    let live_fp = compute_fast_fingerprint(&ws, kind)?.0;
    let before = list_snapshots_unlocked(&ws_vault)?;
    let live_snap = match before.iter().find(|m| crate::prune::is_primary_snapshot(m)) {
        Some(m) if crate::prune::snap_tree_fast_fp(&ws_vault, m).as_deref() == Some(live_fp.as_str()) => m.clone(),
        _ => create_snapshot_fast_dedup_unlocked(&ws, &ws_vault, &live_label)?.0,
    };
    let mut index = ContentIndex::default();
    index.add_tree(&live.walk);
    let mut live_item = live.item;
    live_item.snapshot_id = Some(live_snap.id.clone());
    let mut items = vec![live_item];
    let mut next_ms = live_snap.created_ms;
    let mut stored_as: Vec<(usize, String)> = Vec::new();
    for mut s in sources.into_iter().rev() {
        next_ms = s.item.version_ms.min(next_ms.saturating_sub(1)).max(1);
        match adopt_one(&ws, &ws_vault, &s, kind, next_ms, &mut index, &mut meter) {
            Ok((id, reused, freed, fp)) => {
                s.item.snapshot_id = Some(id);
                s.item.reused = reused;
                stored_as.push((items.len(), fp));
                s.item.reclaim_bytes = if s.item.keep_reasons.is_empty() { freed } else { 0 };
            }
            Err(e) => {
                s.item.keep_reasons.push("not_stored".into());
                s.item.failure = Some(e.message);
            }
        }
        items.push(s.item);
    }
    // A long merge gives people time to keep working in an original that was already stored.
    for (at, fp) in stored_as {
        let item: &mut AdoptItem = &mut items[at];
        if compute_fast_fingerprint(&item.path, kind).map(|now| now.0 != fp).unwrap_or(true) {
            item.keep_reasons.push("changed_meanwhile".into());
            item.reclaim_bytes = 0;
        }
    }
    items.reverse();
    Ok(finish(kind, items, 0, t0))
}

fn adopt_one(
    ws: &Path,
    ws_vault: &Path,
    s: &Source,
    kind: TargetKind,
    created_ms: u128,
    index: &mut ContentIndex,
    meter: &mut Meter,
) -> Result<(String, bool, u64, String), AfuseError> {
    let src = &s.item.path;
    let fp = compute_fast_fingerprint(src, kind)?.0;
    let mut private = private_sizes(&s.walk);
    if kind == TargetKind::SingleFile {
        let own = private.values().copied().next().unwrap_or(0);
        private.insert(PathBuf::from(ws.file_name().unwrap_or_default()), own);
    }
    let differs = |what: String| AfuseError::new(ERR_EINVAL, format!("stored copy differs from the original: {}", what));
    let all = list_snapshots_unlocked(ws_vault)?;
    let (id, reused) = if let Some(m) = already_stored(ws_vault, &all, src, &fp) {
        let tree = ws_vault.join("snapshots").join(&m.id).join("tree");
        let payload = if kind == TargetKind::SingleFile {
            crate::restore_tree::find_single_snap_file(ws, &tree).ok_or_else(|| AfuseError::new(ERR_ENOENT, "stored file is missing"))?
        } else {
            tree
        };
        let stored = walk_target(&payload, kind)?;
        meter.add(s.item.logical_bytes);
        verify_same(&s.walk, &stored, meter).map_err(differs)?;
        index.add_tree(&stored);
        (m.id, true)
    } else {
        let label = version_label(src, kind);
        let stored = store_version(ws, ws_vault, src, kind, &label, created_ms, &mut |cloned| {
            share_blocks(cloned, &private, index, meter);
            if kind == TargetKind::Directory {
                restore_folder_attributes(&s.walk, &cloned.root);
            }
            let payload = if kind == TargetKind::SingleFile {
                cloned.root.join(cloned.entries.keys().next().cloned().unwrap_or_default())
            } else {
                cloned.root.clone()
            };
            verify_same(&s.walk, &walk_target(&payload, kind)?, meter).map_err(differs)
        })?;
        (stored.id, false)
    };
    if compute_fast_fingerprint(src, kind)?.0 != fp {
        return Err(AfuseError::new(ERR_EINVAL, "the original changed while it was being stored; its folder was left alone"));
    }
    // Whatever the original still owns alone is exactly what emptying the Trash gives back.
    Ok((id, reused, private_sizes(&s.walk).values().sum(), fp))
}
