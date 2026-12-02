use crate::apfs::{force_remove_all, statfs_info};
use crate::error::AfuseError;
use crate::manifest::{write_meta, SnapshotMeta, SnapshotOrigin};
use crate::prune::{
    cleanup_orphan_snapshots_unlocked, dedup_and_calibrate_history_unlocked, is_primary_snapshot,
    prune_hetero_backups_unlocked, MAX_HETERO_BACKUPS, ORPHAN_MAX_AGE_SECS,
};
use crate::rolling::is_delete_pinned;
use crate::snapshot::{list_snapshots_unlocked, lock_vault_and_resolve, resolve_snapshot_id};
use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const GFS_HOT_WINDOW: usize = 30;
pub const GFS_DAILY_ANCHORS: u128 = 7;
pub const GFS_WEEKLY_ANCHORS: u128 = 8;
pub const GFS_MIN_FREE_BYTES: u64 = 4 << 30;
pub const NOTE_MAX_CHARS: usize = 120;
const DAY_MS: u128 = 86_400_000;
const WEEK_MS: u128 = 604_800_000;

pub(crate) fn is_retention_exempt(m: &SnapshotMeta) -> bool {
    m.user_pinned
        || m.origin == SnapshotOrigin::Manual
        || m.origin == SnapshotOrigin::Initial
        || m.label == "auto:pro:init"
        || !is_primary_snapshot(m)
        || is_delete_pinned(m)
}

pub(crate) fn gfs_partition(
    newest_first: &[&SnapshotMeta],
    hot: usize,
    now_ms: u128,
    anchors_enabled: bool,
) -> (HashSet<String>, HashSet<String>) {
    let hot_ids: HashSet<String> = newest_first.iter().take(hot).map(|m| m.id.clone()).collect();
    let mut anchor_ids = HashSet::new();
    if !anchors_enabled {
        return (hot_ids, anchor_ids);
    }
    let (today, this_week) = (now_ms / DAY_MS, now_ms / WEEK_MS);
    let (mut days, mut weeks) = (HashSet::new(), HashSet::new());
    for m in newest_first.iter().skip(hot) {
        let (d, w) = (m.created_ms / DAY_MS, m.created_ms / WEEK_MS);
        let day_hit = today.saturating_sub(d) < GFS_DAILY_ANCHORS && days.insert(d);
        let week_hit = this_week.saturating_sub(w) < GFS_WEEKLY_ANCHORS && weeks.insert(w);
        if day_hit || week_hit {
            anchor_ids.insert(m.id.clone());
        }
    }
    (hot_ids, anchor_ids)
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

#[cfg(test)]
thread_local! {
    static TEST_FREE_BYTES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_free_bytes(v: Option<u64>) {
    TEST_FREE_BYTES.with(|c| c.set(v));
}

fn vault_free_bytes(ws_vault: &Path) -> u64 {
    #[cfg(test)]
    if let Some(v) = TEST_FREE_BYTES.with(|c| c.get()) {
        return v;
    }
    statfs_info(ws_vault).map(|i| i.avail_bytes).unwrap_or(u64::MAX)
}

fn explicit_auto_cap() -> Option<usize> {
    std::env::var("AFUSE_MAX_AUTO_SNAPS").ok().and_then(|v| v.trim().parse::<usize>().ok())
}

fn primary_auto_candidates(all: &[SnapshotMeta]) -> Vec<&SnapshotMeta> {
    all.iter().filter(|m| m.label.starts_with("auto:") && !is_retention_exempt(m)).collect()
}

fn retained_anchor_ids(ws_vault: &Path, cands: &[&SnapshotMeta]) -> HashSet<String> {
    let anchors_on = vault_free_bytes(ws_vault) >= GFS_MIN_FREE_BYTES;
    gfs_partition(cands, GFS_HOT_WINDOW, now_ms(), anchors_on).1
}

pub(crate) fn enforce_primary_retention_unlocked(ws_vault: &Path) -> Result<(), AfuseError> {
    let explicit = explicit_auto_cap();
    if explicit == Some(0) {
        return Ok(());
    }
    let all = list_snapshots_unlocked(ws_vault)?;
    let cands = primary_auto_candidates(&all);
    let keep: HashSet<String> = match explicit {
        Some(n) => cands.iter().take(n).map(|m| m.id.clone()).collect(),
        None => {
            let anchors_on = vault_free_bytes(ws_vault) >= GFS_MIN_FREE_BYTES;
            let (hot, anchors) = gfs_partition(&cands, GFS_HOT_WINDOW, now_ms(), anchors_on);
            hot.union(&anchors).cloned().collect()
        }
    };
    for m in cands.iter().filter(|m| !keep.contains(&m.id)) {
        force_remove_all(&ws_vault.join("snapshots").join(&m.id))?;
    }
    Ok(())
}

pub(crate) fn enforce_hook_quota_unlocked(ws_vault: &Path, keep: usize) -> Result<usize, AfuseError> {
    let mut removed = cleanup_orphan_snapshots_unlocked(ws_vault, ORPHAN_MAX_AGE_SECS);
    prune_hetero_backups_unlocked(ws_vault, MAX_HETERO_BACKUPS);
    removed += dedup_and_calibrate_history_unlocked(ws_vault)?;
    let all = list_snapshots_unlocked(ws_vault)?;
    let cands = primary_auto_candidates(&all);
    let anchors = if explicit_auto_cap().is_some() { HashSet::new() } else { retained_anchor_ids(ws_vault, &cands) };
    let hooks = cands.iter().filter(|m| m.label.starts_with("auto:hook:"));
    for m in hooks.skip(keep).filter(|m| !anchors.contains(&m.id)) {
        force_remove_all(&ws_vault.join("snapshots").join(&m.id))?;
        removed += 1;
    }
    Ok(removed)
}

pub(crate) fn sanitize_note(raw: &str) -> Option<String> {
    let clean: String = raw.chars().map(|c| match c { '=' => '_', c if c.is_control() => ' ', c => c }).collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(NOTE_MAX_CHARS).collect::<String>().trim_end().to_string())
    }
}

pub fn pin_snapshot_with_vault(
    workspace: &Path,
    vault_override: Option<&Path>,
    target: &str,
    pinned: bool,
    note: Option<String>,
) -> Result<SnapshotMeta, AfuseError> {
    let (_ws, ws_vault, _guard) = lock_vault_and_resolve(workspace, vault_override)?;
    let mut m = resolve_snapshot_id(&ws_vault, target)?;
    m.user_pinned = pinned;
    if let Some(raw) = note.as_deref() {
        m.note = sanitize_note(raw);
    }
    write_meta(&ws_vault.join("snapshots").join(&m.id).join("meta.kv"), &m)?;
    Ok(m)
}
