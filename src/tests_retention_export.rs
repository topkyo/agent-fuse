use crate::dataless::{is_dataless_meta, DatalessTestMark};
use crate::diff::diff_snapshot_with_vault;
use crate::doctor::run_doctor_with_opts;
use crate::error::{ERR_EEXIST, ERR_EINVAL, ERR_ENOENT, ERR_EXDEV};
use crate::export::export_snapshot_with_vault;
use crate::meta::{SnapshotMeta, SnapshotOrigin};
use crate::prune::{parse_prune_args, prune_snapshots_opts_with_vault};
use crate::restore::{restore_snapshot_paths_with_vault, restore_snapshot_with_vault};
use crate::retention::{gfs_partition, pin_snapshot_with_vault, set_test_free_bytes, NOTE_MAX_CHARS};
use crate::snapshot::{create_snapshot_opts_with_vault, list_snapshots_with_vault};
use crate::tests::{ScopedDir, TestEnvGuard, ENV_LOCK};
use crate::vault::prepare_live_workspace_vault_with;
use std::fs;
use std::os::macos::fs::MetadataExt;
use std::os::unix::fs::MetadataExt as UnixMetadataExt;
use std::path::{Path, PathBuf};

const DAY: u128 = 86_400_000;
const WEEK: u128 = 604_800_000;

fn sandbox(tag: &str) -> (ScopedDir, PathBuf, PathBuf) {
    let sb = ScopedDir::new(tag);
    let (ws, vault) = (sb.0.join("ws"), sb.0.join("vault"));
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/main.rs"), b"fn main() {}\n").unwrap();
    (sb, ws, vault)
}

fn ws_vault(ws: &Path, vault: &Path) -> PathBuf {
    prepare_live_workspace_vault_with(ws, Some(vault)).unwrap().1
}

fn auto_snap(ws: &Path, vault: &Path, i: usize) -> SnapshotMeta {
    fs::write(ws.join("src/main.rs"), format!("fn main() {{ let _v = {}; }}\n", i)).unwrap();
    create_snapshot_opts_with_vault(ws, Some(vault), "auto:pro:fsevents", true).unwrap()
}

fn backdate(ws_vault: &Path, id: &str, created_ms: u128) {
    let p = ws_vault.join("snapshots").join(id).join("meta.kv");
    let mut m = SnapshotMeta::read_from(&p).unwrap();
    m.created_ms = created_ms;
    crate::meta::write_meta(&p, &m).unwrap();
}

fn ids(ws: &Path, vault: &Path) -> Vec<String> {
    list_snapshots_with_vault(ws, Some(vault)).unwrap().into_iter().map(|m| m.id).collect()
}

#[test]
fn pin_api_persists_fields_sanitizes_note_and_keeps_legacy_meta_compatible() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (_sb, ws, vault) = sandbox("ret-pin");
    let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "milestone", false).unwrap();
    let wv = ws_vault(&ws, &vault);
    let kv_path = wv.join("snapshots").join(&snap.id).join("meta.kv");
    let raw = fs::read_to_string(&kv_path).unwrap();
    assert!(!raw.contains("user_pinned") && !raw.contains("note=") && !raw.contains("dataless_skipped"), "{raw}");
    let legacy = SnapshotMeta::read_from(&kv_path).unwrap();
    assert!(!legacy.user_pinned && legacy.note.is_none() && legacy.dataless_skipped == 0);

    let long_note = format!("ship\u{7}it\n{}", "x".repeat(300));
    let m = pin_snapshot_with_vault(&ws, Some(&vault), "latest", true, Some(long_note)).unwrap();
    assert!(m.user_pinned);
    let note = m.note.clone().unwrap();
    assert!(note.chars().count() <= NOTE_MAX_CHARS && note.starts_with("ship it") && !note.contains('\n'));
    assert_eq!((m.label.as_str(), m.origin, m.retention_pin.clone()), ("milestone", snap.origin, snap.retention_pin.clone()));
    let raw = fs::read_to_string(&kv_path).unwrap();
    assert!(raw.contains("user_pinned=1\n") && raw.contains("note=ship it"));

    let off = pin_snapshot_with_vault(&ws, Some(&vault), &snap.id[..snap.id.len() - 2], false, None).unwrap();
    assert!(!off.user_pinned && off.note.as_deref() == Some(note.as_str()), "None must keep the note");
    let cleared = pin_snapshot_with_vault(&ws, Some(&vault), &snap.id, true, Some(String::new())).unwrap();
    assert!(cleared.user_pinned && cleared.note.is_none());
    let reread = list_snapshots_with_vault(&ws, Some(&vault)).unwrap();
    assert!(reread[0].user_pinned && reread[0].note.is_none() && reread[0].label == "milestone");

    let kv_note = pin_snapshot_with_vault(&ws, Some(&vault), &snap.id, true, Some("rc=1\tok a\\b".into())).unwrap();
    assert_eq!(kv_note.note.as_deref(), Some("rc_1 ok a\\b"));
    let relisted = list_snapshots_with_vault(&ws, Some(&vault)).unwrap();
    assert_eq!(relisted[0].note, kv_note.note, "pin return value must equal the note re-read by list");

    let err = pin_snapshot_with_vault(&ws, Some(&vault), "snap-does-not-exist", true, None).unwrap_err();
    assert!(err.code == ERR_ENOENT || err.code == ERR_EINVAL, "{err:?}");
}

#[test]
fn gfs_partition_keeps_hot_window_one_per_day_and_week_and_none_when_disabled() {
    let (_sb, ws, vault) = sandbox("ret-gfs-pure");
    let base = create_snapshot_opts_with_vault(&ws, Some(&vault), "auto:pro:fsevents", true).unwrap();
    let now = 3000 * WEEK + 3 * DAY + DAY / 2;
    let mut metas = Vec::new();
    for i in 0..30u128 {
        metas.push(SnapshotMeta { id: format!("hot-{i:02}"), created_ms: now - i, ..base.clone() });
    }
    for d in 1..=70u128 {
        for h in [1u128, 3] {
            metas.push(SnapshotMeta { id: format!("old-{d:02}-{h}"), created_ms: now - d * DAY - h * 3_600_000, ..base.clone() });
        }
    }
    let refs: Vec<&SnapshotMeta> = metas.iter().collect();
    let (hot, anchors) = gfs_partition(&refs, 30, now, true);
    assert_eq!(hot.len(), 30);
    assert!(hot.iter().all(|id| id.starts_with("hot-")));
    let (today, this_week) = (now / DAY, now / WEEK);
    for d in 1..=6u128 {
        let newest = metas.iter().filter(|m| m.id.starts_with("old-") && m.created_ms / DAY == today - d).max_by_key(|m| m.created_ms).unwrap();
        assert!(anchors.contains(&newest.id), "daily anchor missing for day -{d}");
    }
    let mut weeks: Vec<u128> = anchors.iter().map(|id| metas.iter().find(|m| &m.id == id).unwrap().created_ms / WEEK).collect();
    weeks.sort();
    weeks.dedup();
    assert_eq!(weeks, (this_week - 7..=this_week).collect::<Vec<_>>());
    for id in &anchors {
        let m = metas.iter().find(|m| &m.id == id).unwrap();
        let day_peer_newer = metas.iter().any(|o| o.id.starts_with("old-") && o.created_ms / DAY == m.created_ms / DAY && o.created_ms > m.created_ms);
        let week_peer_newer = metas.iter().any(|o| o.id.starts_with("old-") && o.created_ms / WEEK == m.created_ms / WEEK && o.created_ms > m.created_ms);
        assert!(!day_peer_newer || !week_peer_newer, "{id} is neither newest of its day nor of its week");
    }
    assert!(anchors.len() <= 15);
    let (hot_off, none) = gfs_partition(&refs, 30, now, false);
    assert_eq!(hot_off, hot);
    assert!(none.is_empty());
}

#[test]
fn explicit_cap_exempts_manual_initial_and_pinned_auto_snapshots() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    std::env::set_var("AFUSE_MAX_AUTO_SNAPS", "3");
    let (_sb, ws, vault) = sandbox("ret-cap");
    let init = create_snapshot_opts_with_vault(&ws, Some(&vault), "auto:pro:init", true).unwrap();
    fs::write(ws.join("src/manual.rs"), b"manual").unwrap();
    let manual = create_snapshot_opts_with_vault(&ws, Some(&vault), "before-refactor", false).unwrap();
    let pinned = auto_snap(&ws, &vault, 0);
    pin_snapshot_with_vault(&ws, Some(&vault), &pinned.id, true, Some("keep".into())).unwrap();
    for i in 1..=6 {
        auto_snap(&ws, &vault, i);
    }
    let list = list_snapshots_with_vault(&ws, Some(&vault)).unwrap();
    let rolling: Vec<_> = list.iter().filter(|m| m.label == "auto:pro:fsevents" && !m.user_pinned).collect();
    assert_eq!(rolling.len(), 3, "explicit cap must keep exactly 3 rolling autos");
    let all_ids: Vec<&str> = list.iter().map(|m| m.id.as_str()).collect();
    for keep in [&init.id, &manual.id, &pinned.id] {
        assert!(all_ids.contains(&keep.as_str()), "{keep} must survive the cap");
    }
    assert_eq!(list.iter().find(|m| m.id == manual.id).unwrap().origin, SnapshotOrigin::Manual);
}

#[test]
fn default_gfs_keeps_anchors_with_space_and_only_hot_window_when_low() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    set_test_free_bytes(Some(u64::MAX));
    let (_sb, ws, vault) = sandbox("ret-gfs");
    let snaps: Vec<SnapshotMeta> = (0..34).map(|i| auto_snap(&ws, &vault, i)).collect();
    let kept = ids(&ws, &vault);
    assert_eq!(kept.len(), 31, "hot 30 plus exactly one same-day anchor");
    assert!(kept.contains(&snaps[3].id) && !kept.contains(&snaps[2].id), "anchor is the newest of its day");
    let wv = ws_vault(&ws, &vault);
    let now = snaps[33].created_ms;
    backdate(&wv, &snaps[3].id, now - 100 * DAY);
    backdate(&wv, &snaps[4].id, now - 2 * DAY - 1);
    backdate(&wv, &snaps[5].id, now - 2 * DAY);
    auto_snap(&ws, &vault, 100);
    let trigger = auto_snap(&ws, &vault, 101);
    let kept = ids(&ws, &vault);
    assert!(!kept.contains(&snaps[3].id), "older than 8 weeks must go");
    assert!(kept.contains(&snaps[5].id) && !kept.contains(&snaps[4].id), "one anchor per day");
    assert!(kept.contains(&snaps[6].id), "hot window holds the newest 30");
    assert_eq!(kept.len(), 31);

    set_test_free_bytes(Some(1 << 30));
    auto_snap(&ws, &vault, 102);
    let low = ids(&ws, &vault);
    set_test_free_bytes(None);
    assert_eq!(low.len(), 30, "below 4 GiB only the hot window survives");
    assert!(low.contains(&trigger.id) && !low.contains(&snaps[5].id) && !low.contains(&snaps[6].id));
}

#[test]
fn prune_spares_manual_and_pinned_unless_all_and_keeps_vault_root() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (_sb, ws, vault) = sandbox("ret-prune");
    let manual = create_snapshot_opts_with_vault(&ws, Some(&vault), "milestone", false).unwrap();
    let pinned = auto_snap(&ws, &vault, 1);
    pin_snapshot_with_vault(&ws, Some(&vault), &pinned.id, true, None).unwrap();
    auto_snap(&ws, &vault, 2);
    auto_snap(&ws, &vault, 3);
    let wv = ws_vault(&ws, &vault);

    assert_eq!(prune_snapshots_opts_with_vault(&ws, Some(&vault), 0, Some("auto:"), false).unwrap(), (2, 1));
    assert_eq!(prune_snapshots_opts_with_vault(&ws, Some(&vault), 0, None, false).unwrap(), (0, 2));
    assert!(wv.exists(), "keep 0 without --all must not destroy the vault while protected snapshots remain");
    let left = ids(&ws, &vault);
    assert!(left.contains(&manual.id) && left.contains(&pinned.id) && left.len() == 2);

    assert_eq!(prune_snapshots_opts_with_vault(&ws, Some(&vault), 0, None, true).unwrap(), (2, 0));
    assert!(!wv.exists(), "--all with keep 0 removes the whole vault");

    let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };
    let a = parse_prune_args(&s(&["--keep", "0", "--all"])).unwrap();
    assert!(a.all && a.keep == 0 && a.label_prefix.is_none());
    assert!(!parse_prune_args(&s(&["--keep", "1"])).unwrap().all);
    assert_eq!(parse_prune_args(&s(&["--all"])).unwrap_err().code, ERR_EINVAL);
    assert_eq!(parse_prune_args(&s(&["--keep", "0", "--al"])).unwrap_err().code, ERR_EINVAL);
}

#[test]
fn dataless_files_are_skipped_counted_diff_clean_and_preserved_by_restore() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (_sb, ws, vault) = sandbox("ret-dataless");
    fs::create_dir_all(ws.join("docs/deep")).unwrap();
    fs::write(ws.join("docs/local.md"), b"local").unwrap();
    fs::write(ws.join("docs/deep/cloud.pdf"), b"placeholder").unwrap();
    fs::write(ws.join("top-cloud.key"), b"placeholder").unwrap();
    let _m1 = DatalessTestMark::mark(&ws.join("docs/deep/cloud.pdf"));
    let _m2 = DatalessTestMark::mark(&ws.join("top-cloud.key"));
    let _dir_mark = DatalessTestMark::mark(&ws.join("docs"));
    assert!(!is_dataless_meta(&fs::symlink_metadata(ws.join("docs")).unwrap()), "directories never count");

    for fast in [false, true] {
        fs::write(ws.join("src/main.rs"), format!("fn main() {{ {fast} }}\n")).unwrap();
        let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "with-cloud", fast).unwrap();
        assert_eq!(snap.dataless_skipped, 2, "fast={fast}");
        let tree = ws_vault(&ws, &vault).join("snapshots").join(&snap.id).join("tree");
        assert!(tree.join("docs/local.md").is_file() && !tree.join("docs/deep/cloud.pdf").exists() && !tree.join("top-cloud.key").exists());
        let listed = list_snapshots_with_vault(&ws, Some(&vault)).unwrap();
        assert_eq!(listed[0].dataless_skipped, 2);
        let d = diff_snapshot_with_vault(&ws, Some(&vault), &snap.id).unwrap();
        assert!(d.added.is_empty() && d.deleted.is_empty() && d.modified.is_empty(), "{:?}", (d.added, d.deleted));
    }
    let (cloud_ino, top_ino) = (fs::metadata(ws.join("docs/deep/cloud.pdf")).unwrap().ino(), fs::metadata(ws.join("top-cloud.key")).unwrap().ino());
    fs::write(ws.join("docs/local.md"), b"broken").unwrap();
    let rep = restore_snapshot_with_vault(&ws, Some(&vault), "latest", false).unwrap();
    assert_eq!(fs::read(ws.join("docs/local.md")).unwrap(), b"local");
    assert_eq!(fs::metadata(ws.join("docs/deep/cloud.pdf")).unwrap().ino(), cloud_ino, "placeholder must stay in place");
    assert_eq!(fs::metadata(ws.join("top-cloud.key")).unwrap().ino(), top_ino);
    assert!(!rep.tree_sha256.is_empty());
    fs::write(ws.join("docs/local.md"), b"broken-again").unwrap();
    restore_snapshot_paths_with_vault(&ws, Some(&vault), "latest", false, &["docs".into()]).unwrap();
    assert_eq!(fs::read(ws.join("docs/local.md")).unwrap(), b"local");
    assert_eq!(fs::metadata(ws.join("docs/deep/cloud.pdf")).unwrap().ino(), cloud_ino);

    let doc = run_doctor_with_opts(&ws, Some(&vault), false).unwrap();
    assert_eq!(doc.dataless_file_count, 2);
    assert!(doc.to_json().contains("\"dataless_file_count\":2"));
    let err = create_snapshot_opts_with_vault(&ws.join("top-cloud.key"), Some(&vault), "single", false).unwrap_err();
    assert_eq!(err.code, ERR_EINVAL);
    assert!(err.message.contains("download it first"), "{}", err.message);
}

#[test]
fn export_clones_snapshot_unlocked_and_rejects_unsafe_destinations() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (sb, ws, vault) = sandbox("ret-export");
    fs::write(ws.join("src/lib.rs"), b"pub fn v1() {}\n").unwrap();
    let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "export-me", false).unwrap();
    let vault_file = ws_vault(&ws, &vault).join("snapshots").join(&snap.id).join("tree/src/lib.rs");
    assert!(std::process::Command::new("/usr/bin/chflags").arg("uchg").arg(&vault_file).status().unwrap().success());
    fs::write(ws.join("src/lib.rs"), b"pub fn v2() {}\n").unwrap();

    let out = sb.0.join("exported");
    let rep = export_snapshot_with_vault(&ws, Some(&vault), "latest", &out).unwrap();
    assert_eq!(rep.snapshot_id, snap.id);
    assert_eq!(fs::read(out.join("src/lib.rs")).unwrap(), b"pub fn v1() {}\n");
    assert_eq!(fs::symlink_metadata(out.join("src/lib.rs")).unwrap().st_flags() & 0x2, 0, "UF_IMMUTABLE must be cleared");
    assert!(rep.file_count >= 2);
    assert_eq!(fs::read(ws.join("src/lib.rs")).unwrap(), b"pub fn v2() {}\n", "workspace untouched");
    let _ = std::process::Command::new("/usr/bin/chflags").arg("nouchg").arg(&vault_file).status();

    let code = |p: &Path| export_snapshot_with_vault(&ws, Some(&vault), &snap.id, p).unwrap_err().code;
    assert_eq!(code(&out), ERR_EEXIST);
    fs::create_dir_all(sb.0.join("empty")).unwrap();
    assert_eq!(code(&sb.0.join("empty")), ERR_EEXIST);
    std::os::unix::fs::symlink(sb.0.join("nowhere"), sb.0.join("dangling")).unwrap();
    assert_eq!(code(&sb.0.join("dangling")), ERR_EEXIST);
    assert_eq!(code(&sb.0.join("missing-parent/out")), ERR_EXDEV);
    std::os::unix::fs::symlink(sb.0.join("empty"), sb.0.join("link-parent")).unwrap();
    assert_eq!(code(&sb.0.join("link-parent/out")), ERR_EXDEV);
    assert_eq!(code(&ws.join("src/nested-out")), ERR_EINVAL);
    assert_eq!(code(&ws.join("inside")), ERR_EINVAL);
    assert_eq!(code(&ws_vault(&ws, &vault).join("leak")), ERR_EINVAL);
    assert!(!ws.join("inside").exists() && !sb.0.join("empty/out").exists());

    let single = sb.0.join("notes.txt");
    fs::write(&single, b"single-v1").unwrap();
    create_snapshot_opts_with_vault(&single, Some(&vault), "single", false).unwrap();
    let single_out = sb.0.join("notes-export.txt");
    export_snapshot_with_vault(&single, Some(&vault), "latest", &single_out).unwrap();
    assert_eq!(fs::read(&single_out).unwrap(), b"single-v1");
}
