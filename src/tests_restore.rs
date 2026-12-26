use crate::apfs::{current_euid, force_unlock};
use crate::diff::diff_snapshot_opts_with_vault;
use crate::error::{ERR_EINVAL, ERR_ENOENT};
use crate::fs_guard::HeteroStashGuard;
use crate::manifest::SnapshotOrigin;
use crate::prune::prune_unlocked;
use crate::restore::{
    restore_snapshot_opts_with_vault, restore_snapshot_paths_with_vault,
    restore_snapshot_with_vault,
};
use crate::snapshot::{
    create_snapshot_fast_dedup_with_vault, create_snapshot_if_changed_with_vault,
    create_snapshot_opts_with_vault, create_snapshot_with_vault, list_snapshots_unlocked,
    list_snapshots_with_vault,
};
use crate::tests::{ScopedDir, TestEnvGuard, ENV_LOCK};
use crate::trash::{allowed_trash_roots_for, purge_workspace_trash_with_vault, TrashCleanupStatus};
use crate::vault::{prepare_workspace_vault_with, resolve_workspace_vault_recovery, TargetKind};
use crate::vault_policy::VerifiedLiveTarget;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::process::Command;
use std::thread;
use std::time::Duration;

#[test]
fn case_insensitive_top_and_selective_restore_preserves_and_fixes_case() {
    let sb = ScopedDir::new("rest-case");
    let (ws, vault) = (sb.0.join("ws"), sb.0.join("vault"));
    fs::create_dir_all(ws.join("Src")).unwrap();
    fs::write(ws.join("Readme.md"), b"orig-readme").unwrap();
    fs::write(ws.join("Src/Utils.rs"), b"orig-utils").unwrap();

    let base = create_snapshot_with_vault(&ws, Some(&vault), "base").unwrap();
    fs::rename(ws.join("Readme.md"), ws.join("README.md")).unwrap();
    fs::rename(ws.join("Src/Utils.rs"), ws.join("Src/utils.rs")).unwrap();
    fs::rename(ws.join("Src"), ws.join("SRC")).unwrap();

    let sel_rep = restore_snapshot_paths_with_vault(
        &ws,
        Some(&vault),
        &base.id,
        true,
        &[String::from("Src/Utils.rs")],
    )
    .unwrap();
    assert!(sel_rep.safety_snapshot_id.is_some());
    let top_entries: Vec<String> = fs::read_dir(&ws)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(top_entries.contains(&"Src".to_string()), "top entries={:?}", top_entries);
    let src_entries: Vec<String> = fs::read_dir(ws.join("Src"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(src_entries.contains(&"Utils.rs".to_string()), "src entries={:?}", src_entries);
    assert_eq!(fs::read(ws.join("Src/Utils.rs")).unwrap(), b"orig-utils");

    restore_snapshot_with_vault(&ws, Some(&vault), &base.id, true).unwrap();
    let top_after: Vec<String> = fs::read_dir(&ws)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(top_after.contains(&"Readme.md".to_string()), "top_after={:?}", top_after);
    assert_eq!(fs::read(ws.join("Readme.md")).unwrap(), b"orig-readme");
}

#[test]
fn corrupt_zombie_snaps_and_if_changed_ignores_pre_restore() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let sb = ScopedDir::new("rest-zombie");
    let (ws, vault) = (sb.0.join("ws"), sb.0.join("vault"));
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("app.txt"), b"v1").unwrap();
    let s1 = create_snapshot_with_vault(&ws, Some(&vault), "base").unwrap();

    fs::write(ws.join("app.txt"), b"v2").unwrap();
    let _pre = create_snapshot_opts_with_vault(&ws, Some(&vault), "auto:pre-restore", true).unwrap();
    let (s2, dedup) = create_snapshot_if_changed_with_vault(&ws, Some(&vault), "auto:new").unwrap();
    assert!(!dedup);
    assert_ne!(s2.id, s1.id);

    let (_, ws_vault) = prepare_workspace_vault_with(&ws, Some(&vault)).unwrap();
    let z_no_tree = ws_vault.join("snapshots").join("snap-9999999999999-z1");
    fs::create_dir_all(&z_no_tree).unwrap();
    fs::write(
        z_no_tree.join("meta.kv"),
        fs::read(ws_vault.join("snapshots").join(&s2.id).join("meta.kv")).unwrap(),
    )
    .unwrap();
    let z_corrupt = ws_vault.join("snapshots").join("snap-9999999999999-z2");
    fs::create_dir_all(z_corrupt.join("tree")).unwrap();
    fs::write(z_corrupt.join("meta.kv"), b"corrupt_data_missing_id").unwrap();

    let listed = list_snapshots_with_vault(&ws, Some(&vault)).unwrap();
    assert!(!listed.iter().any(|m| m.id.contains("-z")));

    let removed = crate::prune::prune_snapshots_with_vault(&ws, Some(&vault), 10).unwrap();
    assert!(removed >= 2, "expected zombies removed, removed={}", removed);
    assert!(!z_no_tree.exists() && !z_corrupt.exists());
}

#[test]
fn selective_restore_symlink_target_change_creates_pre_restore() {
    let sb = ScopedDir::new("rest-sym");
    let (ws, vault, outside) = (sb.0.join("ws"), sb.0.join("vault"), sb.0.join("outside"));
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"outside").unwrap();
    symlink(&outside, ws.join("link_out")).unwrap();

    let base = create_snapshot_with_vault(&ws, Some(&vault), "sym").unwrap();
    fs::remove_file(ws.join("link_out")).unwrap();
    symlink(sb.0.join("other_target"), ws.join("link_out")).unwrap();

    let rep = restore_snapshot_paths_with_vault(
        &ws,
        Some(&vault),
        &base.id,
        true,
        &[String::from("link_out")],
    )
    .unwrap();
    assert!(rep.safety_snapshot_id.is_some());
    assert_eq!(fs::read_link(ws.join("link_out")).unwrap(), outside);
}

#[test]
fn chmod_0000_snap_and_uchg_selective_restore() {
    let sb = ScopedDir::new("rest-0000");
    let (ws, vault) = (sb.0.join("ws"), sb.0.join("vault"));
    let sub = ws.join("locked_sub");
    fs::create_dir_all(&sub).unwrap();
    let f0 = sub.join("secret.key");
    fs::write(&f0, b"top-secret").unwrap();
    fs::set_permissions(&f0, fs::Permissions::from_mode(0o000)).unwrap();

    let s = create_snapshot_with_vault(&ws, Some(&vault), "zero-perm").unwrap();
    assert_eq!(s.file_count, 1);
    assert_eq!(fs::symlink_metadata(&f0).unwrap().permissions().mode() & 0o777, 0o000);

    fs::set_permissions(&f0, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&f0, b"tampered").unwrap();
    let _ = Command::new("chflags").args(["uchg", sub.to_str().unwrap()]).status();

    let res = restore_snapshot_paths_with_vault(
        &ws,
        Some(&vault),
        &s.id,
        true,
        &[String::from("locked_sub/secret.key")],
    );
    force_unlock(&sub);
    assert!(res.is_ok(), "uchg selective restore failed: {:?}", res);
    assert_eq!(fs::symlink_metadata(&f0).unwrap().permissions().mode() & 0o777, 0o000);

    fs::set_permissions(&f0, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&f0, b"tampered-full").unwrap();
    restore_snapshot_with_vault(&ws, Some(&vault), &s.id, true).unwrap();
    assert_eq!(fs::symlink_metadata(&f0).unwrap().permissions().mode() & 0o777, 0o000);
    fs::set_permissions(&f0, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read(&f0).unwrap(), b"top-secret");
}

#[test]
fn versions_saved_by_the_first_releases_still_list_and_come_back() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let sb = ScopedDir::new("rest-v05");
    let (ws, vault) = (sb.0.join("ws"), sb.0.join("vault"));
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.txt"), b"one").unwrap();
    let first = create_snapshot_opts_with_vault(&ws, Some(&vault), "draft", true).unwrap();
    fs::write(ws.join("a.txt"), b"two").unwrap();
    let auto = create_snapshot_opts_with_vault(&ws, Some(&vault), "auto:pro:init", true).unwrap();
    let (_, wv) = prepare_workspace_vault_with(&ws, Some(&vault)).unwrap();
    // v0.5.0 and v0.6.0 wrote no origin line and kept plain lists of file numbers.
    for id in [&first.id, &auto.id] {
        let dir = wv.join("snapshots").join(id);
        let kv = fs::read_to_string(dir.join("meta.kv")).unwrap();
        let old: String = kv.lines().filter(|l| !l.starts_with("origin=")).map(|l| format!("{l}\n")).collect();
        assert_ne!(kv, old);
        fs::write(dir.join("meta.kv"), old).unwrap();
        fs::rename(dir.join("inode_map.tsv"), dir.join("inodes.txt")).unwrap();
    }
    fs::rename(wv.join("known_inodes.tsv"), wv.join("retained_inodes.txt")).unwrap();

    let list = list_snapshots_unlocked(&wv).unwrap();
    let origin = |id: &str| list.iter().find(|m| m.id == id).unwrap().origin;
    assert!(origin(&first.id) == SnapshotOrigin::Manual && origin(&auto.id) == SnapshotOrigin::Initial);
    restore_snapshot_with_vault(&ws, Some(&vault), &first.id, true).unwrap();
    assert_eq!(fs::read(ws.join("a.txt")).unwrap(), b"one");
}

#[test]
fn dedup_removes_adjacent_identical_auto_snaps() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let sb = ScopedDir::new("rest-dedup");
    let (dir, file, vault) = (sb.0.join("ws"), sb.0.join("one.txt"), sb.0.join("vault"));
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(dir.join("src.rs"), b"v1").unwrap();
    fs::write(&file, b"v1").unwrap();
    for ws in [&dir, &file] {
        let ids: Vec<String> =
            (0..3).map(|i| create_snapshot_with_vault(ws, Some(&vault), &format!("tmp{i}")).unwrap().id).collect();
        let (_, ws_vault) = prepare_workspace_vault_with(ws, Some(&vault)).unwrap();
        // Saving already skips identical automatic versions, so relabel three manual ones to get duplicates.
        for (i, id) in ids.iter().enumerate() {
            let mp = ws_vault.join("snapshots").join(id).join("meta.kv");
            let label = if i == 0 { "label=auto:pro:init" } else { "label=auto:pro:fsevents" };
            fs::write(&mp, fs::read_to_string(&mp).unwrap().replace(&format!("label=tmp{i}"), label)).unwrap();
        }
        let removed = prune_unlocked(&ws_vault, 10, Some("auto:"), 0, false).unwrap().0;
        let left = list_snapshots_unlocked(&ws_vault).unwrap();
        assert_eq!((removed, left.len(), left[0].project_files), (2, 1, 1), "{}", ws.display());
    }
}

#[test]
fn nested_zero_mode_dir_and_symlink_nested_ignored_and_verified_live_target() {
    let sb = ScopedDir::new("rest-zero-vlt");
    let ws = sb.0.join("ws");
    let vault = sb.0.join("vault");
    let outer = ws.join("locked_dir");
    let inner = outer.join("inner");
    fs::create_dir_all(&inner).unwrap();
    fs::write(inner.join("secret.txt"), "deep\n").unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o000)).unwrap();

    let full = create_snapshot_opts_with_vault(&ws, Some(&vault), "full-zero", false).unwrap();
    restore_snapshot_with_vault(&ws, Some(&vault), &full.id, false).unwrap();
    assert_eq!(fs::symlink_metadata(&outer).unwrap().permissions().mode() & 0o777, 0o000);

    let fast = create_snapshot_opts_with_vault(&ws, Some(&vault), "fast-zero", true).unwrap();
    restore_snapshot_with_vault(&ws, Some(&vault), &fast.id, false).unwrap();
    let diff = diff_snapshot_opts_with_vault(&ws, Some(&vault), &fast.id, true).unwrap();
    assert!(diff.added.is_empty() && diff.deleted.is_empty() && diff.modified.is_empty());

    // Symlink replacing dir with nested ignored
    let ws2 = sb.0.join("ws2");
    let outside = sb.0.join("outside");
    fs::create_dir_all(&ws2).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(ws2.join("a.txt"), "root-a\n").unwrap();
    symlink(&outside, ws2.join("pkg")).unwrap();
    let snap2 = create_snapshot_opts_with_vault(&ws2, Some(&vault), "s1", false).unwrap();
    fs::remove_file(ws2.join("pkg")).unwrap();
    fs::create_dir_all(ws2.join("pkg/node_modules")).unwrap();
    fs::write(ws2.join("pkg/node_modules/dep.js"), "dep\n").unwrap();
    restore_snapshot_with_vault(&ws2, Some(&vault), &snap2.id, false).unwrap();
    assert!(fs::symlink_metadata(ws2.join("pkg")).unwrap().file_type().is_symlink());
    assert!(!outside.join("node_modules").exists());

    // VerifiedLiveTarget boundary checks
    let dir = sb.0.join("dir");
    let file = sb.0.join("note.txt");
    let sym = sb.0.join("sym-dir");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&file, "hi\n").unwrap();
    symlink(&dir, &sym).unwrap();
    let ok_dir = VerifiedLiveTarget::open_matching(&dir, TargetKind::Directory).unwrap();
    assert_eq!(ok_dir.kind(), TargetKind::Directory);
    assert_eq!(ok_dir.path(), dir.as_path());
    assert_eq!(
        VerifiedLiveTarget::open_matching(&dir, TargetKind::SingleFile).unwrap_err().code,
        ERR_EINVAL
    );
    assert_eq!(
        VerifiedLiveTarget::open_matching(&sym, TargetKind::Directory).unwrap_err().code,
        ERR_EINVAL
    );
    assert_eq!(
        VerifiedLiveTarget::open_matching(&sb.0.join("absent"), TargetKind::Directory)
            .unwrap_err()
            .code,
        ERR_ENOENT
    );
}

#[test]
fn trash_icloud_purge_large_dir_tcc_and_selective_sibling_isolation() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_TRASH_DIR"]);
    let sb = ScopedDir::new("rest-trash");
    let local_trash = sb.0.join(".Trash");
    let icloud_trash = sb.0.join("Library/Mobile Documents/com~apple~CloudDocs/.Trash");
    let ro_empty_trash = sb.0.join("empty-ro-trash");
    let vault = sb.0.join("vault");
    let desktop = sb.0.join("Desktop");
    for d in [&local_trash, &icloud_trash, &ro_empty_trash, &vault, &desktop] {
        fs::create_dir_all(d).unwrap();
    }

    let roots = allowed_trash_roots_for(Some(&sb.0), None, None, current_euid());
    assert!(roots.contains(&fs::canonicalize(&local_trash).unwrap()));
    assert!(roots.contains(&fs::canonicalize(&icloud_trash).unwrap()));

    let resume = desktop.join("个人简历.pdf");
    fs::write(&resume, b"%PDF-1.4 resume-v1\n").unwrap();
    std::env::set_var("AFUSE_TRASH_DIR", &icloud_trash);
    let snap = create_snapshot_opts_with_vault(&resume, Some(&vault), "init", true).unwrap();
    let trashed = icloud_trash.join("个人简历.pdf");
    fs::rename(&resume, &trashed).unwrap();
    let rep = restore_snapshot_with_vault(&resume, Some(&vault), &snap.id, false).unwrap();
    assert_eq!(rep.trash_cleanup, TrashCleanupStatus::Purged);
    assert!(resume.is_file() && !trashed.exists());

    let tmp_save = desktop.join(".个人简历.pdf.tmp");
    fs::write(&tmp_save, b"%PDF-1.4 resume-v2\n").unwrap();
    fs::rename(&tmp_save, &resume).unwrap();
    fs::set_permissions(&ro_empty_trash, fs::Permissions::from_mode(0o500)).unwrap();
    std::env::set_var("AFUSE_TRASH_DIR", &ro_empty_trash);
    let rep2 = restore_snapshot_with_vault(&resume, Some(&vault), &snap.id, false).unwrap();
    let purge2 = purge_workspace_trash_with_vault(&resume, Some(&vault)).unwrap();
    fs::set_permissions(&ro_empty_trash, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(rep2.trash_cleanup, TrashCleanupStatus::NotInTrash);
    assert_eq!(purge2, TrashCleanupStatus::NotInTrash);

    // Large dir TccDenied retains live root & purges both generations
    let proj = sb.0.join("proj");
    let trash = sb.0.join("trash");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&trash).unwrap();
    for i in 0..32 {
        fs::write(proj.join(format!("f{:02}.txt", i)), format!("data-{}\n", i)).unwrap();
    }
    std::env::set_var("AFUSE_TRASH_DIR", &trash);
    let snap_p = create_snapshot_opts_with_vault(&proj, Some(&vault), "init", true).unwrap();
    let gen1 = trash.join("proj-gen1");
    fs::rename(&proj, &gen1).unwrap();
    fs::set_permissions(&trash, fs::Permissions::from_mode(0o500)).unwrap();
    let rep_tcc = restore_snapshot_with_vault(&proj, Some(&vault), &snap_p.id, false).unwrap();
    assert_eq!(rep_tcc.trash_cleanup, TrashCleanupStatus::TccDenied);
    let live_gen2_ino = fs::symlink_metadata(&proj).unwrap().ino();
    let (_, ws_vault) = resolve_workspace_vault_recovery(&proj, Some(&vault)).unwrap();
    let ledger_roots = crate::trash_ledger::load_root_inodes(&ws_vault);
    assert!(ledger_roots.contains(&live_gen2_ino) && ledger_roots.contains(&snap_p.root_inode));
    fs::set_permissions(&trash, fs::Permissions::from_mode(0o700)).unwrap();
    let gen2 = trash.join("proj-gen2");
    fs::rename(&proj, &gen2).unwrap();
    let rep_ok = restore_snapshot_with_vault(&proj, Some(&vault), &snap_p.id, false).unwrap();
    assert_eq!(rep_ok.trash_cleanup, TrashCleanupStatus::Purged);
    assert!(!gen1.exists() && !gen2.exists());

    // Selective restore purges only restored file in trash, preserves prefix-similar sibling
    let ws_sel = sb.0.join("ws-sel");
    let tr_sel = sb.0.join("tr-sel");
    fs::create_dir_all(&ws_sel).unwrap();
    fs::create_dir_all(&tr_sel).unwrap();
    fs::write(ws_sel.join("a"), b"file-a").unwrap();
    fs::write(ws_sel.join("ab.txt"), b"prefix-sibling").unwrap();
    fs::write(ws_sel.join("sibling.txt"), b"other-sibling").unwrap();
    std::env::set_var("AFUSE_TRASH_DIR", &tr_sel);
    let s_sel = create_snapshot_opts_with_vault(&ws_sel, Some(&vault), "auto:pro:init", true).unwrap();
    fs::rename(ws_sel.join("a"), tr_sel.join("a")).unwrap();
    fs::rename(ws_sel.join("ab.txt"), tr_sel.join("ab.txt")).unwrap();
    fs::rename(ws_sel.join("sibling.txt"), tr_sel.join("sibling.txt")).unwrap();
    let rep_s = restore_snapshot_paths_with_vault(&ws_sel, Some(&vault), &s_sel.id, false, &["a".into()]).unwrap();
    assert_eq!(rep_s.trash_cleanup, TrashCleanupStatus::Purged);
    assert!(!tr_sel.join("a").exists());
    assert!(tr_sel.join("ab.txt").exists() && tr_sel.join("sibling.txt").exists());
}

#[test]
fn fast_diff_nested_dir_counts_and_fast_restore_receipts() {
    let sb = ScopedDir::new("rest-fast");
    let vault = sb.0.join("vault");
    let ws = sb.0.join("ws");
    fs::create_dir_all(ws.join("a/b/c")).unwrap();
    fs::create_dir_all(&vault).unwrap();
    fs::write(ws.join("root.txt"), b"r").unwrap();
    fs::write(ws.join("a/b/c/leaf.txt"), b"l").unwrap();
    let big_bytes = vec![0x42u8; (16 * 1024 * 1024) + 64];
    fs::write(ws.join("big.bin"), &big_bytes).unwrap();

    let s0 = create_snapshot_opts_with_vault(&ws, Some(&vault), "auto:pro:init", true).unwrap();
    assert_eq!(s0.project_files, 3);
    thread::sleep(Duration::from_millis(25));
    fs::write(ws.join("root.txt"), b"r").unwrap();
    let d1 = diff_snapshot_opts_with_vault(&ws, Some(&vault), &s0.id, true).unwrap();
    assert!(d1.added.is_empty() && d1.modified.is_empty() && d1.deleted.is_empty());
    let (dedup_m, was_dedup) =
        create_snapshot_fast_dedup_with_vault(&ws, Some(&vault), "auto:pro:fsevents").unwrap();
    assert!(was_dedup && dedup_m.id == s0.id);

    thread::sleep(Duration::from_millis(25));
    fs::write(ws.join("big.bin"), &big_bytes).unwrap();
    let d2 = diff_snapshot_opts_with_vault(&ws, Some(&vault), &s0.id, true).unwrap();
    assert!(d2.modified.contains(&"big.bin".to_string()));

    let rep_fast = restore_snapshot_opts_with_vault(&ws, Some(&vault), &s0.id, true, true).unwrap();
    assert_eq!(rep_fast.tree_sha256.len(), 64);
    assert!(!rep_fast.tree_sha256.starts_with("fast:"));

    fs::remove_file(ws.join("root.txt")).unwrap();
    fs::create_dir_all(ws.join("root.txt")).unwrap();
    let d_het = diff_snapshot_opts_with_vault(&ws, Some(&vault), &s0.id, true).unwrap();
    assert!(d_het.modified.contains(&"root.txt".to_string()));
}

#[test]
fn hetero_stash_guard_readonly_parent_and_rollback_preserves_original_data() {
    let sb = ScopedDir::new("rest-hetero-ro");
    let ro_parent = sb.0.join("ro_parent");
    let vault = sb.0.join("vault");
    fs::create_dir_all(&ro_parent).unwrap();
    fs::create_dir_all(&vault).unwrap();

    let target = ro_parent.join("item");
    fs::write(&target, b"precious-user-file").unwrap();
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();

    {
        let mut g = HeteroStashGuard::stash_if_needed(&target, &vault, true, true).unwrap();
        assert!(g.cleared);
        // Simulate prepare_restore_stage creating an empty placeholder directory, then failing before commit()
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        g.mark_placeholder_created();
        // Drop without commit() must remove placeholder and move original file back even under 0555 parent
    }

    assert_eq!(fs::symlink_metadata(&ro_parent).unwrap().permissions().mode() & 0o777, 0o555);
    assert!(target.is_file(), "rollback must restore original regular file");
    assert_eq!(fs::read(&target).unwrap(), b"precious-user-file");
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn sticky_bit_mode_01555_restore_matches_merkle_and_git_fifo_skipped() {
    let sb = ScopedDir::new("rest-sticky-fifo");
    let ws = sb.0.join("ws");
    let vault = sb.0.join("vault");
    let sticky_dir = ws.join("sticky_dir");
    fs::create_dir_all(&sticky_dir).unwrap();
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::write(ws.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(sticky_dir.join("note.txt"), b"sticky-ok").unwrap();
    fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1555)).unwrap();

    // Create a real FIFO inside .git to verify W-L1-11 skips special files under .git without EINVAL
    let fifo = ws.join(".git/fsmonitor.fifo");
    let mk_st = Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap();
    assert!(mk_st.success());

    let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "sticky-fifo", false).unwrap();
    let rep = restore_snapshot_with_vault(&ws, Some(&vault), &snap.id, false).unwrap();
    assert_eq!(rep.tree_sha256, snap.tree_sha256);
    assert_eq!(fs::read(sticky_dir.join("note.txt")).unwrap(), b"sticky-ok");
    fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn max_walk_depth_128_boundary_completes_without_stack_overflow() {
    let sb = ScopedDir::new("rest-depth128");
    let ws_ok = sb.0.join("ws-ok");
    let ws_too_deep = sb.0.join("ws-too-deep");
    let vault = sb.0.join("vault");
    fs::create_dir_all(&vault).unwrap();

    // Depth 110 (< MAX_WALK_DEPTH=128) succeeds cleanly
    let mut cur_ok = ws_ok.clone();
    for i in 0..110 {
        cur_ok.push(format!("d{}", i));
    }
    fs::create_dir_all(&cur_ok).unwrap();
    fs::write(cur_ok.join("ok.txt"), b"within-limit").unwrap();
    let snap = create_snapshot_opts_with_vault(&ws_ok, Some(&vault), "deep-ok", true).unwrap();
    assert_eq!(snap.project_files, 1);

    // Depth 135 (> MAX_WALK_DEPTH=128) fails closed with ERR_EINVAL instead of stack overflow
    let mut cur_deep = ws_too_deep.clone();
    for i in 0..135 {
        cur_deep.push(format!("d{}", i));
    }
    fs::create_dir_all(&cur_deep).unwrap();
    fs::write(cur_deep.join("deep.txt"), b"beyond-128").unwrap();
    let err = create_snapshot_opts_with_vault(&ws_too_deep, Some(&vault), "too-deep", true)
        .unwrap_err();
    assert_eq!(err.code, ERR_EINVAL);
}

#[test]
fn t04_uchg_immutable_file_restore_succeeds_and_vault_is_rm_rf_cleanable() {
    let sb = ScopedDir::new("t04-uchg");
    let ws = sb.0.join("ws");
    let vault = sb.0.join("vault");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::create_dir_all(&vault).unwrap();

    let top_locked = ws.join("locked.txt");
    let nested_locked = ws.join("sub/readonly.txt");
    fs::write(&top_locked, b"top-secret-v1\n").unwrap();
    fs::write(&nested_locked, b"nested-readonly-v1\n").unwrap();
    fs::set_permissions(&nested_locked, fs::Permissions::from_mode(0o444)).unwrap();

    for p in [&top_locked, &nested_locked] {
        let st = Command::new("/usr/bin/chflags").arg("uchg").arg(p).status().unwrap();
        assert!(st.success(), "chflags uchg failed on {:?}", p);
    }

    let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "t04-base", false).unwrap();

    // Mutate top file (unlock, corrupt, re-lock uchg) and replace nested file.
    let _ = Command::new("/usr/bin/chflags").arg("nouchg").arg(&top_locked).status();
    fs::write(&top_locked, b"CORRUPTED\n").unwrap();
    let st_relock = Command::new("/usr/bin/chflags").arg("uchg").arg(&top_locked).status().unwrap();
    assert!(st_relock.success());

    let rep = restore_snapshot_with_vault(&ws, Some(&vault), &snap.id, true).unwrap();
    assert_eq!(rep.tree_sha256, snap.tree_sha256);
    assert_eq!(fs::read_to_string(&top_locked).unwrap(), "top-secret-v1\n");
    assert_eq!(fs::read_to_string(&nested_locked).unwrap(), "nested-readonly-v1\n");
    assert_eq!(fs::symlink_metadata(&nested_locked).unwrap().permissions().mode() & 0o777, 0o444);

    // Vault must NOT carry UF_IMMUTABLE flags: plain `/bin/rm -rf` must uninstall it cleanly.
    let rm_st = Command::new("/bin/rm").args(["-rf"]).arg(&vault).status().unwrap();
    assert!(rm_st.success(), "plain rm -rf failed to remove vault (uchg leaked into vault)");
    assert!(!vault.exists());

    // Unlock workspace files for ScopedDir cleanup.
    let _ = Command::new("/usr/bin/chflags").args(["-R", "nouchg"]).arg(&ws).status();
    let _ = fs::set_permissions(&nested_locked, fs::Permissions::from_mode(0o644));
}

#[test]
fn t09_non_rust_target_and_build_dirs_and_regular_files_are_protected_and_restored() {
    let sb = ScopedDir::new("t09-ignore-ctx");
    let ws = sb.0.join("py-app");
    let vault = sb.0.join("vault");
    fs::create_dir_all(ws.join("src/target")).unwrap();
    fs::create_dir_all(ws.join("target")).unwrap();
    fs::create_dir_all(ws.join("docs/.build")).unwrap();
    fs::create_dir_all(&vault).unwrap();

    fs::write(ws.join("pyproject.toml"), b"[project]\nname = \"demo\"\n").unwrap();
    fs::write(ws.join("src/target/router.py"), b"def route(): return 200\n").unwrap();
    fs::write(ws.join("target/spec.md"), b"# Target Spec\n").unwrap();
    fs::write(ws.join("docs/.build/manual.md"), b"# Build Manual\n").unwrap();
    // Regular file named `node_modules` must NOT be skipped.
    fs::write(ws.join("node_modules"), b"plain-file-named-node_modules\n").unwrap();

    let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "py-base", false).unwrap();
    assert_eq!(snap.project_files, 5);

    fs::remove_dir_all(ws.join("src/target")).unwrap();
    fs::remove_dir_all(ws.join("target")).unwrap();
    fs::remove_dir_all(ws.join("docs/.build")).unwrap();
    fs::remove_file(ws.join("node_modules")).unwrap();

    // Selective restore of src/target/router.py must succeed.
    let sel = crate::restore::restore_snapshot_paths_with_vault(
        &ws,
        Some(&vault),
        &snap.id,
        false,
        &[String::from("src/target/router.py")],
    )
    .unwrap();
    assert!(sel.selective);
    assert_eq!(fs::read_to_string(ws.join("src/target/router.py")).unwrap(), "def route(): return 200\n");

    // Full restore brings back all non-Rust/non-Swift dirs and regular files.
    let rep = restore_snapshot_with_vault(&ws, Some(&vault), &snap.id, false).unwrap();
    assert_eq!(rep.tree_sha256, snap.tree_sha256);
    assert_eq!(fs::read_to_string(ws.join("target/spec.md")).unwrap(), "# Target Spec\n");
    assert_eq!(fs::read_to_string(ws.join("docs/.build/manual.md")).unwrap(), "# Build Manual\n");
    assert_eq!(fs::read_to_string(ws.join("node_modules")).unwrap(), "plain-file-named-node_modules\n");

    // Verify real Cargo.toml + target/ and Package.swift + .build/ are still skipped.
    let rs_ws = sb.0.join("rs-app");
    fs::create_dir_all(rs_ws.join("target/debug")).unwrap();
    fs::create_dir_all(rs_ws.join(".build/arm64")).unwrap();
    fs::write(rs_ws.join("Cargo.toml"), b"[package]\nname=\"x\"\n").unwrap();
    fs::write(rs_ws.join("Package.swift"), b"// swift-tools-version:5.9\n").unwrap();
    fs::write(rs_ws.join("target/debug/bin"), b"artifact").unwrap();
    fs::write(rs_ws.join(".build/arm64/out"), b"artifact").unwrap();
    let rs_snap = create_snapshot_opts_with_vault(&rs_ws, Some(&vault), "rs-base", true).unwrap();
    assert_eq!(rs_snap.project_files, 2);
}

#[test]
fn t10_crash_leftover_keep_dirs_are_recovered_not_wiped_and_selective_avoids_unrelated_move() {
    use std::os::unix::fs::MetadataExt;
    let sb = ScopedDir::new("t10-keep-crash");
    let ws = sb.0.join("ws");
    let vault = sb.0.join("vault");
    fs::create_dir_all(ws.join("packages/web/node_modules/pkg")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&vault).unwrap();

    fs::write(ws.join("packages/web/app.ts"), b"export const v = 1;\n").unwrap();
    fs::write(ws.join("packages/web/node_modules/pkg/index.js"), b"module.exports = 42;\n").unwrap();
    fs::write(ws.join("src/fix.rs"), b"pub fn fix() -> u32 { 1 }\n").unwrap();

    let snap = create_snapshot_opts_with_vault(&ws, Some(&vault), "t10-base", false).unwrap();

    // 1. Selective restore of unrelated file must NOT relocate packages/web/node_modules.
    let nm_ino_before = fs::symlink_metadata(ws.join("packages/web/node_modules")).unwrap().ino();
    fs::write(ws.join("src/fix.rs"), b"broken\n").unwrap();
    crate::restore::restore_snapshot_paths_with_vault(
        &ws,
        Some(&vault),
        &snap.id,
        false,
        &[String::from("src/fix.rs")],
    )
    .unwrap();
    let nm_ino_after = fs::symlink_metadata(ws.join("packages/web/node_modules")).unwrap().ino();
    assert_eq!(nm_ino_before, nm_ino_after);
    assert_eq!(fs::read_to_string(ws.join("src/fix.rs")).unwrap(), "pub fn fix() -> u32 { 1 }\n");

    // 2. Simulate SIGKILL mid-restore: mapped .afuse.tmp.keep.* + deleted packages/web + legacy unmapped keep dir.
    let crash_mapped = ws.join(".afuse.tmp.keep.99999.1");
    fs::create_dir_all(&crash_mapped).unwrap();
    fs::rename(ws.join("packages/web/node_modules"), crash_mapped.join("item-0")).unwrap();
    fs::write(crash_mapped.join("manifest.tsv"), "item-0\tpackages/web/node_modules\n").unwrap();
    fs::remove_dir_all(ws.join("packages/web")).unwrap();

    let crash_unmapped = ws.join(".afuse.tmp.keep.88888.2/item-0");
    fs::create_dir_all(&crash_unmapped).unwrap();
    fs::write(crash_unmapped.join("precious.txt"), b"never-wipe-me\n").unwrap();

    let rep = restore_snapshot_with_vault(&ws, Some(&vault), &snap.id, false).unwrap();
    assert_eq!(rep.tree_sha256, snap.tree_sha256);
    assert_eq!(
        fs::read_to_string(ws.join("packages/web/node_modules/pkg/index.js")).unwrap(),
        "module.exports = 42;\n"
    );
    assert!(!crash_mapped.exists(), "fully recovered keep stage dir should be removed cleanly");
    assert_eq!(
        fs::read_to_string(crash_unmapped.join("precious.txt")).unwrap(),
        "never-wipe-me\n",
        "unmapped .afuse.tmp.keep.* must never be destroyed by restore"
    );
}

#[test]
fn custom_trash_dir_isolates_from_home_trash_and_safety_hint_attaches_id() {
    let sb = ScopedDir::new("trash-iso-hint");
    let home_trash = sb.0.join(".Trash");
    let custom_trash = sb.0.join("sandbox-trash");
    fs::create_dir_all(&home_trash).unwrap();
    fs::create_dir_all(&custom_trash).unwrap();
    let roots = allowed_trash_roots_for(
        Some(&sb.0),
        Some(custom_trash.to_str().unwrap()),
        None,
        current_euid(),
    );
    assert_eq!(roots, vec![fs::canonicalize(&custom_trash).unwrap()]);
    assert!(!roots.contains(&fs::canonicalize(&home_trash).unwrap()));

    let err = crate::restore::attach_safety_snapshot_hint(
        crate::error::AfuseError::new(13, "permission denied"),
        Some("1700000000000-0001"),
    );
    assert!(err.message.contains("1700000000000-0001"));
    assert!(err.message.contains("afuse restore 1700000000000-0001"));
    let plain = crate::restore::attach_safety_snapshot_hint(
        crate::error::AfuseError::new(13, "permission denied"),
        None,
    );
    assert_eq!(plain.message, "permission denied");
}
