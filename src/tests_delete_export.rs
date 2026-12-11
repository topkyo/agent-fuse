use crate::dataless::DatalessTestMark;
use crate::delete::delete_snapshot_with_vault;
use crate::error::{ERR_EEXIST, ERR_EINVAL, ERR_ENOENT, ERR_EPERM};
use crate::export::{copy_regular_stream, export_file_with_vault, export_snapshot_with_vault};
use crate::meta::SnapshotOrigin;
use crate::snapshot::{create_snapshot_opts_with_vault, list_snapshots_with_vault};
use crate::tests::{ScopedDir, TestEnvGuard, ENV_LOCK};
use crate::vault::prepare_live_workspace_vault_with;
use std::fs;
use std::os::macos::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn sandbox(tag: &str) -> (ScopedDir, PathBuf, PathBuf) {
    let sb = ScopedDir::new(tag);
    let (ws, vault) = (sb.0.join("ws"), sb.0.join("vault"));
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/main.rs"), b"fn main() {}\n").unwrap();
    (sb, ws, vault)
}

fn snap(ws: &Path, vault: &Path, label: &str, body: &str) -> String {
    fs::write(ws.join("src/main.rs"), body).unwrap();
    create_snapshot_opts_with_vault(ws, Some(vault), label, false).unwrap().id
}

fn ids(ws: &Path, vault: &Path) -> Vec<String> {
    list_snapshots_with_vault(ws, Some(vault)).unwrap().into_iter().map(|m| m.id).collect()
}

fn snaps_dir(ws: &Path, vault: &Path) -> PathBuf {
    prepare_live_workspace_vault_with(ws, Some(vault)).unwrap().1.join("snapshots")
}

#[test]
fn delete_requires_exact_valid_id_and_rejects_paths_prefixes_and_symlinks() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (_sb, ws, vault) = sandbox("del-ids");
    let a = snap(&ws, &vault, "first", "fn main() { 1; }\n");
    let b = snap(&ws, &vault, "second", "fn main() { 2; }\n");
    let code = |id: &str| delete_snapshot_with_vault(&ws, Some(&vault), id, true).unwrap_err().code;
    for bad in ["latest", "", "../x", "snap-a/b", "snap-..", "/etc/passwd", "snap-x\0", "snap", " snap-abc"] {
        assert_eq!(code(bad), ERR_EINVAL, "id {:?} must be rejected as invalid", bad);
    }
    assert_eq!(code(&a[..a.len() - 2]), ERR_ENOENT, "prefix must never fuzzy-match");
    assert_eq!(code("snap-does-not-exist"), ERR_ENOENT);

    let dir = snaps_dir(&ws, &vault);
    std::os::unix::fs::symlink(dir.join(&a), dir.join("snap-evil-link")).unwrap();
    assert_eq!(code("snap-evil-link"), ERR_EINVAL, "symlinked snapshot entry must be refused");
    assert!(dir.join(&a).join("tree/src/main.rs").exists(), "symlink target must stay intact");
    fs::remove_file(dir.join("snap-evil-link")).unwrap();
    assert_eq!(ids(&ws, &vault).len(), 2);
    assert!(ids(&ws, &vault).contains(&b));
}

#[test]
fn delete_guards_anchors_and_last_snapshot_unless_forced() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (_sb, ws, vault) = sandbox("del-guard");
    let keep = snap(&ws, &vault, "baseline", "fn main() { 0; }\n");
    let gone = snap(&ws, &vault, "work-in-progress", "fn main() { 1; }\n");
    let pre_restore = snap(&ws, &vault, "auto:pre-restore", "fn main() { 2; }\n");
    let pre_delete = snap(&ws, &vault, "auto:pro:pre-delete", "fn main() { 3; }\n");
    let metas = list_snapshots_with_vault(&ws, Some(&vault)).unwrap();
    assert!(metas.iter().any(|m| m.id == pre_restore && m.origin == SnapshotOrigin::BeforeRestore));

    let refuse = |id: &str| delete_snapshot_with_vault(&ws, Some(&vault), id, false).unwrap_err();
    let e = refuse(&pre_restore);
    assert_eq!(e.code, ERR_EPERM);
    assert!(e.message.contains("--force"), "{}", e.message);
    assert_eq!(refuse(&pre_delete).code, ERR_EPERM);

    let deleted = delete_snapshot_with_vault(&ws, Some(&vault), &gone, false).unwrap();
    assert_eq!((deleted.id.as_str(), deleted.label.as_str()), (gone.as_str(), "work-in-progress"));
    let dir = snaps_dir(&ws, &vault);
    assert!(!dir.join(&gone).exists());
    let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".afuse.retire.")).collect();
    assert!(leftovers.is_empty(), "atomic retire must leave no staging dirs");
    assert_eq!(delete_snapshot_with_vault(&ws, Some(&vault), &gone, false).unwrap_err().code, ERR_ENOENT);

    delete_snapshot_with_vault(&ws, Some(&vault), &pre_delete, true).unwrap();
    let last = refuse(&keep);
    assert_eq!(last.code, ERR_EPERM, "last non-pre-restore snapshot must be kept");
    assert!(last.message.contains("last remaining"), "{}", last.message);
    assert_eq!(ids(&ws, &vault), vec![pre_restore.clone(), keep.clone()]);

    for id in [&pre_restore, &keep] {
        delete_snapshot_with_vault(&ws, Some(&vault), id, true).unwrap();
    }
    assert!(ids(&ws, &vault).is_empty());
    assert_eq!(fs::read(ws.join("src/main.rs")).unwrap(), b"fn main() { 3; }\n", "workspace untouched");
}

#[test]
fn export_single_file_clones_readonly_and_keeps_tree_mode_compatible() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (sb, ws, vault) = sandbox("exp-file");
    fs::create_dir_all(ws.join("src/deep/er")).unwrap();
    fs::write(ws.join("src/deep/er/conf.toml"), b"v = 1\n").unwrap();
    let s1 = snap(&ws, &vault, "v1", "fn main() { 1; }\n");
    fs::write(ws.join("src/deep/er/conf.toml"), b"v = 2\n").unwrap();
    snap(&ws, &vault, "v2", "fn main() { 2; }\n");

    let out = sb.0.join("conf-v1.toml");
    let r = export_file_with_vault(&ws, Some(&vault), &s1, "src/deep/er/conf.toml", &out, true).unwrap();
    assert_eq!((r.snapshot_id.as_str(), r.cloned, r.readonly, r.bytes), (s1.as_str(), true, true, 6));
    assert_eq!(fs::read(&out).unwrap(), b"v = 1\n");
    let m = fs::symlink_metadata(&out).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o400);
    assert_eq!(m.st_flags() & 0x2, 0, "UF_IMMUTABLE must be cleared on the exported file");
    assert_eq!(fs::read(ws.join("src/deep/er/conf.toml")).unwrap(), b"v = 2\n", "workspace untouched");

    let rw = sb.0.join("main-latest.rs");
    let r2 = export_file_with_vault(&ws, Some(&vault), "latest", "src/main.rs", &rw, false).unwrap();
    assert!(!r2.readonly && fs::symlink_metadata(&rw).unwrap().permissions().mode() & 0o200 != 0);
    assert_eq!(fs::read(&rw).unwrap(), b"fn main() { 2; }\n");

    let tree_out = sb.0.join("whole-tree");
    let t = export_snapshot_with_vault(&ws, Some(&vault), &s1, &tree_out).unwrap();
    assert!(t.file_count >= 2 && tree_out.join("src/deep/er/conf.toml").is_file());
}

#[test]
fn export_single_file_rejects_bad_paths_symlinks_dirs_dataless_and_bad_dest() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _eg = TestEnvGuard::clean(&["AFUSE_MAX_AUTO_SNAPS"]);
    let (sb, ws, vault) = sandbox("exp-file-neg");
    fs::write(ws.join("secret.txt"), b"top\n").unwrap();
    std::os::unix::fs::symlink("/etc/hosts", ws.join("src/hosts-link")).unwrap();
    std::os::unix::fs::symlink("src", ws.join("srclink")).unwrap();
    fs::write(ws.join("src/cloud.key"), b"cloud\n").unwrap();
    let s = snap(&ws, &vault, "neg", "fn main() {}\n");
    let tree = snaps_dir(&ws, &vault).join(&s).join("tree");
    assert!(fs::symlink_metadata(tree.join("src/hosts-link")).unwrap().file_type().is_symlink());

    let out = sb.0.join("out.bin");
    let code = |rel: &str, dest: &Path| export_file_with_vault(&ws, Some(&vault), &s, rel, dest, false).unwrap_err().code;
    for bad in ["", "/etc/hosts", ".", "./src/main.rs", "src/./main.rs", "src/../secret.txt", "..", "src/"] {
        let c = code(bad, &out);
        assert!(c == ERR_EINVAL || c == ERR_ENOENT, "rel {:?} must be rejected, got {}", bad, c);
    }
    assert_eq!(code(".", &out), ERR_EINVAL);
    assert_eq!(code("src/../secret.txt", &out), ERR_EINVAL);
    assert_eq!(code("src/hosts-link", &out), ERR_EINVAL, "symlink target must be refused");
    assert_eq!(code("srclink/main.rs", &out), ERR_EINVAL, "symlinked parent must be refused");
    assert_eq!(code("src", &out), ERR_EINVAL, "directories are not single files");
    assert_eq!(code("src/missing.rs", &out), ERR_ENOENT);
    assert_eq!(code("src/main.rs/x", &out), ERR_ENOENT);

    let _mark = DatalessTestMark::mark(&tree.join("src/cloud.key"));
    let e = export_file_with_vault(&ws, Some(&vault), &s, "src/cloud.key", &out, false).unwrap_err();
    assert!(e.code == ERR_EINVAL && e.message.contains("iCloud"), "{}", e.message);
    drop(_mark);

    fs::write(sb.0.join("taken.txt"), b"keep").unwrap();
    assert_eq!(code("src/main.rs", &sb.0.join("taken.txt")), ERR_EEXIST);
    assert_eq!(fs::read(sb.0.join("taken.txt")).unwrap(), b"keep");
    std::os::unix::fs::symlink(sb.0.join("nowhere"), sb.0.join("dangling")).unwrap();
    assert_eq!(code("src/main.rs", &sb.0.join("dangling")), ERR_EEXIST);
    assert_eq!(code("src/main.rs", &sb.0.join("no-parent/out.rs")), ERR_ENOENT);
    std::os::unix::fs::symlink(&sb.0, sb.0.join("link-parent")).unwrap();
    assert_eq!(code("src/main.rs", &sb.0.join("link-parent/out.rs")), ERR_EINVAL);
    assert_eq!(code("src/main.rs", &snaps_dir(&ws, &vault).join("leak.rs")), ERR_EINVAL);
    assert_eq!(code("src/main.rs", &vault.join("leak.rs")), ERR_EINVAL);
    assert!(!out.exists() && !sb.0.join("no-parent").exists());
}

#[test]
fn cross_volume_stream_copy_is_exact_nofollow_and_never_overwrites() {
    let sb = ScopedDir::new("exp-stream");
    let src = sb.0.join("src.bin");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&src, &data).unwrap();
    let meta = fs::symlink_metadata(&src).unwrap();
    let dest = sb.0.join("dest.bin");
    copy_regular_stream(&src, &meta, &dest).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), data);
    assert_eq!(copy_regular_stream(&src, &meta, &dest).unwrap_err().code, ERR_EEXIST);

    let link = sb.0.join("link.bin");
    std::os::unix::fs::symlink(&src, &link).unwrap();
    assert!(copy_regular_stream(&link, &meta, &sb.0.join("d2.bin")).is_err(), "O_NOFOLLOW must refuse symlink source");
    let other = sb.0.join("other.bin");
    fs::write(&other, b"swap").unwrap();
    assert_eq!(copy_regular_stream(&other, &meta, &sb.0.join("d3.bin")).unwrap_err().code, ERR_EINVAL);
    assert!(!sb.0.join("d2.bin").exists() && !sb.0.join("d3.bin").exists());
}
