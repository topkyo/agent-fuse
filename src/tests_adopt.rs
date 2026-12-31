use crate::adopt::{plan_adoption, run_adoption, AdoptReport};
use crate::adopt_scan::{natural_cmp, scan_for_versions, version_stem};
use crate::dataless::DatalessTestMark;
use crate::error::ERR_EINVAL;
use crate::file_attr::{private_size, same_bytes, xattr_fingerprint};
use crate::snapshot::{create_snapshot_opts_with_vault, list_snapshots_with_vault};
use crate::tests::ScopedDir;
use crate::vault::{prepare_live_workspace_vault_with, TargetKind};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MB: usize = 1 << 20;

fn blob(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len).map(|_| { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s as u8 }).collect()
}

fn put(p: &Path, data: &[u8], age_days: u64) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
    let t = SystemTime::now() - Duration::from_secs(age_days * 86_400);
    fs::File::options().write(true).open(p).unwrap().set_modified(t).unwrap();
}

/// Four independent versions: a 2 MB video shared by all, a 1 MB picture that changes once, and a small text per version.
fn pile(sb: &ScopedDir) -> (Vec<PathBuf>, PathBuf) {
    let paths: Vec<PathBuf> = (1..=4).map(|n| sb.0.join(format!("片子/终稿_v{}", n))).collect();
    for (i, p) in paths.iter().enumerate() {
        let age = 40 - i as u64 * 5;
        put(&p.join("素材/镜头 1.mov"), &blob(7, 2 * MB), age + 60);
        put(&p.join("封面.png"), &blob(if i < 2 { 1 } else { 2 }, MB), age + 1);
        put(&p.join("字幕.txt"), format!("第 {} 版字幕", i + 1).as_bytes(), age);
        fs::create_dir_all(p.join("空文件夹")).unwrap();
        symlink("封面.png", p.join("快捷方式")).unwrap();
    }
    (paths, sb.0.join("vault"))
}

fn quiet() -> impl FnMut(u64, u64) {
    |_, _| {}
}

fn tree_of(live: &Path, vault: &Path, id: &str) -> PathBuf {
    prepare_live_workspace_vault_with(live, Some(vault)).unwrap().1.join("snapshots").join(id).join("tree")
}

fn assert_all_ready(r: &AdoptReport) {
    for i in &r.items {
        assert!(i.keep_reasons.is_empty() && i.failure.is_none() && i.snapshot_id.is_some(), "{:?}", i);
    }
}

#[test]
fn merge_keeps_every_version_exact_and_really_shares_blocks() {
    let sb = ScopedDir::new("adopt-ok");
    let (paths, vault) = pile(&sb);
    let live = paths[3].clone();
    fs::set_permissions(paths[0].join("字幕.txt"), fs::Permissions::from_mode(0o444)).unwrap();
    assert!(std::process::Command::new("xattr").args(["-w", "com.apple.metadata:tag", "red"]).arg(paths[0].join("素材/镜头 1.mov")).status().unwrap().success());
    let (live_ino, live_tag) = (fs::metadata(&live).unwrap().ino(), fs::metadata(live.join("封面.png")).unwrap().ino());

    let plan = plan_adoption(&[paths[2].clone(), live.clone(), paths[0].clone(), paths[1].clone()], Some(&vault), false, true, &mut quiet()).unwrap();
    assert_eq!(plan.items.iter().map(|i| i.path.clone()).collect::<Vec<_>>(), paths, "sorted oldest to newest");
    assert!(!vault.exists(), "preview must not write anything");

    let mut last = (0, 0);
    let rep = run_adoption(&paths, Some(&vault), false, &mut |d, t| last = (d, t)).unwrap();
    assert_all_ready(&rep);
    assert_eq!(last.0, last.1, "progress ends at 100%");
    // v1..v3 each give back their video; v3's picture is the live one, v1's picture is v2's.
    assert_eq!(rep.reclaim_bytes, (3 * 2 * MB + 2 * MB) as u64);
    assert_eq!(plan.reclaim_bytes, rep.reclaim_bytes);
    assert_eq!((fs::metadata(&live).unwrap().ino(), fs::metadata(live.join("封面.png")).unwrap().ino()), (live_ino, live_tag));

    let snaps = list_snapshots_with_vault(&live, Some(&vault)).unwrap();
    assert_eq!(snaps.iter().map(|m| m.label.as_str()).collect::<Vec<_>>(), ["终稿_v4", "终稿_v3", "终稿_v2", "终稿_v1"]);
    assert!(snaps[1..].iter().all(|m| m.root_inode == live_ino), "history must point at the live folder, not the originals");
    for (i, item) in rep.items.iter().enumerate().take(3) {
        let tree = tree_of(&live, &vault, item.snapshot_id.as_ref().unwrap());
        for rel in ["素材/镜头 1.mov", "封面.png", "字幕.txt"] {
            let (a, b) = (paths[i].join(rel), tree.join(rel));
            assert!(same_bytes(&a, &b).unwrap(), "{} v{}", rel, i + 1);
            assert_eq!(fs::metadata(&a).unwrap().modified().unwrap(), fs::metadata(&b).unwrap().modified().unwrap());
            assert_eq!(fs::metadata(&a).unwrap().mode(), fs::metadata(&b).unwrap().mode());
            assert_eq!(xattr_fingerprint(&a).unwrap(), xattr_fingerprint(&b).unwrap());
        }
        assert_eq!(fs::read_link(tree.join("快捷方式")).unwrap(), PathBuf::from("封面.png"));
        assert!(tree.join("空文件夹").is_dir());
        assert!(paths[i].exists(), "the merge itself never removes an original");
    }
    let video = tree_of(&live, &vault, rep.items[0].snapshot_id.as_ref().unwrap()).join("素材/镜头 1.mov");
    fs::remove_dir_all(&paths[0]).unwrap();
    assert_eq!(private_size(&video), 0, "stored video shares every block with the live one");
}

#[test]
fn repeating_a_merge_reuses_the_same_snapshots_and_preserves_marks() {
    let sb = ScopedDir::new("adopt-again");
    let (paths, vault) = pile(&sb);
    let first = run_adoption(&paths, Some(&vault), false, &mut quiet()).unwrap();
    assert_all_ready(&first);
    assert!(first.items.iter().all(|item| !item.reused));
    let live = paths.last().unwrap();
    let id = first.items[0].snapshot_id.as_deref().unwrap();
    let memo = "客户确认的是本版";
    crate::lineage::mark_snapshot_with_vault(live, Some(&vault), id, Some("sent"), Some(memo)).unwrap();
    let again = run_adoption(&paths, Some(&vault), false, &mut quiet()).unwrap();
    assert_all_ready(&again);
    assert_eq!(again.items.len(), paths.len());
    for (old, item) in first.items.iter().zip(&again.items).take(paths.len() - 1) {
        assert!(item.reused);
        assert_eq!(item.snapshot_id, old.snapshot_id);
    }
    assert_eq!(first.reclaim_bytes, again.reclaim_bytes);
    let snaps = list_snapshots_with_vault(live, Some(&vault)).unwrap();
    assert_eq!(snaps.len(), 4);
    let marked = snaps.iter().find(|m| m.id == id).unwrap();
    assert_eq!((marked.stage.as_deref(), marked.memo.as_deref()), (Some("sent"), Some(memo)));
}

#[test]
fn originals_stay_when_something_would_be_left_out() {
    let sb = ScopedDir::new("adopt-keep");
    let (paths, vault) = pile(&sb);
    put(&paths[0].join("node_modules/a.js"), b"x", 1);
    let cloud = paths[1].join("云端.mov");
    put(&cloud, &blob(9, MB), 90);
    let _mark = DatalessTestMark::mark(&cloud);
    create_snapshot_opts_with_vault(&paths[2], Some(&vault), "自己的历史", true).unwrap();
    let rep = run_adoption(&paths, Some(&vault), true, &mut quiet()).unwrap();
    assert_eq!(rep.items[0].keep_reasons, ["left_out:node_modules"]);
    assert_eq!(rep.items[1].keep_reasons, ["not_downloaded:1"]);
    assert_eq!(rep.items[2].keep_reasons, ["has_history"]);
    assert_eq!(rep.reclaim_bytes, 0, "space is promised only for folders that can go");
}

#[test]
fn unreadable_original_is_reported_and_leaves_no_half_version() {
    let sb = ScopedDir::new("adopt-fail");
    let (paths, vault) = pile(&sb);
    let locked = paths[1].join("锁住");
    put(&locked.join("里面.bin"), &blob(3, MB), 30);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let rep = run_adoption(&paths, Some(&vault), true, &mut quiet()).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(rep.items[1].keep_reasons, ["not_stored"]);
    assert!(rep.items[1].failure.is_some() && rep.items[1].snapshot_id.is_none() && rep.items[1].reclaim_bytes == 0);
    assert!(rep.items[0].snapshot_id.is_some() && rep.items[2].snapshot_id.is_some(), "the others still go in");
    assert_eq!(list_snapshots_with_vault(&paths[3], Some(&vault)).unwrap().len(), 3);
}

#[test]
fn interrupted_merge_is_swept_up_next_time() {
    let sb = ScopedDir::new("adopt-crash");
    let (paths, vault) = pile(&sb);
    let snaps = prepare_live_workspace_vault_with(&paths[3], Some(&vault)).unwrap().1.join("snapshots");
    fs::create_dir_all(snaps.join("snap-123-0001/tree/half")).unwrap();
    assert_all_ready(&run_adoption(&paths, Some(&vault), true, &mut quiet()).unwrap());
    assert!(!snaps.join("snap-123-0001").exists());
}

#[test]
fn single_files_merge_and_bad_choices_are_refused() {
    let sb = ScopedDir::new("adopt-files");
    let vault = sb.0.join("vault");
    let files: Vec<PathBuf> = (1..=3).map(|n| sb.0.join(format!("海报_v{}.psd", n))).collect();
    for (i, f) in files.iter().enumerate() {
        put(f, &blob(if i == 0 { 5 } else { 6 }, MB), 9 - i as u64);
    }
    let rep = run_adoption(&files, Some(&vault), false, &mut quiet()).unwrap();
    assert_all_ready(&rep);
    assert_eq!((rep.kind, rep.reclaim_bytes), (TargetKind::SingleFile, MB as u64));
    let tree = tree_of(&files[2], &vault, rep.items[0].snapshot_id.as_ref().unwrap());
    assert!(same_bytes(&files[0], &tree.join("海报_v3.psd")).unwrap());

    let dir = sb.0.join("海报_v4");
    put(&dir.join("内/a"), b"1", 1);
    let other = sb.0.join("海报.txt");
    put(&other, b"1", 1);
    for bad in [vec![files[0].clone()], vec![files[0].clone(), files[0].clone()], vec![files[0].clone(), dir.clone()],
                vec![files[0].clone(), other], vec![dir.clone(), dir.join("内")]] {
        assert_eq!(run_adoption(&bad, Some(&vault), false, &mut quiet()).unwrap_err().code, ERR_EINVAL, "{:?}", bad);
    }
}

#[test]
fn names_that_look_like_versions() {
    for (name, stem) in [("终稿_v3", "终稿"), ("海报_终稿_v3", "海报"), ("海报_最终版", "海报"), ("海报 副本 2", "海报"),
                         ("Report final (2)", "report"), ("logo-v1.2", "logo"), ("第3版", "第3版"), ("方案第3版", "方案"),
                         ("IMG_1234 copy", "img_1234"), ("片子_v2_20241010", "片子"), ("终稿3", "终稿"), ("片子改2", "片子")] {
        let got = version_stem(name, false);
        assert!(got.1, "{} should carry a version mark", name);
        if name != "第3版" { assert_eq!(got.0, stem, "{}", name); }
    }
    for plain in ["IMG_0001", "semifinal", "Renew", "第1章", "客户2", "2024", "v"] {
        assert_eq!(version_stem(plain, false), (plain.to_lowercase(), false), "{}", plain);
    }
    let mut v = ["v10", "v2", "v1"];
    v.sort_by(|a, b| natural_cmp(a, b));
    assert_eq!(v, ["v1", "v2", "v10"]);
}

#[test]
fn finder_reports_piles_and_ignores_lookalikes() {
    let sb = ScopedDir::new("adopt-scan");
    let (paths, vault) = pile(&sb);
    for n in 1..=5 {
        put(&sb.0.join(format!("照片/IMG_000{}.jpg", n)), &blob(n, 9000), 1);
        put(&sb.0.join(format!("客户/客户{}/资料{}.txt", n, n)), b"x", 1);
        put(&sb.0.join(format!("课程/第{}章/讲义{}.txt", n, n)), b"x", 1);
    }
    for n in 1..=3 {
        put(&sb.0.join(format!("项目/网站 {}/index.html", n)), &blob(4, 40_000), n);
        put(&sb.0.join(format!("项目/网站 {}/style.css", n)), &blob(n, 9_000), n);
    }
    let groups = scan_for_versions(&sb.0, Some(&vault), 3).unwrap();
    assert_eq!(groups.iter().map(|g| (g.name.as_str(), g.plan.items.len())).collect::<Vec<_>>(), [("终稿", 4), ("网站", 3)]);
    let exact = plan_adoption(&paths, Some(&vault), false, true, &mut quiet()).unwrap();
    assert_eq!(groups[0].plan.reclaim_bytes, exact.reclaim_bytes);
    assert!(scan_for_versions(&paths[0], Some(&vault), 3).unwrap().is_empty());
}

#[test]
fn disk_use_now_counts_finder_copies_once() {
    let sb = ScopedDir::new("adopt-occupied");
    let (paths, vault) = pile(&sb);
    let real = plan_adoption(&paths, Some(&vault), false, true, &mut quiet()).unwrap();
    assert!((4 * 3 * MB as u64..=4 * 3 * MB as u64 + (1 << 18)).contains(&real.occupied_bytes), "{}", real.occupied_bytes);
    assert!(real.reclaim_bytes < real.occupied_bytes);
    let twins: Vec<PathBuf> = (5..=6).map(|n| sb.0.join(format!("副本/终稿_v{}", n))).collect();
    fs::create_dir_all(sb.0.join("副本")).unwrap();
    for t in &twins {
        crate::fs_guard::clonefile_readable(&paths[3], t).unwrap();
    }
    let shared = plan_adoption(&twins, Some(&vault), false, true, &mut quiet()).unwrap();
    assert!(shared.occupied_bytes < 4 * MB as u64, "shared blocks count once: {}", shared.occupied_bytes);
    assert_eq!(shared.reclaim_bytes, 0, "copies that share blocks free nothing");
}

#[test]
fn an_original_edited_during_a_long_merge_stays() {
    let sb = ScopedDir::new("adopt-late");
    let (paths, vault) = pile(&sb);
    let (newest_old, mut edited) = (paths[paths.len() - 2].clone(), false);
    let total: u64 = plan_adoption(&paths, Some(&vault), true, false, &mut quiet()).unwrap().items.iter().rev().skip(1).map(|i| i.logical_bytes * 2).sum();
    let r = run_adoption(&paths, Some(&vault), true, &mut |done, _| {
        if !edited && done * 10 >= total * 9 {
            fs::write(newest_old.join("刚写的.txt"), "late").unwrap();
            edited = true;
        }
    })
    .unwrap();
    let late = &r.items[r.items.len() - 2];
    assert!(edited && late.snapshot_id.is_some() && late.keep_reasons == ["changed_meanwhile"] && late.reclaim_bytes == 0);
    assert!(r.items[0].keep_reasons.is_empty());
}
