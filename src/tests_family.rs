use crate::error::{ERR_EEXIST, ERR_EINVAL, ERR_ENOENT};
use crate::export::export_snapshot_with_vault;
use crate::family::*;
use crate::family_push::PushAction;
use crate::file_attr::private_size;
use crate::prune::prune_snapshots_opts_with_vault;
use crate::snapshot::{create_snapshot_opts_with_vault, list_snapshots_with_vault};
use crate::tests::ScopedDir;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

struct Studio {
    sb: ScopedDir,
    master: PathBuf,
    vault: PathBuf,
}

impl Studio {
    /// A master folder with a logo, a text, a link, a read-only file and a nested folder, plus three copies.
    fn new(tag: &str) -> (Self, Vec<CopyRecord>) {
        let sb = ScopedDir::new(tag);
        let (master, vault, out) = (sb.0.join("母盘"), sb.0.join("vault"), sb.0.join("客户"));
        fs::create_dir_all(master.join("图/旧")).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(master.join("logo.png"), vec![1u8; 200_000]).unwrap();
        fs::write(master.join("报价.txt"), "原价").unwrap();
        fs::write(master.join("图/旧/a.txt"), "a").unwrap();
        fs::write(master.join("锁.txt"), "只读").unwrap();
        fs::set_permissions(master.join("锁.txt"), fs::Permissions::from_mode(0o444)).unwrap();
        symlink("logo.png", master.join("链接")).unwrap();
        let s = Self { sb, master, vault };
        let copies = add_copies(&s.master, Some(&s.vault), None, &out, &["甲".into(), "乙".into(), "丙".into()]).unwrap().copies;
        (s, copies)
    }
    fn push(&self) -> Vec<PushResult> {
        push_copies(&self.master, Some(&self.vault), &[], false).unwrap()
    }
    fn list(&self) -> Vec<CopyStatus> {
        list_copies(&self.master, Some(&self.vault)).unwrap()
    }
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap()
}

#[test]
fn copies_are_independent_exact_and_take_no_space() {
    let (s, copies) = Studio::new("fam-add");
    for c in &copies {
        assert_eq!(fs::read(c.path.join("logo.png")).unwrap(), vec![1u8; 200_000]);
        assert_eq!(fs::read_link(c.path.join("链接")).unwrap(), PathBuf::from("logo.png"));
        assert_eq!(private_size(&c.path.join("logo.png")), 0);
        assert_eq!(fs::metadata(c.path.join("锁.txt")).unwrap().permissions().mode() & 0o777, 0o444);
    }
    fs::write(copies[0].path.join("报价.txt"), "甲的价").unwrap();
    assert_eq!((read(&s.master.join("报价.txt")), read(&copies[1].path.join("报价.txt"))), ("原价".into(), "原价".into()));
    let l = s.list();
    assert_eq!(l.iter().map(|c| (c.changed_files, c.behind_files)).collect::<Vec<_>>(), [(1, 0), (0, 0), (0, 0)]);
    assert!(l[0].own_bytes > 0 && l[1].own_bytes == 0 && l[1].logical_bytes > 200_000);
}

#[test]
fn update_reaches_every_copy_but_never_overwrites_own_edits() {
    let (s, c) = Studio::new("fam-push");
    fs::write(c[0].path.join("logo.png"), "甲自己的 logo").unwrap();
    fs::write(c[0].path.join("新加.txt"), "甲先加了").unwrap();
    fs::remove_file(c[1].path.join("报价.txt")).unwrap();
    fs::write(c[1].path.join("图/旧/乙的.txt"), "乙").unwrap();

    fs::write(s.master.join("logo.png"), vec![2u8; 200_000]).unwrap();
    fs::write(s.master.join("报价.txt"), "新价").unwrap();
    fs::write(s.master.join("新加.txt"), "母盘的").unwrap();
    fs::create_dir_all(s.master.join("新目录/深")).unwrap();
    fs::write(s.master.join("新目录/深/x"), "x").unwrap();
    fs::remove_dir_all(s.master.join("图/旧")).unwrap();
    fs::remove_file(s.master.join("链接")).unwrap();
    symlink("报价.txt", s.master.join("链接")).unwrap();

    let dry = push_copies(&s.master, Some(&s.vault), &[], true).unwrap();
    assert_eq!(read(&c[2].path.join("报价.txt")), "原价", "preview must not change anything");
    let real = s.push();
    for (d, r) in dry.iter().zip(&real) {
        assert_eq!((&d.plan.changes, &d.plan.kept), (&r.plan.changes, &r.plan.kept));
        assert!(r.error.is_none(), "{:?}", r.error);
    }
    assert_eq!(real[0].plan.kept, [(PathBuf::from("logo.png"), "changed_here"), (PathBuf::from("新加.txt"), "own_file")]);
    assert_eq!(real[1].plan.kept, [(PathBuf::from("报价.txt"), "deleted_here")]);
    assert!(real[2].plan.kept.is_empty() && real[2].plan.changes.contains(&(PathBuf::from("图/旧/a.txt"), PushAction::Delete)));

    assert_eq!((read(&c[0].path.join("logo.png")), read(&c[0].path.join("新加.txt")), read(&c[0].path.join("报价.txt"))), ("甲自己的 logo".into(), "甲先加了".into(), "新价".into()));
    assert!(!c[1].path.join("报价.txt").exists() && c[1].path.join("图/旧/乙的.txt").exists() && !c[1].path.join("图/旧/a.txt").exists());
    assert!(!c[2].path.join("图/旧").exists());
    for p in c.iter().map(|x| &x.path) {
        assert_eq!(read(&p.join("新目录/深/x")), "x");
        assert_eq!(fs::read_link(p.join("链接")).unwrap(), PathBuf::from("报价.txt"), "links stay links");
    }
    assert_eq!(private_size(&c[2].path.join("logo.png")), 0);
    assert!(s.push().iter().all(|r| r.plan.changes.is_empty() && r.plan.kept.is_empty()), "nothing left to do");
    assert_eq!(s.list().iter().map(|x| x.behind_files).sum::<usize>(), 0);
}

#[test]
fn one_copy_can_be_undone_without_losing_later_edits() {
    let (s, c) = Studio::new("fam-undo");
    fs::write(c[0].path.join("笔记.txt"), "更新前的笔记").unwrap();
    fs::write(s.master.join("logo.png"), vec![2u8; 200_000]).unwrap();
    fs::write(s.master.join("报价.txt"), "新价").unwrap();
    fs::write(s.master.join("多的.txt"), "多").unwrap();
    s.push();
    fs::write(c[0].path.join("报价.txt"), "更新后甲又改了").unwrap();
    fs::remove_file(c[0].path.join("笔记.txt")).unwrap();
    let r = undo_push(&s.master, Some(&s.vault), &c[0].id).unwrap();
    assert_eq!(r.plan.kept, [(PathBuf::from("报价.txt"), "changed_here")]);
    assert_eq!(fs::read(c[0].path.join("logo.png")).unwrap(), vec![1u8; 200_000]);
    assert_eq!(read(&c[0].path.join("报价.txt")), "更新后甲又改了");
    assert!(!c[0].path.join("多的.txt").exists() && !c[0].path.join("笔记.txt").exists());
    assert_eq!(read(&c[1].path.join("报价.txt")), "新价", "other copies are not affected");
    assert_eq!(undo_push(&s.master, Some(&s.vault), &c[0].id).unwrap_err().code, ERR_EINVAL, "undo works once");
    let again = s.push();
    assert_eq!(again[0].plan.changes.len(), 2, "the undone copy can be updated again");
}

#[test]
fn a_failed_update_puts_the_copy_back() {
    let (s, c) = Studio::new("fam-fail");
    fs::write(s.master.join("报价.txt"), "新价").unwrap();
    fs::create_dir_all(s.master.join("后来/子")).unwrap();
    fs::write(s.master.join("后来/子/z"), "z").unwrap();
    // A link where the master has a folder would lead the update outside of the copy.
    let outside = s.sb.0.join("外面");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, c[0].path.join("后来")).unwrap();
    let r = s.push();
    assert!(r.iter().all(|x| x.error.is_none()));
    assert!(r[0].plan.kept.iter().any(|k| k.0 == Path::new("后来")) && fs::read_dir(&outside).unwrap().next().is_none());

    fs::write(s.master.join("logo.png"), vec![3u8; 200_000]).unwrap();
    fs::write(s.master.join("报价.txt"), "再改").unwrap();
    fs::write(s.master.join("图/旧/a.txt"), "aa").unwrap();
    let acl = |flag: &str| {
        let rule = "everyone deny add_file,delete_child";
        assert!(std::process::Command::new("chmod").args([flag, rule]).arg(c[1].path.join("图/旧")).status().unwrap().success());
    };
    acl("+a");
    let r = s.push();
    acl("-a");
    assert!(r[1].error.is_some(), "the blocked folder must make this update fail");
    assert_eq!(fs::read(c[1].path.join("logo.png")).unwrap(), vec![1u8; 200_000], "a half-done update must be rolled back");
    assert_eq!((read(&c[1].path.join("报价.txt")), read(&c[1].path.join("图/旧/a.txt"))), ("新价".into(), "a".into()));
    let retry = s.push();
    assert!(retry[1].error.is_none() && read(&c[1].path.join("图/旧/a.txt")) == "aa", "it works once the block is gone");
    assert_eq!(read(&c[2].path.join("报价.txt")), "再改", "other copies still get the update");
}

#[test]
fn moved_and_missing_copies_are_followed_or_reported() {
    let (s, c) = Studio::new("fam-move");
    let moved = s.sb.0.join("搬走的甲");
    fs::rename(&c[0].path, &moved).unwrap();
    fs::remove_dir_all(&c[1].path).unwrap();
    fs::write(s.master.join("报价.txt"), "新价").unwrap();
    let l = s.list();
    assert_eq!(l.iter().map(|x| x.state).collect::<Vec<_>>(), [CopyState::Ok, CopyState::Missing, CopyState::Ok]);
    assert_eq!((l[0].record.path.clone(), l[0].record.name.as_str()), (moved.clone(), "搬走的甲"));
    let r = s.push();
    assert_eq!(r[1].error.as_deref(), Some("missing"));
    assert_eq!(read(&moved.join("报价.txt")), "新价");
    undo_push(&s.master, Some(&s.vault), &c[0].id).unwrap();
    assert_eq!(read(&moved.join("报价.txt")), "原价");
}

#[test]
fn links_survive_version_cleanup_and_copies_can_come_back() {
    let (s, c) = Studio::new("fam-clean");
    fs::write(s.master.join("报价.txt"), "新价").unwrap();
    create_snapshot_opts_with_vault(&s.master, Some(&s.vault), "手动", true).unwrap();
    prune_snapshots_opts_with_vault(&s.master, Some(&s.vault), 1, None, true).unwrap();
    assert!(s.push().iter().all(|r| r.error.is_none() && r.plan.changes.len() == 1));

    fs::write(c[0].path.join("甲的成果.txt"), "好东西").unwrap();
    let m = pull_copy(&s.master, Some(&s.vault), &c[0].id).unwrap();
    let all = list_snapshots_with_vault(&s.master, Some(&s.vault)).unwrap();
    assert_eq!((all[1].id.as_str(), all[1].label.as_str()), (m.id.as_str(), "甲"), "it sits right below the current version");
    let out = s.sb.0.join("看看");
    export_snapshot_with_vault(&s.master, Some(&s.vault), &m.id, &out).unwrap();
    assert_eq!(read(&out.join("甲的成果.txt")), "好东西");

    forget_copy(&s.master, Some(&s.vault), &c[2].id).unwrap();
    assert!(c[2].path.exists() && s.list().len() == 2);
}

#[test]
fn single_file_masters_and_bad_names() {
    let sb = ScopedDir::new("fam-file");
    let (master, vault) = (sb.0.join("报价单.key"), sb.0.join("vault"));
    fs::write(&master, "v1").unwrap();
    let add = |names: &[&str]| add_copies(&master, Some(&vault), None, &sb.0, &names.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let c = add(&["甲", "乙.key"]).unwrap().copies;
    assert_eq!((c[0].path.clone(), c[1].name.as_str()), (sb.0.join("甲.key"), "乙.key"));
    fs::write(&c[1].path, "乙改过").unwrap();
    fs::write(&master, "v2").unwrap();
    let r = push_copies(&master, Some(&vault), &[], false).unwrap();
    assert!(r.iter().all(|x| x.error.is_none()), "{:?}", r);
    assert_eq!((read(&c[0].path), read(&c[1].path)), ("v2".into(), "乙改过".into()));
    undo_push(&master, Some(&vault), &c[0].id).unwrap();
    assert_eq!(read(&c[0].path), "v1");

    for bad in [vec![], vec!["a/b"], vec![".x"], vec![" "], vec!["同", "同.key"]] {
        assert_eq!(add(&bad).unwrap_err().code, ERR_EINVAL, "{:?}", bad);
    }
    assert_eq!(add(&["丙", "甲"]).unwrap_err().code, ERR_EEXIST);
    assert!(!sb.0.join("丙.key").exists(), "a clash stops the batch before anything is made");
    assert_eq!(pull_copy(&master, Some(&vault), "copy-none").unwrap_err().code, ERR_ENOENT);
}

#[test]
fn passwords_are_pointed_out_and_unreadable_files_export() {
    let sb = ScopedDir::new("fam-env");
    let (master, vault) = (sb.0.join("m"), sb.0.join("vault"));
    fs::create_dir_all(master.join("后台")).unwrap();
    fs::write(master.join("后台/.env"), "K=1").unwrap();
    fs::write(master.join("关.txt"), "x").unwrap();
    fs::set_permissions(master.join("关.txt"), fs::Permissions::from_mode(0o000)).unwrap();
    let r = add_copies(&master, Some(&vault), None, &sb.0, &["c1".into()]).unwrap();
    assert_eq!(r.sensitive, ["后台/.env"]);
    let out = sb.0.join("导出");
    export_snapshot_with_vault(&master, Some(&vault), "latest", &out).unwrap();
    assert_eq!(fs::metadata(out.join("关.txt")).unwrap().permissions().mode() & 0o777, 0);
}

#[test]
fn space_counts_shared_data_once_and_changed_data_in_full() {
    let sb = ScopedDir::new("space");
    let (ws, vault) = (sb.0.join("海报"), sb.0.join("vault"));
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("图.psd"), vec![7u8; 400_000]).unwrap();
    let use_now = || crate::space::space_use(&ws, Some(&vault)).unwrap();
    assert_eq!((use_now().versions, use_now().extra_bytes), (0, 0));
    for n in ["一", "二"] {
        create_snapshot_opts_with_vault(&ws, Some(&vault), n, false).unwrap();
    }
    assert_eq!((use_now().versions, use_now().extra_bytes, use_now().copy_bytes), (2, 0, 800_000));
    fs::write(ws.join("图.psd"), vec![9u8; 400_000]).unwrap();
    let after = use_now();
    assert!((400_000..500_000).contains(&after.extra_bytes), "both versions share one old file: {}", after.extra_bytes);
}

#[test]
fn only_real_series_are_offered_for_merging() {
    use crate::adopt_scan::same_series;
    let sb = ScopedDir::new("series");
    let mk = |names: &[&str]| names.iter().map(|n| { let p = sb.0.join(n); fs::create_dir_all(&p).unwrap(); fs::write(p.join("主图.png"), n).unwrap(); p }).collect::<Vec<_>>();
    assert_eq!(same_series(&mk(&["终稿_v1", "终稿_v2", "终稿_最终版"])).as_deref(), Some("终稿"));
    let posters = mk(&["海报1", "海报2"]);
    assert_eq!(same_series(&posters), None, "same file names with different contents are separate works");
    posters.iter().for_each(|p| fs::write(p.join("字体.txt"), "一样").unwrap());
    assert_eq!(same_series(&posters).as_deref(), Some("海报"));
    assert_eq!(same_series(&mk(&["毕业论文", "旅行照片"])), None);
    assert_eq!(same_series(&mk(&["只有一个"])), None);
}

#[test]
fn renaming_only_the_letter_case_never_removes_files_from_copies() {
    let (s, c) = Studio::new("fam-case");
    let recase = |from: &str, to: &str| {
        fs::rename(s.master.join(from), s.master.join("中转")).unwrap();
        fs::rename(s.master.join("中转"), s.master.join(to)).unwrap();
    };
    fs::create_dir_all(s.master.join("Img")).unwrap();
    fs::write(s.master.join("Img/a.txt"), "a").unwrap();
    s.push();
    recase("logo.png", "Logo.PNG");
    recase("Img", "img");
    assert!(s.push().iter().all(|r| r.plan.changes.is_empty() && r.plan.kept.is_empty() && r.error.is_none()));
    assert!(s.list().iter().all(|x| (x.changed_files, x.behind_files) == (0, 0)));
    fs::write(s.master.join("img/a.txt"), "new").unwrap();
    fs::write(s.master.join("img/b.txt"), "b").unwrap();
    s.push();
    for x in &c {
        assert_eq!(fs::read(x.path.join("logo.png")).unwrap().len(), 200_000);
        assert_eq!((read(&x.path.join("Img/a.txt")), read(&x.path.join("Img/b.txt"))), ("new".into(), "b".into()));
    }
    undo_push(&s.master, Some(&s.vault), &c[0].id).unwrap();
    assert!(read(&c[0].path.join("Img/a.txt")) == "a" && !c[0].path.join("Img/b.txt").exists() && c[0].path.join("logo.png").exists());
}

#[test]
fn a_file_that_became_a_folder_comes_back_when_the_update_fails() {
    let (s, c) = Studio::new("fam-swap");
    // Sorts after the swap below, so the update breaks once the swap is already done.
    fs::create_dir_all(s.master.join("锁夹")).unwrap();
    fs::write(s.master.join("锁夹/z"), "z").unwrap();
    s.push();
    fs::remove_file(s.master.join("报价.txt")).unwrap();
    fs::create_dir_all(s.master.join("报价.txt/空")).unwrap();
    fs::write(s.master.join("报价.txt/明细"), "x").unwrap();
    fs::write(s.master.join("锁夹/z"), "zz").unwrap();
    let blocked = c[0].path.join("锁夹");
    let acl = |flag: &str| assert!(std::process::Command::new("chmod").args([flag, "everyone deny add_file,delete_child"]).arg(&blocked).status().unwrap().success());
    acl("+a");
    let r = s.push();
    acl("-a");
    assert!(r[0].error.is_some() && read(&c[0].path.join("报价.txt")) == "原价", "the original file must be back");
    assert!(r[1].error.is_none() && read(&c[1].path.join("报价.txt/明细")) == "x");
}

#[test]
fn a_folder_with_own_files_is_not_reported_as_replaced() {
    let (s, c) = Studio::new("fam-own");
    fs::write(c[0].path.join("图/旧/我的.txt"), "mine").unwrap();
    fs::write(c[1].path.join("图/旧/.DS_Store"), "finder").unwrap();
    fs::remove_dir_all(s.master.join("图/旧")).unwrap();
    fs::write(s.master.join("图/旧"), "now a file").unwrap();
    let r = s.push();
    assert!(r[0].plan.changes.is_empty() && r[0].plan.kept == [(PathBuf::from("图/旧"), "own_file")]);
    assert_eq!((read(&c[0].path.join("图/旧/a.txt")), read(&c[0].path.join("图/旧/我的.txt"))), ("a".into(), "mine".into()));
    assert_eq!(read(&c[1].path.join("图/旧")), "now a file");
}

#[test]
fn an_update_without_changes_keeps_the_last_one_undoable() {
    let (s, c) = Studio::new("fam-noop");
    fs::write(c[0].path.join("logo.png"), "own").unwrap();
    fs::write(s.master.join("报价.txt"), "新价").unwrap();
    s.push();
    fs::write(s.master.join("logo.png"), "master").unwrap();
    s.push();
    assert!(s.list()[0].can_undo);
    undo_push(&s.master, Some(&s.vault), &c[0].id).unwrap();
    assert_eq!((read(&c[0].path.join("报价.txt")), read(&c[0].path.join("logo.png"))), ("原价".into(), "own".into()));
}

#[test]
fn copies_are_never_offered_as_old_versions() {
    let (s, _) = Studio::new("fam-scan");
    let out = s.sb.0.join("交付");
    fs::create_dir_all(&out).unwrap();
    let made = add_copies(&s.master, Some(&s.vault), None, &out, &["客户 1".into(), "客户 2".into(), "副本 3".into(), "副本 4".into()]).unwrap().copies;
    assert!(crate::adopt_scan::scan_for_versions(&out, Some(&s.vault), 2).unwrap().is_empty());
    let picked: Vec<PathBuf> = made.iter().take(2).map(|c| c.path.clone()).collect();
    let plan = crate::adopt::plan_adoption(&picked, Some(&s.vault), true, true, &mut |_, _| {}).unwrap();
    assert_eq!(plan.items[0].keep_reasons, ["linked_copy"]);
}
