use crate::delete::delete_snapshot_with_vault;
use crate::lineage::*;
use crate::restore::restore_snapshot_opts_with_vault;
use crate::snapshot::{create_snapshot_opts_with_vault, list_snapshots_with_vault};
use crate::tests::ScopedDir;
use std::fs;
use std::path::PathBuf;

struct Poster {
    _sb: ScopedDir,
    ws: PathBuf,
    vault: PathBuf,
}

impl Poster {
    fn new(tag: &str) -> Self {
        let sb = ScopedDir::new(tag);
        let (ws, vault) = (sb.0.join("海报"), sb.0.join("vault"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("字体.bin"), vec![7u8; 90_000]).unwrap();
        Self { _sb: sb, ws, vault }
    }
    fn save(&self, label: &str, text: &str) -> String {
        fs::write(self.ws.join("主图.txt"), text).unwrap();
        create_snapshot_opts_with_vault(&self.ws, Some(&self.vault), label, true).unwrap().id
    }
    fn go(&self, id: &str) -> Option<String> {
        restore_snapshot_opts_with_vault(&self.ws, Some(&self.vault), id, true, true).unwrap().safety_snapshot_id
    }
    fn base(&self, id: &str) -> Option<String> {
        list_snapshots_with_vault(&self.ws, Some(&self.vault)).unwrap().into_iter().find(|m| m.id == id).unwrap().based_on
    }
    fn standing(&self) -> Option<String> {
        based_on_for_new(&list_snapshots_with_vault(&self.ws, Some(&self.vault)).unwrap(), None)
    }
}

#[test]
fn branches_follow_switches_undo_and_background_saves() {
    let p = Poster::new("lin-tree");
    let auto = p.save("auto:pro:init", "空");
    assert_eq!((p.base(&auto), p.standing()), (None, None));
    let first = p.save("初稿", "一");
    let a = p.save("方案 A", "二");
    assert_eq!((p.base(&first), p.base(&a)), (None, Some(first.clone())));
    fs::write(p.ws.join("主图.txt"), "没存的改动").unwrap();
    let safety = p.go(&first).unwrap();
    assert_eq!((p.base(&safety), p.standing()), (Some(a.clone()), Some(first.clone())));
    let bg = p.save("auto:pro:fsevents", "三");
    let b = p.save("方案 B", "四");
    assert_eq!((p.base(&bg), p.base(&b)), (Some(first.clone()), Some(first.clone())));
    p.go(&safety);
    assert_eq!(p.standing(), Some(a.clone()), "undo stands on the version the unsaved edits grew from");
    assert_eq!(p.base(&p.save("A 定稿", "五")), Some(a));
    p.go(&first);
    assert_eq!(p.standing(), Some(first), "a switch with nothing unsaved counts too");
}

#[test]
fn deleting_a_middle_version_keeps_the_line() {
    let p = Poster::new("lin-del");
    let (one, two) = (p.save("一", "1"), p.save("二", "2"));
    let three = p.save("三", "3");
    delete_snapshot_with_vault(&p.ws, Some(&p.vault), &two, false).unwrap();
    assert_eq!(p.base(&three), Some(one.clone()));
    delete_snapshot_with_vault(&p.ws, Some(&p.vault), &one, false).unwrap();
    assert_eq!(p.base(&three), None);
}

#[test]
fn marks_are_optional_checked_and_survive_rereading() {
    let p = Poster::new("lin-mark");
    let id = p.save("方案 A", "1");
    let mark = |s: Option<&str>, m: Option<&str>| mark_snapshot_with_vault(&p.ws, Some(&p.vault), &id, s, m);
    mark(Some("sent"), Some("客户说 a=b\n再看看")).unwrap();
    let got = || list_snapshots_with_vault(&p.ws, Some(&p.vault)).unwrap().remove(0);
    assert_eq!((got().stage.as_deref(), got().memo.as_deref()), (Some("sent"), Some("客户说 a_b 再看看")));
    mark(None, Some("")).unwrap();
    assert_eq!((got().stage.as_deref(), got().memo), (Some("sent"), None));
    mark(Some("none"), None).unwrap();
    assert_eq!(got().stage, None);
    assert!(mark(Some("别的"), None).is_err());
}

#[test]
fn two_versions_compare_without_touching_the_folder() {
    let p = Poster::new("lin-cmp");
    let a = p.save("A", "太阳");
    fs::write(p.ws.join("只有B.txt"), "x").unwrap();
    let b = p.save("B", "夜里");
    fs::write(p.ws.join("主图.txt"), "正在改").unwrap();
    let d = diff_versions_with_vault(&p.ws, Some(&p.vault), &a, &b).unwrap();
    assert_eq!((d.modified, d.added, d.deleted), (vec!["主图.txt".to_string()], vec!["只有B.txt".to_string()], vec![]));
    let same = diff_versions_with_vault(&p.ws, Some(&p.vault), &b, &b).unwrap();
    assert!(same.modified.is_empty() && same.added.is_empty() && same.deleted.is_empty());
    assert_eq!(fs::read_to_string(p.ws.join("主图.txt")).unwrap(), "正在改");
}
