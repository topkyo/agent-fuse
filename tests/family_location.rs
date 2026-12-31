use agent_fuse::{add_copies, list_copies, pull_copy, push_copies, CopyState};
use std::{fs, path::PathBuf};

struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn check_location(dest: &str, expected: CopyState, move_first: bool) {
    let root = std::env::temp_dir().join(format!(
        "family-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir(&root).unwrap();
    let _sandbox = Sandbox(root.clone());
    let root = root.canonicalize().unwrap();
    let master = root.join("master");
    let vault = root.join("vault");
    let v = Some(vault.as_path());
    let to = root.join(dest);
    fs::create_dir(&master).unwrap();
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    fs::write(master.join("note"), "before").unwrap();
    let start = if move_first {
        &root
    } else {
        to.parent().unwrap()
    };
    let rec = add_copies(&master, v, None, start, &["copy".into()])
        .unwrap()
        .copies
        .remove(0);
    if move_first {
        fs::rename(&rec.path, &to).unwrap();
    }
    fs::write(master.join("note"), "after").unwrap();
    let status = list_copies(&master, v).unwrap().remove(0);
    assert_eq!(status.state, expected);
    let result = push_copies(&master, v, &[], false).unwrap().remove(0);
    if expected == CopyState::Ok {
        assert_eq!(status.record.path, to);
        assert_eq!(result.error, None);
        assert_eq!(fs::read(to.join("note")).unwrap(), b"after");
    } else {
        assert_eq!(status.record.path, rec.path);
        assert_eq!(result.record.path, rec.path);
        assert_eq!(
            result.error.as_deref(),
            Some(if expected == CopyState::Trashed {
                "trashed"
            } else {
                "missing"
            })
        );
        assert!(pull_copy(&master, v, &rec.id).is_err());
        assert_eq!(fs::read(to.join("note")).unwrap(), b"before");
        assert!(!to.join("copy").exists());
    }
}

#[test]
fn nested_copy_cannot_receive_or_supply_updates() {
    check_location("master/copy", CopyState::Missing, true);
}

#[test]
fn moved_copy_in_volume_trash_is_blocked() {
    check_location(".Trashes/501/copy", CopyState::Trashed, true);
}

#[test]
fn recorded_trash_path_is_blocked_too() {
    check_location(".tRaShEs/501/copy", CopyState::Trashed, false);
}

#[test]
fn legal_move_and_rename_still_receive_updates() {
    check_location("elsewhere/renamed", CopyState::Ok, true);
}
