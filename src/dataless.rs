use crate::apfs::MAX_WALK_DEPTH;
use crate::error::{AfuseError, ERR_EINVAL};
use crate::vault::{is_always_ignored_name, is_ignored_entry};
use std::fs;
use std::os::macos::fs::MetadataExt;
use std::path::Path;

pub const SF_DATALESS: u32 = 0x4000_0000;

pub fn is_dataless_meta(meta: &fs::Metadata) -> bool {
    let ft = meta.file_type();
    if ft.is_dir() || ft.is_symlink() {
        return false;
    }
    (meta.st_flags() & SF_DATALESS) != 0 || test_marked(meta)
}

pub(crate) fn reject_dataless_file(path: &Path, meta: &fs::Metadata) -> Result<(), AfuseError> {
    if is_dataless_meta(meta) {
        return Err(AfuseError::new(
            ERR_EINVAL,
            format!(
                "{} is an iCloud placeholder that is not downloaded to this Mac; download it first (Finder: Download Now or Keep Downloaded)",
                path.display()
            ),
        ));
    }
    Ok(())
}

pub fn count_dataless_files(root: &Path) -> u64 {
    fn walk(cur: &Path, depth: usize, n: &mut u64) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        let Ok(rd) = fs::read_dir(cur) else { return };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_always_ignored_name(&name) {
                continue;
            }
            let Ok(m) = fs::symlink_metadata(entry.path()) else { continue };
            let is_dir = !m.file_type().is_symlink() && m.file_type().is_dir();
            if is_ignored_entry(cur, &name, is_dir) {
                continue;
            }
            if is_dir {
                walk(&entry.path(), depth + 1, n);
            } else if is_dataless_meta(&m) {
                *n = n.saturating_add(1);
            }
        }
    }
    match fs::symlink_metadata(root) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {
            let mut n = 0u64;
            walk(root, 0, &mut n);
            n
        }
        Ok(m) => u64::from(is_dataless_meta(&m)),
        Err(_) => 0,
    }
}

#[cfg(test)]
static TEST_DATALESS_INODES: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn test_marked(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as UnixMetadataExt;
    let key = (meta.dev(), meta.ino());
    TEST_DATALESS_INODES.lock().map(|v| v.contains(&key)).unwrap_or(false)
}

#[cfg(not(test))]
fn test_marked(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(test)]
pub(crate) struct DatalessTestMark(u64, u64);

#[cfg(test)]
impl DatalessTestMark {
    pub(crate) fn mark(p: &Path) -> Self {
        use std::os::unix::fs::MetadataExt as UnixMetadataExt;
        let m = fs::symlink_metadata(p).expect("mark target must exist");
        TEST_DATALESS_INODES.lock().unwrap().push((m.dev(), m.ino()));
        DatalessTestMark(m.dev(), m.ino())
    }
}

#[cfg(test)]
impl Drop for DatalessTestMark {
    fn drop(&mut self) {
        if let Ok(mut v) = TEST_DATALESS_INODES.lock() {
            v.retain(|k| *k != (self.0, self.1));
        }
    }
}
