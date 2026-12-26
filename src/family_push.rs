use crate::apfs::{force_remove_all, random_hex_suffix};
use crate::error::{AfuseError, ERR_EINVAL};
use crate::file_attr::same_bytes;
use crate::fs_guard::{clonefile_readable, prepare_ancestors_writable, UnlockedDirsGuard};
use crate::tree_dedup::walk_target;
use crate::unicode_norm::casefold_key;
use crate::vault::TargetKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::macos::fs::MetadataExt as MacosMetadataExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const UF_IMMUTABLE: u32 = 0x0000_0002;
/// All single-file versions share this key, because a copy may carry a different file name.
const ONLY_FILE: &str = "file";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushAction {
    Add,
    Update,
    Delete,
}

impl PushAction {
    pub fn as_str(self) -> &'static str {
        match self {
            PushAction::Add => "add",
            PushAction::Update => "update",
            PushAction::Delete => "delete",
        }
    }
}

/// What a push would do to one copy. `kept` lists files the copy's owner changed, with the reason.
#[derive(Debug, Clone, Default)]
pub struct PushPlan {
    pub changes: Vec<(PathBuf, PushAction)>,
    pub kept: Vec<(PathBuf, &'static str)>,
}

pub(crate) struct Side {
    root: PathBuf,
    single: Option<PathBuf>,
    pub entries: BTreeMap<PathBuf, fs::Metadata>,
}

impl Side {
    /// `root` is a folder, or for single files the file itself.
    pub(crate) fn load(root: &Path, kind: TargetKind) -> Result<Self, AfuseError> {
        let w = walk_target(root, kind)?;
        if kind == TargetKind::Directory {
            return Ok(Self { root: root.to_path_buf(), single: None, entries: w.entries });
        }
        let entries = w.entries.into_values().take(1).map(|m| (PathBuf::from(ONLY_FILE), m)).collect();
        Ok(Self { root: root.parent().unwrap_or(Path::new("/")).to_path_buf(), single: Some(root.to_path_buf()), entries })
    }

    fn abs(&self, rel: &Path) -> PathBuf {
        self.single.clone().unwrap_or_else(|| self.root.join(rel))
    }

    /// Uses the other side's spelling for names the disk treats as the same ("Logo.txt" and "logo.txt"), so that
    /// renaming only the letter case is never taken for one file gone and another one added.
    pub(crate) fn respell(&mut self, like: &Side) {
        let theirs: BTreeMap<String, &PathBuf> = like.entries.keys().filter(|k| !self.entries.contains_key(*k)).map(|k| (casefold_key(k), k)).collect();
        if theirs.is_empty() {
            return;
        }
        let odd: Vec<(PathBuf, PathBuf)> = self.entries.iter()
            .filter(|(k, _)| !like.entries.contains_key(*k))
            .filter_map(|(k, m)| {
                let to = theirs.get(&casefold_key(k))?;
                let same_item = fs::symlink_metadata(self.abs(to)).map(|x| x.ino() == m.ino()).unwrap_or(false);
                same_item.then(|| (k.clone(), (*to).clone()))
            }).collect();
        for (from, to) in odd {
            if let Some(m) = self.entries.remove(&from) {
                self.entries.insert(to, m);
            }
        }
    }

    fn is_dir(&self, rel: &Path) -> bool {
        self.entries.get(rel).map(|m| m.file_type().is_dir()).unwrap_or(false)
    }

    fn rel_on_disk(&self, rel: &Path) -> PathBuf {
        self.single.as_ref().and_then(|s| s.file_name()).map(PathBuf::from).unwrap_or_else(|| rel.to_path_buf())
    }
}

/// `trust_dates` treats equal size and date as equal content. It is used to spot what changed, never to decide
/// whether a copy's own file may be replaced.
fn same(a: &Side, b: &Side, rel: &Path, trust_dates: bool) -> bool {
    let (Some(x), Some(y)) = (a.entries.get(rel), b.entries.get(rel)) else { return false };
    let (fx, fy) = (x.file_type(), y.file_type());
    if fx != fy {
        return false;
    }
    if fx.is_dir() {
        return true;
    }
    let (pa, pb) = (a.abs(rel), b.abs(rel));
    if fx.is_symlink() {
        return matches!((fs::read_link(pa), fs::read_link(pb)), (Ok(l), Ok(r)) if l == r);
    }
    let same_date = (x.mtime(), x.mtime_nsec()) == (y.mtime(), y.mtime_nsec());
    x.len() == y.len()
        && x.permissions().mode() & 0o777 == y.permissions().mode() & 0o777
        && ((trust_dates && same_date) || same_bytes(&pa, &pb).unwrap_or(false))
}

/// Files (not folders) that differ between two trees.
pub(crate) fn changed_paths(a: &Side, b: &Side) -> BTreeSet<PathBuf> {
    let is_file = |s: &Side, p: &PathBuf| s.entries.get(p).map(|m| !m.file_type().is_dir()).unwrap_or(false);
    let all: BTreeSet<&PathBuf> = a.entries.keys().chain(b.entries.keys()).collect();
    all.into_iter().filter(|p| (is_file(a, p) || is_file(b, p)) && !same(a, b, p, true)).cloned().collect()
}

/// Three-way comparison: `base` is what the copy was made from, `next` is what it should become.
pub(crate) fn plan_push(base: &Side, next: &Side, copy: &Side, only: Option<&BTreeSet<PathBuf>>) -> PushPlan {
    let mut plan = PushPlan::default();
    let all: BTreeSet<&PathBuf> = base.entries.keys().chain(next.entries.keys()).collect();
    for rel in all {
        let is_dir = |s: &Side| s.entries.get(rel).map(|m| m.file_type().is_dir()).unwrap_or(false);
        if only.map(|o| !o.contains(rel) && !is_dir(base) && !is_dir(next)).unwrap_or(false) || same(base, next, rel, true) {
            continue;
        }
        let (in_base, in_next, mine) = (base.entries.contains_key(rel), next.entries.contains_key(rel), copy.entries.get(rel));
        let on_disk = fs::symlink_metadata(copy.abs(rel)).is_ok();
        let Some(m) = mine else {
            match (in_base, in_next, on_disk) {
                (false, true, false) => plan.changes.push((rel.clone(), PushAction::Add)),
                (_, true, true) => plan.kept.push((rel.clone(), "own_file")),
                (true, true, false) => plan.kept.push((rel.clone(), "deleted_here")),
                _ => {}
            }
            continue;
        };
        if in_next && same(copy, next, rel, false) {
            continue;
        }
        if !in_base {
            plan.kept.push((rel.clone(), "own_file"));
        } else if !same(copy, base, rel, false) {
            plan.kept.push((rel.clone(), "changed_here"));
        } else if m.st_flags() & UF_IMMUTABLE != 0 {
            plan.kept.push((rel.clone(), "locked"));
        } else if in_next {
            plan.changes.push((rel.clone(), PushAction::Update));
        } else {
            plan.changes.push((rel.clone(), PushAction::Delete));
        }
    }
    keep_folders_with_own_files(&mut plan, next, copy);
    drop_blocked_children(&mut plan, next, copy);
    plan
}

/// A folder the master turned into a file stays a folder in a copy whose owner put something of their own in it.
fn keep_folders_with_own_files(plan: &mut PushPlan, next: &Side, copy: &Side) {
    let going: BTreeSet<&PathBuf> = plan.changes.iter().filter(|c| c.1 == PushAction::Delete).map(|c| &c.0).collect();
    let stay: Vec<PathBuf> = plan.changes.iter()
        .filter(|(rel, act)| *act == PushAction::Update && copy.is_dir(rel) && !next.is_dir(rel))
        .filter(|(rel, _)| copy.entries.keys().any(|k| k != rel && k.starts_with(rel) && !going.contains(k)))
        .map(|(rel, _)| rel.clone()).collect();
    plan.changes.retain(|(rel, _)| !stay.iter().any(|s| rel.starts_with(s)));
    plan.kept.extend(stay.into_iter().map(|rel| (rel, "own_file")));
}

/// A new file cannot go under a path that the copy keeps as something else.
fn drop_blocked_children(plan: &mut PushPlan, next: &Side, copy: &Side) {
    let changing: BTreeSet<PathBuf> = plan.changes.iter().map(|c| c.0.clone()).collect();
    let kept: BTreeSet<PathBuf> = plan.kept.iter().map(|k| k.0.clone()).collect();
    let blocked = |rel: &Path| {
        rel.ancestors().skip(1).any(|a| {
            !changing.contains(a) && next.is_dir(a) && !copy.is_dir(a) && (kept.contains(a) || copy.entries.contains_key(a))
        })
    };
    let (stay, go): (Vec<_>, Vec<_>) = plan.changes.drain(..).partition(|(rel, act)| *act == PushAction::Delete || !blocked(rel));
    plan.changes = stay;
    plan.kept.extend(go.into_iter().map(|(rel, _)| (rel, "own_file")));
}

fn io(e: std::io::Error, p: &Path) -> AfuseError {
    AfuseError::new(e.raw_os_error().unwrap_or(1), format!("cannot update {}: {}", p.display(), e))
}

fn untouched_since(copy: &Side, rel: &Path) -> Result<(), AfuseError> {
    let abs = copy.abs(rel);
    let now = fs::symlink_metadata(&abs).ok();
    let same = match (copy.entries.get(rel), &now) {
        (None, None) => true,
        (Some(a), Some(b)) => (a.ino(), a.len(), a.mtime(), a.mtime_nsec()) == (b.ino(), b.len(), b.mtime(), b.mtime_nsec()),
        _ => false,
    };
    if same { Ok(()) } else { Err(AfuseError::new(ERR_EINVAL, format!("{} changed while updating", abs.display()))) }
}

fn put_file(next: &Side, copy: &Side, rel: &Path) -> Result<(), AfuseError> {
    let dest = copy.abs(rel);
    let tmp = dest.with_file_name(format!(".afuse.tmp.push.{}.{}", std::process::id(), random_hex_suffix()));
    let done = clonefile_readable(&next.abs(rel), &tmp).and_then(|_| {
        untouched_since(copy, rel)?;
        fs::rename(&tmp, &dest).map_err(|e| io(e, &dest))
    });
    if done.is_err() {
        let _ = force_remove_all(&tmp);
    }
    done
}

/// Finder leaves its own ".DS_Store" behind in folders that are otherwise empty.
fn remove_empty_folder(p: &Path) -> bool {
    if fs::remove_dir(p).is_ok() {
        return true;
    }
    let only_finder = fs::read_dir(p).map(|rd| rd.flatten().all(|e| e.file_name() == ".DS_Store")).unwrap_or(false);
    only_finder && fs::remove_file(p.join(".DS_Store")).is_ok() && fs::remove_dir(p).is_ok()
}

fn apply_one(next: &Side, copy: &Side, rel: &Path, act: PushAction) -> Result<bool, AfuseError> {
    let mut guard = UnlockedDirsGuard::new();
    prepare_ancestors_writable(&copy.root, &copy.rel_on_disk(rel), act != PushAction::Delete, &mut guard)?;
    let dest = copy.abs(rel);
    let folder = |s: &Side| s.entries.get(rel).map(|m| m.file_type().is_dir()).unwrap_or(false);
    match act {
        // A folder goes only when empty, so files the owner added keep it alive.
        PushAction::Delete if folder(copy) => return Ok(remove_empty_folder(&dest)),
        PushAction::Delete => {
            untouched_since(copy, rel)?;
            fs::remove_file(&dest).map_err(|e| io(e, &dest))?;
        }
        _ if folder(next) => {
            if copy.entries.contains_key(rel) {
                untouched_since(copy, rel)?;
                fs::remove_file(&dest).map_err(|e| io(e, &dest))?;
            }
            fs::create_dir_all(&dest).map_err(|e| io(e, &dest))?;
        }
        _ => {
            if folder(copy) && !remove_empty_folder(&dest) {
                return Err(AfuseError::new(ERR_EINVAL, format!("{} is not empty", dest.display())));
            }
            if folder(copy) {
                clonefile_readable(&next.abs(rel), &dest)?;
            } else {
                put_file(next, copy, rel)?;
            }
        }
    }
    Ok(true)
}

/// Deletions first and deepest first, then the rest from the top down, so a folder and a file can trade places.
fn in_order(changes: &[(PathBuf, PushAction)]) -> impl Iterator<Item = &(PathBuf, PushAction)> {
    let is_delete = |c: &&(PathBuf, PushAction)| c.1 == PushAction::Delete;
    changes.iter().rev().filter(is_delete).chain(changes.iter().filter(move |c| !is_delete(c)))
}

/// Applies a plan. On any error the files already changed in this copy are put back before returning the error.
pub(crate) fn apply_push(plan: &PushPlan, base: &Side, next: &Side, copy: &Side, copy_root: &Path, kind: TargetKind) -> Result<(), AfuseError> {
    let mut touched: BTreeSet<PathBuf> = BTreeSet::new();
    for (rel, act) in in_order(&plan.changes) {
        if let Err(e) = apply_one(next, copy, rel, *act) {
            if let Ok(mut now) = Side::load(copy_root, kind) {
                now.respell(next);
                now.respell(base);
                touched.insert(rel.clone());
                let mut back = plan_push(next, base, &now, Some(&touched));
                // Gone because of this update, not because the owner deleted it.
                let lost = back.kept.iter().filter(|(r, why)| *why == "deleted_here" && copy.entries.contains_key(r));
                back.changes.extend(lost.map(|(r, _)| (r.clone(), PushAction::Add)).collect::<Vec<_>>());
                back.changes.sort_by(|a, b| a.0.cmp(&b.0));
                for (r, a) in in_order(&back.changes).filter(|c| touched.contains(&c.0)) {
                    let _ = apply_one(base, &now, r, *a);
                }
            }
            return Err(e);
        }
        touched.insert(rel.clone());
    }
    Ok(())
}
