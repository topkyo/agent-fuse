use crate::adopt::{plan_adoption, AdoptReport};
use crate::dataless::is_dataless_meta;
use crate::error::{AfuseError, ERR_ENOENT};
use crate::family_record::LinkedCopies;
use crate::file_attr::probably_same;
use crate::vault::{is_ignored_name, resolve_workspace_vault_recovery, validate_workspace_binding_with_vault};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_GROUPS: usize = 50;
const MIN_NAME_OVERLAP_PERCENT: usize = 50;
const MAX_FILES_SAMPLED: usize = 300;
/// Longest first, so "修改版" is taken before "版".
const CJK_MARKS: &[&str] = &[
    "最终版", "最终稿", "修改版", "修改稿", "修订版", "最终", "终稿", "终版", "定稿", "初稿", "完稿", "修改", "修订",
    "副本", "拷贝", "备份", "旧版", "新版", "版本", "版", "稿", "旧", "新", "改",
];
const LATIN_MARKS: &[&str] = &["version", "backup", "final", "draft", "copy", "bak", "old", "new", "rev", "ver", "v"];
/// Folders that macOS shows as one file; looking inside them only finds internals.
const PACKAGE_EXTS: &[&str] = &[
    "app", "photoslibrary", "framework", "bundle", "xcodeproj", "fcpbundle", "lrdata", "logicx", "band", "key", "pages", "numbers", "rtfd",
];

#[derive(Debug, Clone)]
pub struct VersionGroup {
    pub name: String,
    pub plan: AdoptReport,
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || "_-.()（）[]【】#~+".contains(c)
}

/// Splits a name into its base and whether it carried an explicit version mark such as "v3", "终稿" or "copy".
/// Bare trailing numbers are dropped only when `bare_numbers` is set, because "IMG_0001" is not a version.
pub(crate) fn version_stem(name: &str, bare_numbers: bool) -> (String, bool) {
    let mut cur = name.to_lowercase().trim_end_matches(is_separator).to_string();
    let mut stem = cur.clone();
    let mut explicit = false;
    loop {
        let digits_cut = cur.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.').trim_end_matches('.').len();
        let had_digits = cur[digits_cut..].chars().any(|c| c.is_ascii_digit());
        let base = if had_digits { &cur[..digits_cut] } else { cur.as_str() };
        let mark = CJK_MARKS
            .iter()
            .chain(had_digits.then_some(&"第"))
            .find(|m| base.ends_with(**m))
            .copied()
            .or_else(|| latin_mark(base.trim_end_matches(is_separator), had_digits));
        let next = match mark {
            Some(m) => {
                let b = if base.ends_with(m) { base } else { base.trim_end_matches(is_separator) };
                b[..b.len() - m.len()].trim_end_matches(is_separator).to_string()
            }
            None if had_digits => base.trim_end_matches(is_separator).to_string(),
            None => break,
        };
        if mark.is_some() {
            explicit = true;
        }
        if next.is_empty() {
            if mark.is_some() && had_digits {
                stem = base.trim_end_matches(is_separator).to_string();
            }
            break;
        }
        if mark.is_some() || bare_numbers {
            stem = next.clone();
        }
        cur = next;
    }
    (stem, explicit)
}

fn latin_mark(base: &str, had_digits: bool) -> Option<&'static str> {
    LATIN_MARKS.iter().copied().find(|m| {
        base.strip_suffix(m).map(|rest| {
            let boundary = rest.chars().last().map(|c| !c.is_ascii_alphabetic()).unwrap_or(true);
            boundary && (had_digits || !matches!(*m, "v" | "rev" | "ver" | "version"))
        }).unwrap_or(false)
    })
}

pub(crate) fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut x, mut y) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (x.peek().copied(), y.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(c), Some(d)) if c.is_ascii_digit() && d.is_ascii_digit() => {
                let take = |it: &mut std::iter::Peekable<std::str::Chars>| {
                    let mut s = String::new();
                    while let Some(c) = it.next_if(|c| c.is_ascii_digit()) {
                        s.push(c);
                    }
                    let t = s.trim_start_matches('0').to_string();
                    (t.len(), t)
                };
                match take(&mut x).cmp(&take(&mut y)) {
                    Ordering::Equal => continue,
                    o => return o,
                }
            }
            (Some(c), Some(d)) => {
                if c != d {
                    return c.cmp(&d);
                }
                x.next();
                y.next();
            }
        }
    }
}

fn child_names(p: &Path) -> BTreeSet<String> {
    let Ok(rd) = fs::read_dir(p) else { return BTreeSet::new() };
    rd.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with('.') && !is_ignored_name(n))
        .collect()
}

fn look_alike(a: &Path, b: &Path) -> bool {
    let (x, y) = (child_names(a), child_names(b));
    let shared = x.intersection(&y).count();
    shared > 0 && shared * 100 >= x.len().min(y.len()) * MIN_NAME_OVERLAP_PERCENT && share_a_file(a, b, 0, &mut MAX_FILES_SAMPLED.clone())
}

/// "Lesson 1" and "Lesson 2" hold files of the same names too. Versions of one thing also have a file in common.
fn share_a_file(a: &Path, b: &Path, depth: usize, budget: &mut usize) -> bool {
    let (x, y) = (child_names(a), child_names(b));
    x.intersection(&y).any(|n| {
        let (p, q) = (a.join(n), b.join(n));
        let (Ok(m), Ok(k)) = (fs::symlink_metadata(&p), fs::symlink_metadata(&q)) else { return false };
        if *budget == 0 || is_dataless_meta(&m) || is_dataless_meta(&k) {
            return false;
        }
        if m.is_dir() && k.is_dir() {
            return depth < 3 && share_a_file(&p, &q, depth + 1, budget);
        }
        *budget -= 1;
        m.is_file() && k.is_file() && m.len() > 0 && m.len() == k.len() && probably_same(&p, &q)
    })
}

/// Name of the series when the given items look like versions of one thing, judged by names and contents.
pub fn same_series(paths: &[PathBuf]) -> Option<String> {
    let first = paths.first().filter(|_| paths.len() >= 2)?;
    let dirs = first.is_dir();
    let base = |p: &PathBuf| if dirs { p.file_name() } else { p.file_stem() }.unwrap_or_default().to_string_lossy().into_owned();
    let ext = |p: &PathBuf| if dirs { None } else { p.extension().map(|e| e.to_ascii_lowercase()) };
    if paths.iter().any(|p| p.is_dir() != dirs || ext(p) != ext(first)) {
        return None;
    }
    let stems: Vec<(String, bool)> = paths.iter().map(|p| version_stem(&base(p), false)).collect();
    let marked = stems.iter().all(|s| s.0 == stems[0].0) && stems.iter().any(|s| s.1);
    let numbered = dirs && paths[1..].iter().all(|p| version_stem(&base(p), true).0 == version_stem(&base(first), true).0 && look_alike(first, p));
    (marked || numbered).then(|| display_name(paths))
}

fn groups_in(dir: &Path, vault: Option<&Path>, out: &mut Vec<Vec<PathBuf>>, subdirs: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<(String, PathBuf, bool)> = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(m) = fs::symlink_metadata(e.path()) else { continue };
        if name.starts_with('.') || is_ignored_name(&name) || !(m.file_type().is_dir() || m.file_type().is_file()) {
            continue;
        }
        entries.push((name, e.path(), m.file_type().is_dir()));
    }
    let mut buckets: BTreeMap<(bool, String, String), Vec<(PathBuf, bool)>> = BTreeMap::new();
    let mut numbered: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for (name, path, is_dir) in &entries {
        let ext = if *is_dir { String::new() } else { path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default() };
        let base = if ext.is_empty() { name.clone() } else { path.file_stem().unwrap_or_default().to_string_lossy().into_owned() };
        let (stem, explicit) = version_stem(&base, false);
        buckets.entry((*is_dir, ext, stem)).or_default().push((path.clone(), explicit));
        if *is_dir {
            numbered.entry(version_stem(&base, true).0).or_default().push(path.clone());
        }
    }
    let mut taken: BTreeSet<PathBuf> = BTreeSet::new();
    for ((is_dir, _, _), members) in buckets {
        if members.len() >= if is_dir { 2 } else { 3 } && members.iter().any(|m| m.1) {
            let paths: Vec<PathBuf> = members.into_iter().map(|m| m.0).collect();
            taken.extend(paths.iter().cloned());
            out.push(paths);
        }
    }
    for members in numbered.into_values() {
        let free = members.len() >= 2 && members.iter().all(|p| !taken.contains(p));
        if free && members[1..].iter().all(|p| look_alike(&members[0], p)) {
            taken.extend(members.iter().cloned());
            out.push(members);
        }
    }
    for g in out.iter_mut() {
        g.retain(|p| p.parent() != Some(dir) || validate_workspace_binding_with_vault(p, vault).is_ok());
    }
    out.retain(|g| g.len() >= 2);
    subdirs.extend(entries.into_iter().filter(|(_, p, is_dir)| {
        let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        *is_dir && !taken.contains(p) && !PACKAGE_EXTS.contains(&ext.as_str())
    }).map(|e| e.1));
}

/// Looks through one folder the user picked for piles of old versions. Reads names, dates and samples only.
pub fn scan_for_versions(root: &Path, vault: Option<&Path>, max_depth: usize) -> Result<Vec<VersionGroup>, AfuseError> {
    let root = fs::canonicalize(root).map_err(|e| AfuseError::new(e.raw_os_error().unwrap_or(ERR_ENOENT), format!("cannot open {}: {}", root.display(), e)))?;
    if !root.is_dir() {
        return Err(AfuseError::new(ERR_ENOENT, "choose a folder to look through"));
    }
    let library = crate::apfs::real_home_dir().map(|h| h.join("Library")).ok();
    let (mut found, mut level) = (Vec::new(), vec![root]);
    for _ in 0..=max_depth {
        let mut next = Vec::new();
        for dir in level.iter().filter(|d| Some(*d) != library.as_ref()) {
            groups_in(dir, vault, &mut found, &mut next);
        }
        level = next;
        if level.is_empty() || found.len() >= MAX_GROUPS {
            break;
        }
    }
    if let Some(any) = found.first().and_then(|g| g.first()) {
        let own_vault = resolve_workspace_vault_recovery(any, vault)?.1;
        let copies = LinkedCopies::load(own_vault.parent().unwrap_or(&own_vault));
        found.iter_mut().for_each(|g| g.retain(|p| !copies.contains(p)));
        found.retain(|g| g.len() >= 2);
    }
    found.truncate(MAX_GROUPS);
    let mut out: Vec<VersionGroup> = found
        .into_iter()
        .filter_map(|paths| {
            let name = display_name(&paths);
            let plan = plan_adoption(&paths, vault, false, false, &mut |_, _| {}).ok()?;
            Some(VersionGroup { name, plan })
        })
        .collect();
    out.sort_by(|a, b| b.plan.reclaim_bytes.cmp(&a.plan.reclaim_bytes).then(b.plan.items.len().cmp(&a.plan.items.len())));
    Ok(out)
}

fn display_name(paths: &[PathBuf]) -> String {
    let shortest = paths.iter().filter_map(|p| p.file_stem()).map(|s| s.to_string_lossy().into_owned()).min_by_key(|s| s.chars().count());
    let raw = shortest.unwrap_or_default();
    let keep = version_stem(&raw, true).0.chars().count();
    raw.chars().take(keep).collect()
}
