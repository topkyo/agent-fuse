use crate::apfs::{chmod_nofollow, random_hex_suffix};
use crate::error::{AfuseError, ERR_EINVAL};
use crate::unicode_norm::path_eq_casefold_nfd;
use crate::vault::TargetKind;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const MAX_COPIES_PER_BATCH: usize = 200;

/// One line of the family book kept in the master's vault: where a copy lives and which state it came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyRecord {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub(crate) ino: u64,
    pub(crate) base: String,
    pub(crate) prev_base: String,
    pub(crate) undo_snap: String,
    pub created_ms: u128,
    pub updated_ms: u128,
}

pub(crate) fn bad(msg: impl Into<String>) -> AfuseError {
    AfuseError::new(ERR_EINVAL, msg)
}

pub(crate) fn io(e: std::io::Error, p: &Path) -> AfuseError {
    AfuseError::new(e.raw_os_error().unwrap_or(1), format!("cannot access {}: {}", p.display(), e))
}

impl CopyRecord {
    pub(crate) fn write(&self, dir: &Path) -> Result<(), AfuseError> {
        let clean = |s: &str| s.replace(['\n', '\r'], " ");
        let body = format!(
            "id={}\nname={}\npath={}\nino={}\nbase={}\nprev_base={}\nundo_snap={}\ncreated_ms={}\nupdated_ms={}\n",
            self.id, clean(&self.name), clean(&self.path.to_string_lossy()), self.ino, self.base, self.prev_base,
            self.undo_snap, self.created_ms, self.updated_ms
        );
        let (dest, tmp) = (dir.join(format!("{}.kv", self.id)), dir.join(format!(".tmp.{}", random_hex_suffix())));
        fs::write(&tmp, body).and_then(|_| fs::rename(&tmp, &dest)).map_err(|e| io(e, &dest))?;
        let _ = chmod_nofollow(&dest, 0o600);
        Ok(())
    }

    pub(crate) fn read(p: &Path) -> Option<Self> {
        let raw = fs::read_to_string(p).ok()?;
        let kv: BTreeMap<&str, &str> = raw.lines().filter_map(|l| l.split_once('=')).collect();
        let text = |k: &str| kv.get(k).map(|v| v.to_string()).unwrap_or_default();
        let rec = Self {
            id: text("id"), name: text("name"), path: PathBuf::from(text("path")),
            ino: text("ino").parse().unwrap_or(0), base: text("base"), prev_base: text("prev_base"),
            undo_snap: text("undo_snap"), created_ms: text("created_ms").parse().unwrap_or(0),
            updated_ms: text("updated_ms").parse().unwrap_or(0),
        };
        (rec.id.starts_with("copy-") && rec.path.is_absolute() && !rec.base.is_empty()).then_some(rec)
    }
}

/// Every copy that still follows a master, by place and by file number. A copy is work of its own, never an old version.
pub(crate) struct LinkedCopies(Vec<(PathBuf, u64)>);

impl LinkedCopies {
    pub(crate) fn load(vault_root: &Path) -> Self {
        let dirs = |p: PathBuf| fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path());
        Self(dirs(vault_root.to_path_buf()).flat_map(|v| dirs(v.join("family/copies"))).filter_map(|p| CopyRecord::read(&p)).map(|r| (r.path, r.ino)).collect())
    }

    pub(crate) fn contains(&self, p: &Path) -> bool {
        let ino = fs::symlink_metadata(p).map(|m| m.ino()).unwrap_or(0);
        self.0.iter().any(|(q, n)| path_eq_casefold_nfd(q, p) || (ino != 0 && *n == ino))
    }
}

pub(crate) fn is_sensitive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == ".env" || n.starts_with(".env.") || n.ends_with(".pem") || n.ends_with(".p12")
        || matches!(n.as_str(), ".npmrc" | ".netrc" | "id_rsa" | "id_ed25519" | "credentials.json")
}

pub(crate) fn copy_names(raw: &[String], ws: &Path, kind: TargetKind) -> Result<Vec<String>, AfuseError> {
    if raw.is_empty() || raw.len() > MAX_COPIES_PER_BATCH {
        return Err(bad(format!("give between 1 and {} names", MAX_COPIES_PER_BATCH)));
    }
    let ext = ws.extension().filter(|_| kind == TargetKind::SingleFile).map(|e| format!(".{}", e.to_string_lossy()));
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for r in raw {
        let mut n = r.trim().to_string();
        if n.is_empty() || n.starts_with('.') || n.contains(['/', ':', '\0', '\n']) || n.len() > 200 {
            return Err(bad(format!("'{}' cannot be used as a name", r.trim())));
        }
        if let Some(x) = ext.as_ref().filter(|x| !n.to_lowercase().ends_with(&x.to_lowercase())) {
            n.push_str(x);
        }
        if out.iter().any(|o| path_eq_casefold_nfd(Path::new(o), Path::new(&n))) {
            return Err(bad(format!("the name '{}' appears twice", n)));
        }
        out.push(n);
    }
    Ok(out)
}
