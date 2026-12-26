use crate::apfs::c_path;
use crate::error::{AfuseError, ERR_EINVAL};
use std::fs;
use std::io::Read;
use std::os::macos::fs::MetadataExt;
use std::path::Path;

extern "C" {
    fn afuse_private_size(path: *const i8, out_bytes: *mut u64) -> i32;
    fn afuse_clone_id(path: *const i8, out_id: *mut u64) -> i32;
    fn afuse_copy_attributes(src: *const i8, dst: *const i8) -> i32;
    fn afuse_xattr_fingerprint(path: *const i8, out_hash: *mut u64) -> i32;
}

const UF_COMPRESSED: u32 = 0x0000_0020;
const COMPARE_CHUNK: usize = 1 << 20;
const SAMPLE_BYTES: u64 = 64 << 10;

/// Bytes that only this file occupies; 0 when the filesystem cannot tell, so callers never over-promise.
pub fn private_size(p: &Path) -> u64 {
    let Ok(cp) = c_path(p) else { return 0 };
    let mut out = 0u64;
    if unsafe { afuse_private_size(cp.as_ptr(), &mut out) } == 0 { out } else { 0 }
}

/// Number shared by files that still hold the same cloned data.
pub(crate) fn clone_id(p: &Path) -> Option<u64> {
    let cp = c_path(p).ok()?;
    let mut out = 0u64;
    (unsafe { afuse_clone_id(cp.as_ptr(), &mut out) } == 0).then_some(out)
}

pub(crate) fn copy_attributes(src: &Path, dst: &Path) -> Result<(), AfuseError> {
    let (cs, cd) = (c_path(src)?, c_path(dst)?);
    match unsafe { afuse_copy_attributes(cs.as_ptr(), cd.as_ptr()) } {
        0 => Ok(()),
        rc => Err(AfuseError::new(rc, format!("copy attributes failed on {}: errno={}", dst.display(), rc))),
    }
}

pub(crate) fn xattr_fingerprint(p: &Path) -> Result<u64, AfuseError> {
    let cp = c_path(p)?;
    let mut out = 0u64;
    match unsafe { afuse_xattr_fingerprint(cp.as_ptr(), &mut out) } {
        0 => Ok(out),
        rc => Err(AfuseError::new(rc, format!("cannot read attributes of {}: errno={}", p.display(), rc))),
    }
}

/// HFS-style compressed files keep their data in attributes, so block sharing by clone-and-relabel is unsafe.
pub(crate) fn is_compressed(m: &fs::Metadata) -> bool {
    m.st_flags() & UF_COMPRESSED != 0
}

fn io(e: std::io::Error, p: &Path) -> AfuseError {
    AfuseError::new(e.raw_os_error().unwrap_or(ERR_EINVAL), format!("read failed on {}: {}", p.display(), e))
}

fn read_full(f: &mut fs::File, buf: &mut [u8], p: &Path) -> Result<usize, AfuseError> {
    let mut got = 0usize;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(e, p)),
        }
    }
    Ok(got)
}

/// Byte-for-byte comparison of two regular files.
pub(crate) fn same_bytes(a: &Path, b: &Path) -> Result<bool, AfuseError> {
    let _ga = crate::fs_guard::TempPermGuard::ensure(a, 0o400);
    let _gb = crate::fs_guard::TempPermGuard::ensure(b, 0o400);
    let (mut fa, mut fb) = (fs::File::open(a).map_err(|e| io(e, a))?, fs::File::open(b).map_err(|e| io(e, b))?);
    let (la, lb) = (fa.metadata().map_err(|e| io(e, a))?.len(), fb.metadata().map_err(|e| io(e, b))?.len());
    if la != lb {
        return Ok(false);
    }
    let chunk = COMPARE_CHUNK.min(la.max(1) as usize);
    let (mut ba, mut bb) = (vec![0u8; chunk], vec![0u8; chunk]);
    loop {
        let (na, nb) = (read_full(&mut fa, &mut ba, a)?, read_full(&mut fb, &mut bb, b)?);
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na < chunk {
            return Ok(true);
        }
    }
}

/// Cheap likeness check (size plus head, middle and tail samples) used only for estimates, never for deletion.
pub(crate) fn probably_same(a: &Path, b: &Path) -> bool {
    use std::io::{Seek, SeekFrom};
    let sample = |p: &Path| -> Option<Vec<u8>> {
        let mut f = fs::File::open(p).ok()?;
        let len = f.metadata().ok()?.len();
        let mut out = len.to_le_bytes().to_vec();
        for at in [0, len / 2, len.saturating_sub(SAMPLE_BYTES)] {
            f.seek(SeekFrom::Start(at)).ok()?;
            f.by_ref().take(SAMPLE_BYTES).read_to_end(&mut out).ok()?;
        }
        Some(out)
    };
    matches!((sample(a), sample(b)), (Some(x), Some(y)) if x == y)
}
