//! CoW `MemVfs` `path_open`, read/write/dir/unlink operations, and tar SHA-256 diff.

use std::io::Write;
use std::sync::atomic::AtomicU64;

use sha2::{Digest, Sha256};

use crate::determinism::{ERRNO_BADF, ERRNO_INVAL, ERRNO_NOTCAPABLE};
use crate::memvfs::{
    has_whiteout_component, MemNode, VfsQuotaTrap, ERRNO_EXIST, ERRNO_ISDIR, ERRNO_LOOP,
    ERRNO_MFILE, ERRNO_NOENT, ERRNO_NOTDIR, ERRNO_NOTEMPTY, ERRNO_ROFS, FDFLAGS_APPEND,
    MAX_OPEN_FDS, OFLAGS_CREAT, OFLAGS_DIRECTORY, OFLAGS_EXCL, OFLAGS_TRUNC, RIGHTS_FD_WRITE,
};
use crate::memvfs_diff::VfsDiffCounts;
use crate::memvfs_dir::DirScanStop;
use crate::memvfs_ops::{MemVfs, NodeKind, OpenFd, OverlayNode};

struct HashWriter(Sha256);

impl Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn path_ino(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h.max(1)
}

impl MemVfs {
    pub(crate) fn open_resolved(
        &mut self,
        path: String,
        oflags: i32,
        rights: u64,
        fdflags: i32,
    ) -> Result<Result<i32, i32>, VfsQuotaTrap> {
        if self.fds.len() >= MAX_OPEN_FDS {
            return Ok(Err(ERRNO_MFILE));
        }
        let (create, dir_only) = (
            (oflags & OFLAGS_CREAT) != 0,
            (oflags & OFLAGS_DIRECTORY) != 0,
        );
        let (excl, trunc) = ((oflags & OFLAGS_EXCL) != 0, (oflags & OFLAGS_TRUNC) != 0);
        let writable = (rights & RIGHTS_FD_WRITE) != 0 || create || trunc;
        let append = (fdflags & FDFLAGS_APPEND) != 0;

        // F1: reject guest creation or write access to reserved OCI whiteout `.wh.*` names.
        if (create || writable || trunc) && has_whiteout_component(&path) {
            return Ok(Err(ERRNO_INVAL));
        }

        match self.kind_at(&path) {
            Some(NodeKind::Symlink) => Ok(Err(ERRNO_LOOP)),
            Some(NodeKind::Dir) => {
                if excl && create {
                    return Ok(Err(ERRNO_EXIST));
                }
                if trunc {
                    return Ok(Err(if self.is_read_only(&path) {
                        ERRNO_ROFS
                    } else {
                        ERRNO_ISDIR
                    }));
                }
                Ok(Ok(self.alloc_fd(OpenFd::Dir { path })))
            }
            Some(NodeKind::File(cur_len)) => {
                if dir_only {
                    return Ok(Err(ERRNO_NOTDIR));
                }
                if excl && create {
                    return Ok(Err(ERRNO_EXIST));
                }
                if (writable || create || trunc) && self.is_read_only(&path) {
                    return Ok(Err(ERRNO_ROFS));
                }
                if trunc {
                    self.ensure_cow_file(&path, 0)?;
                } else if writable {
                    self.ensure_cow_file(&path, cur_len)?;
                }
                Ok(Ok(self.alloc_fd(OpenFd::File {
                    path,
                    pos: 0,
                    writable,
                    append,
                })))
            }
            None => {
                if !create || dir_only {
                    return Ok(Err(ERRNO_NOENT));
                }
                if self.is_read_only(&path) {
                    return Ok(Err(ERRNO_ROFS));
                }
                if let Some((parent, _)) = path.rsplit_once('/') {
                    if !matches!(self.kind_at(parent), Some(NodeKind::Dir)) {
                        return Ok(Err(ERRNO_NOENT));
                    }
                }
                let _ = self.check_new_inode(&path)?;
                self.ensure_cow_file(&path, 0)?;
                Ok(Ok(self.alloc_fd(OpenFd::File {
                    path,
                    pos: 0,
                    writable: true,
                    append,
                })))
            }
        }
    }

    pub(crate) fn read_at(&self, path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        let bytes: &[u8] = match self.overlay.get(path) {
            Some(OverlayNode::File(v)) => v.as_slice(),
            Some(_) => return Err(ERRNO_ISDIR),
            None => match self.base.nodes.get(path) {
                Some(MemNode::File(b)) => b.as_ref(),
                _ => return Err(ERRNO_NOENT),
            },
        };
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= bytes.len() {
            return Ok(0);
        }
        let n = (bytes.len() - off).min(dst.len());
        dst[..n].copy_from_slice(&bytes[off..off + n]);
        Ok(n)
    }

    pub(crate) fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        src: &[u8],
        append: bool,
    ) -> Result<Result<usize, i32>, VfsQuotaTrap> {
        if self.is_read_only(path) {
            return Ok(Err(ERRNO_ROFS));
        }
        let cur_len = match self.kind_at(path) {
            Some(NodeKind::File(n)) => n,
            _ => return Ok(Err(ERRNO_BADF)),
        };
        let start = if append {
            cur_len
        } else {
            usize::try_from(offset).unwrap_or(self.max_bytes.saturating_add(1))
        };
        let end = start.saturating_add(src.len());
        self.ensure_cow_file(path, cur_len.max(end))?;
        if let Some(OverlayNode::File(v)) = self.overlay.get_mut(path) {
            v[start..end].copy_from_slice(src);
        }
        Ok(Ok(end))
    }

    pub(crate) fn resize_file(&mut self, path: &str, size: u64) -> Result<i32, VfsQuotaTrap> {
        if self.is_read_only(path) {
            return Ok(ERRNO_ROFS);
        }
        let sz = usize::try_from(size).unwrap_or(self.max_bytes.saturating_add(1));
        if !matches!(self.kind_at(path), Some(NodeKind::File(_))) {
            return Ok(ERRNO_BADF);
        }
        self.ensure_cow_file(path, sz)?;
        Ok(0)
    }

    pub(crate) fn create_dir(&mut self, dirfd: i32, raw: &str) -> Result<i32, VfsQuotaTrap> {
        let path = match self.resolve_confined(dirfd, raw) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        if has_whiteout_component(&path) {
            return Ok(ERRNO_INVAL);
        }
        if self.is_read_only(&path) {
            return Ok(ERRNO_ROFS);
        }
        if path.is_empty() || self.kind_at(&path).is_some() {
            return Ok(ERRNO_EXIST);
        }
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !matches!(self.kind_at(parent), Some(NodeKind::Dir)) {
                return Ok(ERRNO_NOENT);
            }
        }
        let is_new = self.check_new_inode(&path)?;
        let old_cost = self.entry_cost(&path);
        let desired = self
            .overlay_bytes
            .saturating_sub(old_cost)
            .saturating_add(path.len());
        if desired > self.max_bytes {
            self.quota_exceeded = true;
            return Err(VfsQuotaTrap::Bytes {
                desired,
                max: self.max_bytes,
            });
        }
        let mask = self.compute_rule_mask(&path);
        let _ = self.check_path_quotas_and_headroom(mask, old_cost, path.len(), is_new)?;
        let new_cost = path.len();
        self.overlay.insert(path.clone(), OverlayNode::Dir);
        self.overlay_bytes = desired;
        if is_new {
            self.active_inodes += 1;
        }
        self.commit_path_usage(&path, mask, old_cost, new_cost, i32::from(is_new), true);
        Ok(0)
    }

    pub(crate) fn unlink_resolved(
        &mut self,
        path: String,
        want_dir: bool,
        avail_fuel: u64,
        epoch_check: Option<(&AtomicU64, u64)>,
    ) -> Result<Result<(i32, u64), DirScanStop>, VfsQuotaTrap> {
        if path.is_empty() {
            return Ok(Ok((ERRNO_NOTCAPABLE, 1)));
        }
        if self.is_read_only(&path) || (want_dir && self.is_ancestor_of_ro_mount(&path)) {
            return Ok(Ok((ERRNO_ROFS, 1)));
        }
        let mut scan_fuel = 1u64;
        match self.kind_at(&path) {
            None => return Ok(Ok((ERRNO_NOENT, 1))),
            Some(NodeKind::Symlink) => return Ok(Ok((ERRNO_LOOP, 1))),
            Some(NodeKind::Dir) if !want_dir => return Ok(Ok((ERRNO_ISDIR, 1))),
            Some(NodeKind::File(_)) if want_dir => return Ok(Ok((ERRNO_NOTDIR, 1))),
            Some(NodeKind::Dir) => {
                let (has_child, used) =
                    match self.dir_has_live_child(&path, avail_fuel, epoch_check) {
                        Ok(v) => v,
                        Err(stop) => return Ok(Err(stop)),
                    };
                scan_fuel = used;
                if has_child {
                    return Ok(Ok((ERRNO_NOTEMPTY, scan_fuel)));
                }
            }
            Some(NodeKind::File(_)) => {}
        }
        let old_cost = self.entry_cost(&path);
        let base_after = self.overlay_bytes.saturating_sub(old_cost);
        let mask = self.compute_rule_mask(&path);
        if self.base.nodes.contains_key(&path) {
            let desired = base_after.saturating_add(path.len());
            if desired > self.max_bytes {
                self.quota_exceeded = true;
                return Err(VfsQuotaTrap::Bytes {
                    desired,
                    max: self.max_bytes,
                });
            }
            let _ = self.check_path_quotas_and_headroom(mask, old_cost, path.len(), false)?;
            let new_cost = path.len();
            self.overlay_bytes = desired;
            self.overlay.insert(path.clone(), OverlayNode::Deleted);
            self.commit_path_usage(&path, mask, old_cost, new_cost, -1, true);
        } else {
            self.overlay_bytes = base_after;
            self.overlay.remove(&path);
            self.commit_path_usage(&path, mask, old_cost, 0, -1, false);
        }
        self.active_inodes = self.active_inodes.saturating_sub(1);
        Ok(Ok((0, scan_fuel)))
    }

    pub(crate) fn diff_counts_and_tar_sha256(&self) -> (VfsDiffCounts, [u8; 32]) {
        let mut writer = HashWriter(Sha256::new());
        let counts = if let Ok(diff) = self.diff_from_base() {
            let _ = self.write_diff_tar_to(&diff, &mut writer, u32::MAX, false);
            diff.counts
        } else {
            VfsDiffCounts::default()
        };
        (counts, writer.0.finalize().into())
    }

    pub(crate) fn diff_tar_sha256(&self) -> [u8; 32] {
        self.diff_counts_and_tar_sha256().1
    }
}
