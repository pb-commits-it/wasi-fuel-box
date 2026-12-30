//! Quota-bounded copy-on-write in-memory virtual filesystem (`0` host FDs).

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::sync::Arc;

use crate::BoxError;

pub const ERRNO_EXIST: i32 = 20;
pub const ERRNO_ISDIR: i32 = 31;
pub const ERRNO_LOOP: i32 = 32;
pub const ERRNO_MFILE: i32 = 33;
pub const ERRNO_NAMETOOLONG: i32 = 37;
pub const ERRNO_NOENT: i32 = 44;
pub const ERRNO_NOTDIR: i32 = 54;
pub const ERRNO_NOTEMPTY: i32 = 55;
pub const ERRNO_ROFS: i32 = 69;
pub const ERRNO_SPIPE: i32 = 70;

pub const OFLAGS_CREAT: i32 = 1 << 0;
pub const OFLAGS_DIRECTORY: i32 = 1 << 1;
pub const OFLAGS_EXCL: i32 = 1 << 2;
pub const OFLAGS_TRUNC: i32 = 1 << 3;
pub const FDFLAGS_APPEND: i32 = 1 << 0;
pub const RIGHTS_FD_WRITE: u64 = 1 << 6;

pub const MAX_OPEN_FDS: usize = 1_024;
pub const MAX_VFS_PATH_LEN: usize = 4_096;
pub const MAX_VFS_NAME_LEN: usize = 255;
pub const MAX_VFS_DEPTH: usize = 64;

pub(crate) use crate::memvfs_ops::OpenFd;

/// Trap raised when a guest exceeds global or per-path `MemVfs` byte or inode ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsQuotaTrap {
    Bytes {
        desired: usize,
        max: usize,
    },
    Inodes {
        desired: u32,
        max: u32,
    },
    PathBytes {
        rule_index: usize,
        desired: usize,
        max: usize,
    },
    PathInodes {
        rule_index: usize,
        desired: u32,
        max: u32,
    },
}

impl fmt::Display for VfsQuotaTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Bytes { desired, max } => {
                write!(
                    f,
                    "memvfs byte request ({desired}) exceeds max_vfs_bytes ({max})"
                )
            }
            Self::Inodes { desired, max } => {
                write!(
                    f,
                    "memvfs inode request ({desired}) exceeds max_vfs_inodes ({max})"
                )
            }
            Self::PathBytes {
                rule_index,
                desired,
                max,
            } => {
                write!(
                    f,
                    "memvfs path quota rule #{rule_index} byte request ({desired}) exceeds ceiling ({max})"
                )
            }
            Self::PathInodes {
                rule_index,
                desired,
                max,
            } => {
                write!(
                    f,
                    "memvfs path quota rule #{rule_index} inode request ({desired}) exceeds ceiling ({max})"
                )
            }
        }
    }
}

impl std::error::Error for VfsQuotaTrap {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MemNode {
    Dir,
    File(Arc<[u8]>),
    Symlink(Arc<str>),
}

/// Immutable read-only directory tree shared zero-copy across sandbox runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemTree {
    pub(crate) nodes: BTreeMap<String, MemNode>,
}

impl Default for MemTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if any path component begins with the reserved OCI whiteout prefix `.wh.`.
pub(crate) fn has_whiteout_component(path: &str) -> bool {
    path.split('/').any(|seg| seg.starts_with(".wh."))
}

pub(crate) fn sanitize_tree_path(path: &str) -> Result<String, BoxError> {
    if path.contains('\0') {
        return Err("MemTree path contains NUL byte".into());
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("MemTree path must not contain `..` traversal".into());
        }
        if seg.len() > MAX_VFS_NAME_LEN {
            return Err("MemTree path component exceeds 255 bytes".into());
        }
        parts.push(seg);
        if parts.len() > MAX_VFS_DEPTH {
            return Err("MemTree path exceeds maximum depth of 64 components".into());
        }
    }
    let joined = parts.join("/");
    if joined.len() > MAX_VFS_PATH_LEN {
        return Err("MemTree path exceeds 4096 bytes".into());
    }
    Ok(joined)
}

impl MemTree {
    /// Construct an empty read-only `MemTree` containing only `"/"`.
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(String::new(), MemNode::Dir);
        Self { nodes }
    }

    fn ensure_parents_bounded(
        &mut self,
        norm: &str,
        total_bytes: &mut usize,
        max_bytes: usize,
        max_inodes: usize,
    ) -> Result<(), BoxError> {
        let mut acc = String::new();
        let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        for seg in segs.iter().take(segs.len().saturating_sub(1)) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            match self.nodes.get(&acc) {
                Some(MemNode::Dir) => {}
                Some(_) => return Err(format!("non-directory parent `{acc}`").into()),
                None => {
                    if self.nodes.len() >= max_inodes {
                        return Err("tar archive exceeds max_inodes".into());
                    }
                    *total_bytes = total_bytes
                        .checked_add(acc.len())
                        .ok_or("tar byte overflow")?;
                    if *total_bytes > max_bytes {
                        return Err("tar archive exceeds max_bytes".into());
                    }
                    self.nodes.insert(acc.clone(), MemNode::Dir);
                }
            }
        }
        Ok(())
    }

    fn insert_node_bounded(
        &mut self,
        norm: String,
        node: MemNode,
        payload_len: usize,
        total_bytes: &mut usize,
        max_bytes: usize,
        max_inodes: usize,
    ) -> Result<(), BoxError> {
        self.ensure_parents_bounded(&norm, total_bytes, max_bytes, max_inodes)?;
        if !self.nodes.contains_key(&norm) && self.nodes.len() >= max_inodes {
            return Err("tar archive exceeds max_inodes".into());
        }
        let added = norm
            .len()
            .checked_add(payload_len)
            .ok_or("tar byte overflow")?;
        *total_bytes = total_bytes.checked_add(added).ok_or("tar byte overflow")?;
        if *total_bytes > max_bytes {
            return Err("tar archive exceeds max_bytes".into());
        }
        self.nodes.insert(norm, node);
        Ok(())
    }

    /// Insert a directory and all missing parent directories into the base tree.
    pub fn insert_dir(&mut self, path: &str) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        if !norm.is_empty() {
            let mut used = 0usize;
            self.insert_node_bounded(norm, MemNode::Dir, 0, &mut used, usize::MAX, usize::MAX)?;
        }
        Ok(())
    }

    /// Insert an immutable file into the base tree.
    pub fn insert_file(&mut self, path: &str, bytes: impl Into<Vec<u8>>) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        if norm.is_empty() {
            return Err("cannot overwrite root directory with file".into());
        }
        let data: Arc<[u8]> = Arc::from(bytes.into());
        let mut used = 0usize;
        self.insert_node_bounded(
            norm,
            MemNode::File(data),
            0,
            &mut used,
            usize::MAX,
            usize::MAX,
        )
    }

    /// Insert a symbolic link node (used to test fail-closed guest symlink rejection).
    pub fn insert_symlink(&mut self, path: &str, target: &str) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        if norm.is_empty() {
            return Err("cannot overwrite root directory with symlink".into());
        }
        let mut used = 0usize;
        self.insert_node_bounded(
            norm,
            MemNode::Symlink(Arc::from(target)),
            0,
            &mut used,
            usize::MAX,
            usize::MAX,
        )
    }

    /// Populate a `MemTree` from an untrusted POSIX `.tar` archive under byte and inode caps.
    pub fn from_tar(tar_bytes: &[u8], max_bytes: usize, max_inodes: u32) -> Result<Self, BoxError> {
        let mut tree = Self::new();
        let mut total_bytes = 0usize;
        let cap_inodes = max_inodes as usize;
        let mut archive = tar::Archive::new(tar_bytes);
        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let raw_path = entry.path()?.to_string_lossy().into_owned();
            let norm = sanitize_tree_path(&raw_path)?;
            if norm.is_empty() {
                continue;
            }
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                tree.insert_node_bounded(
                    norm,
                    MemNode::Dir,
                    0,
                    &mut total_bytes,
                    max_bytes,
                    cap_inodes,
                )?;
            } else if kind.is_symlink() || kind.is_hard_link() {
                let target = entry
                    .link_name()?
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let tlen = target.len();
                tree.insert_node_bounded(
                    norm,
                    MemNode::Symlink(Arc::from(target)),
                    tlen,
                    &mut total_bytes,
                    max_bytes,
                    cap_inodes,
                )?;
            } else if kind.is_file() {
                let sz = usize::try_from(entry.size()).map_err(|_| "tar file too large")?;
                if total_bytes.saturating_add(norm.len()).saturating_add(sz) > max_bytes {
                    return Err("tar archive exceeds max_bytes".into());
                }
                let mut buf = Vec::with_capacity(sz.min(65_536));
                entry.by_ref().take(sz as u64 + 1).read_to_end(&mut buf)?;
                if buf.len() > sz {
                    return Err("tar archive violated header size".into());
                }
                tree.insert_node_bounded(
                    norm,
                    MemNode::File(Arc::from(buf)),
                    sz,
                    &mut total_bytes,
                    max_bytes,
                    cap_inodes,
                )?;
            }
        }
        Ok(tree)
    }
}
