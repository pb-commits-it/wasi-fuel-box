//! Copy-on-write `MemVfs` snapshot diffing and deterministic quota-bounded workspace export.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::memvfs::{has_whiteout_component, sanitize_tree_path, MemNode, MemTree};
use crate::memvfs_ops::{MemVfs, OverlayNode};

/// Operation type emitted for a single [`VfsDiffEntry`].
///
/// Variant declaration order (`Delete < Create < Modify`) ensures derived `Ord` natively emits
/// `Delete` before `Create` on kind flips (`File <-> Dir`) at the same canonical path.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VfsDiffOp {
    Delete,
    Create,
    Modify,
}

/// Filesystem node kind reported in [`VfsDiffEntry`].
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VfsEntryKind {
    Dir,
    File,
    Symlink,
}

/// Single deterministic diff entry between a snapshot [`MemTree`] and a [`MemVfs`] view.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VfsDiffEntry {
    pub path: String,
    pub op: VfsDiffOp,
    pub kind: VfsEntryKind,
    pub size_bytes: u64,
    pub sha256: Option<[u8; 32]>,
    pub base_sha256: Option<[u8; 32]>,
}

/// Summary counts of created, modified, and deleted entries in a [`VfsDiff`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VfsDiffCounts {
    pub created: u32,
    pub modified: u32,
    pub deleted: u32,
}

/// Canonical, strictly sorted copy-on-write diff with domain-separated SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VfsDiff {
    pub entries: Vec<VfsDiffEntry>,
    pub counts: VfsDiffCounts,
    pub digest_sha256: [u8; 32],
}

impl VfsDiff {
    /// Return the lowercase 64-character hex encoding of `digest_sha256`.
    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest_sha256)
    }

    /// Return `true` when no net filesystem changes exist relative to the compared snapshot.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Fail-closed error returned by `MemVfs` diffing and workspace export APIs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VfsExportError {
    InvalidPath(String),
    SymlinkForbidden(String),
    ByteQuotaExceeded { desired: usize, max: usize },
    EntryQuotaExceeded { desired: u32, max: u32 },
    TarEncode(String),
}

impl fmt::Display for VfsExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(p) => write!(f, "invalid or reserved VFS export path `{p}`"),
            Self::SymlinkForbidden(p) => write!(f, "symlink forbidden during VFS export: `{p}`"),
            Self::ByteQuotaExceeded { desired, max } => {
                write!(f, "VFS export byte size ({desired}) exceeds cap ({max})")
            }
            Self::EntryQuotaExceeded { desired, max } => {
                write!(f, "VFS export entry count ({desired}) exceeds cap ({max})")
            }
            Self::TarEncode(msg) => write!(f, "VFS tar encode error: {msg}"),
        }
    }
}

impl std::error::Error for VfsExportError {}

#[derive(Clone, Copy)]
enum EffectiveNode<'a> {
    Dir,
    File(&'a [u8]),
    Symlink(&'a str),
}

impl EffectiveNode<'_> {
    fn kind(self) -> VfsEntryKind {
        match self {
            Self::Dir => VfsEntryKind::Dir,
            Self::File(_) => VfsEntryKind::File,
            Self::Symlink(_) => VfsEntryKind::Symlink,
        }
    }

    fn file_sha256(self) -> Option<[u8; 32]> {
        match self {
            Self::File(b) => Some(Sha256::digest(b).into()),
            Self::Dir | Self::Symlink(_) => None,
        }
    }

    fn size_bytes(self) -> u64 {
        match self {
            Self::File(b) => b.len() as u64,
            Self::Dir | Self::Symlink(_) => 0,
        }
    }
}

fn mem_node_view(node: &MemNode) -> EffectiveNode<'_> {
    match node {
        MemNode::Dir => EffectiveNode::Dir,
        MemNode::File(b) => EffectiveNode::File(b.as_ref()),
        MemNode::Symlink(s) => EffectiveNode::Symlink(s.as_ref()),
    }
}

fn validate_canonical_key(path: &str) -> Result<(), VfsExportError> {
    let norm =
        sanitize_tree_path(path).map_err(|_| VfsExportError::InvalidPath(path.to_owned()))?;
    if norm != path {
        return Err(VfsExportError::InvalidPath(path.to_owned()));
    }
    Ok(())
}

fn compute_diff_digest(entries: &[VfsDiffEntry]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wasi-fuel-box/vfs-diff/v1");
    h.update((entries.len() as u64).to_le_bytes());
    for e in entries {
        let op_tag: u8 = match e.op {
            VfsDiffOp::Delete => 0,
            VfsDiffOp::Create => 1,
            VfsDiffOp::Modify => 2,
        };
        let kind_tag: u8 = match e.kind {
            VfsEntryKind::Dir => 0,
            VfsEntryKind::File => 1,
            VfsEntryKind::Symlink => 2,
        };
        h.update((e.path.len() as u64).to_le_bytes());
        h.update(e.path.as_bytes());
        h.update([op_tag, kind_tag]);
        h.update(e.size_bytes.to_le_bytes());
        match e.sha256 {
            Some(d) => {
                h.update([1u8]);
                h.update(d);
            }
            None => h.update([0u8]),
        }
        match e.base_sha256 {
            Some(d) => {
                h.update([1u8]);
                h.update(d);
            }
            None => h.update([0u8]),
        }
    }
    h.finalize().into()
}

fn emit_path_diff(
    path: &str,
    snap: Option<EffectiveNode<'_>>,
    eff: Option<EffectiveNode<'_>>,
    entries: &mut Vec<VfsDiffEntry>,
    counts: &mut VfsDiffCounts,
) -> Result<(), VfsExportError> {
    validate_canonical_key(path)?;
    match (snap, eff) {
        (None, None) => {}
        (Some(EffectiveNode::Dir), Some(EffectiveNode::Dir)) => {}
        (Some(EffectiveNode::File(a)), Some(EffectiveNode::File(b))) if a == b => {}
        (Some(EffectiveNode::Symlink(a)), Some(EffectiveNode::Symlink(b))) if a == b => {}
        (Some(EffectiveNode::File(a)), Some(EffectiveNode::File(b))) => {
            entries.push(VfsDiffEntry {
                path: path.to_owned(),
                op: VfsDiffOp::Modify,
                kind: VfsEntryKind::File,
                size_bytes: b.len() as u64,
                sha256: Some(Sha256::digest(b).into()),
                base_sha256: Some(Sha256::digest(a).into()),
            });
            counts.modified = counts.modified.saturating_add(1);
        }
        (Some(EffectiveNode::Symlink(_)), Some(EffectiveNode::Symlink(_))) => {
            entries.push(VfsDiffEntry {
                path: path.to_owned(),
                op: VfsDiffOp::Modify,
                kind: VfsEntryKind::Symlink,
                size_bytes: 0,
                sha256: None,
                base_sha256: None,
            });
            counts.modified = counts.modified.saturating_add(1);
        }
        (None, Some(new_node)) => {
            entries.push(VfsDiffEntry {
                path: path.to_owned(),
                op: VfsDiffOp::Create,
                kind: new_node.kind(),
                size_bytes: new_node.size_bytes(),
                sha256: new_node.file_sha256(),
                base_sha256: None,
            });
            counts.created = counts.created.saturating_add(1);
        }
        (Some(old_node), None) => {
            entries.push(VfsDiffEntry {
                path: path.to_owned(),
                op: VfsDiffOp::Delete,
                kind: old_node.kind(),
                size_bytes: 0,
                sha256: None,
                base_sha256: old_node.file_sha256(),
            });
            counts.deleted = counts.deleted.saturating_add(1);
        }
        (Some(old_node), Some(new_node)) => {
            // Kind flip at same path: emit Delete before Create (Delete < Create).
            entries.push(VfsDiffEntry {
                path: path.to_owned(),
                op: VfsDiffOp::Delete,
                kind: old_node.kind(),
                size_bytes: 0,
                sha256: None,
                base_sha256: old_node.file_sha256(),
            });
            entries.push(VfsDiffEntry {
                path: path.to_owned(),
                op: VfsDiffOp::Create,
                kind: new_node.kind(),
                size_bytes: new_node.size_bytes(),
                sha256: new_node.file_sha256(),
                base_sha256: None,
            });
            counts.deleted = counts.deleted.saturating_add(1);
            counts.created = counts.created.saturating_add(1);
        }
    }
    Ok(())
}

fn has_deleted_ancestor(deleted_dirs: &BTreeSet<&str>, path: &str) -> bool {
    let mut cur = path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if deleted_dirs.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

struct BoundedTarWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    exceeded_desired: Option<usize>,
}

impl BoundedTarWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            exceeded_desired: None,
        }
    }

    fn map_io_err(&self, err: io::Error) -> VfsExportError {
        if err.kind() == io::ErrorKind::FileTooLarge {
            VfsExportError::ByteQuotaExceeded {
                desired: self
                    .exceeded_desired
                    .unwrap_or_else(|| self.max_bytes.saturating_add(1)),
                max: self.max_bytes,
            }
        } else {
            VfsExportError::TarEncode(err.to_string())
        }
    }
}

impl Write for BoundedTarWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let desired = self.buf.len().saturating_add(chunk.len());
        if desired > self.max_bytes {
            self.exceeded_desired = Some(desired);
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "VFS tar export exceeded max_bytes",
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn canonical_tar_header() -> tar::Header {
    let mut hdr = tar::Header::new_ustar();
    hdr.set_mtime(0);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr
}

impl MemVfs {
    fn effective_node_at(&self, path: &str) -> Option<EffectiveNode<'_>> {
        match self.overlay.get(path) {
            Some(OverlayNode::Deleted) => None,
            Some(OverlayNode::Dir) => Some(EffectiveNode::Dir),
            Some(OverlayNode::File(v)) => Some(EffectiveNode::File(v.as_slice())),
            None => self.base.nodes.get(path).map(mem_node_view),
        }
    }

    /// Compute the canonical sorted [`VfsDiff`] between an arbitrary reference `snapshot`
    /// and this `MemVfs`'s current copy-on-write state (`O(N)` sorted merge).
    pub fn diff_from_snapshot(&self, snapshot: &MemTree) -> Result<VfsDiff, VfsExportError> {
        let mut s_it = snapshot.nodes.keys().peekable();
        let mut b_it = self.base.nodes.keys().peekable();
        let mut o_it = self.overlay.keys().peekable();

        let mut entries = Vec::new();
        let mut counts = VfsDiffCounts::default();

        loop {
            let min_key = [s_it.peek(), b_it.peek(), o_it.peek()]
                .into_iter()
                .flatten()
                .copied()
                .min();
            let Some(key) = min_key else {
                break;
            };
            if s_it.peek().is_some_and(|k| *k == key) {
                s_it.next();
            }
            if b_it.peek().is_some_and(|k| *k == key) {
                b_it.next();
            }
            if o_it.peek().is_some_and(|k| *k == key) {
                o_it.next();
            }
            if key.is_empty() {
                continue;
            }
            let snap_node = snapshot.nodes.get(key).map(mem_node_view);
            let eff_node = self.effective_node_at(key);
            emit_path_diff(key, snap_node, eff_node, &mut entries, &mut counts)?;
        }

        let digest_sha256 = compute_diff_digest(&entries);
        Ok(VfsDiff {
            entries,
            counts,
            digest_sha256,
        })
    }

    /// Fast-path diff against this `MemVfs`'s own `base` snapshot (`O(|overlay| log |base|)`).
    pub fn diff_from_base(&self) -> Result<VfsDiff, VfsExportError> {
        let mut entries = Vec::with_capacity(self.overlay.len());
        let mut counts = VfsDiffCounts::default();

        for key in self.overlay.keys() {
            if key.is_empty() {
                continue;
            }
            let snap_node = self.base.nodes.get(key).map(mem_node_view);
            let eff_node = self.effective_node_at(key);
            emit_path_diff(key, snap_node, eff_node, &mut entries, &mut counts)?;
        }

        let digest_sha256 = compute_diff_digest(&entries);
        Ok(VfsDiff {
            entries,
            counts,
            digest_sha256,
        })
    }

    /// Stream canonical diff tar bytes (`ustar` with GNU long-name extension for long paths,
    /// no-op elided, OCI descendant whiteout elided) into `writer`.
    pub(crate) fn write_diff_tar_to<W: Write>(
        &self,
        diff: &VfsDiff,
        writer: W,
        max_entries: u32,
        reject_whiteout_names: bool,
    ) -> Result<Result<(), io::Error>, VfsExportError> {
        let mut builder = tar::Builder::new(writer);
        let mut deleted_dirs: BTreeSet<&str> = BTreeSet::new();
        let mut emitted = 0u32;

        for entry in &diff.entries {
            validate_canonical_key(&entry.path)?;
            if reject_whiteout_names && has_whiteout_component(&entry.path) {
                return Err(VfsExportError::InvalidPath(entry.path.clone()));
            }
            if entry.kind == VfsEntryKind::Symlink {
                return Err(VfsExportError::SymlinkForbidden(entry.path.clone()));
            }

            // OCI-style descendant whiteout elision: if a parent directory was deleted or
            // kind-flipped to a file, omit redundant child `.wh.` entries beneath it.
            if entry.op == VfsDiffOp::Delete && has_deleted_ancestor(&deleted_dirs, &entry.path) {
                if entry.kind == VfsEntryKind::Dir {
                    deleted_dirs.insert(entry.path.as_str());
                }
                continue;
            }

            emitted = emitted.saturating_add(1);
            if emitted > max_entries {
                return Err(VfsExportError::EntryQuotaExceeded {
                    desired: emitted,
                    max: max_entries,
                });
            }

            let mut hdr = canonical_tar_header();
            let io_res = match entry.op {
                VfsDiffOp::Delete => {
                    if entry.kind == VfsEntryKind::Dir {
                        deleted_dirs.insert(entry.path.as_str());
                    }
                    let wh = match entry.path.rsplit_once('/') {
                        Some((p, n)) => format!("{p}/.wh.{n}"),
                        None => format!(".wh.{}", entry.path),
                    };
                    hdr.set_entry_type(tar::EntryType::Regular);
                    hdr.set_mode(0o600);
                    hdr.set_size(0);
                    builder.append_data(&mut hdr, wh, io::empty())
                }
                VfsDiffOp::Create | VfsDiffOp::Modify => match entry.kind {
                    VfsEntryKind::Dir => {
                        hdr.set_entry_type(tar::EntryType::Directory);
                        hdr.set_mode(0o755);
                        hdr.set_size(0);
                        builder.append_data(&mut hdr, format!("{}/", entry.path), io::empty())
                    }
                    VfsEntryKind::File => {
                        let bytes = match self.effective_node_at(&entry.path) {
                            Some(EffectiveNode::File(b)) => b,
                            _ => {
                                return Err(VfsExportError::TarEncode(format!(
                                    "missing effective file `{}` during diff tar export",
                                    entry.path
                                )));
                            }
                        };
                        hdr.set_entry_type(tar::EntryType::Regular);
                        hdr.set_mode(0o644);
                        hdr.set_size(bytes.len() as u64);
                        builder.append_data(&mut hdr, &entry.path, bytes)
                    }
                    VfsEntryKind::Symlink => {
                        return Err(VfsExportError::SymlinkForbidden(entry.path.clone()));
                    }
                },
            };
            if let Err(err) = io_res {
                return Ok(Err(err));
            }
        }

        Ok(builder.finish())
    }

    /// Export the canonical diff against `snapshot` as a deterministic `ustar` archive
    /// (using the GNU long-name extension for paths exceeding `ustar` header limits),
    /// rejecting symlinks and reserved `.wh.` filenames and enforcing `(max_bytes, max_entries)`.
    pub fn export_diff_tar(
        &self,
        snapshot: &MemTree,
        max_bytes: usize,
        max_entries: u32,
    ) -> Result<Vec<u8>, VfsExportError> {
        let diff = self.diff_from_snapshot(snapshot)?;
        let mut writer = BoundedTarWriter::new(max_bytes);
        let io_res = self.write_diff_tar_to(&diff, &mut writer, max_entries, true)?;
        if let Err(err) = io_res {
            return Err(writer.map_io_err(err));
        }
        Ok(writer.buf)
    }

    fn visit_merged_live_nodes<F>(&self, mut visit: F) -> Result<(), VfsExportError>
    where
        F: FnMut(&str, EffectiveNode<'_>) -> Result<(), VfsExportError>,
    {
        let mut b_it = self.base.nodes.iter().peekable();
        let mut o_it = self.overlay.iter().peekable();

        loop {
            let (k, b_val, o_val) = match (b_it.peek(), o_it.peek()) {
                (None, None) => break,
                (Some(_), None) => {
                    let (bk, bv) = b_it.next().unwrap();
                    (bk.as_str(), Some(bv), None)
                }
                (None, Some(_)) => {
                    let (ok, ov) = o_it.next().unwrap();
                    (ok.as_str(), None, Some(ov))
                }
                (Some((bk, _)), Some((ok, _))) => match bk.cmp(ok) {
                    Ordering::Less => {
                        let (bk, bv) = b_it.next().unwrap();
                        (bk.as_str(), Some(bv), None)
                    }
                    Ordering::Greater => {
                        let (ok, ov) = o_it.next().unwrap();
                        (ok.as_str(), None, Some(ov))
                    }
                    Ordering::Equal => {
                        let (bk, bv) = b_it.next().unwrap();
                        let (_, ov) = o_it.next().unwrap();
                        (bk.as_str(), Some(bv), Some(ov))
                    }
                },
            };
            if k.is_empty() {
                continue;
            }
            let eff = match (o_val, b_val) {
                (Some(OverlayNode::Deleted), _) | (None, None) => None,
                (Some(OverlayNode::Dir), _) => Some(EffectiveNode::Dir),
                (Some(OverlayNode::File(v)), _) => Some(EffectiveNode::File(v.as_slice())),
                (None, Some(bn)) => Some(mem_node_view(bn)),
            };
            if let Some(node) = eff {
                validate_canonical_key(k)?;
                visit(k, node)?;
            }
        }
        Ok(())
    }

    /// Materialize the merged live workspace (`base` + `overlay`) into an immutable [`MemTree`],
    /// rejecting symlinks and enforcing `(max_bytes, max_inodes)` fail-closed.
    pub fn export_workspace_tree(
        &self,
        max_bytes: usize,
        max_inodes: u32,
    ) -> Result<MemTree, VfsExportError> {
        let mut tree = MemTree::new();
        if max_inodes == 0 {
            return Err(VfsExportError::EntryQuotaExceeded { desired: 1, max: 0 });
        }
        let mut total_bytes = 0usize;

        self.visit_merged_live_nodes(|path, node| {
            let desired_inodes = (tree.nodes.len() as u32).saturating_add(1);
            if desired_inodes > max_inodes {
                return Err(VfsExportError::EntryQuotaExceeded {
                    desired: desired_inodes,
                    max: max_inodes,
                });
            }
            match node {
                EffectiveNode::Symlink(_) => Err(VfsExportError::SymlinkForbidden(path.to_owned())),
                EffectiveNode::Dir => {
                    let desired = total_bytes.saturating_add(path.len());
                    if desired > max_bytes {
                        return Err(VfsExportError::ByteQuotaExceeded {
                            desired,
                            max: max_bytes,
                        });
                    }
                    total_bytes = desired;
                    tree.nodes.insert(path.to_owned(), MemNode::Dir);
                    Ok(())
                }
                EffectiveNode::File(bytes) => {
                    let desired = total_bytes
                        .saturating_add(path.len())
                        .saturating_add(bytes.len());
                    if desired > max_bytes {
                        return Err(VfsExportError::ByteQuotaExceeded {
                            desired,
                            max: max_bytes,
                        });
                    }
                    total_bytes = desired;
                    tree.nodes
                        .insert(path.to_owned(), MemNode::File(Arc::from(bytes)));
                    Ok(())
                }
            }
        })?;

        Ok(tree)
    }

    /// Export the full merged live workspace as a deterministic `ustar` archive (with GNU
    /// long-name extension for long paths), round-trippable through [`MemTree::from_tar`].
    pub fn export_workspace_tar(
        &self,
        max_bytes: usize,
        max_entries: u32,
    ) -> Result<Vec<u8>, VfsExportError> {
        let mut writer = BoundedTarWriter::new(max_bytes);
        let mut emitted = 0u32;
        let io_err: Result<(), VfsExportError> = {
            let mut builder = tar::Builder::new(&mut writer);
            let mut pending_io_err: Option<io::Error> = None;

            let walk_res = self.visit_merged_live_nodes(|path, node| {
                if has_whiteout_component(path) {
                    return Err(VfsExportError::InvalidPath(path.to_owned()));
                }
                if matches!(node, EffectiveNode::Symlink(_)) {
                    return Err(VfsExportError::SymlinkForbidden(path.to_owned()));
                }
                emitted = emitted.saturating_add(1);
                if emitted > max_entries {
                    return Err(VfsExportError::EntryQuotaExceeded {
                        desired: emitted,
                        max: max_entries,
                    });
                }
                let mut hdr = canonical_tar_header();
                let res = match node {
                    EffectiveNode::Dir => {
                        hdr.set_entry_type(tar::EntryType::Directory);
                        hdr.set_mode(0o755);
                        hdr.set_size(0);
                        builder.append_data(&mut hdr, format!("{path}/"), io::empty())
                    }
                    EffectiveNode::File(bytes) => {
                        hdr.set_entry_type(tar::EntryType::Regular);
                        hdr.set_mode(0o644);
                        hdr.set_size(bytes.len() as u64);
                        builder.append_data(&mut hdr, path, bytes)
                    }
                    EffectiveNode::Symlink(_) => unreachable!(),
                };
                if let Err(err) = res {
                    pending_io_err = Some(err);
                    return Err(VfsExportError::TarEncode(String::new()));
                }
                Ok(())
            });

            if let Some(err) = pending_io_err {
                drop(builder);
                return Err(writer.map_io_err(err));
            }
            walk_res?;
            if let Err(err) = builder.finish() {
                drop(builder);
                return Err(writer.map_io_err(err));
            }
            Ok(())
        };
        io_err?;
        Ok(writer.buf)
    }
}
