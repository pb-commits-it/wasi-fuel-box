//! CoW `MemVfs` overlay engine, incremental path confinement, RO mounts, and quota accounting.

use std::collections::BTreeMap;

use crate::determinism::{ERRNO_BADF, ERRNO_INVAL, ERRNO_NOTCAPABLE};
use crate::memvfs::{
    has_whiteout_component, sanitize_tree_path, MemNode, MemTree, VfsQuotaTrap, ERRNO_LOOP,
    ERRNO_NAMETOOLONG, ERRNO_NOENT, ERRNO_NOTDIR, MAX_VFS_DEPTH, MAX_VFS_NAME_LEN,
    MAX_VFS_PATH_LEN,
};
use crate::policy::CompiledPathQuota;
use crate::BoxError;

#[derive(Clone, Debug)]
pub(crate) enum OverlayNode {
    Dir,
    File(Vec<u8>),
    Deleted,
}

impl OverlayNode {
    pub(crate) fn cap_bytes(&self) -> usize {
        match self {
            Self::File(v) => v.capacity(),
            Self::Dir | Self::Deleted => 0,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum OpenFd {
    Dir {
        path: String,
    },
    File {
        path: String,
        pos: u64,
        writable: bool,
        append: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Dir,
    File(usize),
    Symlink,
}

/// Copy-on-write in-memory virtual filesystem over an immutable [`MemTree`] snapshot.
pub struct MemVfs {
    pub(crate) base: MemTree,
    pub(crate) overlay: BTreeMap<String, OverlayNode>,
    pub(crate) fds: BTreeMap<i32, OpenFd>,
    next_fd: i32,
    pub(crate) overlay_bytes: usize,
    pub(crate) active_inodes: usize,
    pub(crate) max_bytes: usize,
    pub(crate) max_inodes: u32,
    pub(crate) quota_exceeded: bool,
    pub(crate) read_only_mounts: Vec<String>,
    pub(crate) path_quotas: Vec<CompiledPathQuota>,
    pub(crate) total_glob_pattern_bytes: u64,
    pub(crate) rule_usage: Vec<(usize, u32)>,
    pub(crate) overlay_rule_masks: BTreeMap<String, u64>,
}

impl MemVfs {
    /// Construct a new copy-on-write `MemVfs` layered over `base` under hard byte and inode caps.
    pub fn new(base: &MemTree, max_bytes: usize, max_inodes: u32) -> Self {
        Self::new_with_capabilities(base, max_bytes, max_inodes, Vec::new(), Vec::new(), 0)
    }

    pub(crate) fn new_with_capabilities(
        base: &MemTree,
        max_bytes: usize,
        max_inodes: u32,
        read_only_mounts: Vec<String>,
        path_quotas: Vec<CompiledPathQuota>,
        total_glob_pattern_bytes: u64,
    ) -> Self {
        let mut fds = BTreeMap::new();
        fds.insert(
            3,
            OpenFd::Dir {
                path: String::new(),
            },
        );
        let mut rule_usage = vec![(0usize, 0u32); path_quotas.len()];
        if !path_quotas.is_empty() {
            for key in base.nodes.keys() {
                if key.is_empty() {
                    continue;
                }
                for (idx, rule) in path_quotas.iter().enumerate() {
                    if rule.glob.matches(key) {
                        rule_usage[idx].1 = rule_usage[idx].1.saturating_add(1);
                    }
                }
            }
        }
        Self {
            active_inodes: base.nodes.len(),
            base: base.clone(),
            overlay: BTreeMap::new(),
            fds,
            next_fd: 4,
            overlay_bytes: 0,
            max_bytes,
            max_inodes,
            quota_exceeded: false,
            read_only_mounts,
            path_quotas,
            total_glob_pattern_bytes,
            rule_usage,
            overlay_rule_masks: BTreeMap::new(),
        }
    }

    /// Return the immutable base [`MemTree`] snapshot backing this `MemVfs`.
    pub fn base_snapshot(&self) -> &MemTree {
        &self.base
    }

    /// Return total retained overlay bytes (path keys + file backing capacities).
    pub fn overlay_bytes(&self) -> usize {
        self.overlay_bytes
    }

    /// Return net file content bytes currently stored in the CoW overlay.
    pub fn resident_file_bytes(&self) -> usize {
        self.overlay
            .values()
            .map(|n| match n {
                OverlayNode::File(v) => v.len(),
                _ => 0,
            })
            .sum()
    }

    /// Return the count of currently live inodes (`base` + `overlay` minus tombstones).
    pub fn active_inodes(&self) -> usize {
        self.active_inodes
    }

    /// Returns `true` if `canonical_path` is protected by any declared read-only mount
    /// on an exact path or `/` component boundary.
    pub(crate) fn is_read_only(&self, canonical_path: &str) -> bool {
        self.read_only_mounts.iter().any(|mount| {
            mount.is_empty()
                || canonical_path == mount
                || canonical_path
                    .strip_prefix(mount.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Returns `true` if `canonical_dir` is an ancestor of (or equal to) any declared RO mount.
    pub(crate) fn is_ancestor_of_ro_mount(&self, canonical_dir: &str) -> bool {
        self.read_only_mounts.iter().any(|mount| {
            mount.is_empty()
                || mount == canonical_dir
                || mount
                    .strip_prefix(canonical_dir)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Deterministic host fuel to charge before first-time glob rule evaluation on `path`
    /// (`0` when `path_quotas` is empty or `path`'s `u64` rule bitmask is already cached).
    ///
    /// Scales with both path length and total compiled pattern length (F2).
    pub(crate) fn glob_match_fuel_if_uncached(&self, path: &str) -> u64 {
        if self.path_quotas.is_empty() || self.overlay_rule_masks.contains_key(path) {
            return 0;
        }
        let rules = self.path_quotas.len() as u64;
        let path_term = (path.len() as u64 / 16).saturating_add(4);
        let base_term = rules.saturating_mul(path_term);
        let pattern_term = (self.total_glob_pattern_bytes / 4).saturating_add(
            (path.len() as u64).saturating_mul(self.total_glob_pattern_bytes) / 256,
        );
        base_term.saturating_add(pattern_term).max(1)
    }

    /// Compute or retrieve the cached `u64` bitmask of matching `path_quotas` rules for `path`.
    pub(crate) fn compute_rule_mask(&self, path: &str) -> u64 {
        if self.path_quotas.is_empty() {
            return 0;
        }
        if let Some(&mask) = self.overlay_rule_masks.get(path) {
            return mask;
        }
        let mut mask = 0u64;
        for (idx, rule) in self.path_quotas.iter().enumerate() {
            if rule.glob.matches(path) {
                mask |= 1u64 << idx;
            }
        }
        mask
    }

    /// Validate all matching rules in `mask` atomically before mutation, returning the tightest
    /// permitted total entry cost (`path.len() + file_cap`) across all matching rules.
    pub(crate) fn check_path_quotas_and_headroom(
        &mut self,
        mask: u64,
        old_cost: usize,
        min_new_cost: usize,
        is_new_inode: bool,
    ) -> Result<usize, VfsQuotaTrap> {
        let mut tightest_entry_cap = usize::MAX;
        let mut rem = mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            let rule = &self.path_quotas[idx];
            if is_new_inode {
                let desired = self.rule_usage[idx].1.saturating_add(1);
                if desired > rule.max_inodes {
                    self.quota_exceeded = true;
                    return Err(VfsQuotaTrap::PathInodes {
                        rule_index: idx,
                        desired,
                        max: rule.max_inodes,
                    });
                }
            }
            let rule_other = self.rule_usage[idx].0.saturating_sub(old_cost);
            let desired_bytes = rule_other.saturating_add(min_new_cost);
            if desired_bytes > rule.max_bytes {
                self.quota_exceeded = true;
                return Err(VfsQuotaTrap::PathBytes {
                    rule_index: idx,
                    desired: desired_bytes,
                    max: rule.max_bytes,
                });
            }
            tightest_entry_cap = tightest_entry_cap.min(rule.max_bytes - rule_other);
        }
        Ok(tightest_entry_cap)
    }

    /// Commit updated overlay byte & inode counts to all matching rules in `mask`, maintaining
    /// the bounded `overlay_rule_masks` cache (`len <= overlay.len()`).
    pub(crate) fn commit_path_usage(
        &mut self,
        path: &str,
        mask: u64,
        old_cost: usize,
        new_cost: usize,
        inode_delta: i32,
        keep_in_overlay: bool,
    ) {
        if self.path_quotas.is_empty() {
            return;
        }
        let mut rem = mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            self.rule_usage[idx].0 = self.rule_usage[idx]
                .0
                .saturating_sub(old_cost)
                .saturating_add(new_cost);
            if inode_delta > 0 {
                self.rule_usage[idx].1 = self.rule_usage[idx].1.saturating_add(inode_delta as u32);
            } else if inode_delta < 0 {
                self.rule_usage[idx].1 = self.rule_usage[idx]
                    .1
                    .saturating_sub(inode_delta.unsigned_abs());
            }
        }
        if keep_in_overlay {
            if !self.overlay_rule_masks.contains_key(path) {
                self.overlay_rule_masks.insert(path.to_owned(), mask);
            }
        } else {
            self.overlay_rule_masks.remove(path);
        }
    }

    /// Create a directory at `path` under the configured byte, inode, and capability quotas.
    pub fn create_dir_path(&mut self, path: &str) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        if norm.is_empty() {
            return Err("cannot create root directory".into());
        }
        if has_whiteout_component(&norm) {
            return Err(
                format!("reserved `.wh.` whiteout path component forbidden: `{norm}`").into(),
            );
        }
        if self.is_read_only(&norm) {
            return Err(format!("path `{norm}` is on a read-only mount").into());
        }
        if self.kind_at(&norm).is_some() {
            return Err(format!("path `{norm}` already exists").into());
        }
        if let Some((parent, _)) = norm.rsplit_once('/') {
            if !matches!(self.kind_at(parent), Some(NodeKind::Dir)) {
                return Err(format!("parent directory `{parent}` does not exist").into());
            }
        }
        let is_new = self.check_new_inode(&norm)?;
        let old_cost = self.entry_cost(&norm);
        let desired = self
            .overlay_bytes
            .saturating_sub(old_cost)
            .saturating_add(norm.len());
        if desired > self.max_bytes {
            self.quota_exceeded = true;
            return Err(Box::new(VfsQuotaTrap::Bytes {
                desired,
                max: self.max_bytes,
            }));
        }
        let mask = self.compute_rule_mask(&norm);
        let _ = self.check_path_quotas_and_headroom(mask, old_cost, norm.len(), is_new)?;
        let new_cost = norm.len();
        self.overlay.insert(norm.clone(), OverlayNode::Dir);
        self.overlay_bytes = desired;
        if is_new {
            self.active_inodes += 1;
        }
        self.commit_path_usage(&norm, mask, old_cost, new_cost, i32::from(is_new), true);
        Ok(())
    }

    /// Create or overwrite a regular file at `path` under the configured byte, inode, and capability quotas.
    pub fn write_file_path(&mut self, path: &str, bytes: &[u8]) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        if norm.is_empty() {
            return Err("cannot write file over root directory".into());
        }
        if has_whiteout_component(&norm) {
            return Err(
                format!("reserved `.wh.` whiteout path component forbidden: `{norm}`").into(),
            );
        }
        if self.is_read_only(&norm) {
            return Err(format!("path `{norm}` is on a read-only mount").into());
        }
        match self.kind_at(&norm) {
            Some(NodeKind::Dir) => return Err(format!("path `{norm}` is a directory").into()),
            Some(NodeKind::Symlink) => return Err(format!("path `{norm}` is a symlink").into()),
            None => {
                if let Some((parent, _)) = norm.rsplit_once('/') {
                    if !matches!(self.kind_at(parent), Some(NodeKind::Dir)) {
                        return Err(format!("parent directory `{parent}` does not exist").into());
                    }
                }
                let _ = self.check_new_inode(&norm)?;
            }
            Some(NodeKind::File(_)) => {}
        }
        self.ensure_cow_file(&norm, bytes.len())?;
        if let Some(OverlayNode::File(v)) = self.overlay.get_mut(&norm) {
            v.copy_from_slice(bytes);
        }
        Ok(())
    }

    /// Unlink a regular file at `path` under the configured quotas.
    pub fn unlink_file_path(&mut self, path: &str) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        match self.unlink_resolved(norm.clone(), false, u64::MAX, None)? {
            Ok((0, _)) => Ok(()),
            Ok((code, _)) => Err(format!("unlink `{norm}` failed with errno {code}").into()),
            Err(_) => Err("unlink scan aborted".into()),
        }
    }

    /// Remove an empty directory at `path` under the configured quotas.
    pub fn remove_dir_path(&mut self, path: &str) -> Result<(), BoxError> {
        let norm = sanitize_tree_path(path)?;
        match self.unlink_resolved(norm.clone(), true, u64::MAX, None)? {
            Ok((0, _)) => Ok(()),
            Ok((code, _)) => Err(format!("rmdir `{norm}` failed with errno {code}").into()),
            Err(_) => Err("rmdir scan aborted".into()),
        }
    }

    pub(crate) fn entry_cost(&self, path: &str) -> usize {
        self.overlay
            .get(path)
            .map_or(0, |n| path.len().saturating_add(n.cap_bytes()))
    }

    /// Estimate bytes zero-filled, copied, or deallocated by resizing `path` to `new_len`.
    pub(crate) fn cow_resize_work_bytes(&self, path: &str, new_len: usize) -> usize {
        let other = self.overlay_bytes.saturating_sub(self.entry_cost(path));
        if other.saturating_add(path.len()).saturating_add(new_len) > self.max_bytes {
            return 0;
        }
        match self.overlay.get(path) {
            Some(OverlayNode::File(v)) => {
                if new_len >= v.len() {
                    new_len - v.len()
                } else {
                    v.capacity().max(new_len)
                }
            }
            _ => new_len,
        }
    }

    pub(crate) fn kind_at(&self, path: &str) -> Option<NodeKind> {
        match self.overlay.get(path) {
            Some(OverlayNode::Deleted) => None,
            Some(OverlayNode::Dir) => Some(NodeKind::Dir),
            Some(OverlayNode::File(b)) => Some(NodeKind::File(b.len())),
            None => match self.base.nodes.get(path) {
                Some(MemNode::Dir) => Some(NodeKind::Dir),
                Some(MemNode::File(b)) => Some(NodeKind::File(b.len())),
                Some(MemNode::Symlink(_)) => Some(NodeKind::Symlink),
                None => None,
            },
        }
    }

    pub(crate) fn check_new_inode(&mut self, path: &str) -> Result<bool, VfsQuotaTrap> {
        let is_new = self.kind_at(path).is_none();
        if is_new {
            let desired = (self.active_inodes as u32).saturating_add(1);
            if desired > self.max_inodes {
                self.quota_exceeded = true;
                return Err(VfsQuotaTrap::Inodes {
                    desired,
                    max: self.max_inodes,
                });
            }
        }
        Ok(is_new)
    }

    pub(crate) fn resolve_confined(&self, dirfd: i32, raw: &str) -> Result<String, i32> {
        if raw.contains('\0') {
            return Err(ERRNO_INVAL);
        }
        if raw.starts_with('/') {
            return Err(ERRNO_NOTCAPABLE);
        }
        if raw.len() > MAX_VFS_PATH_LEN {
            return Err(ERRNO_NAMETOOLONG);
        }
        let base_dir = match self.fds.get(&dirfd) {
            Some(OpenFd::Dir { path }) => path.as_str(),
            Some(OpenFd::File { .. }) => return Err(ERRNO_NOTDIR),
            None => return Err(ERRNO_BADF),
        };
        let mut full = String::with_capacity(base_dir.len() + raw.len() + 1);
        full.push_str(base_dir);
        let base_depth = if base_dir.is_empty() {
            0
        } else {
            base_dir.bytes().filter(|&b| b == b'/').count() + 1
        };
        let mut checkpoints: Vec<usize> = Vec::with_capacity(16);

        let clean: Vec<&str> = raw
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let mut rel_depth = 0usize;
        for &seg in &clean {
            if seg == ".." {
                rel_depth = rel_depth.checked_sub(1).ok_or(ERRNO_NOTCAPABLE)?;
            } else {
                if seg.len() > MAX_VFS_NAME_LEN {
                    return Err(ERRNO_NAMETOOLONG);
                }
                rel_depth += 1;
                if base_depth + rel_depth > MAX_VFS_DEPTH {
                    return Err(ERRNO_NAMETOOLONG);
                }
            }
        }
        for (idx, &seg) in clean.iter().enumerate() {
            if seg == ".." {
                let Some(prev_len) = checkpoints.pop() else {
                    return Err(ERRNO_NOTCAPABLE);
                };
                full.truncate(prev_len);
                continue;
            }
            if seg.len() > MAX_VFS_NAME_LEN || base_depth + checkpoints.len() >= MAX_VFS_DEPTH {
                return Err(ERRNO_NAMETOOLONG);
            }
            checkpoints.push(full.len());
            if !full.is_empty() {
                full.push('/');
            }
            full.push_str(seg);
            if full.len() > MAX_VFS_PATH_LEN {
                return Err(ERRNO_NAMETOOLONG);
            }
            let is_last = idx + 1 == clean.len();
            match self.kind_at(&full) {
                Some(NodeKind::Symlink) => return Err(ERRNO_LOOP),
                Some(NodeKind::File(_)) if !is_last => return Err(ERRNO_NOTDIR),
                None if !is_last => return Err(ERRNO_NOENT),
                _ => {}
            }
        }
        Ok(full)
    }

    pub(crate) fn ensure_cow_file(
        &mut self,
        path: &str,
        new_len: usize,
    ) -> Result<(), VfsQuotaTrap> {
        let is_new_inode = self.kind_at(path).is_none();
        let old_cost = self.entry_cost(path);
        let other_bytes = self.overlay_bytes.saturating_sub(old_cost);
        let min_entry_cost = path.len().saturating_add(new_len);
        let min_needed = other_bytes.saturating_add(min_entry_cost);
        if min_needed > self.max_bytes {
            self.quota_exceeded = true;
            return Err(VfsQuotaTrap::Bytes {
                desired: min_needed,
                max: self.max_bytes,
            });
        }
        let mask = self.compute_rule_mask(path);
        let rule_entry_cap =
            self.check_path_quotas_and_headroom(mask, old_cost, min_entry_cost, is_new_inode)?;
        let global_file_cap = self.max_bytes - other_bytes - path.len();
        let rule_file_cap = rule_entry_cap.saturating_sub(path.len());
        let max_file_cap = global_file_cap.min(rule_file_cap);

        let new_cost = if !matches!(self.overlay.get(path), Some(OverlayNode::File(_))) {
            let mut init = Vec::with_capacity(new_len);
            if let Some(MemNode::File(b)) = self.base.nodes.get(path) {
                if !matches!(self.overlay.get(path), Some(OverlayNode::Deleted)) {
                    let copy_n = b.len().min(new_len);
                    init.extend_from_slice(&b[..copy_n]);
                }
            }
            init.resize(new_len, 0);
            let cost = path.len().saturating_add(init.capacity());
            self.overlay
                .insert(path.to_string(), OverlayNode::File(init));
            self.overlay_bytes = other_bytes.saturating_add(cost);
            if is_new_inode {
                self.active_inodes += 1;
            }
            cost
        } else if let Some(OverlayNode::File(v)) = self.overlay.get_mut(path) {
            if new_len == 0 {
                *v = Vec::new();
            } else if new_len < v.len() {
                let mut shrunk = Vec::with_capacity(new_len);
                shrunk.extend_from_slice(&v[..new_len]);
                *v = shrunk;
            } else if new_len > v.len() {
                if new_len > v.capacity() {
                    let doubled = v.capacity().max(64).saturating_mul(2);
                    let target_cap = doubled.max(new_len).min(max_file_cap);
                    v.reserve_exact(target_cap - v.len());
                }
                v.resize(new_len, 0);
            }
            let cost = path.len().saturating_add(v.capacity());
            self.overlay_bytes = other_bytes.saturating_add(cost);
            cost
        } else {
            unreachable!()
        };

        self.commit_path_usage(
            path,
            mask,
            old_cost,
            new_cost,
            i32::from(is_new_inode),
            true,
        );
        Ok(())
    }

    pub(crate) fn alloc_fd(&mut self, entry: OpenFd) -> i32 {
        let fd = self.next_fd;
        self.next_fd = self.next_fd.saturating_add(1);
        self.fds.insert(fd, entry);
        fd
    }

    pub(crate) fn close_fd(&mut self, fd: i32) -> i32 {
        if fd == 3 || self.fds.remove(&fd).is_some() {
            0
        } else {
            ERRNO_BADF
        }
    }
}
