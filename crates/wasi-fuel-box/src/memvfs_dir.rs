//! `BTreeMap::range` prefix scans for `rmdir` non-empty checks and metered `fd_readdir`.

use std::cmp::Ordering;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::memvfs::MemNode;
use crate::memvfs_io::path_ino;
use crate::memvfs_ops::{MemVfs, OverlayNode};

/// Distinct preemption cause returned when a metered directory scan halts early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirScanStop {
    OutOfFuel,
    EpochExpired,
}

#[inline]
fn epoch_expired(epoch_check: Option<(&AtomicU64, u64)>) -> bool {
    epoch_check.is_some_and(|(counter, deadline)| counter.load(AtomicOrdering::Acquire) >= deadline)
}

impl MemVfs {
    fn tree_log2(&self) -> u64 {
        let total = (self.base.nodes.len() + self.overlay.len()).max(2);
        u64::from(usize::BITS - total.leading_zeros())
    }

    /// Check in `O(log N + whiteouts)` whether `dir_path` contains any live child entry,
    /// halting immediately on fuel exhaustion (`OutOfFuel`) or epoch expiry (`EpochExpired`).
    pub(crate) fn dir_has_live_child(
        &self,
        dir_path: &str,
        avail_fuel: u64,
        epoch_check: Option<(&AtomicU64, u64)>,
    ) -> Result<(bool, u64), DirScanStop> {
        let prefix = format!("{dir_path}/");
        let log_n = self.tree_log2();
        let mut used = ((prefix.len() as u64 * log_n) / 8).saturating_add(24);
        if used > avail_fuel {
            return Err(DirScanStop::OutOfFuel);
        }
        if epoch_expired(epoch_check) {
            return Err(DirScanStop::EpochExpired);
        }
        let mut scanned = 0u64;
        for (k, v) in self
            .overlay
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            used = used.saturating_add((k.len() as u64 / 16).saturating_add(8));
            if used > avail_fuel {
                return Err(DirScanStop::OutOfFuel);
            }
            scanned += 1;
            if (scanned & 63) == 0 && epoch_expired(epoch_check) {
                return Err(DirScanStop::EpochExpired);
            }
            if !matches!(v, OverlayNode::Deleted) {
                return Ok((true, used));
            }
        }
        for (k, _) in self
            .base
            .nodes
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            used = used.saturating_add(((k.len() as u64 * log_n) / 16).saturating_add(16));
            if used > avail_fuel {
                return Err(DirScanStop::OutOfFuel);
            }
            scanned += 1;
            if (scanned & 63) == 0 && epoch_expired(epoch_check) {
                return Err(DirScanStop::EpochExpired);
            }
            if !matches!(self.overlay.get(k.as_str()), Some(OverlayNode::Deleted)) {
                return Ok((true, used));
            }
        }
        Ok((false, used))
    }

    /// Stream WASI `dirent` records for `dir_path` using persistent `BTreeMap::Range` cursors
    /// and subtree skipping, charging fuel per visited key and checking epoch deadlines every
    /// `64` scanned keys.
    pub(crate) fn readdir_metered(
        &self,
        dir_path: &str,
        start: usize,
        cap: usize,
        avail_fuel: u64,
        epoch_check: Option<(&AtomicU64, u64)>,
    ) -> Result<(Vec<u8>, u64), DirScanStop> {
        let prefix = if dir_path.is_empty() {
            String::new()
        } else {
            format!("{dir_path}/")
        };
        let log_n = self.tree_log2();
        let mut used = ((prefix.len() as u64 * log_n) / 8).saturating_add(32);
        if used > avail_fuel {
            return Err(DirScanStop::OutOfFuel);
        }
        if epoch_expired(epoch_check) {
            return Err(DirScanStop::EpochExpired);
        }
        if cap == 0 {
            return Ok((Vec::new(), used));
        }

        let init_bound = if prefix.is_empty() {
            Bound::Excluded("")
        } else {
            Bound::Included(prefix.as_str())
        };
        let mut b_it = self
            .base
            .nodes
            .range::<str, _>((init_bound, Bound::Unbounded))
            .peekable();
        let mut o_it = self
            .overlay
            .range::<str, _>((init_bound, Bound::Unbounded))
            .peekable();

        let mut out = Vec::with_capacity(cap.min(4_096));
        let mut child_idx = 0usize;
        let mut scanned = 0u64;

        loop {
            let b_head = b_it.peek().copied().filter(|(k, _)| k.starts_with(&prefix));
            let o_head = o_it.peek().copied().filter(|(k, _)| k.starts_with(&prefix));

            let (k, b_val, o_val) = match (b_head, o_head) {
                (None, None) => break,
                (Some(_), None) => {
                    let (bk, bv) = b_it.next().unwrap();
                    (bk, Some(bv), None)
                }
                (None, Some(_)) => {
                    let (ok, ov) = o_it.next().unwrap();
                    (ok, None, Some(ov))
                }
                (Some((bk, _)), Some((ok, _))) => match bk.cmp(ok) {
                    Ordering::Less => {
                        let (bk, bv) = b_it.next().unwrap();
                        (bk, Some(bv), None)
                    }
                    Ordering::Greater => {
                        let (ok, ov) = o_it.next().unwrap();
                        (ok, None, Some(ov))
                    }
                    Ordering::Equal => {
                        let (bk, bv) = b_it.next().unwrap();
                        let (_, ov) = o_it.next().unwrap();
                        (bk, Some(bv), Some(ov))
                    }
                },
            };

            used = used.saturating_add((k.len() as u64 / 8).saturating_add(16));
            if used > avail_fuel {
                return Err(DirScanStop::OutOfFuel);
            }
            scanned += 1;
            if (scanned & 63) == 0 && epoch_expired(epoch_check) {
                return Err(DirScanStop::EpochExpired);
            }

            let rest = &k[prefix.len()..];
            if let Some((sub_name, _)) = rest.split_once('/') {
                let skip = format!("{prefix}{sub_name}0");
                used = used.saturating_add(((skip.len() as u64 * log_n) / 8).saturating_add(24));
                if used > avail_fuel {
                    return Err(DirScanStop::OutOfFuel);
                }
                b_it = self
                    .base
                    .nodes
                    .range::<str, _>((Bound::Included(skip.as_str()), Bound::Unbounded))
                    .peekable();
                o_it = self
                    .overlay
                    .range::<str, _>((Bound::Included(skip.as_str()), Bound::Unbounded))
                    .peekable();
                continue;
            }

            let ftype = match (o_val, b_val) {
                (Some(OverlayNode::Deleted), _) | (None, None) => None,
                (Some(OverlayNode::Dir), _) | (None, Some(MemNode::Dir)) => Some(3u8),
                (Some(OverlayNode::File(_)), _) | (None, Some(MemNode::File(_))) => Some(4u8),
                (None, Some(MemNode::Symlink(_))) => Some(7u8),
            };
            if let Some(ft) = ftype {
                if child_idx >= start {
                    used = used.saturating_add((k.len() as u64 / 16).saturating_add(8));
                    if used > avail_fuel {
                        return Err(DirScanStop::OutOfFuel);
                    }
                    let nb = rest.as_bytes();
                    let mut dirent = [0u8; 24];
                    dirent[0..8].copy_from_slice(&((child_idx + 1) as u64).to_le_bytes());
                    dirent[8..16].copy_from_slice(&path_ino(k).to_le_bytes());
                    dirent[16..20].copy_from_slice(&(nb.len() as u32).to_le_bytes());
                    dirent[20] = ft;
                    let r1 = cap.saturating_sub(out.len());
                    if r1 == 0 {
                        break;
                    }
                    out.extend_from_slice(&dirent[..r1.min(24)]);
                    let r2 = cap.saturating_sub(out.len());
                    out.extend_from_slice(&nb[..r2.min(nb.len())]);
                    if out.len() >= cap {
                        break;
                    }
                }
                child_idx += 1;
            }
        }
        Ok((out, used))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::DirScanStop;
    use crate::memvfs::MemTree;
    use crate::memvfs_ops::MemVfs;

    #[test]
    fn dir_scan_distinguishes_out_of_fuel_and_epoch_expired() {
        let mut tree = MemTree::new();
        for i in 0..128 {
            tree.insert_file(&format!("/d/f{i:03}"), Vec::new())
                .expect("insert");
        }
        let vfs = MemVfs::new(&tree, 1024 * 1024, 1024);
        let expired = AtomicU64::new(5);

        // Fuel-first tie-break: 1 fuel is insufficient even when epoch is expired.
        assert_eq!(
            vfs.readdir_metered("d", 0, 4096, 1, Some((&expired, 5))),
            Err(DirScanStop::OutOfFuel)
        );
        // Ample fuel with expired epoch reports EpochExpired.
        assert_eq!(
            vfs.readdir_metered("d", 0, 4096, 1_000_000, Some((&expired, 5))),
            Err(DirScanStop::EpochExpired)
        );
        assert_eq!(
            vfs.dir_has_live_child("d", 1_000_000, Some((&expired, 5))),
            Err(DirScanStop::EpochExpired)
        );
    }
}
