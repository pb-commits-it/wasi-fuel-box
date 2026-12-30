//! WASI Preview 1 directory and path syscalls (`path_open`, `fd_readdir`, unlink, symlink refusal).

use wasmtime::{Caller, Linker, Memory, Trap};

use crate::determinism::{ERRNO_BADF, ERRNO_FAULT, ERRNO_INVAL, ERRNO_NOTCAPABLE, ERRNO_SUCCESS};
use crate::epoch::EpochDeadlineTrap;
use crate::guest_mem::{charge_host_fuel, guest_memory, write_bytes, write_u32};
use crate::memvfs::{
    OpenFd, ERRNO_LOOP, ERRNO_NOENT, ERRNO_NOTDIR, ERRNO_ROFS, OFLAGS_CREAT, OFLAGS_TRUNC,
    RIGHTS_FD_WRITE,
};
use crate::memvfs_dir::DirScanStop;
use crate::memvfs_io::path_ino;
use crate::memvfs_ops::{NodeKind, OverlayNode};
use crate::wasi_p1::WASI_MODULE;
use crate::SandboxStoreState;

fn charge_path_walk(
    c: &mut Caller<'_, SandboxStoreState>,
    dirfd: i32,
    raw: &str,
) -> anyhow::Result<()> {
    let base_len = match c.data().vfs.fds.get(&dirfd) {
        Some(OpenFd::Dir { path }) => path.len(),
        _ => 0,
    };
    let total_nodes = (c.data().vfs.base.nodes.len() + c.data().vfs.overlay.len()).max(2);
    let log_n = u64::from(usize::BITS - total_nodes.leading_zeros());
    let segs = raw.bytes().filter(|&b| b == b'/').count().min(65) as u64 + 1;
    let span = base_len.saturating_add(raw.len()) as u64;
    let units = segs.saturating_mul(((span * log_n) / 16).saturating_add(24));
    charge_host_fuel(c, units)
}

pub(crate) fn register_dir_ops(
    linker: &mut Linker<SandboxStoreState>,
    read_guest_path: fn(&Memory, &Caller<'_, SandboxStoreState>, i32, i32) -> Result<String, i32>,
    encode_filestat: fn(u64, u8, u64, u64) -> [u8; 64],
) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "path_open",
        move |mut c: Caller<'_, SandboxStoreState>,
              dirfd: i32,
              _dirflags: i32,
              p: i32,
              l: i32,
              oflags: i32,
              rights_base: i64,
              _rights_inh: i64,
              fdflags: i32,
              out_p: i32|
              -> anyhow::Result<i32> {
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let raw = match read_guest_path(&mem, &c, p, l) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_path_walk(&mut c, dirfd, &raw)?;
            let resolved = match c.data().vfs.resolve_confined(dirfd, &raw) {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            let trunc = (oflags & OFLAGS_TRUNC) != 0;
            let create = (oflags & OFLAGS_CREAT) != 0;
            let writable = (rights_base as u64 & RIGHTS_FD_WRITE) != 0 || create || trunc;
            if writable {
                let gf = c.data().vfs.glob_match_fuel_if_uncached(&resolved);
                if gf > 0 {
                    charge_host_fuel(&mut c, gf)?;
                }
            }
            if let Some(NodeKind::File(cur_len)) = c.data().vfs.kind_at(&resolved) {
                let target = if trunc { 0 } else { cur_len };
                if trunc || writable {
                    let work = c.data().vfs.cow_resize_work_bytes(&resolved, target);
                    if work > 0 {
                        charge_host_fuel(&mut c, (work as u64 / 64).saturating_add(1))?;
                    }
                }
            }
            let res = c
                .data_mut()
                .vfs
                .open_resolved(resolved, oflags, rights_base as u64, fdflags)
                .map_err(anyhow::Error::new)?;
            match res {
                Ok(fd) => Ok(write_u32(&mem, &mut c, out_p, fd as u32)
                    .err()
                    .unwrap_or(ERRNO_SUCCESS)),
                Err(code) => Ok(code),
            }
        },
    )?;

    linker.func_wrap(
        WASI_MODULE,
        "path_create_directory",
        move |mut c: Caller<'_, SandboxStoreState>,
              dirfd: i32,
              p: i32,
              l: i32|
              -> anyhow::Result<i32> {
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let raw = match read_guest_path(&mem, &c, p, l) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_path_walk(&mut c, dirfd, &raw)?;
            if let Ok(resolved) = c.data().vfs.resolve_confined(dirfd, &raw) {
                let gf = c.data().vfs.glob_match_fuel_if_uncached(&resolved);
                if gf > 0 {
                    charge_host_fuel(&mut c, gf)?;
                }
            }
            c.data_mut()
                .vfs
                .create_dir(dirfd, &raw)
                .map_err(anyhow::Error::new)
        },
    )?;

    linker.func_wrap(
        WASI_MODULE,
        "path_unlink_file",
        move |mut c: Caller<'_, SandboxStoreState>,
              dirfd: i32,
              p: i32,
              l: i32|
              -> anyhow::Result<i32> {
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let raw = match read_guest_path(&mem, &c, p, l) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_path_walk(&mut c, dirfd, &raw)?;
            let resolved = match c.data().vfs.resolve_confined(dirfd, &raw) {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            let gf = c.data().vfs.glob_match_fuel_if_uncached(&resolved);
            if gf > 0 {
                charge_host_fuel(&mut c, gf)?;
            }
            let freed_cap = match c.data().vfs.overlay.get(&resolved) {
                Some(OverlayNode::File(v)) => v.capacity(),
                _ => 0,
            };
            if freed_cap > 0 {
                charge_host_fuel(&mut c, (freed_cap as u64 / 64).saturating_add(1))?;
            }
            let avail = c.get_fuel().unwrap_or(u64::MAX);
            let unlink_res = {
                let state = c.data_mut();
                let epoch_check = state
                    .epoch_deadline_abs
                    .map(|d| (state.epoch_counter.as_ref(), d));
                state
                    .vfs
                    .unlink_resolved(resolved, false, avail, epoch_check)
                    .map_err(anyhow::Error::new)?
            };
            match unlink_res {
                Ok((rc, used)) => {
                    charge_host_fuel(&mut c, used)?;
                    Ok(rc)
                }
                Err(DirScanStop::OutOfFuel) => {
                    let _ = c.set_fuel(0);
                    Err(anyhow::Error::new(Trap::OutOfFuel))
                }
                Err(DirScanStop::EpochExpired) => {
                    c.data_mut().epoch_interrupted = true;
                    Err(anyhow::Error::new(EpochDeadlineTrap))
                }
            }
        },
    )?;

    linker.func_wrap(
        WASI_MODULE,
        "path_remove_directory",
        move |mut c: Caller<'_, SandboxStoreState>,
              dirfd: i32,
              p: i32,
              l: i32|
              -> anyhow::Result<i32> {
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let raw = match read_guest_path(&mem, &c, p, l) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_path_walk(&mut c, dirfd, &raw)?;
            let resolved = match c.data().vfs.resolve_confined(dirfd, &raw) {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            let gf = c.data().vfs.glob_match_fuel_if_uncached(&resolved);
            if gf > 0 {
                charge_host_fuel(&mut c, gf)?;
            }
            let avail = c.get_fuel().unwrap_or(u64::MAX);
            let unlink_res = {
                let state = c.data_mut();
                let epoch_check = state
                    .epoch_deadline_abs
                    .map(|d| (state.epoch_counter.as_ref(), d));
                state
                    .vfs
                    .unlink_resolved(resolved, true, avail, epoch_check)
                    .map_err(anyhow::Error::new)?
            };
            match unlink_res {
                Ok((rc, used)) => {
                    charge_host_fuel(&mut c, used)?;
                    Ok(rc)
                }
                Err(DirScanStop::OutOfFuel) => {
                    let _ = c.set_fuel(0);
                    Err(anyhow::Error::new(Trap::OutOfFuel))
                }
                Err(DirScanStop::EpochExpired) => {
                    c.data_mut().epoch_interrupted = true;
                    Err(anyhow::Error::new(EpochDeadlineTrap))
                }
            }
        },
    )?;

    linker.func_wrap(
        WASI_MODULE,
        "path_filestat_get",
        move |mut c: Caller<'_, SandboxStoreState>,
              dirfd: i32,
              _fl: i32,
              p: i32,
              l: i32,
              out_p: i32|
              -> anyhow::Result<i32> {
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let raw = match read_guest_path(&mem, &c, p, l) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_path_walk(&mut c, dirfd, &raw)?;
            let path = match c.data().vfs.resolve_confined(dirfd, &raw) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_host_fuel(&mut c, (path.len() as u64 / 16).saturating_add(8))?;
            let ts = c.data().epoch_ns;
            let st = match c.data().vfs.kind_at(&path) {
                Some(NodeKind::Dir) => encode_filestat(path_ino(&path), 3, 0, ts),
                Some(NodeKind::File(sz)) => encode_filestat(path_ino(&path), 4, sz as u64, ts),
                Some(NodeKind::Symlink) => return Ok(ERRNO_LOOP),
                None => return Ok(ERRNO_NOENT),
            };
            Ok(write_bytes(&mem, &mut c, out_p, &st)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    linker.func_wrap(
        WASI_MODULE,
        "fd_readdir",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         buf_p: i32,
         buf_len: i32,
         cookie: i64,
         out_p: i32|
         -> anyhow::Result<i32> {
            let (Ok(cap), Ok(start)) = (usize::try_from(buf_len), usize::try_from(cookie)) else {
                return Ok(ERRNO_INVAL);
            };
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let Ok(b_off) = usize::try_from(buf_p) else {
                return Ok(ERRNO_FAULT);
            };
            let Some(b_end) = b_off.checked_add(cap) else {
                return Ok(ERRNO_FAULT);
            };
            if b_end > mem.data_size(&c) {
                return Ok(ERRNO_FAULT);
            }
            let dir_path = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::Dir { path }) => path.clone(),
                Some(OpenFd::File { .. }) => return Ok(ERRNO_NOTDIR),
                None => return Ok(ERRNO_BADF),
            };
            let avail = c.get_fuel().unwrap_or(u64::MAX);
            let readdir_res = {
                let state = c.data();
                let epoch_check = state
                    .epoch_deadline_abs
                    .map(|d| (state.epoch_counter.as_ref(), d));
                state
                    .vfs
                    .readdir_metered(&dir_path, start, cap, avail, epoch_check)
            };
            let (out, used) = match readdir_res {
                Ok(v) => v,
                Err(DirScanStop::OutOfFuel) => {
                    let _ = c.set_fuel(0);
                    return Err(anyhow::Error::new(Trap::OutOfFuel));
                }
                Err(DirScanStop::EpochExpired) => {
                    c.data_mut().epoch_interrupted = true;
                    return Err(anyhow::Error::new(EpochDeadlineTrap));
                }
            };
            charge_host_fuel(&mut c, used)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            if write_bytes(&mem, &mut c, buf_p, &out).is_err() {
                return Ok(ERRNO_FAULT);
            }
            Ok(write_u32(&mem, &mut c, out_p, out.len() as u32)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;

    // Explicitly refuse symlinks, hardlinks, and unimplemented metadata mutations fail-closed.
    linker.func_wrap(
        WASI_MODULE,
        "path_symlink",
        |mut c: Caller<'_, SandboxStoreState>,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "path_link",
        |mut c: Caller<'_, SandboxStoreState>,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "path_readlink",
        |mut c: Caller<'_, SandboxStoreState>,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "path_rename",
        |mut c: Caller<'_, SandboxStoreState>,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32,
         _: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_filestat_set_times",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         _: i64,
         _: i64,
         _: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if (0..=2).contains(&fd) {
                return Ok(ERRNO_SUCCESS);
            }
            let path = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::Dir { path } | OpenFd::File { path, .. }) => path.as_str(),
                None => return Ok(ERRNO_BADF),
            };
            if c.data().vfs.is_read_only(path) {
                return Ok(ERRNO_ROFS);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "path_filestat_set_times",
        move |mut c: Caller<'_, SandboxStoreState>,
              dirfd: i32,
              _fl: i32,
              p: i32,
              l: i32,
              _: i64,
              _: i64,
              _: i32|
              -> anyhow::Result<i32> {
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let raw = match read_guest_path(&mem, &c, p, l) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            charge_path_walk(&mut c, dirfd, &raw)?;
            let path = match c.data().vfs.resolve_confined(dirfd, &raw) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            if c.data().vfs.is_read_only(&path) {
                return Ok(ERRNO_ROFS);
            }
            if c.data().vfs.kind_at(&path).is_none() {
                return Ok(ERRNO_NOENT);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_renumber",
        |mut c: Caller<'_, SandboxStoreState>, _: i32, _: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    Ok(())
}
