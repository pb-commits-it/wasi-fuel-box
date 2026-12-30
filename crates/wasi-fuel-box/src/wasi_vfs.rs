//! WASI Preview 1 filesystem host bindings backed exclusively by `MemVfs`.

use wasmtime::{Caller, Linker};

use crate::determinism::{ERRNO_BADF, ERRNO_FAULT, ERRNO_INVAL, ERRNO_SUCCESS};
use crate::guest_mem::{charge_host_fuel, guest_memory, write_bytes, write_u64};
use crate::memvfs::{OpenFd, ERRNO_SPIPE, RIGHTS_FD_WRITE};
use crate::memvfs_ops::NodeKind;
use crate::wasi_p1::WASI_MODULE;
use crate::SandboxStoreState;

const FTYPE_CHAR: u8 = 2;
const FTYPE_DIR: u8 = 3;
const FTYPE_FILE: u8 = 4;

pub(crate) fn add_vfs_and_stdio(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "fd_prestat_get",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, out_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if fd != 3 {
                return Ok(ERRNO_BADF);
            }
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let mut buf = [0u8; 8];
            buf[4..8].copy_from_slice(&1u32.to_le_bytes());
            Ok(write_bytes(&mem, &mut c, out_p, &buf)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_prestat_dir_name",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, p: i32, l: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if fd != 3 {
                return Ok(ERRNO_BADF);
            }
            if l < 1 {
                return Ok(ERRNO_INVAL);
            }
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            Ok(write_bytes(&mem, &mut c, p, b"/")
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_close",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if (0..=2).contains(&fd) {
                return Ok(ERRNO_SUCCESS);
            }
            Ok(c.data_mut().vfs.close_fd(fd))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_fdstat_get",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, out_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let (ftype, rights) = if (0..=2).contains(&fd) {
                (FTYPE_CHAR, u64::MAX)
            } else {
                match c.data().vfs.fds.get(&fd) {
                    Some(OpenFd::Dir { .. }) => (FTYPE_DIR, u64::MAX),
                    Some(OpenFd::File { writable, .. }) => (
                        FTYPE_FILE,
                        if *writable {
                            u64::MAX
                        } else {
                            !RIGHTS_FD_WRITE
                        },
                    ),
                    None => return Ok(ERRNO_BADF),
                }
            };
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let mut st = [0u8; 24];
            st[0] = ftype;
            st[8..16].copy_from_slice(&rights.to_le_bytes());
            st[16..24].copy_from_slice(&rights.to_le_bytes());
            Ok(write_bytes(&mem, &mut c, out_p, &st)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_fdstat_set_flags",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, _: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(
                if (0..=2).contains(&fd) || c.data().vfs.fds.contains_key(&fd) {
                    ERRNO_SUCCESS
                } else {
                    ERRNO_BADF
                },
            )
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_fdstat_set_rights",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, _: i64, _: i64| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(if c.data().vfs.fds.contains_key(&fd) {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            })
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_sync",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(if c.data().vfs.fds.contains_key(&fd) {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            })
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_datasync",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(if c.data().vfs.fds.contains_key(&fd) {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            })
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_advise",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         _: i64,
         _: i64,
         _: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(if c.data().vfs.fds.contains_key(&fd) {
                ERRNO_SUCCESS
            } else {
                ERRNO_BADF
            })
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_tell",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, out_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let pos = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::File { pos, .. }) => *pos,
                _ => {
                    return Ok(if (0..=2).contains(&fd) {
                        ERRNO_SPIPE
                    } else {
                        ERRNO_BADF
                    })
                }
            };
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            Ok(write_u64(&mem, &mut c, out_p, pos)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_seek",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         delta: i64,
         whence: i32,
         out_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if (0..=2).contains(&fd) {
                return Ok(ERRNO_SPIPE);
            }
            let (path, cur_pos) = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::File { path, pos, .. }) => (path.clone(), *pos),
                _ => return Ok(ERRNO_BADF),
            };
            let file_len = match c.data().vfs.kind_at(&path) {
                Some(NodeKind::File(n)) => n as i128,
                _ => return Ok(ERRNO_BADF),
            };
            let base: i128 = match whence {
                0 => 0,
                1 => i128::from(cur_pos),
                2 => file_len,
                _ => return Ok(ERRNO_INVAL),
            };
            let next = base + i128::from(delta);
            let Ok(new_pos) = u64::try_from(next) else {
                return Ok(ERRNO_INVAL);
            };
            if let Some(OpenFd::File { pos, .. }) = c.data_mut().vfs.fds.get_mut(&fd) {
                *pos = new_pos;
            }
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            Ok(write_u64(&mem, &mut c, out_p, new_pos)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    add_vfs_rw_and_paths(linker)
}

fn add_vfs_rw_and_paths(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    crate::wasi_vfs_paths::register_rw_and_paths(linker)
}
