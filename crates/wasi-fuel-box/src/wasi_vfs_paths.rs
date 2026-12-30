//! WASI Preview 1 `fd_read`/`fd_write`/filestat/path host bindings over `MemVfs`.

use wasmtime::{Caller, Linker, Memory};

use crate::determinism::{ERRNO_BADF, ERRNO_FAULT, ERRNO_INVAL, ERRNO_SUCCESS};
use crate::guest_mem::{
    charge_host_fuel, guest_memory, read_bytes, read_u32, write_bytes, write_u32,
};
use crate::memvfs::{OpenFd, ERRNO_ISDIR, ERRNO_NOENT, ERRNO_SPIPE};
use crate::memvfs_io::path_ino;
use crate::memvfs_ops::NodeKind;
use crate::wasi_p1::WASI_MODULE;
use crate::SandboxStoreState;

const IO_CHUNK_BYTES: usize = 8_192;

fn read_guest_path(
    mem: &Memory,
    c: &Caller<'_, SandboxStoreState>,
    p: i32,
    l: i32,
) -> Result<String, i32> {
    let raw = read_bytes(mem, c, p, l)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| ERRNO_INVAL)
}

fn encode_filestat(ino: u64, ftype: u8, size: u64, ts: u64) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[8..16].copy_from_slice(&ino.to_le_bytes());
    b[16] = ftype;
    b[24..32].copy_from_slice(&1u64.to_le_bytes());
    b[32..40].copy_from_slice(&size.to_le_bytes());
    b[40..48].copy_from_slice(&ts.to_le_bytes());
    b[48..56].copy_from_slice(&ts.to_le_bytes());
    b[56..64].copy_from_slice(&ts.to_le_bytes());
    b
}

/// Validate `[iovs .. iovs + cnt * 8]` and `out_p..out_p + 4` inside linear memory before looping.
fn check_iovs(
    mem: &Memory,
    c: &Caller<'_, SandboxStoreState>,
    iovs: i32,
    cnt_i: i32,
    out_p: i32,
) -> Result<usize, i32> {
    let cnt = usize::try_from(cnt_i).map_err(|_| ERRNO_INVAL)?;
    let base = usize::try_from(iovs).map_err(|_| ERRNO_FAULT)?;
    let bytes = cnt.checked_mul(8).ok_or(ERRNO_FAULT)?;
    let end = base.checked_add(bytes).ok_or(ERRNO_FAULT)?;
    let out_off = usize::try_from(out_p).map_err(|_| ERRNO_FAULT)?;
    let out_end = out_off.checked_add(4).ok_or(ERRNO_FAULT)?;
    let mem_sz = mem.data_size(c);
    if end > mem_sz || out_end > mem_sz {
        return Err(ERRNO_FAULT);
    }
    Ok(cnt)
}

fn read_iov_bounds(
    mem: &Memory,
    c: &Caller<'_, SandboxStoreState>,
    iovs: i32,
    idx: usize,
) -> Result<(usize, usize), i32> {
    let entry = iovs + (idx * 8) as i32;
    let bp = read_u32(mem, c, entry)? as usize;
    let bl = read_u32(mem, c, entry + 4)? as usize;
    let end = bp.checked_add(bl).ok_or(ERRNO_FAULT)?;
    if end > mem.data_size(c) {
        return Err(ERRNO_FAULT);
    }
    Ok((bp, bl))
}

pub(crate) fn register_rw_and_paths(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "fd_read",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         iovs: i32,
         cnt_i: i32,
         out_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let cnt = match check_iovs(&mem, &c, iovs, cnt_i, out_p) {
                Ok(n) => n,
                Err(e) => return Ok(e),
            };
            if fd != 0 {
                match c.data().vfs.fds.get(&fd) {
                    Some(OpenFd::File { .. }) => {}
                    Some(OpenFd::Dir { .. }) => return Ok(ERRNO_ISDIR),
                    None => return Ok(ERRNO_BADF),
                }
            }
            let mut scratch = [0u8; IO_CHUNK_BYTES];
            let mut total = 0usize;
            for i in 0..cnt {
                charge_host_fuel(&mut c, 1)?;
                let (bp, bl) = match read_iov_bounds(&mem, &c, iovs, i) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut pos = 0usize;
                while pos < bl {
                    let want = (bl - pos).min(IO_CHUNK_BYTES);
                    charge_host_fuel(&mut c, (want as u64 / 64).saturating_add(1))?;
                    let got = if fd == 0 {
                        c.data_mut().stdio.read_stdin(&mut scratch[..want])
                    } else {
                        let (path, fpos) = match c.data().vfs.fds.get(&fd) {
                            Some(OpenFd::File { path, pos, .. }) => (path.clone(), *pos),
                            _ => return Ok(ERRNO_BADF),
                        };
                        let n = match c.data().vfs.read_at(&path, fpos, &mut scratch[..want]) {
                            Ok(n) => n,
                            Err(e) => return Ok(e),
                        };
                        if let Some(OpenFd::File { pos: p, .. }) = c.data_mut().vfs.fds.get_mut(&fd)
                        {
                            *p = p.saturating_add(n as u64);
                        }
                        n
                    };
                    mem.data_mut(&mut c)[bp + pos..bp + pos + got].copy_from_slice(&scratch[..got]);
                    pos += got;
                    total = total.saturating_add(got);
                    if got < want {
                        break;
                    }
                }
                if pos < bl {
                    break;
                }
            }
            Ok(write_u32(&mem, &mut c, out_p, total as u32)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_pread",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         iovs: i32,
         cnt_i: i32,
         off: i64,
         out_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mut cur) = u64::try_from(off) else {
                return Ok(ERRNO_INVAL);
            };
            if (0..=2).contains(&fd) {
                return Ok(ERRNO_SPIPE);
            }
            let path = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::File { path, .. }) => path.clone(),
                Some(OpenFd::Dir { .. }) => return Ok(ERRNO_ISDIR),
                None => return Ok(ERRNO_BADF),
            };
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let cnt = match check_iovs(&mem, &c, iovs, cnt_i, out_p) {
                Ok(n) => n,
                Err(e) => return Ok(e),
            };
            let mut scratch = [0u8; IO_CHUNK_BYTES];
            let mut total = 0usize;
            for i in 0..cnt {
                charge_host_fuel(&mut c, 1)?;
                let (bp, bl) = match read_iov_bounds(&mem, &c, iovs, i) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut pos = 0usize;
                while pos < bl {
                    let want = (bl - pos).min(IO_CHUNK_BYTES);
                    charge_host_fuel(&mut c, (want as u64 / 64).saturating_add(1))?;
                    let got = match c.data().vfs.read_at(&path, cur, &mut scratch[..want]) {
                        Ok(n) => n,
                        Err(e) => return Ok(e),
                    };
                    mem.data_mut(&mut c)[bp + pos..bp + pos + got].copy_from_slice(&scratch[..got]);
                    cur = cur.saturating_add(got as u64);
                    pos += got;
                    total = total.saturating_add(got);
                    if got < want {
                        break;
                    }
                }
                if pos < bl {
                    break;
                }
            }
            Ok(write_u32(&mem, &mut c, out_p, total as u32)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    register_write_and_stat_syscalls(linker)
}

fn register_write_and_stat_syscalls(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "fd_write",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         iovs: i32,
         cnt_i: i32,
         out_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let cnt = match check_iovs(&mem, &c, iovs, cnt_i, out_p) {
                Ok(n) => n,
                Err(e) => return Ok(e),
            };
            if fd != 1 && fd != 2 {
                match c.data().vfs.fds.get(&fd) {
                    Some(OpenFd::File { writable: true, .. }) => {}
                    _ => return Ok(ERRNO_BADF),
                }
            }
            let mut scratch = [0u8; IO_CHUNK_BYTES];
            let mut total = 0usize;
            for i in 0..cnt {
                charge_host_fuel(&mut c, 1)?;
                let (bp, bl) = match read_iov_bounds(&mem, &c, iovs, i) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut pos = 0usize;
                while pos < bl {
                    let take = (bl - pos).min(IO_CHUNK_BYTES);
                    if fd == 1 || fd == 2 {
                        charge_host_fuel(&mut c, (take as u64 / 64).saturating_add(1))?;
                        scratch[..take].copy_from_slice(&mem.data(&c)[bp + pos..bp + pos + take]);
                        c.data_mut()
                            .stdio
                            .write_stream(fd == 2, &scratch[..take])
                            .map_err(anyhow::Error::new)?;
                    } else {
                        let (path, fpos, append) = match c.data().vfs.fds.get(&fd) {
                            Some(OpenFd::File {
                                path,
                                pos,
                                writable: true,
                                append,
                            }) => (path.clone(), *pos, *append),
                            _ => return Ok(ERRNO_BADF),
                        };
                        let cur_len = match c.data().vfs.kind_at(&path) {
                            Some(NodeKind::File(n)) => n,
                            _ => return Ok(ERRNO_BADF),
                        };
                        let start = if append {
                            cur_len
                        } else {
                            usize::try_from(fpos).unwrap_or(usize::MAX / 2)
                        };
                        let target_len = cur_len.max(start.saturating_add(take));
                        let glob_fuel = c.data().vfs.glob_match_fuel_if_uncached(&path);
                        let resize_work = c.data().vfs.cow_resize_work_bytes(&path, target_len);
                        charge_host_fuel(
                            &mut c,
                            (take.saturating_add(resize_work) as u64 / 64)
                                .saturating_add(1)
                                .saturating_add(glob_fuel),
                        )?;
                        scratch[..take].copy_from_slice(&mem.data(&c)[bp + pos..bp + pos + take]);
                        let end = match c
                            .data_mut()
                            .vfs
                            .write_at(&path, fpos, &scratch[..take], append)
                            .map_err(anyhow::Error::new)?
                        {
                            Ok(end) => end,
                            Err(e) => return Ok(e),
                        };
                        if let Some(OpenFd::File { pos: p, .. }) = c.data_mut().vfs.fds.get_mut(&fd)
                        {
                            *p = end as u64;
                        }
                    }
                    pos += take;
                    total = total.saturating_add(take);
                }
            }
            Ok(write_u32(&mem, &mut c, out_p, total as u32)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_pwrite",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         iovs: i32,
         cnt_i: i32,
         off: i64,
         out_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mut cur) = u64::try_from(off) else {
                return Ok(ERRNO_INVAL);
            };
            let path = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::File {
                    path,
                    writable: true,
                    ..
                }) => path.clone(),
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
            let cnt = match check_iovs(&mem, &c, iovs, cnt_i, out_p) {
                Ok(n) => n,
                Err(e) => return Ok(e),
            };
            let mut scratch = [0u8; IO_CHUNK_BYTES];
            let mut total = 0usize;
            for i in 0..cnt {
                charge_host_fuel(&mut c, 1)?;
                let (bp, bl) = match read_iov_bounds(&mem, &c, iovs, i) {
                    Ok(v) => v,
                    Err(e) => return Ok(e),
                };
                let mut pos = 0usize;
                while pos < bl {
                    let take = (bl - pos).min(IO_CHUNK_BYTES);
                    let cur_len = match c.data().vfs.kind_at(&path) {
                        Some(NodeKind::File(n)) => n,
                        _ => return Ok(ERRNO_BADF),
                    };
                    let start = usize::try_from(cur).unwrap_or(usize::MAX / 2);
                    let target_len = cur_len.max(start.saturating_add(take));
                    let glob_fuel = c.data().vfs.glob_match_fuel_if_uncached(&path);
                    let resize_work = c.data().vfs.cow_resize_work_bytes(&path, target_len);
                    charge_host_fuel(
                        &mut c,
                        (take.saturating_add(resize_work) as u64 / 64)
                            .saturating_add(1)
                            .saturating_add(glob_fuel),
                    )?;
                    scratch[..take].copy_from_slice(&mem.data(&c)[bp + pos..bp + pos + take]);
                    if let Err(e) = c
                        .data_mut()
                        .vfs
                        .write_at(&path, cur, &scratch[..take], false)
                        .map_err(anyhow::Error::new)?
                    {
                        return Ok(e);
                    }
                    cur = cur.saturating_add(take as u64);
                    pos += take;
                    total = total.saturating_add(take);
                }
            }
            Ok(write_u32(&mem, &mut c, out_p, total as u32)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    register_filestat_syscalls(linker)
}

fn register_filestat_syscalls(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "fd_filestat_get",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, out_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let ts = c.data().epoch_ns;
            let st = if (0..=2).contains(&fd) {
                encode_filestat(fd as u64 + 1, 2, 0, ts)
            } else {
                let path = match c.data().vfs.fds.get(&fd) {
                    Some(OpenFd::Dir { path } | OpenFd::File { path, .. }) => path.clone(),
                    None => return Ok(ERRNO_BADF),
                };
                match c.data().vfs.kind_at(&path) {
                    Some(NodeKind::Dir) => encode_filestat(path_ino(&path), 3, 0, ts),
                    Some(NodeKind::File(sz)) => encode_filestat(path_ino(&path), 4, sz as u64, ts),
                    _ => return Ok(ERRNO_NOENT),
                }
            };
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            Ok(write_bytes(&mem, &mut c, out_p, &st)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_filestat_set_size",
        |mut c: Caller<'_, SandboxStoreState>, fd: i32, sz: i64| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(size) = u64::try_from(sz) else {
                return Ok(ERRNO_INVAL);
            };
            let path = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::File {
                    path,
                    writable: true,
                    ..
                }) => path.clone(),
                _ => return Ok(ERRNO_BADF),
            };
            if !matches!(c.data().vfs.kind_at(&path), Some(NodeKind::File(_))) {
                return Ok(ERRNO_BADF);
            }
            let glob_fuel = c.data().vfs.glob_match_fuel_if_uncached(&path);
            if glob_fuel > 0 {
                charge_host_fuel(&mut c, glob_fuel)?;
            }
            if let Ok(target) = usize::try_from(size) {
                let work = c.data().vfs.cow_resize_work_bytes(&path, target);
                if work > 0 {
                    charge_host_fuel(&mut c, (work as u64 / 64).saturating_add(1))?;
                }
            }
            c.data_mut()
                .vfs
                .resize_file(&path, size)
                .map_err(anyhow::Error::new)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "fd_allocate",
        |mut c: Caller<'_, SandboxStoreState>,
         fd: i32,
         off: i64,
         len: i64|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let (Ok(o), Ok(l)) = (u64::try_from(off), u64::try_from(len)) else {
                return Ok(ERRNO_INVAL);
            };
            let Some(end) = o.checked_add(l) else {
                return Ok(ERRNO_INVAL);
            };
            let path = match c.data().vfs.fds.get(&fd) {
                Some(OpenFd::File {
                    path,
                    writable: true,
                    ..
                }) => path.clone(),
                _ => return Ok(ERRNO_BADF),
            };
            let cur = match c.data().vfs.kind_at(&path) {
                Some(NodeKind::File(n)) => n as u64,
                _ => return Ok(ERRNO_BADF),
            };
            if end > cur {
                let glob_fuel = c.data().vfs.glob_match_fuel_if_uncached(&path);
                if glob_fuel > 0 {
                    charge_host_fuel(&mut c, glob_fuel)?;
                }
                if let Ok(target) = usize::try_from(end) {
                    let work = c.data().vfs.cow_resize_work_bytes(&path, target);
                    if work > 0 {
                        charge_host_fuel(&mut c, (work as u64 / 64).saturating_add(1))?;
                    }
                }
                c.data_mut()
                    .vfs
                    .resize_file(&path, end)
                    .map_err(anyhow::Error::new)
            } else {
                Ok(0)
            }
        },
    )?;
    crate::wasi_vfs_dir::register_dir_ops(linker, read_guest_path, encode_filestat)
}
