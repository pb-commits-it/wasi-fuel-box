//! Zero-host-FD WASI Preview 1 (`wasi_snapshot_preview1`) core bindings.

use wasmtime::{Caller, Linker};

use crate::determinism::{ProcExitTrap, ERRNO_FAULT, ERRNO_INVAL, ERRNO_NOTCAPABLE, ERRNO_SUCCESS};
use crate::guest_mem::{charge_host_fuel, guest_memory, write_bytes, write_u32, write_u64};
use crate::SandboxStoreState;

pub(crate) const WASI_MODULE: &str = "wasi_snapshot_preview1";

fn write_string_table(
    c: &mut Caller<'_, SandboxStoreState>,
    ptrs_p: i32,
    buf_p: i32,
    entries: &[Vec<u8>],
) -> anyhow::Result<i32> {
    if entries.is_empty() {
        return Ok(ERRNO_SUCCESS);
    }
    let Ok(mem) = guest_memory(c) else {
        return Ok(ERRNO_FAULT);
    };
    let Ok(ptrs_off) = usize::try_from(ptrs_p) else {
        return Ok(ERRNO_FAULT);
    };
    let Ok(buf_off) = usize::try_from(buf_p) else {
        return Ok(ERRNO_FAULT);
    };
    let Some(ptrs_bytes) = entries.len().checked_mul(4) else {
        return Ok(ERRNO_FAULT);
    };
    let total_buf: usize = entries.iter().map(Vec::len).sum();
    let (Some(ptrs_end), Some(buf_end)) = (
        ptrs_off.checked_add(ptrs_bytes),
        buf_off.checked_add(total_buf),
    ) else {
        return Ok(ERRNO_FAULT);
    };
    let mem_sz = mem.data_size(&*c);
    if ptrs_end > mem_sz || buf_end > mem_sz {
        return Ok(ERRNO_FAULT);
    }
    charge_host_fuel(
        c,
        (total_buf as u64 / 64).saturating_add(entries.len() as u64),
    )?;
    let mut cur_ptr = ptrs_off;
    let mut cur_buf = buf_off;
    for item in entries {
        if write_u32(&mem, c, cur_ptr as i32, cur_buf as u32).is_err()
            || write_bytes(&mem, c, cur_buf as i32, item).is_err()
        {
            return Ok(ERRNO_FAULT);
        }
        cur_ptr += 4;
        cur_buf += item.len();
    }
    Ok(ERRNO_SUCCESS)
}

pub(crate) fn add_wasi_preview1(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "environ_sizes_get",
        |mut c: Caller<'_, SandboxStoreState>, cnt_p: i32, sz_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let cnt = c.data().env_entries.len() as u32;
            let sz = c.data().env_entries.iter().map(Vec::len).sum::<usize>() as u32;
            if write_u32(&mem, &mut c, cnt_p, cnt).is_err()
                || write_u32(&mem, &mut c, sz_p, sz).is_err()
            {
                return Ok(ERRNO_FAULT);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "environ_get",
        |mut c: Caller<'_, SandboxStoreState>, environ_p: i32, buf_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if c.data().env_entries.is_empty() {
                return Ok(ERRNO_SUCCESS);
            }
            let entries = c.data().env_entries.clone();
            write_string_table(&mut c, environ_p, buf_p, &entries)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "args_sizes_get",
        |mut c: Caller<'_, SandboxStoreState>, cnt_p: i32, sz_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let cnt = c.data().arg_entries.len() as u32;
            let sz = c.data().arg_entries.iter().map(Vec::len).sum::<usize>() as u32;
            if write_u32(&mem, &mut c, cnt_p, cnt).is_err()
                || write_u32(&mem, &mut c, sz_p, sz).is_err()
            {
                return Ok(ERRNO_FAULT);
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "args_get",
        |mut c: Caller<'_, SandboxStoreState>, argv_p: i32, buf_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            if c.data().arg_entries.is_empty() {
                return Ok(ERRNO_SUCCESS);
            }
            let entries = c.data().arg_entries.clone();
            write_string_table(&mut c, argv_p, buf_p, &entries)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "clock_res_get",
        |mut c: Caller<'_, SandboxStoreState>, id: i32, out_p: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let res = match c.data().clock.resolution_ns(id as u32) {
                Ok(v) => v,
                Err(code) => return Ok(code),
            };
            Ok(write_u64(&mem, &mut c, out_p, res)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "clock_time_get",
        |mut c: Caller<'_, SandboxStoreState>,
         id: i32,
         _prec: i64,
         out_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let ts = match c.data_mut().clock.read_time_ns(id as u32) {
                Ok(v) => v,
                Err(code) => return Ok(code),
            };
            Ok(write_u64(&mem, &mut c, out_p, ts)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "random_get",
        |mut c: Caller<'_, SandboxStoreState>, ptr: i32, len: i32| -> anyhow::Result<i32> {
            let Ok(off) = usize::try_from(ptr) else {
                return Ok(ERRNO_FAULT);
            };
            let Ok(n) = usize::try_from(len) else {
                return Ok(ERRNO_INVAL);
            };
            charge_host_fuel(&mut c, 1)?;
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let Some(end) = off.checked_add(n) else {
                return Ok(ERRNO_FAULT);
            };
            if end > mem.data_size(&c) {
                return Ok(ERRNO_FAULT);
            }
            let mut scratch = [0u8; 4096];
            let mut pos = 0usize;
            while pos < n {
                let chunk = (n - pos).min(scratch.len());
                charge_host_fuel(&mut c, (chunk as u64 / 64).max(1))?;
                c.data_mut().rng.fill_bytes(&mut scratch[..chunk]);
                mem.data_mut(&mut c)[off + pos..off + pos + chunk]
                    .copy_from_slice(&scratch[..chunk]);
                pos += chunk;
            }
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "proc_exit",
        |_: Caller<'_, SandboxStoreState>, code: i32| -> anyhow::Result<()> {
            Err(anyhow::Error::new(ProcExitTrap(code)))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "proc_raise",
        |_: Caller<'_, SandboxStoreState>, sig: i32| -> anyhow::Result<i32> {
            Err(anyhow::anyhow!("wasi proc_raise({sig})"))
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "sched_yield",
        |mut c: Caller<'_, SandboxStoreState>| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "poll_oneoff",
        |mut c: Caller<'_, SandboxStoreState>,
         _: i32,
         _: i32,
         nsubs: i32,
         nev_p: i32|
         -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, (nsubs.max(0) as u64).saturating_add(1))?;
            let _ = c.data_mut().clock.read_time_ns(1);
            let Ok(mem) = guest_memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            Ok(write_u32(&mem, &mut c, nev_p, 0)
                .err()
                .unwrap_or(ERRNO_SUCCESS))
        },
    )?;
    add_socket_denials(linker)?;
    crate::wasi_vfs::add_vfs_and_stdio(linker)
}

fn add_socket_denials(linker: &mut Linker<SandboxStoreState>) -> anyhow::Result<()> {
    linker.func_wrap(
        WASI_MODULE,
        "sock_open",
        |mut c: Caller<'_, SandboxStoreState>,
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
        "sock_accept",
        |mut c: Caller<'_, SandboxStoreState>, _: i32, _: i32, _: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    linker.func_wrap(
        WASI_MODULE,
        "sock_recv",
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
        "sock_send",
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
        "sock_shutdown",
        |mut c: Caller<'_, SandboxStoreState>, _: i32, _: i32| -> anyhow::Result<i32> {
            charge_host_fuel(&mut c, 1)?;
            Ok(ERRNO_NOTCAPABLE)
        },
    )?;
    Ok(())
}
