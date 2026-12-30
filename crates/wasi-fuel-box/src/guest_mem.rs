//! Bounds-checked guest linear-memory accessors and host-call fuel charging.

use wasmtime::{Caller, Extern, Memory, Trap};

use crate::determinism::ERRNO_FAULT;
use crate::SandboxStoreState;

pub(crate) fn guest_memory<T>(caller: &mut Caller<'_, T>) -> Result<Memory, i32> {
    match caller.get_export("memory") {
        Some(Extern::Memory(mem)) => Ok(mem),
        _ => Err(ERRNO_FAULT),
    }
}

pub(crate) fn charge_host_fuel(
    caller: &mut Caller<'_, SandboxStoreState>,
    units: u64,
) -> anyhow::Result<()> {
    if let Ok(rem) = caller.get_fuel() {
        let cost = units.max(1);
        if rem < cost {
            let _ = caller.set_fuel(0);
            return Err(anyhow::Error::new(Trap::OutOfFuel));
        }
        let _ = caller.set_fuel(rem - cost);
    }
    caller.data_mut().check_epoch()
}

pub(crate) fn read_bytes<'a, T>(
    mem: &'a Memory,
    caller: &'a Caller<'_, T>,
    ptr: i32,
    len: i32,
) -> Result<&'a [u8], i32> {
    let off = usize::try_from(ptr).map_err(|_| ERRNO_FAULT)?;
    let n = usize::try_from(len).map_err(|_| ERRNO_FAULT)?;
    let end = off.checked_add(n).ok_or(ERRNO_FAULT)?;
    mem.data(caller).get(off..end).ok_or(ERRNO_FAULT)
}

pub(crate) fn write_bytes<T>(
    mem: &Memory,
    caller: &mut Caller<'_, T>,
    ptr: i32,
    src: &[u8],
) -> Result<(), i32> {
    let off = usize::try_from(ptr).map_err(|_| ERRNO_FAULT)?;
    let end = off.checked_add(src.len()).ok_or(ERRNO_FAULT)?;
    let dst = mem.data_mut(caller).get_mut(off..end).ok_or(ERRNO_FAULT)?;
    dst.copy_from_slice(src);
    Ok(())
}

pub(crate) fn read_u32<T>(mem: &Memory, caller: &Caller<'_, T>, ptr: i32) -> Result<u32, i32> {
    let b = read_bytes(mem, caller, ptr, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn write_u32<T>(
    mem: &Memory,
    caller: &mut Caller<'_, T>,
    ptr: i32,
    val: u32,
) -> Result<(), i32> {
    write_bytes(mem, caller, ptr, &val.to_le_bytes())
}

pub(crate) fn write_u64<T>(
    mem: &Memory,
    caller: &mut Caller<'_, T>,
    ptr: i32,
    val: u64,
) -> Result<(), i32> {
    write_bytes(mem, caller, ptr, &val.to_le_bytes())
}
