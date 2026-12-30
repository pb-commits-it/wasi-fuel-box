//! Metered Wizer pre-initialization guard (`PREWARM_INIT_FUEL_BUDGET` + `SandboxLimiter`).

use std::rc::Rc;

use wasmtime::{Caller, Config, Engine, Extern, ExternType, Func, Linker, Module, Store, Val};

use crate::determinism::{ERRNO_BADF, ERRNO_FAULT, ERRNO_SUCCESS};
use crate::guest_mem::{guest_memory, write_u32, write_u64};
use crate::limits::SandboxLimiter;
use crate::snapshot::pooling_wasmtime_config;
use crate::snapshot_wire::{POOL_MAX_MEMORY_BYTES, POOL_MAX_TABLE_ELEMENTS};
use crate::wasi_p1::WASI_MODULE;
use crate::{BoxError, MAX_WASM_STACK_BYTES};

/// Instruction fuel ceiling enforced during `prewarm_wasm` Wizer initialization (`25M` ops).
pub const PREWARM_INIT_FUEL_BUDGET: u64 = 25_000_000;

fn add_isolated_init_wasi<T: 'static>(l: &mut Linker<T>) -> anyhow::Result<()> {
    l.func_wrap(
        WASI_MODULE,
        "environ_sizes_get",
        |mut c: Caller<'_, T>, a: i32, b: i32| -> i32 {
            let Ok(m) = guest_memory(&mut c) else {
                return ERRNO_FAULT;
            };
            if write_u32(&m, &mut c, a, 0).is_err() || write_u32(&m, &mut c, b, 0).is_err() {
                ERRNO_FAULT
            } else {
                ERRNO_SUCCESS
            }
        },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "environ_get",
        |_: Caller<'_, T>, _: i32, _: i32| -> i32 { ERRNO_SUCCESS },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "args_sizes_get",
        |mut c: Caller<'_, T>, a: i32, b: i32| -> i32 {
            let Ok(m) = guest_memory(&mut c) else {
                return ERRNO_FAULT;
            };
            if write_u32(&m, &mut c, a, 0).is_err() || write_u32(&m, &mut c, b, 0).is_err() {
                ERRNO_FAULT
            } else {
                ERRNO_SUCCESS
            }
        },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "args_get",
        |_: Caller<'_, T>, _: i32, _: i32| -> i32 { ERRNO_SUCCESS },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "clock_time_get",
        |mut c: Caller<'_, T>, _: i32, _: i64, p: i32| -> i32 {
            let Ok(m) = guest_memory(&mut c) else {
                return ERRNO_FAULT;
            };
            write_u64(&m, &mut c, p, 0).err().unwrap_or(ERRNO_SUCCESS)
        },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "fd_prestat_get",
        |_: Caller<'_, T>, _: i32, _: i32| -> i32 { ERRNO_BADF },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "fd_prestat_dir_name",
        |_: Caller<'_, T>, _: i32, _: i32, _: i32| -> i32 { ERRNO_BADF },
    )?;
    l.func_wrap(
        WASI_MODULE,
        "fd_write",
        |_: Caller<'_, T>, _: i32, _: i32, _: i32, _: i32| -> i32 { ERRNO_BADF },
    )?;
    Ok(())
}

fn build_wizer_linker(engine: &Engine) -> anyhow::Result<Linker<wizer::StoreData>> {
    let mut l = Linker::new(engine);
    add_isolated_init_wasi(&mut l)?;
    Ok(l)
}

/// Build a metered `wasmtime::Config` matching `wizer::Wizer`'s exact proposal and FP semantics
/// (`cranelift_nan_canonicalization(false)` as in Wizer's internal `Config::new()`) so guest init
/// code cannot branch on dry-run vs `Wizer::run` observables.
fn wizer_matching_metered_config() -> Config {
    let mut cfg = Config::new();
    cfg.consume_fuel(true)
        .wasm_multi_memory(false)
        .wasm_multi_value(true)
        .wasm_bulk_memory(true)
        .wasm_simd(true)
        .wasm_reference_types(true)
        .wasm_tail_call(true)
        .wasm_extended_const(true)
        .wasm_threads(false)
        .max_wasm_stack(MAX_WASM_STACK_BYTES)
        .async_support(false);
    cfg
}

/// Execute `export_name` inside a fuel-, stack-, and memory-metered `Store` before Wizer runs.
fn verify_wizer_init_bounded(wasm: &[u8], export_name: &str) -> Result<(), BoxError> {
    let engine = Engine::new(&wizer_matching_metered_config())?;
    let module = Module::new(&engine, wasm)?;
    let mut store = Store::new(
        &engine,
        SandboxLimiter::new(POOL_MAX_MEMORY_BYTES, POOL_MAX_TABLE_ELEMENTS),
    );
    store.limiter(|lim| lim);
    store.set_fuel(PREWARM_INIT_FUEL_BUDGET)?;

    let mut linker = Linker::new(&engine);
    add_isolated_init_wasi(&mut linker)?;

    // Mirror Wizer's dummy_imports: any import not explicitly wired above traps if called in init.
    for imp in module.imports() {
        if linker.get(&mut store, imp.module(), imp.name()).is_some() {
            continue;
        }
        if let ExternType::Func(fty) = imp.ty() {
            let trap_fn = Func::new(&mut store, fty, |_, _, _: &mut [Val]| {
                Err(anyhow::anyhow!("host import invoked during Wizer prewarm"))
            });
            linker.define(&store, imp.module(), imp.name(), trap_fn)?;
        }
    }

    let instance = linker.instantiate(&mut store, &module)?;
    if export_name != "_initialize" {
        if let Some(Extern::Func(f)) = instance.get_export(&mut store, "_initialize") {
            if let Ok(typed) = f.typed::<(), ()>(&store) {
                typed.call(&mut store, ())?;
            }
        }
    }
    let init_fn = instance.get_typed_func::<(), ()>(&mut store, export_name)?;
    init_fn.call(&mut store, ())?;
    Ok(())
}

pub(crate) fn compile_prewarmed_cwasm(
    wasm_or_wat: &[u8],
    init_export: Option<&str>,
) -> Result<Vec<u8>, BoxError> {
    let wasm_cow = wat::parse_bytes(wasm_or_wat)?;
    let final_wasm: Vec<u8> = match init_export {
        Some(export_name) => {
            verify_wizer_init_bounded(&wasm_cow, export_name)?;
            let mut wz = wizer::Wizer::new();
            wz.init_func(export_name)
                .allow_wasi(false)?
                .inherit_stdio(false)
                .inherit_env(false)
                .wasm_multi_memory(false)
                .wasm_bulk_memory(true)
                .wasm_simd(true)
                .wasm_reference_types(true)
                .make_linker(Some(Rc::new(build_wizer_linker)))?;
            wz.run(&wasm_cow)?
        }
        None => wasm_cow.into_owned(),
    };
    let engine = Engine::new(&pooling_wasmtime_config(1))?;
    Ok(engine.precompile_module(&final_wasm)?)
}
