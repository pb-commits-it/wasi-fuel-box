//! Capability-isolated deterministic `WASI` code-execution sandbox.

pub mod adversarial;
pub(crate) mod adversarial_wat;
pub mod determinism;
pub(crate) mod guest_mem;
pub mod limits;
pub mod memvfs;
pub(crate) mod memvfs_dir;
pub(crate) mod memvfs_io;
pub(crate) mod memvfs_ops;
pub mod receipt;
pub mod snapshot;
pub(crate) mod snapshot_wire;
pub(crate) mod snapshot_wizer;
pub(crate) mod wasi_p1;
pub(crate) mod wasi_vfs;
pub(crate) mod wasi_vfs_dir;
pub(crate) mod wasi_vfs_paths;

use std::error::Error;

use determinism::{DeterministicRng, ProcExitTrap, StdioBuffers, StdioQuotaTrap, VirtualClock};
use limits::{MemoryLimitTrap, SandboxLimiter, TableLimitTrap};
pub use memvfs::{MemTree, VfsQuotaTrap};
use memvfs_ops::MemVfs;
pub use receipt::{ExecReceipt, SandboxPolicy, TerminationReason, RECEIPT_SCHEMA_V1};
pub use snapshot::SnapshotPool;
use wasmtime::{Config, Engine, Linker, Module, Store, Trap};

pub type BoxError = Box<dyn Error + Send + Sync>;

/// Deterministic guest Wasm stack limit (512 KiB) to trap unbounded recursion cleanly.
pub const MAX_WASM_STACK_BYTES: usize = 512 * 1024;

pub(crate) struct SandboxStoreState {
    pub(crate) limiter: SandboxLimiter,
    pub(crate) clock: VirtualClock,
    pub(crate) rng: DeterministicRng,
    pub(crate) stdio: StdioBuffers,
    pub(crate) vfs: MemVfs,
    pub(crate) epoch_ns: u64,
}

impl SandboxStoreState {
    pub(crate) fn new(policy: &SandboxPolicy, ro_tree: &MemTree, stdin: &[u8]) -> Self {
        Self {
            limiter: SandboxLimiter::new(policy.max_memory_bytes, policy.max_table_elements),
            clock: VirtualClock::new(policy.clock_epoch_ns, policy.clock_step_ns),
            rng: DeterministicRng::new(policy.rng_seed),
            stdio: StdioBuffers::new(stdin, policy.max_stdio_bytes),
            vfs: MemVfs::new(ro_tree, policy.max_vfs_bytes, policy.max_vfs_inodes),
            epoch_ns: policy.clock_epoch_ns,
        }
    }
}

pub(crate) fn base_wasmtime_config() -> Config {
    let mut cfg = Config::new();
    cfg.consume_fuel(true)
        .cranelift_nan_canonicalization(true)
        .wasm_threads(false)
        .wasm_relaxed_simd(false)
        .wasm_multi_memory(false)
        .wasm_memory64(false)
        .wasm_gc(false)
        .wasm_function_references(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false)
        .wasm_component_model(false)
        .wasm_bulk_memory(true)
        .wasm_simd(true)
        .wasm_reference_types(true)
        .wasm_tail_call(true)
        .max_wasm_stack(MAX_WASM_STACK_BYTES)
        .async_support(false);
    cfg
}

pub(crate) fn classify_outcome(
    call_res: anyhow::Result<()>,
    state: &SandboxStoreState,
) -> (i32, TerminationReason) {
    let Err(err) = call_res else {
        return (0, TerminationReason::Completed);
    };
    if let Some(exit) = err.downcast_ref::<ProcExitTrap>() {
        return (exit.0, TerminationReason::Completed);
    }
    if state.vfs.quota_exceeded || err.downcast_ref::<VfsQuotaTrap>().is_some() {
        return (-1, TerminationReason::VfsQuotaExceeded);
    }
    if state.stdio.quota_exceeded || err.downcast_ref::<StdioQuotaTrap>().is_some() {
        return (-1, TerminationReason::StdioQuotaExceeded);
    }
    if state.limiter.memory_exceeded() || err.downcast_ref::<MemoryLimitTrap>().is_some() {
        return (-1, TerminationReason::MemoryLimitExceeded);
    }
    if state.limiter.table_exceeded() {
        if let Some(t) = err.downcast_ref::<TableLimitTrap>() {
            return (-1, TerminationReason::GuestTrap(t.to_string()));
        }
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match *trap {
            Trap::OutOfFuel => (-1, TerminationReason::OutOfFuel),
            other => (-1, TerminationReason::GuestTrap(other.to_string())),
        };
    }
    (-1, TerminationReason::GuestTrap(err.to_string()))
}

/// Deterministic Wasmtime execution engine enforcing fuel, clocks, PRNG, MemVfs, and memory limits.
pub struct SandboxEngine {
    engine: Engine,
    linker: Linker<SandboxStoreState>,
}

impl SandboxEngine {
    /// Construct a new sandbox execution engine with hardened deterministic settings.
    pub fn new() -> Result<Self, BoxError> {
        let engine = Engine::new(&base_wasmtime_config())?;
        let mut linker = Linker::new(&engine);
        wasi_p1::add_wasi_preview1(&mut linker)?;
        Ok(Self { engine, linker })
    }

    /// Compile and execute a `.wasm` or `.wat` module under `policy` with an empty VFS.
    pub fn execute_wasm(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
    ) -> Result<ExecReceipt, BoxError> {
        self.execute_with_vfs(wasm_or_wat, policy, &MemTree::new(), &[])
    }

    /// Compile and execute a `.wasm` or `.wat` module with explicit `stdin` bytes.
    pub fn execute_wasm_with_stdin(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        stdin: &[u8],
    ) -> Result<ExecReceipt, BoxError> {
        self.execute_with_vfs(wasm_or_wat, policy, &MemTree::new(), stdin)
    }

    /// Compile and execute a `.wasm` or `.wat` module with CoW `ro_tree` and `stdin`.
    pub fn execute_with_vfs(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<ExecReceipt, BoxError> {
        let module = Module::new(&self.engine, wasm_or_wat)?;
        let mut store = Store::new(&self.engine, SandboxStoreState::new(policy, ro_tree, stdin));
        store.limiter(|s| &mut s.limiter);
        store.set_fuel(policy.fuel_budget)?;

        let call_res = self
            .linker
            .instantiate(&mut store, &module)
            .and_then(|inst| {
                if let Some(mem) = inst.get_memory(&mut store, "memory") {
                    let sz = mem.data_size(&store);
                    store.data_mut().limiter.observe_memory_size(sz);
                }
                let start = inst.get_typed_func::<(), ()>(&mut store, "_start")?;
                let res = start.call(&mut store, ());
                if let Some(mem) = inst.get_memory(&mut store, "memory") {
                    let sz = mem.data_size(&store);
                    store.data_mut().limiter.observe_memory_size(sz);
                }
                res
            });

        let fuel_consumed = policy
            .fuel_budget
            .saturating_sub(store.get_fuel().unwrap_or(0));
        let (exit_code, termination) = classify_outcome(call_res, store.data());
        let state = store.into_data();
        let vfs_diff_sha256 = state.vfs.diff_tar_sha256();

        Ok(ExecReceipt {
            schema: RECEIPT_SCHEMA_V1,
            exit_code,
            termination,
            fuel_consumed,
            peak_memory_bytes: state.limiter.peak_memory_bytes(),
            vfs_bytes_written: state.vfs.resident_file_bytes(),
            stdout: state.stdio.stdout,
            stderr: state.stdio.stderr,
            vfs_diff_sha256,
        })
    }
}
