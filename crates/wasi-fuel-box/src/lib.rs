//! Capability-isolated deterministic `WASI` code-execution sandbox.

pub mod adversarial;
pub(crate) mod adversarial_wat;
pub mod determinism;
pub mod epoch;
pub(crate) mod guest_mem;
pub mod limits;
pub mod memvfs;
pub mod memvfs_diff;
pub(crate) mod memvfs_dir;
pub(crate) mod memvfs_io;
pub(crate) mod memvfs_ops;
pub mod policy;
pub mod receipt;
pub mod snapshot;
pub(crate) mod snapshot_wire;
pub(crate) mod snapshot_wizer;
pub(crate) mod wasi_p1;
pub(crate) mod wasi_vfs;
pub(crate) mod wasi_vfs_dir;
pub(crate) mod wasi_vfs_paths;

use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use determinism::{DeterministicRng, ProcExitTrap, StdioBuffers, StdioQuotaTrap, VirtualClock};
use epoch::{build_sandbox_store, zero_budget_receipt, EpochRuntime};
pub use epoch::{
    EpochDeadlineTrap, EpochMode, DEFAULT_EPOCH_TICK_MS, DEFAULT_WALL_TIME_BUDGET_MS,
    MAX_EPOCH_DEADLINE_TICKS,
};
use limits::{MemoryLimitTrap, SandboxLimiter, TableLimitTrap};
pub use memvfs::{MemTree, VfsQuotaTrap};
pub use memvfs_diff::{
    VfsDiff, VfsDiffCounts, VfsDiffEntry, VfsDiffOp, VfsEntryKind, VfsExportError,
};
pub use memvfs_ops::MemVfs;
pub use policy::{
    CapabilityPolicy, PathQuotaRule, PolicyError, CAPABILITY_POLICY_SCHEMA_V1, MAX_ARGS,
    MAX_ARGS_BYTES, MAX_ENV_BYTES, MAX_ENV_VARS, MAX_GLOB_LEN, MAX_GLOB_WILDCARDS,
    MAX_POLICY_PATH_QUOTAS, MAX_POLICY_RO_MOUNTS,
};
pub use receipt::{
    ExecReceipt, SandboxPolicy, SandboxRunReceipt, TerminationReason, TrapClass, RECEIPT_SCHEMA_V1,
    RECEIPT_SCHEMA_V2,
};
pub use snapshot::SnapshotPool;
use wasmtime::{Config, Engine, Linker, Module, Trap};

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
    pub(crate) epoch_counter: Arc<AtomicU64>,
    pub(crate) epoch_deadline_abs: Option<u64>,
    pub(crate) epoch_interrupted: bool,
    pub(crate) env_entries: Vec<Vec<u8>>,
    pub(crate) arg_entries: Vec<Vec<u8>>,
}

impl SandboxStoreState {
    pub(crate) fn new(
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
        epoch_counter: Arc<AtomicU64>,
        epoch_deadline_abs: Option<u64>,
    ) -> Result<Self, BoxError> {
        let compiled = policy.capabilities.compile()?;
        Ok(Self {
            limiter: SandboxLimiter::new(policy.max_memory_bytes, policy.max_table_elements),
            clock: VirtualClock::new(policy.clock_epoch_ns, policy.clock_step_ns),
            rng: DeterministicRng::new(policy.rng_seed),
            stdio: StdioBuffers::new(stdin, policy.max_stdio_bytes),
            vfs: MemVfs::new_with_capabilities(
                ro_tree,
                policy.max_vfs_bytes,
                policy.max_vfs_inodes,
                compiled.read_only_mounts,
                compiled.path_quotas,
                compiled.total_glob_pattern_bytes,
            ),
            epoch_ns: policy.clock_epoch_ns,
            epoch_counter,
            epoch_deadline_abs,
            epoch_interrupted: false,
            env_entries: compiled.env_entries,
            arg_entries: compiled.arg_entries,
        })
    }

    pub(crate) fn check_epoch(&mut self) -> anyhow::Result<()> {
        if let Some(deadline) = self.epoch_deadline_abs {
            if self.epoch_counter.load(Ordering::Acquire) >= deadline {
                self.epoch_interrupted = true;
                return Err(anyhow::Error::new(EpochDeadlineTrap));
            }
        }
        Ok(())
    }
}

pub(crate) fn base_wasmtime_config() -> Config {
    let mut cfg = Config::new();
    cfg.consume_fuel(true)
        .epoch_interruption(true)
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
) -> (i32, TerminationReason, TrapClass) {
    let Err(err) = call_res else {
        return (0, TerminationReason::Completed, TrapClass::None);
    };
    if let Some(exit) = err.downcast_ref::<ProcExitTrap>() {
        return (exit.0, TerminationReason::Completed, TrapClass::None);
    }
    if state.vfs.quota_exceeded || err.downcast_ref::<VfsQuotaTrap>().is_some() {
        return (
            -1,
            TerminationReason::VfsQuotaExceeded,
            TrapClass::VfsQuotaExceeded,
        );
    }
    if state.stdio.quota_exceeded || err.downcast_ref::<StdioQuotaTrap>().is_some() {
        return (
            -1,
            TerminationReason::StdioQuotaExceeded,
            TrapClass::StdioQuotaExceeded,
        );
    }
    if state.limiter.memory_exceeded() || err.downcast_ref::<MemoryLimitTrap>().is_some() {
        return (
            -1,
            TerminationReason::MemoryLimitExceeded,
            TrapClass::MemoryLimitExceeded,
        );
    }
    if state.limiter.table_exceeded() || err.downcast_ref::<TableLimitTrap>().is_some() {
        let msg = err
            .downcast_ref::<TableLimitTrap>()
            .map_or_else(|| err.to_string(), ToString::to_string);
        return (
            -1,
            TerminationReason::GuestTrap(msg),
            TrapClass::TableLimitExceeded,
        );
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match *trap {
            Trap::OutOfFuel => (-1, TerminationReason::OutOfFuel, TrapClass::OutOfFuel),
            Trap::Interrupt => (
                -1,
                TerminationReason::WallTimeExceeded,
                TrapClass::WallTimeExceeded,
            ),
            Trap::StackOverflow => (
                -1,
                TerminationReason::GuestTrap(trap.to_string()),
                TrapClass::StackOverflow,
            ),
            Trap::UnreachableCodeReached => (
                -1,
                TerminationReason::GuestTrap(trap.to_string()),
                TrapClass::Unreachable,
            ),
            Trap::MemoryOutOfBounds => (
                -1,
                TerminationReason::GuestTrap(trap.to_string()),
                TrapClass::MemoryOutOfBounds,
            ),
            Trap::IntegerOverflow => (
                -1,
                TerminationReason::GuestTrap(trap.to_string()),
                TrapClass::IntegerOverflow,
            ),
            Trap::IntegerDivisionByZero => (
                -1,
                TerminationReason::GuestTrap(trap.to_string()),
                TrapClass::IntegerDivideByZero,
            ),
            Trap::IndirectCallToNull | Trap::BadSignature => (
                -1,
                TerminationReason::GuestTrap(trap.to_string()),
                TrapClass::IndirectCallTypeMismatch,
            ),
            other => (
                -1,
                TerminationReason::GuestTrap(other.to_string()),
                TrapClass::GuestTrapOther,
            ),
        };
    }
    if state.epoch_interrupted || err.downcast_ref::<EpochDeadlineTrap>().is_some() {
        return (
            -1,
            TerminationReason::WallTimeExceeded,
            TrapClass::WallTimeExceeded,
        );
    }
    (
        -1,
        TerminationReason::GuestTrap(err.to_string()),
        TrapClass::GuestTrapOther,
    )
}

/// Deterministic Wasmtime execution engine enforcing fuel, epoch wall-time preemption, clocks,
/// PRNG, MemVfs, and memory limits.
pub struct SandboxEngine {
    engine: Engine,
    linker: Linker<SandboxStoreState>,
    epoch: EpochRuntime,
}

impl SandboxEngine {
    /// Construct a new sandbox execution engine with hardened deterministic settings and
    /// default [`EpochMode::WallClock`] (`5 ms` tick cadence).
    pub fn new() -> Result<Self, BoxError> {
        Self::new_with_epoch_mode(EpochMode::default())
    }

    /// Construct a new sandbox execution engine with an explicit [`EpochMode`].
    pub fn new_with_epoch_mode(mode: EpochMode) -> Result<Self, BoxError> {
        mode.validate()?;
        let engine = Engine::new(&base_wasmtime_config())?;
        let mut linker = Linker::new(&engine);
        wasi_p1::add_wasi_preview1(&mut linker)?;
        let epoch = EpochRuntime::new(&engine, mode)?;
        Ok(Self {
            engine,
            linker,
            epoch,
        })
    }

    /// Advance the engine epoch counter by one tick (for [`EpochMode::Manual`] deterministic preemption).
    pub fn increment_epoch(&self) {
        self.epoch.increment_epoch();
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

    fn execute_internal(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<(ExecReceipt, MemVfs), BoxError> {
        policy.capabilities.validate()?;
        let deadline = self.epoch.resolve_deadline_ticks(policy)?;
        let module = Module::new(&self.engine, wasm_or_wat)?;
        if deadline == Some(0) {
            let vfs = MemVfs::new(ro_tree, policy.max_vfs_bytes, policy.max_vfs_inodes);
            return Ok((zero_budget_receipt(ro_tree, policy), vfs));
        }

        let mut store = build_sandbox_store(&self.engine, &self.epoch, policy, ro_tree, stdin)?;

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
        let (exit_code, termination, trap_class) = classify_outcome(call_res, store.data());
        let state = store.into_data();
        let (vfs_diff_counts, vfs_diff_sha256) = state.vfs.diff_counts_and_tar_sha256();
        let vfs_inodes_written = vfs_diff_counts
            .created
            .saturating_add(vfs_diff_counts.modified);
        let vfs_bytes_written = state.vfs.resident_file_bytes();

        let receipt = ExecReceipt {
            schema: RECEIPT_SCHEMA_V1,
            exit_code,
            termination,
            trap_class,
            fuel_budget: policy.fuel_budget,
            fuel_consumed,
            peak_memory_bytes: state.limiter.peak_memory_bytes(),
            vfs_bytes_written,
            vfs_inodes_written,
            vfs_diff_counts,
            stdout: state.stdio.stdout,
            stderr: state.stdio.stderr,
            vfs_diff_sha256,
        };
        Ok((receipt, state.vfs))
    }

    /// Compile and execute a `.wasm` or `.wat` module with CoW `ro_tree` and `stdin`.
    pub fn execute_with_vfs(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<ExecReceipt, BoxError> {
        let (receipt, _) = self.execute_internal(wasm_or_wat, policy, ro_tree, stdin)?;
        Ok(receipt)
    }

    /// Compile and execute a `.wasm` or `.wat` module and return a canonical [`SandboxRunReceipt`] v2.
    pub fn execute_run_receipt(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<SandboxRunReceipt, BoxError> {
        let (receipt, _) = self.execute_internal(wasm_or_wat, policy, ro_tree, stdin)?;
        Ok(receipt.to_run_receipt())
    }

    /// Compile and execute a `.wasm` or `.wat` module and return both the receipt and canonical [`VfsDiff`].
    pub fn execute_with_diff(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<(ExecReceipt, VfsDiff), BoxError> {
        let (receipt, vfs) = self.execute_internal(wasm_or_wat, policy, ro_tree, stdin)?;
        let diff = vfs.diff_from_base()?;
        Ok((receipt, diff))
    }

    /// Compile and execute a `.wasm` or `.wat` module and return the receipt, canonical [`VfsDiff`],
    /// and exported merged [`MemTree`] bounded by `(policy.max_vfs_bytes, policy.max_vfs_inodes)`.
    pub fn execute_with_export(
        &self,
        wasm_or_wat: &[u8],
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<(ExecReceipt, VfsDiff, MemTree), BoxError> {
        let (receipt, vfs) = self.execute_internal(wasm_or_wat, policy, ro_tree, stdin)?;
        let diff = vfs.diff_from_base()?;
        let exported = vfs.export_workspace_tree(policy.max_vfs_bytes, policy.max_vfs_inodes)?;
        Ok((receipt, diff, exported))
    }
}
