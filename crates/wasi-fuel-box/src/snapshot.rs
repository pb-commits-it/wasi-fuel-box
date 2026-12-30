//! Wizer pre-initialization and `WFBX\x01` / `WFBX\x02` `PoolingAllocationConfig` CoW pool.
//!
//! # Trust Model & `Module::deserialize` Safety
//! - [`SnapshotPool::from_verified_wfbx`] validates `WFBX\x01` magic, version, exact Wasmtime ABI
//!   and CPU SIMD feature fingerprint, `engine_config_sha256`, `payload_sha256`, and ELF precompile
//!   headers **prior** to calling `unsafe { Module::deserialize }`. Unkeyed SHA-256 guards local
//!   build-to-run artifacts (`prewarm` -> `run --trust-precompiled`) against bit-rot and ABI drift.
//! - Multi-tenant caches or untrusted storage must use keyed `HMAC-SHA256` (`WFBX\x02`) via
//!   [`SnapshotPool::prewarm_wasm_hmac`] + [`SnapshotPool::from_authenticated_wfbx`].

use std::sync::{Condvar, Mutex};

use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, InstancePre, Linker, Module,
    PoolingAllocationConfig, Precompiled,
};

use crate::epoch::{build_sandbox_store, zero_budget_receipt, EpochMode, EpochRuntime};
use crate::snapshot_wire::{
    encode_wfbx, verify_wfbx, POOL_MAX_MEMORY_BYTES, POOL_MAX_TABLE_ELEMENTS,
};
pub use crate::snapshot_wire::{WfbxHeader, WfbxVerifyError, WASMTIME_ABI_VERSION};
use crate::snapshot_wizer::compile_prewarmed_cwasm;
pub use crate::snapshot_wizer::PREWARM_INIT_FUEL_BUDGET;
use crate::{
    base_wasmtime_config, classify_outcome, BoxError, ExecReceipt, MemTree, MemVfs, SandboxPolicy,
    SandboxRunReceipt, SandboxStoreState, VfsDiff, RECEIPT_SCHEMA_V1,
};

struct SlotSemaphore {
    avail: Mutex<u32>,
    cv: Condvar,
}

struct SlotPermit<'a>(&'a SlotSemaphore);

impl Drop for SlotPermit<'_> {
    fn drop(&mut self) {
        let mut g = self.0.avail.lock().unwrap_or_else(|e| e.into_inner());
        *g = g.saturating_add(1);
        self.0.cv.notify_one();
    }
}

impl SlotSemaphore {
    fn new(slots: u32) -> Self {
        Self {
            avail: Mutex::new(slots.max(1)),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self) -> SlotPermit<'_> {
        let mut g = self.avail.lock().unwrap_or_else(|e| e.into_inner());
        while *g == 0 {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        *g -= 1;
        SlotPermit(self)
    }
}

pub(crate) fn pooling_wasmtime_config(pool_slots: u32) -> Config {
    let slots = pool_slots.max(1);
    let mut cfg = base_wasmtime_config();
    cfg.memory_reservation(POOL_MAX_MEMORY_BYTES as u64)
        .memory_guard_size(65_536)
        .memory_reservation_for_growth(0);

    let mut pool = PoolingAllocationConfig::new();
    pool.total_core_instances(slots)
        .total_memories(slots)
        .total_tables(slots)
        .total_stacks(0)
        .total_component_instances(0)
        .max_memory_size(POOL_MAX_MEMORY_BYTES)
        .table_elements(POOL_MAX_TABLE_ELEMENTS)
        .max_memories_per_module(1)
        .max_tables_per_module(4)
        .linear_memory_keep_resident(2 * 1024 * 1024)
        .table_keep_resident(64 * 1024);
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    cfg
}

/// Pre-initialized, CoW-pooled Wasmtime sandbox execution pool (`<3 ms` warm restore).
pub struct SnapshotPool {
    engine: Engine,
    instance_pre: InstancePre<SandboxStoreState>,
    sem: SlotSemaphore,
    epoch: EpochRuntime,
}

impl SnapshotPool {
    /// Run optional Wizer pre-initialization (after a Wizer-aligned pre-check metered to
    /// [`PREWARM_INIT_FUEL_BUDGET`] fuel and `256 MiB` linear memory) and package the precompiled
    /// module into `WFBX\x01`.
    ///
    /// Pass `init_export: Some(...)` only for trusted build-time initialization; untrusted `.wasm`
    /// guests should precompile with `init_export: None` or execute directly via [`crate::SandboxEngine`].
    pub fn prewarm_wasm(wasm: &[u8], init_export: Option<&str>) -> Result<Vec<u8>, BoxError> {
        let cwasm = compile_prewarmed_cwasm(wasm, init_export)?;
        Ok(encode_wfbx(&cwasm, None))
    }

    /// Run optional Wizer pre-initialization (for trusted build-time `init_export` hooks, guarded
    /// by a Wizer-aligned metered pre-check) and package into `HMAC-SHA256` `WFBX\x02`.
    pub fn prewarm_wasm_hmac(
        wasm: &[u8],
        init_export: Option<&str>,
        hmac_key: &[u8; 32],
    ) -> Result<Vec<u8>, BoxError> {
        let cwasm = compile_prewarmed_cwasm(wasm, init_export)?;
        Ok(encode_wfbx(&cwasm, Some(hmac_key)))
    }

    /// Verify a locally produced `WFBX\x01` envelope (exact Wasmtime ABI + host SIMD flags,
    /// `engine_config_sha256`, `payload_sha256`, and ELF precompile header) prior to
    /// `Module::deserialize`.
    ///
    /// # Security Boundary
    /// `.wfbx` payloads contain precompiled native host machine code. Unkeyed `SHA-256` in
    /// `WFBX\x01` guards local `prewarm_wasm` -> `from_verified_wfbx` workflows against bit-rot,
    /// truncation, Wasmtime version drift, and ISA mismatch—**not** against an adversary who can
    /// write arbitrary bytes and recompute `SHA-256`. Never pass untrusted user-supplied bytes to
    /// `from_verified_wfbx`; compile untrusted `.wasm` via [`crate::SandboxEngine`] /
    /// [`Self::prewarm_wasm`], or require a 32-byte key via [`Self::from_authenticated_wfbx`].
    pub fn from_verified_wfbx(wfbx_bytes: &[u8], pool_slots: u32) -> Result<Self, BoxError> {
        Self::from_verified_wfbx_with_epoch_mode(wfbx_bytes, pool_slots, EpochMode::default())
    }

    /// Verify a locally produced `WFBX\x01` envelope and configure an explicit [`EpochMode`].
    pub fn from_verified_wfbx_with_epoch_mode(
        wfbx_bytes: &[u8],
        pool_slots: u32,
        mode: EpochMode,
    ) -> Result<Self, BoxError> {
        Self::load_internal(wfbx_bytes, pool_slots, None, mode)
    }

    /// Verify a keyed `HMAC-SHA256` `WFBX\x02` envelope prior to `Module::deserialize`.
    pub fn from_hmac_verified_wfbx(
        wfbx_bytes: &[u8],
        pool_slots: u32,
        hmac_key: &[u8; 32],
    ) -> Result<Self, BoxError> {
        Self::from_authenticated_wfbx_with_epoch_mode(
            wfbx_bytes,
            pool_slots,
            hmac_key,
            EpochMode::default(),
        )
    }

    /// Verify a keyed `HMAC-SHA256` `WFBX\x02` envelope prior to `Module::deserialize`.
    pub fn from_authenticated_wfbx(
        wfbx_bytes: &[u8],
        pool_slots: u32,
        hmac_key: &[u8; 32],
    ) -> Result<Self, BoxError> {
        Self::from_authenticated_wfbx_with_epoch_mode(
            wfbx_bytes,
            pool_slots,
            hmac_key,
            EpochMode::default(),
        )
    }

    /// Verify a keyed `HMAC-SHA256` `WFBX\x02` envelope and configure an explicit [`EpochMode`].
    pub fn from_authenticated_wfbx_with_epoch_mode(
        wfbx_bytes: &[u8],
        pool_slots: u32,
        hmac_key: &[u8; 32],
        mode: EpochMode,
    ) -> Result<Self, BoxError> {
        Self::load_internal(wfbx_bytes, pool_slots, Some(hmac_key), mode)
    }

    /// Advance the pool engine epoch counter by one tick (for [`EpochMode::Manual`] preemption).
    pub fn increment_epoch(&self) {
        self.epoch.increment_epoch();
    }

    fn load_internal(
        wfbx_bytes: &[u8],
        pool_slots: u32,
        hmac_key: Option<&[u8; 32]>,
        mode: EpochMode,
    ) -> Result<Self, BoxError> {
        mode.validate()?;
        let slots = pool_slots.max(1);
        let raw_cwasm = verify_wfbx(wfbx_bytes, hmac_key)?;
        let mut aligned_buf = Vec::with_capacity(raw_cwasm.len() + 8);
        let pad = (8 - ((aligned_buf.as_ptr() as usize) & 7)) & 7;
        aligned_buf.resize(pad, 0);
        aligned_buf.extend_from_slice(raw_cwasm);
        let cwasm = &aligned_buf[pad..];

        let engine = Engine::new(&pooling_wasmtime_config(slots))?;
        if Engine::detect_precompiled(cwasm) != Some(Precompiled::Module) {
            return Err(Box::new(WfbxVerifyError::InvalidPrecompiledHeader));
        }
        // SAFETY: `verify_wfbx` verified exact magic, version, Wasmtime ABI + CPU SIMD flags,
        // `engine_config_sha256` matching `pooling_wasmtime_config`, and `payload_sha256` (plus
        // optional HMAC-SHA256), and `detect_precompiled` confirmed a valid Wasmtime module ELF.
        let module = unsafe { Module::deserialize(&engine, cwasm)? };
        let mut linker = Linker::new(&engine);
        crate::wasi_p1::add_wasi_preview1(&mut linker)?;
        let instance_pre = linker.instantiate_pre(&module)?;
        let epoch = EpochRuntime::new(&engine, mode)?;
        Ok(Self {
            engine,
            instance_pre,
            sem: SlotSemaphore::new(slots),
            epoch,
        })
    }

    fn execute_internal(
        &self,
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<(ExecReceipt, MemVfs), BoxError> {
        if policy.max_memory_bytes > POOL_MAX_MEMORY_BYTES {
            return Err(format!(
                "policy.max_memory_bytes ({}) exceeds pool slot reservation ({POOL_MAX_MEMORY_BYTES})",
                policy.max_memory_bytes
            )
            .into());
        }
        policy.capabilities.validate()?;
        let deadline = self.epoch.resolve_deadline_ticks(policy)?;
        if deadline == Some(0) {
            let vfs = MemVfs::new(ro_tree, policy.max_vfs_bytes, policy.max_vfs_inodes);
            return Ok((zero_budget_receipt(ro_tree, policy), vfs));
        }
        let _permit = self.sem.acquire();
        let mut store = build_sandbox_store(&self.engine, &self.epoch, policy, ro_tree, stdin)?;

        let call_res = self.instance_pre.instantiate(&mut store).and_then(|inst| {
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

    /// Execute one capability-isolated guest run on a warm CoW pool slot.
    pub fn execute(
        &self,
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<ExecReceipt, BoxError> {
        let (receipt, _) = self.execute_internal(policy, ro_tree, stdin)?;
        Ok(receipt)
    }

    /// Execute one warm CoW pool run and return a canonical [`SandboxRunReceipt`] v2.
    pub fn execute_run_receipt(
        &self,
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<SandboxRunReceipt, BoxError> {
        let (receipt, _) = self.execute_internal(policy, ro_tree, stdin)?;
        Ok(receipt.to_run_receipt())
    }

    /// Execute one warm CoW pool run and return both the receipt and canonical [`VfsDiff`].
    pub fn execute_with_diff(
        &self,
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<(ExecReceipt, VfsDiff), BoxError> {
        let (receipt, vfs) = self.execute_internal(policy, ro_tree, stdin)?;
        let diff = vfs.diff_from_base()?;
        Ok((receipt, diff))
    }

    /// Execute one warm CoW pool run and return the receipt, canonical [`VfsDiff`], and exported
    /// merged [`MemTree`] bounded by `(policy.max_vfs_bytes, policy.max_vfs_inodes)`.
    pub fn execute_with_export(
        &self,
        policy: &SandboxPolicy,
        ro_tree: &MemTree,
        stdin: &[u8],
    ) -> Result<(ExecReceipt, VfsDiff, MemTree), BoxError> {
        let (receipt, vfs) = self.execute_internal(policy, ro_tree, stdin)?;
        let diff = vfs.diff_from_base()?;
        let exported = vfs.export_workspace_tree(policy.max_vfs_bytes, policy.max_vfs_inodes)?;
        Ok((receipt, diff, exported))
    }
}
