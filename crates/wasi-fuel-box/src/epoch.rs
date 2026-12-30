//! Wall-clock and manual Wasmtime epoch preemption runtime and unified `Store` builder.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use wasmtime::{Engine, Store, UpdateDeadline};

use crate::memvfs_ops::MemVfs;
use crate::{
    BoxError, ExecReceipt, MemTree, SandboxPolicy, SandboxStoreState, TerminationReason, TrapClass,
    VfsDiffCounts, RECEIPT_SCHEMA_V1,
};

/// Default background epoch ticker cadence in milliseconds (`5 ms`).
pub const DEFAULT_EPOCH_TICK_MS: u64 = 5;

/// Default per-execution wall-clock budget in milliseconds (`5,000 ms`).
pub const DEFAULT_WALL_TIME_BUDGET_MS: u64 = 5_000;

/// Maximum permitted relative epoch deadline ticks (`u64::MAX / 2`) so `start_epoch + delta`
/// cannot overflow inside Wasmtime's internal deadline arithmetic.
pub const MAX_EPOCH_DEADLINE_TICKS: u64 = u64::MAX / 2;

/// Overflow-safe deadline step used when wall-clock preemption is explicitly disabled (`None`).
///
/// Strictly `<= MAX_EPOCH_DEADLINE_TICKS` so `current_epoch + NO_DEADLINE_EPOCH_STEP` never
/// panics in debug builds or wraps to an immediate trap in release builds.
pub(crate) const NO_DEADLINE_EPOCH_STEP: u64 = 1u64 << 62;

/// Epoch clock driver mode for a [`crate::SandboxEngine`] or [`crate::SnapshotPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochMode {
    /// Spawns one lightweight deadline-based background ticker thread per engine/pool.
    WallClock { tick_interval_ms: u64 },
    /// Spawns zero background threads; callers advance epochs deterministically via
    /// `increment_epoch()`. Nominal tick unit for `wall_time_budget_ms` is `5 ms`.
    Manual,
}

impl Default for EpochMode {
    fn default() -> Self {
        Self::WallClock {
            tick_interval_ms: DEFAULT_EPOCH_TICK_MS,
        }
    }
}

impl EpochMode {
    pub(crate) fn validate(self) -> Result<(), BoxError> {
        if let Self::WallClock { tick_interval_ms } = self {
            if tick_interval_ms == 0 {
                return Err("EpochMode::WallClock tick_interval_ms must be >= 1".into());
            }
        }
        Ok(())
    }
}

/// Marker error raised when a host call or directory scan is preempted by the epoch deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochDeadlineTrap;

impl fmt::Display for EpochDeadlineTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sandbox wall-clock epoch deadline exceeded")
    }
}

impl std::error::Error for EpochDeadlineTrap {}

#[derive(Clone)]
pub(crate) struct EpochClock {
    counter: Arc<AtomicU64>,
    engine: Engine,
}

impl EpochClock {
    pub(crate) fn increment(&self) {
        self.counter.fetch_add(1, Ordering::Release);
        self.engine.increment_epoch();
    }
}

/// Per-engine / per-pool epoch runtime (zero per-execution thread spawns).
pub(crate) struct EpochRuntime {
    clock: EpochClock,
    tick_ms: u64,
    stop: Option<Arc<(Mutex<bool>, Condvar)>>,
    handle: Option<JoinHandle<()>>,
}

impl EpochRuntime {
    pub(crate) fn new(engine: &Engine, mode: EpochMode) -> Result<Self, BoxError> {
        mode.validate()?;
        let counter = Arc::new(AtomicU64::new(0));
        let clock = EpochClock {
            counter,
            engine: engine.clone(),
        };

        match mode {
            EpochMode::WallClock { tick_interval_ms } => {
                let stop = Arc::new((Mutex::new(false), Condvar::new()));
                let thread_stop = Arc::clone(&stop);
                let thread_clock = clock.clone();
                let interval = Duration::from_millis(tick_interval_ms);
                let handle = thread::Builder::new()
                    .name("wfb-epoch-ticker".to_string())
                    .spawn(move || {
                        let (lock, cv) = &*thread_stop;
                        let mut next_tick = Instant::now() + interval;
                        loop {
                            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
                            while !*stopped {
                                let now = Instant::now();
                                if now >= next_tick {
                                    break;
                                }
                                let wait = next_tick.saturating_duration_since(now);
                                let (g, _) = cv
                                    .wait_timeout(stopped, wait)
                                    .unwrap_or_else(|e| e.into_inner());
                                stopped = g;
                            }
                            if *stopped {
                                break;
                            }
                            drop(stopped);
                            thread_clock.increment();
                            let now = Instant::now();
                            next_tick += interval;
                            if next_tick <= now {
                                next_tick = now + interval;
                            }
                        }
                    })?;
                Ok(Self {
                    clock,
                    tick_ms: tick_interval_ms,
                    stop: Some(stop),
                    handle: Some(handle),
                })
            }
            EpochMode::Manual => Ok(Self {
                clock,
                tick_ms: DEFAULT_EPOCH_TICK_MS,
                stop: None,
                handle: None,
            }),
        }
    }

    pub(crate) fn increment_epoch(&self) {
        self.clock.increment();
    }

    pub(crate) fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.clock.counter)
    }

    pub(crate) fn current_epoch(&self) -> u64 {
        self.clock.counter.load(Ordering::Acquire)
    }

    /// Resolve `policy` into a validated relative epoch tick deadline (`None` = disabled,
    /// `Some(0)` = fail-closed immediate preemption, `Some(d)` with `1 <= d <= MAX_EPOCH_DEADLINE_TICKS`).
    pub(crate) fn resolve_deadline_ticks(
        &self,
        policy: &SandboxPolicy,
    ) -> Result<Option<u64>, BoxError> {
        if let Some(k) = policy.epoch_deadline_ticks {
            if k > MAX_EPOCH_DEADLINE_TICKS {
                return Err(format!(
                    "policy.epoch_deadline_ticks ({k}) exceeds MAX_EPOCH_DEADLINE_TICKS ({MAX_EPOCH_DEADLINE_TICKS})"
                )
                .into());
            }
            return Ok(Some(k));
        }
        if let Some(ms) = policy.wall_time_budget_ms {
            if ms == 0 {
                return Ok(Some(0));
            }
            let d = ms.div_ceil(self.tick_ms).saturating_add(1);
            if d > MAX_EPOCH_DEADLINE_TICKS {
                return Err(format!(
                    "computed epoch deadline ({d} ticks for {ms} ms) exceeds MAX_EPOCH_DEADLINE_TICKS ({MAX_EPOCH_DEADLINE_TICKS})"
                )
                .into());
            }
            return Ok(Some(d));
        }
        Ok(None)
    }
}

impl Drop for EpochRuntime {
    fn drop(&mut self) {
        if let Some(pair) = &self.stop {
            let (lock, cv) = &**pair;
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            cv.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Construct a deterministic [`ExecReceipt`] for `delta == Some(0)` without instantiating Wasm.
pub(crate) fn zero_budget_receipt(ro_tree: &MemTree, policy: &SandboxPolicy) -> ExecReceipt {
    let vfs = MemVfs::new(ro_tree, policy.max_vfs_bytes, policy.max_vfs_inodes);
    ExecReceipt {
        schema: RECEIPT_SCHEMA_V1,
        exit_code: -1,
        termination: TerminationReason::WallTimeExceeded,
        trap_class: TrapClass::WallTimeExceeded,
        fuel_budget: policy.fuel_budget,
        fuel_consumed: 0,
        peak_memory_bytes: 0,
        vfs_bytes_written: 0,
        vfs_inodes_written: 0,
        vfs_diff_counts: VfsDiffCounts::default(),
        stdout: Vec::new(),
        stderr: Vec::new(),
        vfs_diff_sha256: vfs.diff_tar_sha256(),
    }
}

/// Single mandatory constructor for every sandbox [`Store<SandboxStoreState>`].
///
/// Atomically attaches `SandboxLimiter`, instruction fuel, and overflow-safe epoch deadline
/// configuration prior to any Wasm instantiation or invocation.
pub(crate) fn build_sandbox_store(
    engine: &Engine,
    epoch: &EpochRuntime,
    policy: &SandboxPolicy,
    ro_tree: &MemTree,
    stdin: &[u8],
) -> Result<Store<SandboxStoreState>, BoxError> {
    let delta = epoch.resolve_deadline_ticks(policy)?;
    let start_epoch = epoch.current_epoch();
    let deadline_abs = match delta {
        Some(d) => Some(
            start_epoch
                .checked_add(d)
                .ok_or("epoch deadline overflow")?,
        ),
        None => None,
    };

    let state = SandboxStoreState::new(policy, ro_tree, stdin, epoch.counter(), deadline_abs)?;
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limiter);
    store.set_fuel(policy.fuel_budget)?;

    match delta {
        Some(d) => {
            store.set_epoch_deadline(d);
            store.epoch_deadline_trap();
        }
        None => {
            // Never pass u64::MAX (Wasmtime adds current_epoch + delta and overflows!).
            store.set_epoch_deadline(NO_DEADLINE_EPOCH_STEP);
            store.epoch_deadline_callback(|_| Ok(UpdateDeadline::Continue(NO_DEADLINE_EPOCH_STEP)));
        }
    }

    Ok(store)
}

#[cfg(test)]
mod tests {
    use wasmtime::{Engine, Module, Store, UpdateDeadline};

    use super::{EpochMode, EpochRuntime, NO_DEADLINE_EPOCH_STEP};
    use crate::base_wasmtime_config;

    #[test]
    fn no_deadline_continue_callback_rearms_expired_deadline_without_overflow() {
        let engine = Engine::new(&base_wasmtime_config()).expect("engine");
        let epoch = EpochRuntime::new(&engine, EpochMode::Manual).expect("manual epoch");
        // Advance engine epoch before constructing the store.
        epoch.increment_epoch();
        epoch.increment_epoch();
        epoch.increment_epoch();

        let wasm = wat::parse_str(r#"(module (func (export "_start")))"#).expect("wat");
        let module = Module::new(&engine, &wasm).expect("module");

        let mut store = Store::new(&engine, 0u32);
        store.set_fuel(100_000).expect("fuel");
        // Set an already-expired deadline of 0 to force the Continue callback to fire once.
        store.set_epoch_deadline(0);
        store.epoch_deadline_callback(|mut ctx| {
            *ctx.data_mut() += 1;
            Ok(UpdateDeadline::Continue(NO_DEADLINE_EPOCH_STEP))
        });

        let inst = wasmtime::Instance::new(&mut store, &module, &[]).expect("instantiate");
        let start = inst
            .get_typed_func::<(), ()>(&mut store, "_start")
            .expect("_start");
        start
            .call(&mut store, ())
            .expect("Continue(NO_DEADLINE_EPOCH_STEP) must re-arm cleanly without overflow");
        assert_eq!(*store.data(), 1, "callback must fire once to re-arm");
    }
}
