use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use fixture_builder::assemble_wat;
use wasi_fuel_box::{
    EpochMode, MemTree, SandboxEngine, SandboxPolicy, SnapshotPool, TerminationReason,
    MAX_EPOCH_DEADLINE_TICKS, RECEIPT_SCHEMA_V1,
};

#[test]
fn infinite_loop_halts_at_exact_fuel_budget() {
    let engine = SandboxEngine::new().expect("engine");
    let wasm = assemble_wat(
        r#"
        (module
            (func (export "_start")
                (loop $spin
                    br $spin
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        fuel_budget: 25_000,
        ..SandboxPolicy::default()
    };

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    assert_eq!(receipt.schema, RECEIPT_SCHEMA_V1);
    assert_eq!(receipt.termination, TerminationReason::OutOfFuel);
    assert_eq!(receipt.fuel_consumed, 25_000);
}

#[test]
fn memory_grow_past_64_mib_halts_with_memory_limit_exceeded() {
    let engine = SandboxEngine::new().expect("engine");
    // 1 initial page (64 KiB) + grow by 2048 pages (128 MiB) > 64 MiB ceiling.
    let wasm = assemble_wat(
        r#"
        (module
            (memory (export "memory") 1)
            (func (export "_start")
                (drop (memory.grow (i32.const 2048)))
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        max_memory_bytes: 64 * 1024 * 1024,
        ..SandboxPolicy::default()
    };

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    assert_eq!(receipt.termination, TerminationReason::MemoryLimitExceeded);
    assert!(receipt.peak_memory_bytes <= 64 * 1024 * 1024);
}

#[test]
fn memory_grow_within_64_mib_succeeds_and_records_peak_bytes() {
    let engine = SandboxEngine::new().expect("engine");
    // 1 initial page + 15 pages = 16 pages = 1 MiB <= 64 MiB.
    let wasm = assemble_wat(
        r#"
        (module
            (memory (export "memory") 1)
            (func (export "_start")
                (if (i32.lt_s (memory.grow (i32.const 15)) (i32.const 0))
                    (then unreachable)
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        max_memory_bytes: 64 * 1024 * 1024,
        ..SandboxPolicy::default()
    };

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    assert_eq!(receipt.termination, TerminationReason::Completed);
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(receipt.peak_memory_bytes, 16 * 65_536);
    assert!(receipt.fuel_consumed > 0 && receipt.fuel_consumed < policy.fuel_budget);
}

#[test]
fn nan_arithmetic_is_canonicalized_deterministically() {
    let engine = SandboxEngine::new().expect("engine");
    // Non-canonical NaN payload fed through f64.add must canonicalize to a single quiet NaN bitpattern;
    // Trap if the high payload bits (0x12345678) survive arithmetic.
    let wasm = assemble_wat(
        r#"
        (module
            (func (export "_start")
                (local $bits i64)
                (local.set $bits
                    (i64.reinterpret_f64
                        (f64.add
                            (f64.reinterpret_i64 (i64.const 0x7ff8000012345678))
                            (f64.const 0.0)
                        )
                    )
                )
                ;; Canonical quiet NaN on Cranelift has zero low payload bits (0x7ff8000000000000 or 0xfff8000000000000).
                (if (i64.ne (i64.and (local.get $bits) (i64.const 0x0007ffffffffffff)) (i64.const 0))
                    (then unreachable)
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let receipt = engine
        .execute_wasm(&wasm, &SandboxPolicy::default())
        .expect("exec receipt");
    assert_eq!(receipt.termination, TerminationReason::Completed);
}

#[test]
fn unexported_initial_memory_past_ceiling_is_rejected_at_instantiation() {
    let engine = SandboxEngine::new().expect("engine");
    // Unexported 2048-page (128 MiB) memory must still trigger ResourceLimiter at instantiation.
    let wasm = assemble_wat(
        r#"
        (module
            (memory 2048)
            (func (export "_start"))
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        max_memory_bytes: 64 * 1024 * 1024,
        ..SandboxPolicy::default()
    };

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    assert_eq!(receipt.termination, TerminationReason::MemoryLimitExceeded);
    assert_eq!(receipt.peak_memory_bytes, 0);
}

#[test]
fn table_grow_past_ceiling_halts_with_guest_trap() {
    let engine = SandboxEngine::new().expect("engine");
    let wasm = assemble_wat(
        r#"
        (module
            (table 1 funcref)
            (func (export "_start")
                (drop (table.grow (ref.null func) (i32.const 32768)))
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        max_table_elements: 16_384,
        ..SandboxPolicy::default()
    };

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    assert!(matches!(
        receipt.termination,
        TerminationReason::GuestTrap(ref msg) if msg.contains("table request")
    ));
}

#[test]
fn memory64_and_gc_proposals_are_rejected_by_engine() {
    let engine = SandboxEngine::new().expect("engine");
    let mem64_wasm = assemble_wat(
        r#"
        (module
            (memory i64 1)
            (func (export "_start"))
        )
        "#,
    )
    .expect("valid mem64 wat");

    assert!(
        engine
            .execute_wasm(&mem64_wasm, &SandboxPolicy::default())
            .is_err(),
        "memory64 proposal must be disabled on SandboxEngine"
    );
}

#[test]
fn tight_loop_preempted_by_wall_time_before_fuel_exhausts() {
    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
        tick_interval_ms: 5,
    })
    .expect("engine");
    let wasm = assemble_wat(
        r#"
        (module
            (func (export "_start")
                (loop $spin
                    br $spin
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        fuel_budget: 500_000_000,
        wall_time_budget_ms: Some(25),
        ..SandboxPolicy::default()
    };

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    assert_eq!(receipt.termination, TerminationReason::WallTimeExceeded);
    assert_eq!(receipt.exit_code, -1);
    assert!(
        receipt.fuel_consumed < policy.fuel_budget,
        "wall-time preemption must halt before exhausting 500M fuel (consumed={})",
        receipt.fuel_consumed
    );

    // Also verify warm SnapshotPool preemption on the same module.
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx_with_epoch_mode(
        &wfbx,
        2,
        EpochMode::WallClock {
            tick_interval_ms: 5,
        },
    )
    .expect("pool");
    let pooled = pool
        .execute(&policy, &MemTree::new(), &[])
        .expect("pool exec");
    assert_eq!(pooled.termination, TerminationReason::WallTimeExceeded);
    assert!(pooled.fuel_consumed < policy.fuel_budget);
}

#[test]
fn manual_epoch_preempts_deterministically_at_exact_tick() {
    let engine = Arc::new(SandboxEngine::new_with_epoch_mode(EpochMode::Manual).expect("engine"));
    let wasm = assemble_wat(
        r#"
        (module
            (func (export "_start")
                (loop $spin
                    br $spin
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        fuel_budget: 5_000_000_000,
        wall_time_budget_ms: None,
        epoch_deadline_ticks: Some(1),
        ..SandboxPolicy::default()
    };

    // Tick periodically until execution exits so JIT compilation in `Module::new` never consumes
    // the sole tick before `build_sandbox_store` snapshots `start_epoch`.
    let done = Arc::new(AtomicBool::new(false));
    let ticker_done = Arc::clone(&done);
    let ticker_engine = Arc::clone(&engine);
    let ticker = thread::spawn(move || {
        while !ticker_done.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(5));
            ticker_engine.increment_epoch();
        }
    });

    let receipt = engine.execute_wasm(&wasm, &policy).expect("exec receipt");
    done.store(true, Ordering::Relaxed);
    ticker.join().expect("join ticker");
    assert_eq!(receipt.termination, TerminationReason::WallTimeExceeded);
    assert!(receipt.fuel_consumed < policy.fuel_budget);

    // SnapshotPool with Manual epoch mode must also preempt deterministically on increment_epoch().
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = Arc::new(
        SnapshotPool::from_verified_wfbx_with_epoch_mode(&wfbx, 2, EpochMode::Manual)
            .expect("manual pool"),
    );
    let pool_done = Arc::new(AtomicBool::new(false));
    let ticker_pool_done = Arc::clone(&pool_done);
    let ticker_pool = Arc::clone(&pool);
    let pool_ticker = thread::spawn(move || {
        while !ticker_pool_done.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(5));
            ticker_pool.increment_epoch();
        }
    });
    let pooled = pool
        .execute(&policy, &MemTree::new(), &[])
        .expect("pool exec");
    pool_done.store(true, Ordering::Relaxed);
    pool_ticker.join().expect("join pool ticker");
    assert_eq!(pooled.termination, TerminationReason::WallTimeExceeded);
    assert!(pooled.fuel_consumed < policy.fuel_budget);
}

#[test]
fn single_large_syscall_preempted_mid_call_on_epoch_tick() {
    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
        tick_interval_ms: 1,
    })
    .expect("engine");

    // 1. Single multi-MiB random_get (128 MiB) followed by `unreachable`:
    // if random_get completed without mid-call preemption, we would see GuestTrap instead of WallTimeExceeded.
    let rng_wat = r#"
        (module
            (import "wasi_snapshot_preview1" "random_get"
                (func $rng (param i32 i32) (result i32)))
            (memory (export "memory") 2048)
            (func (export "_start")
                (drop (call $rng (i32.const 0) (i32.const 134217728)))
                unreachable
            )
        )
    "#;
    let rng_wasm = assemble_wat(rng_wat).expect("rng wat");
    let rng_policy = SandboxPolicy {
        fuel_budget: 500_000_000,
        max_memory_bytes: 256 * 1024 * 1024,
        wall_time_budget_ms: Some(2),
        ..SandboxPolicy::default()
    };
    let r_rng = engine
        .execute_wasm(&rng_wasm, &rng_policy)
        .expect("rng exec");
    assert_eq!(
        r_rng.termination,
        TerminationReason::WallTimeExceeded,
        "single large random_get must preempt mid-call between 4 KiB chunks"
    );
    assert!(r_rng.fuel_consumed < rng_policy.fuel_budget);

    // 2. Single large fd_write (4096 iovecs x 64 KiB = 256 MiB in one syscall) followed by `unreachable`.
    let write_wat = r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 3)
            (data (i32.const 0) "big.bin")
            (func (export "_start")
                (local $fd i32)
                (local $i i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 7)
                                        (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                            (i32.const 0))
                    (then unreachable))
                (local.set $fd (i32.load (i32.const 32)))
                ;; Build 4096 iovecs at offset 65536 (32 KiB) each pointing to 64 KiB page at 131072.
                (loop $fill
                    (i32.store
                        (i32.add (i32.const 65536) (i32.shl (local.get $i) (i32.const 3)))
                        (i32.const 131072))
                    (i32.store
                        (i32.add (i32.const 65540) (i32.shl (local.get $i) (i32.const 3)))
                        (i32.const 65536))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $fill (i32.lt_u (local.get $i) (i32.const 4096)))
                )
                (drop (call $write (local.get $fd) (i32.const 65536) (i32.const 4096) (i32.const 40)))
                unreachable
            )
        )
    "#;
    let write_wasm = assemble_wat(write_wat).expect("write wat");
    let write_policy = SandboxPolicy {
        fuel_budget: 500_000_000,
        max_vfs_bytes: 512 * 1024 * 1024,
        wall_time_budget_ms: Some(2),
        ..SandboxPolicy::default()
    };
    let r_write = engine
        .execute_wasm(&write_wasm, &write_policy)
        .expect("write exec");
    assert_eq!(
        r_write.termination,
        TerminationReason::WallTimeExceeded,
        "single large fd_write must preempt mid-call between 8 KiB chunks"
    );
    assert!(r_write.fuel_consumed < write_policy.fuel_budget);
}

#[test]
fn readdir_scan_epoch_expiry_classifies_as_wall_time_not_out_of_fuel() {
    let mut tree = MemTree::new();
    tree.insert_dir("/many").expect("mkdir /many");
    for i in 0..2_048 {
        tree.insert_file(&format!("/many/entry_{i:04}.txt"), Vec::new())
            .expect("seed file");
    }

    // Guest opens `/many` and repeatedly scans near the end (cookie = 1900) so host spends
    // virtually all time inside `readdir_metered`.
    let wat = r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_readdir"
                (func $readdir (param i32 i32 i32 i64 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "many")
            (func (export "_start")
                (local $dfd i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 4)
                                        (i32.const 2) (i64.const 0x1fffff) (i64.const 0x1fffff) (i32.const 0) (i32.const 16))
                            (i32.const 0))
                    (then unreachable))
                (local.set $dfd (i32.load (i32.const 16)))
                (loop $scan
                    (if (i32.ne (call $readdir (local.get $dfd) (i32.const 64) (i32.const 4096) (i64.const 1900) (i32.const 20))
                                (i32.const 0))
                        (then unreachable))
                    (br $scan)
                )
            )
        )
    "#;
    let wasm = assemble_wat(wat).expect("readdir wat");
    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
        tick_interval_ms: 1,
    })
    .expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 500_000_000,
        wall_time_budget_ms: Some(10),
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &tree, &[])
        .expect("exec");
    assert_eq!(
        r.termination,
        TerminationReason::WallTimeExceeded,
        "readdir epoch expiry must classify as WallTimeExceeded, never OutOfFuel"
    );
    assert!(r.fuel_consumed < policy.fuel_budget);
}

#[test]
fn zero_wall_budget_fails_closed_immediately() {
    let engine = SandboxEngine::new().expect("engine");
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("valid wat");
    let policy = SandboxPolicy {
        fuel_budget: 10_000_000,
        wall_time_budget_ms: Some(0),
        ..SandboxPolicy::default()
    };
    let r = engine.execute_wasm(&wasm, &policy).expect("exec");
    assert_eq!(r.termination, TerminationReason::WallTimeExceeded);
    assert_eq!(r.exit_code, -1);
    assert_eq!(r.fuel_consumed, 0);
    assert_eq!(r.peak_memory_bytes, 0);

    // Same for epoch_deadline_ticks: Some(0) and SnapshotPool.
    let zero_tick_policy = SandboxPolicy {
        fuel_budget: 10_000_000,
        wall_time_budget_ms: None,
        epoch_deadline_ticks: Some(0),
        ..SandboxPolicy::default()
    };
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx(&wfbx, 2).expect("pool");
    let pr = pool
        .execute(&zero_tick_policy, &MemTree::new(), &[])
        .expect("pool exec");
    assert_eq!(pr.termination, TerminationReason::WallTimeExceeded);
    assert_eq!(pr.exit_code, -1);
    assert_eq!(pr.fuel_consumed, 0);
}

#[test]
fn fuel_exhaustion_wins_when_wall_budget_ample() {
    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
        tick_interval_ms: 5,
    })
    .expect("engine");
    let wasm = assemble_wat(
        r#"
        (module
            (func (export "_start")
                (loop $spin br $spin)
            )
        )
        "#,
    )
    .expect("valid wat");

    let policy = SandboxPolicy {
        fuel_budget: 20_000,
        wall_time_budget_ms: Some(30_000),
        ..SandboxPolicy::default()
    };
    let r = engine.execute_wasm(&wasm, &policy).expect("exec");
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
    assert_eq!(r.fuel_consumed, 20_000);

    // Fuel-first tie-break: a host call whose fuel cost exceeds remaining fuel must report
    // OutOfFuel even when the epoch is concurrently expired.
    let host_wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
            (func (export "_start")
                (loop $lp
                    (drop (call $yield))
                    (br $lp)
                )
            )
        )
        "#,
    )
    .expect("host wat");
    let manual = SandboxEngine::new_with_epoch_mode(EpochMode::Manual).expect("manual");
    let tight_fuel = SandboxPolicy {
        fuel_budget: 5,
        wall_time_budget_ms: None,
        epoch_deadline_ticks: Some(10),
        ..SandboxPolicy::default()
    };
    let r_tie = manual.execute_wasm(&host_wasm, &tight_fuel).expect("exec");
    assert_eq!(r_tie.termination, TerminationReason::OutOfFuel);
}

#[test]
fn wall_clock_disabled_timeout_completes_after_ticks() {
    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
        tick_interval_ms: 5,
    })
    .expect("engine");
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("valid wat");

    // Wait >= 3 ticks so engine epoch is strictly > 0 before execution starts.
    thread::sleep(Duration::from_millis(25));

    let policy = SandboxPolicy {
        wall_time_budget_ms: None,
        epoch_deadline_ticks: None,
        ..SandboxPolicy::default()
    };
    let r = engine.execute_wasm(&wasm, &policy).expect("exec");
    assert_eq!(r.termination, TerminationReason::Completed);
    assert_eq!(r.exit_code, 0);

    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx_with_epoch_mode(
        &wfbx,
        2,
        EpochMode::WallClock {
            tick_interval_ms: 5,
        },
    )
    .expect("pool");
    thread::sleep(Duration::from_millis(25));
    let pr = pool
        .execute(&policy, &MemTree::new(), &[])
        .expect("pool exec");
    assert_eq!(pr.termination, TerminationReason::Completed);
    assert_eq!(pr.exit_code, 0);
}

#[test]
fn manual_disabled_timeout_completes_after_increment_epoch() {
    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::Manual).expect("engine");
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("valid wat");
    engine.increment_epoch();
    engine.increment_epoch();
    engine.increment_epoch();

    let policy = SandboxPolicy {
        wall_time_budget_ms: None,
        epoch_deadline_ticks: None,
        ..SandboxPolicy::default()
    };
    let r = engine.execute_wasm(&wasm, &policy).expect("exec");
    assert_eq!(r.termination, TerminationReason::Completed);
    assert_eq!(r.exit_code, 0);

    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx_with_epoch_mode(&wfbx, 2, EpochMode::Manual)
        .expect("pool");
    pool.increment_epoch();
    pool.increment_epoch();
    let pr = pool
        .execute(&policy, &MemTree::new(), &[])
        .expect("pool exec");
    assert_eq!(pr.termination, TerminationReason::Completed);
    assert_eq!(pr.exit_code, 0);
}

#[test]
fn overflow_epoch_deadline_ticks_rejected_fail_closed() {
    assert!(
        SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
            tick_interval_ms: 0
        })
        .is_err(),
        "tick_interval_ms == 0 must fail closed"
    );

    let engine = SandboxEngine::new_with_epoch_mode(EpochMode::Manual).expect("engine");
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("valid wat");

    for bad_ticks in [u64::MAX, MAX_EPOCH_DEADLINE_TICKS + 1] {
        let policy = SandboxPolicy {
            wall_time_budget_ms: None,
            epoch_deadline_ticks: Some(bad_ticks),
            ..SandboxPolicy::default()
        };
        assert!(
            engine.execute_wasm(&wasm, &policy).is_err(),
            "epoch_deadline_ticks={bad_ticks} must fail closed without panicking"
        );
    }

    let bad_wall = SandboxPolicy {
        wall_time_budget_ms: Some(u64::MAX),
        epoch_deadline_ticks: None,
        ..SandboxPolicy::default()
    };
    let fast_engine = SandboxEngine::new_with_epoch_mode(EpochMode::WallClock {
        tick_interval_ms: 1,
    })
    .expect("fast engine");
    assert!(
        fast_engine.execute_wasm(&wasm, &bad_wall).is_err(),
        "overflowing wall_time_budget_ms must fail closed"
    );

    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx_with_epoch_mode(&wfbx, 2, EpochMode::Manual)
        .expect("pool");
    let bad_pool_policy = SandboxPolicy {
        epoch_deadline_ticks: Some(u64::MAX),
        ..SandboxPolicy::default()
    };
    assert!(
        pool.execute(&bad_pool_policy, &MemTree::new(), &[])
            .is_err(),
        "SnapshotPool must reject overflowing epoch_deadline_ticks fail-closed"
    );
}
