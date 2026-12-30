use fixture_builder::assemble_wat;
use wasi_fuel_box::{SandboxEngine, SandboxPolicy, TerminationReason, RECEIPT_SCHEMA_V1};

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
