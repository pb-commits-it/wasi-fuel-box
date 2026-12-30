use std::time::Instant;

use fixture_builder::assemble_wat;
use wasi_fuel_box::snapshot::{WfbxHeader, WfbxVerifyError, WASMTIME_ABI_VERSION};
use wasi_fuel_box::{MemTree, SandboxPolicy, SnapshotPool, TerminationReason};

const WIZER_INIT_WAT: &str = r#"
(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (global $ready (mut i32) (i32.const 0))

    ;; Pre-compute sum_{k=1..500} k = 125250 into linear memory offset 256 at prewarm time.
    (func (export "_initialize")
        (local $k i32)
        (local $acc i32)
        (local.set $k (i32.const 1))
        (block $done
            (loop $lp
                (br_if $done (i32.gt_u (local.get $k) (i32.const 500)))
                (local.set $acc (i32.add (local.get $acc) (local.get $k)))
                (local.set $k (i32.add (local.get $k) (i32.const 1)))
                (br $lp)
            )
        )
        (i32.store (i32.const 256) (local.get $acc))
        (global.set $ready (i32.const 1))
    )

    (func (export "_start")
        ;; Verify Wizer snapshot preserved both global $ready and linear memory[256],
        ;; and verify CoW slot reset keeps linear memory[512] == 0 across runs!
        (if (i32.ne (global.get $ready) (i32.const 1)) (then unreachable))
        (if (i32.ne (i32.load (i32.const 256)) (i32.const 125250)) (then unreachable))
        (if (i32.ne (i32.load (i32.const 512)) (i32.const 0)) (then unreachable))

        ;; Dirty memory[512] during execution to verify PoolingAllocationConfig CoW resets it next run.
        (i32.store (i32.const 512) (i32.const 0xdeadbeef))

        ;; Emit 4-byte little-endian precomputed sum to stdout.
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (i32.const 4))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
    )
)
"#;

#[test]
fn payload_single_bit_flip_and_engine_config_mutation_are_rejected_before_deserialize() {
    let wasm = assemble_wat(WIZER_INIT_WAT).expect("valid wat");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, Some("_initialize")).expect("prewarm");
    assert_eq!(&wfbx[..5], b"WFBX\x01");

    let hdr = WfbxHeader::parse(&wfbx).expect("parse header");

    // 1. Flip 1 bit in cwasm_payload -> deterministic PayloadHashMismatch prior to deserialize.
    let mut bit_flipped = wfbx.clone();
    let last_idx = bit_flipped.len() - 1;
    bit_flipped[last_idx] ^= 0x01;
    let err_payload = match SnapshotPool::from_verified_wfbx(&bit_flipped, 4) {
        Ok(_) => panic!("tampered payload must be rejected"),
        Err(e) => e,
    };
    assert_eq!(
        err_payload.downcast_ref::<WfbxVerifyError>(),
        Some(&WfbxVerifyError::PayloadHashMismatch)
    );

    // 2. Mutate 1 bit in engine_config_sha256 -> deterministic EngineConfigMismatch prior to deserialize.
    let mut cfg_tampered = wfbx.clone();
    cfg_tampered[hdr.engine_config_sha256_offset] ^= 0x80;
    let err_cfg = match SnapshotPool::from_verified_wfbx(&cfg_tampered, 4) {
        Ok(_) => panic!("tampered engine_config_sha256 must be rejected"),
        Err(e) => e,
    };
    assert_eq!(
        err_cfg.downcast_ref::<WfbxVerifyError>(),
        Some(&WfbxVerifyError::EngineConfigMismatch)
    );

    // 3. Mutate 1 byte in target_triple_ascii -> deterministic AbiMismatch prior to deserialize.
    let mut abi_tampered = wfbx;
    abi_tampered[7] ^= 0x01;
    let err_abi = match SnapshotPool::from_verified_wfbx(&abi_tampered, 4) {
        Ok(_) => panic!("tampered ABI/target triple must be rejected"),
        Err(e) => e,
    };
    assert_eq!(
        err_abi.downcast_ref::<WfbxVerifyError>(),
        Some(&WfbxVerifyError::AbiMismatch)
    );
}

#[test]
fn verified_pool_restores_wizer_state_under_3ms_with_clean_cow_reset() {
    let wasm = assemble_wat(WIZER_INIT_WAT).expect("valid wat");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, Some("_initialize")).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx(&wfbx, 4).expect("verified pool");
    let policy = SandboxPolicy::default();
    let tree = MemTree::new();

    // Warmup slot + verify 32 back-to-back CoW slot reuses reset dirty memory[512] cleanly.
    let _ = pool.execute(&policy, &tree, &[]).expect("warmup");
    let mut us_samples = Vec::with_capacity(32);
    for _ in 0..32 {
        let t0 = Instant::now();
        let r = pool.execute(&policy, &tree, &[]).expect("pooled execute");
        us_samples.push(t0.elapsed().as_micros());
        assert_eq!(r.termination, TerminationReason::Completed);
        assert_eq!(r.stdout, 125_250u32.to_le_bytes());
    }
    us_samples.sort_unstable();
    let p50_us = us_samples[16];
    assert!(
        p50_us < 3_000,
        "expected <3000 us median warm CoW restore, got {p50_us} us"
    );
}

#[test]
fn hmac_authenticated_wfbx_blocks_forged_sha256_envelopes() {
    let wasm = assemble_wat(WIZER_INIT_WAT).expect("valid wat");
    let key_a = [0x42u8; 32];
    let key_b = [0x99u8; 32];
    let signed = SnapshotPool::prewarm_wasm_hmac(&wasm, Some("_initialize"), &key_a).expect("hmac");

    let wrong = match SnapshotPool::from_hmac_verified_wfbx(&signed, 2, &key_b) {
        Ok(_) => panic!("wrong HMAC key must fail"),
        Err(e) => e,
    };
    assert_eq!(
        wrong.downcast_ref::<WfbxVerifyError>(),
        Some(&WfbxVerifyError::HmacTagMismatch)
    );

    let pool = SnapshotPool::from_hmac_verified_wfbx(&signed, 2, &key_a).expect("valid hmac");
    let r = pool
        .execute(&SandboxPolicy::default(), &MemTree::new(), &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::Completed);
}

#[test]
fn runaway_wizer_initializer_is_rejected_by_metered_prewarm_guard() {
    // 60M loop iterations in _initialize exceeds PREWARM_INIT_FUEL_BUDGET (25M) and must be
    // rejected before Wizer runs unmetered.
    let runaway_wat = r#"
    (module
        (func (export "_initialize")
            (local $i i32)
            (loop $lp
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br_if $lp (i32.lt_u (local.get $i) (i32.const 60000000)))
            )
        )
        (func (export "_start"))
    )
    "#;
    let wasm = assemble_wat(runaway_wat).expect("valid wat");
    assert!(
        SnapshotPool::prewarm_wasm(&wasm, Some("_initialize")).is_err(),
        "runaway _initialize must be stopped by metered prewarm guard"
    );

    // Oversized memory.grow (512 MiB > 256 MiB pool ceiling) during _initialize must also fail.
    let oom_init_wat = r#"
    (module
        (memory (export "memory") 1)
        (func (export "_initialize")
            (drop (memory.grow (i32.const 8192)))
        )
        (func (export "_start"))
    )
    "#;
    let oom_wasm = assemble_wat(oom_init_wat).expect("valid oom wat");
    assert!(
        SnapshotPool::prewarm_wasm(&oom_wasm, Some("_initialize")).is_err(),
        "oversized memory.grow in _initialize must be rejected"
    );
}

#[test]
fn nan_divergent_wizer_initializer_is_caught_by_aligned_dry_run() {
    // Regression: dry-run Config must match Wizer's floating-point/NaN semantics so an initializer
    // cannot detect canonicalized NaN (0x7fc00000), exit early in the dry-run, and spin in Wizer::run.
    let divergent_wat = r#"
    (module
        (global $zero (mut f32) (f32.const 0.0))
        (func (export "_initialize")
            (local $bits i32)
            (local $i i32)
            (local.set $bits (i32.reinterpret_f32 (f32.div (global.get $zero) (global.get $zero))))
            (if (i32.ne (local.get $bits) (i32.const 0x7fc00000))
                (then
                    (loop $lp
                        (local.set $i (i32.add (local.get $i) (i32.const 1)))
                        (br_if $lp (i32.lt_u (local.get $i) (i32.const 60000000)))
                    )
                )
            )
        )
        (func (export "_start"))
    )
    "#;
    let wasm = assemble_wat(divergent_wat).expect("valid wat");
    assert!(
        SnapshotPool::prewarm_wasm(&wasm, Some("_initialize")).is_err(),
        "NaN-branching runaway _initialize must be caught by Wizer-aligned dry-run"
    );
}

#[test]
fn wfbx_abi_version_matches_exact_cargo_pin_and_lockfile() {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let root = manifest_dir
        .parent()
        .expect("crates/ parent")
        .parent()
        .expect("workspace root");
    let cargo_toml =
        std::fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
    let pinned_ver = cargo_toml
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("wasmtime")?;
            let rest = rest.trim_start().strip_prefix('=')?;
            let val = rest.trim().trim_matches('"');
            Some(val.to_owned())
        })
        .expect("workspace Cargo.toml must declare wasmtime dependency");

    let exact_ver = pinned_ver.strip_prefix('=').unwrap_or_else(|| {
        panic!(
            "workspace Cargo.toml must pin exact wasmtime version (`=...`), found `{pinned_ver}`"
        )
    });

    assert_eq!(
        WASMTIME_ABI_VERSION, exact_ver,
        "WASMTIME_ABI_VERSION must match exact Cargo.toml pin"
    );

    let cargo_lock =
        std::fs::read_to_string(root.join("Cargo.lock")).expect("read workspace Cargo.lock");
    let mut in_wasmtime_pkg = false;
    let mut lock_ver: Option<String> = None;
    for line in cargo_lock.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            in_wasmtime_pkg = false;
        } else if trimmed == r#"name = "wasmtime""# {
            in_wasmtime_pkg = true;
        } else if in_wasmtime_pkg {
            if let Some(rest) = trimmed.strip_prefix("version = ") {
                lock_ver = Some(rest.trim_matches('"').to_owned());
                break;
            }
        }
    }
    assert_eq!(
        lock_ver.as_deref(),
        Some(exact_ver),
        "Cargo.lock wasmtime version must match exact Cargo.toml pin"
    );

    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("valid wat");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let hdr = WfbxHeader::parse(&wfbx).expect("parse header");
    let expected_prefix = format!("wasmtime-{exact_ver}|");
    assert!(
        hdr.target_triple_ascii.starts_with(&expected_prefix),
        "WfbxHeader target_triple_ascii `{}` must start with `{expected_prefix}`",
        hdr.target_triple_ascii
    );
}

#[test]
fn v1_engine_config_without_epoch_rejected_before_deserialize() {
    use sha2::{Digest, Sha256};

    let wasm = assemble_wat(WIZER_INIT_WAT).expect("valid wat");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, Some("_initialize")).expect("prewarm");
    let hdr = WfbxHeader::parse(&wfbx).expect("parse header");

    // Compute exact v0.1 engine-config/v1 digest (lacking `,epoch=1`) and stamp it into the header.
    let mut h = Sha256::new();
    h.update(b"wasi-fuel-box/engine-config/v1|");
    h.update(hdr.target_triple_ascii.as_bytes());
    h.update(wasi_fuel_box::MAX_WASM_STACK_BYTES.to_le_bytes());
    h.update((256usize * 1024 * 1024).to_le_bytes());
    h.update(65_536usize.to_le_bytes());
    h.update(
        b"|fuel=1,nan_canon=1,threads=0,relaxed_simd=0,multi_mem=0,mem64=0,gc=0,funcref=0,custom_page=0,wide_arith=0,component=0",
    );
    let legacy_v1_cfg_sha: [u8; 32] = h.finalize().into();

    let mut stale_v1 = wfbx.clone();
    stale_v1[hdr.engine_config_sha256_offset..hdr.payload_sha256_offset]
        .copy_from_slice(&legacy_v1_cfg_sha);

    let err = match SnapshotPool::from_verified_wfbx(&stale_v1, 2) {
        Ok(_) => panic!("stale v0.1 engine-config/v1 WFBX must fail closed before deserialize"),
        Err(e) => e,
    };
    assert_eq!(
        err.downcast_ref::<WfbxVerifyError>(),
        Some(&WfbxVerifyError::EngineConfigMismatch)
    );
}
