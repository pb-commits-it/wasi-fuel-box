use std::sync::Arc;
use std::thread;
use std::time::Instant;

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use fixture_builder::{assemble_wat, compile_rust_wasi};
use wasi_fuel_box::{
    CapabilityPolicy, MemTree, PathQuotaRule, SandboxEngine, SandboxPolicy, SnapshotPool,
    TerminationReason,
};

/// v0.1 recorded CPU baselines on AMD Ryzen 7 9700X (used for v0.2/v0.1 regression ratio logging).
const V01_WAT_P50_US: f64 = 5.34;
const V01_STD_P50_US: f64 = 15.10;
const V01_STD_1T_SPS: f64 = 66_314.0;
const V01_STD_8T_SPS: f64 = 196_430.0;

/// Compact WASI tool module with Wizer `_initialize` lookup-table precomputation,
/// `VirtualClock` + `ChaCha20` reads, CoW `MemVfs` read/write, and `stdout` receipt output.
const BENCH_AGENT_WAT: &str = r#"
(module
    (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "random_get" (func $rng (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (memory (export "memory") 2)
    (global $inited (mut i32) (i32.const 0))
    (data (i32.const 32) "in/task.txt")
    (data (i32.const 64) "out.bin")

    (func $init_lut
        (local $i i32)
        (loop $lp
            (i32.store (i32.add (i32.const 1024) (i32.shl (local.get $i) (i32.const 2)))
                       (i32.mul (local.get $i) (i32.const 2654435761)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $lp (i32.lt_u (local.get $i) (i32.const 256)))
        )
        (global.set $inited (i32.const 1))
    )
    (func (export "_initialize") (call $init_lut))
    (func (export "_start")
        (local $rfd i32)
        (local $wfd i32)
        (if (i32.eqz (global.get $inited)) (then (call $init_lut)))
        (drop (call $clock (i32.const 1) (i64.const 0) (i32.const 256)))
        (drop (call $rng (i32.const 264) (i32.const 16)))
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 11)
                          (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 96)))
        (local.set $rfd (i32.load (i32.const 96)))
        (i32.store (i32.const 0) (i32.const 280))
        (i32.store (i32.const 4) (i32.const 40))
        (drop (call $read (local.get $rfd) (i32.const 0) (i32.const 1) (i32.const 100)))
        (drop (call $close (local.get $rfd)))
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 7)
                          (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 104)))
        (local.set $wfd (i32.load (i32.const 104)))
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (i32.const 64))
        (drop (call $write (local.get $wfd) (i32.const 0) (i32.const 1) (i32.const 108)))
        (drop (call $close (local.get $wfd)))
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (i32.const 8))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 112)))
    )
)
"#;

/// Full `rustc --target wasm32-wasip1` Rust `std` guest exercising allocator, `std::fs`, and `std::time`.
const RUST_STD_GUEST_RS: &str = r#"
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let payload = fs::read("/in/task.txt").expect("read /in/task.txt");
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let checksum: u64 = payload.iter().fold(0u64, |a, &b| a.wrapping_mul(131).wrapping_add(b as u64));
    let report = format!("n={} sum={checksum:016x} ts={ts}\n", payload.len());
    fs::write("/out.txt", report.as_bytes()).expect("write /out.txt");
    print!("{checksum:016x}");
}
"#;

fn bench_tree() -> MemTree {
    let mut tree = MemTree::new();
    tree.insert_file(
        "/in/task.txt",
        b"deterministic-sandbox-benchmark-payload!".to_vec(),
    )
    .expect("seed tree");
    tree
}

fn measure_percentiles_and_sps<F>(mut run_one: F) -> (f64, f64, f64, f64)
where
    F: FnMut(),
{
    run_one();
    let mut samples_ns = Vec::with_capacity(2_000);
    let wall_start = Instant::now();
    for _ in 0..2_000 {
        let t0 = Instant::now();
        run_one();
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-9);
    samples_ns.sort_unstable();
    (
        samples_ns[1_000] as f64 / 1_000.0,
        samples_ns[1_900] as f64 / 1_000.0,
        samples_ns[1_980] as f64 / 1_000.0,
        2_000.0 / wall_secs,
    )
}

fn measure_8t_512_sps(pool: &Arc<SnapshotPool>, policy: &SandboxPolicy, tree: &MemTree) -> f64 {
    let wall_start = Instant::now();
    thread::scope(|s| {
        for _ in 0..8 {
            let p = pool;
            s.spawn(move || {
                for _ in 0..64 {
                    let r = p.execute(policy, tree, b"in").expect("mt std");
                    assert_eq!(r.termination, TerminationReason::Completed);
                    black_box(r.fuel_consumed);
                }
            });
        }
    });
    512.0 / wall_start.elapsed().as_secs_f64().max(1e-9)
}

fn v02_capability_policy() -> CapabilityPolicy {
    let mut caps = CapabilityPolicy {
        read_only_mounts: vec!["/in".to_string()],
        path_quotas: vec![PathQuotaRule {
            glob: "out*".to_string(),
            max_bytes: 65_536,
            max_inodes: 8,
        }],
        ..CapabilityPolicy::default()
    };
    caps.env_allowlist.insert("MODE".to_string());
    caps.with_filtered_env([("MODE".to_string(), "v02".to_string())])
        .expect("valid v0.2 benchmark capability policy");
    caps
}

fn bench_sandbox_pool(c: &mut Criterion) {
    let wat_wasm = assemble_wat(BENCH_AGENT_WAT).expect("valid bench wat");
    let wat_wfbx = SnapshotPool::prewarm_wasm(&wat_wasm, Some("_initialize")).expect("prewarm wat");
    let wat_pool = SnapshotPool::from_verified_wfbx(&wat_wfbx, 4).expect("wat pool");

    let std_wasm =
        compile_rust_wasi("bench_rust_std", RUST_STD_GUEST_RS, false).expect("compile std wasm");
    let std_wfbx = SnapshotPool::prewarm_wasm(&std_wasm, None).expect("prewarm std wasm");
    let std_pool_1 = SnapshotPool::from_verified_wfbx(&std_wfbx, 4).expect("std pool 1");
    let std_pool_8 = Arc::new(SnapshotPool::from_verified_wfbx(&std_wfbx, 16).expect("std pool 8"));

    let cold_engine = SandboxEngine::new().expect("cold engine");
    let tree = Arc::new(bench_tree());
    let policy = Arc::new(SandboxPolicy {
        rng_seed: [0x5a; 32],
        ..SandboxPolicy::default()
    });
    let v02_policy = Arc::new(SandboxPolicy {
        rng_seed: [0x5a; 32],
        capabilities: v02_capability_policy(),
        ..SandboxPolicy::default()
    });

    let (wat_p50, wat_p95, wat_p99, wat_1t_sps) = measure_percentiles_and_sps(|| {
        let r = wat_pool.execute(&policy, &tree, b"in").expect("wat sample");
        assert_eq!(r.termination, TerminationReason::Completed);
        black_box(r.vfs_diff_sha256);
    });
    let (std_p50, std_p95, std_p99, std_1t_sps) = measure_percentiles_and_sps(|| {
        let r = std_pool_1
            .execute(&policy, &tree, b"in")
            .expect("std sample");
        assert_eq!(r.termination, TerminationReason::Completed);
        black_box(r.vfs_diff_sha256);
    });
    let (v02_p50, v02_p95, v02_p99, v02_1t_sps) = measure_percentiles_and_sps(|| {
        let (r, diff) = std_pool_1
            .execute_with_diff(&v02_policy, &tree, b"in")
            .expect("v02 policy sample");
        assert_eq!(r.termination, TerminationReason::Completed);
        assert_eq!(diff.counts.created, 1);
        let json = r.to_run_receipt().to_json().expect("v2 receipt json");
        black_box(json.len());
    });
    let std_8t_sps = measure_8t_512_sps(&std_pool_8, &policy, &tree);

    assert!(
        wat_p50 < 3_000.0 && std_p50 < 3_000.0 && v02_p50 < 3_000.0,
        "warm CoW median restore exceeded 3 ms ceiling: wat={wat_p50:.2}us std={std_p50:.2}us v02={v02_p50:.2}us"
    );
    assert!(
        wat_1t_sps > 300.0 && std_1t_sps > 300.0 && v02_1t_sps > 300.0 && std_8t_sps > 300.0,
        "warm pool throughput fell below 300 sandboxes/s SLA: wat={wat_1t_sps:.1} std1t={std_1t_sps:.1} v02={v02_1t_sps:.1} std8t={std_8t_sps:.1}"
    );
    eprintln!(
        "[wasi-fuel-box/dist] n=2000 \
         wat_wizer_us=(p50={wat_p50:.2},p95={wat_p95:.2},p99={wat_p99:.2},ratio_v02_v01={:.2}x,sps={wat_1t_sps:.0}) \
         rust_std_us=(p50={std_p50:.2},p95={std_p95:.2},p99={std_p99:.2},ratio_v02_v01={:.2}x,sps={std_1t_sps:.0},sps_ratio={:.2}x) \
         rust_std_v02_policy_us=(p50={v02_p50:.2},p95={v02_p95:.2},p99={v02_p99:.2},sps={v02_1t_sps:.0}) \
         rust_std_8t_x512=(sps={std_8t_sps:.0},sps_ratio={:.2}x) \
         std_wasm_bytes={} std_wfbx_bytes={}",
        wat_p50 / V01_WAT_P50_US,
        std_p50 / V01_STD_P50_US,
        std_1t_sps / V01_STD_1T_SPS,
        std_8t_sps / V01_STD_8T_SPS,
        std_wasm.len(),
        std_wfbx.len(),
    );

    let mut group = c.benchmark_group("sandbox_lifecycle");
    group.throughput(Throughput::Elements(1));
    group.bench_function("rust_std_cold_jit_compile_1t", |b| {
        b.iter(|| {
            let r = cold_engine
                .execute_with_vfs(black_box(&std_wasm), &policy, &tree, b"in")
                .expect("cold std");
            assert_eq!(r.termination, TerminationReason::Completed);
            black_box(r.vfs_diff_sha256)
        });
    });
    group.bench_function("rust_std_warm_wfbx_cow_1t", |b| {
        b.iter(|| {
            let r = std_pool_1
                .execute(black_box(&policy), &tree, b"in")
                .expect("warm std");
            assert_eq!(r.termination, TerminationReason::Completed);
            black_box(r.vfs_diff_sha256)
        });
    });
    group.bench_function("rust_std_warm_wfbx_v02_policy_receipt_1t", |b| {
        b.iter(|| {
            let (r, diff) = std_pool_1
                .execute_with_diff(black_box(&v02_policy), &tree, b"in")
                .expect("warm std v02 policy");
            assert_eq!(r.termination, TerminationReason::Completed);
            let json = r.to_run_receipt().to_json().expect("v2 json");
            black_box((diff.digest_sha256, json.len()))
        });
    });
    group.bench_function("wat_wizer_cold_jit_compile_1t", |b| {
        b.iter(|| {
            let r = cold_engine
                .execute_with_vfs(black_box(&wat_wasm), &policy, &tree, b"in")
                .expect("cold wat");
            assert_eq!(r.termination, TerminationReason::Completed);
            black_box(r.vfs_diff_sha256)
        });
    });
    group.bench_function("wat_wizer_warm_wfbx_cow_1t", |b| {
        b.iter(|| {
            let r = wat_pool
                .execute(black_box(&policy), &tree, b"in")
                .expect("warm wat");
            assert_eq!(r.termination, TerminationReason::Completed);
            black_box(r.vfs_diff_sha256)
        });
    });
    group.finish();

    let mut tp = c.benchmark_group("sandbox_throughput");
    tp.throughput(Throughput::Elements(512));
    tp.bench_function("rust_std_warm_wfbx_cow_8t_x512", |b| {
        b.iter(|| {
            thread::scope(|s| {
                for _ in 0..8 {
                    let p = &std_pool_8;
                    let t = &tree;
                    let pol = &policy;
                    s.spawn(move || {
                        for _ in 0..64 {
                            let r = p.execute(pol, t, b"in").expect("mt std");
                            black_box(r.fuel_consumed);
                        }
                    });
                }
            });
        });
    });
    tp.finish();
}

criterion_group!(benches, bench_sandbox_pool);
criterion_main!(benches);
