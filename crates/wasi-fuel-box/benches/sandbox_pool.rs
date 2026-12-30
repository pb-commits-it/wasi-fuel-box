use std::sync::Arc;
use std::thread;
use std::time::Instant;

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use fixture_builder::{assemble_wat, compile_rust_wasi};
use wasi_fuel_box::{MemTree, SandboxEngine, SandboxPolicy, SnapshotPool, TerminationReason};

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

fn measure_percentiles_us(
    pool: &SnapshotPool,
    policy: &SandboxPolicy,
    tree: &MemTree,
) -> (f64, f64, f64) {
    let _ = pool.execute(policy, tree, b"in").expect("warmup");
    let mut samples_ns = Vec::with_capacity(2_000);
    for _ in 0..2_000 {
        let t0 = Instant::now();
        let r = pool.execute(policy, tree, b"in").expect("sample");
        assert_eq!(r.termination, TerminationReason::Completed);
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    samples_ns.sort_unstable();
    (
        samples_ns[1_000] as f64 / 1_000.0,
        samples_ns[1_900] as f64 / 1_000.0,
        samples_ns[1_980] as f64 / 1_000.0,
    )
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

    let (wat_p50, wat_p95, wat_p99) = measure_percentiles_us(&wat_pool, &policy, &tree);
    let (std_p50, std_p95, std_p99) = measure_percentiles_us(&std_pool_1, &policy, &tree);
    assert!(
        wat_p50 < 3_000.0 && std_p50 < 3_000.0,
        "warm CoW median restore exceeded 3 ms ceiling"
    );
    eprintln!(
        "[wasi-fuel-box/dist] n=2000 wat_wizer_us=(p50={wat_p50:.2},p95={wat_p95:.2},p99={wat_p99:.2}) rust_std_us=(p50={std_p50:.2},p95={std_p95:.2},p99={std_p99:.2}) std_wasm_bytes={} std_wfbx_bytes={}",
        std_wasm.len(), std_wfbx.len()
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
