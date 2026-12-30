use std::sync::Arc;
use std::thread;

use fixture_builder::{assemble_wat, compile_rust_wasi};
use wasi_fuel_box::{SandboxEngine, SandboxPolicy, TerminationReason};

const DETERMINISTIC_GUEST_RS: &str = r#"
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn random_get(buf: *mut u8, buf_len: usize) -> u16;
    fn sock_accept(fd: i32, flags: i32, ro_fd: *mut i32) -> u16;
}

fn next_uuid_v4() -> String {
    let mut b = [0u8; 16];
    let rc = unsafe { random_get(b.as_mut_ptr(), b.len()) };
    assert_eq!(rc, 0, "random_get failed");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn fp_reduction() -> u64 {
    let mut acc = 0.0_f64;
    let mut c = 0.0_f64;
    for i in 1..=256 {
        let x = (i as f64).sqrt() / ((i as f64) + 0.333_333_333_333_333_3);
        let y = x - c;
        let t = acc + y;
        c = (t - acc) - y;
        acc = t;
    }
    let nan = f64::from_bits(0x7ff8_0000_dead_beef) + 0.0;
    acc.to_bits() ^ nan.to_bits()
}

fn main() {
    // Host environment must never leak into the guest.
    assert_eq!(std::env::vars_os().count(), 0, "host env leaked");

    // WASI sockets must be capability-denied (ERRNO_NOTCAPABLE = 76).
    let mut out_fd: i32 = -1;
    let sock_rc = unsafe { sock_accept(3, 0, &mut out_fd as *mut i32) };
    assert_eq!(sock_rc, 76, "sockets must return ENOTCAPABLE");

    let wall_0 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let mono_0 = Instant::now();
    let u1 = next_uuid_v4();
    let u2 = next_uuid_v4();
    let fp = fp_reduction();
    let mono_delta = mono_0.elapsed().as_nanos();
    let wall_1 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();

    println!("wall0={wall_0} wall1={wall_1} mono_delta={mono_delta} u1={u1} u2={u2} fp={fp:016x}");
}
"#;

#[test]
fn five_hundred_threaded_runs_produce_identical_stdout_and_fuel() {
    let wasm = Arc::new(
        compile_rust_wasi("determinism_probe", DETERMINISTIC_GUEST_RS, false)
            .expect("compile wasm32-wasip1 guest"),
    );
    let engine = Arc::new(SandboxEngine::new().expect("engine"));

    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let policy = Arc::new(SandboxPolicy {
        fuel_budget: 5_000_000,
        clock_epoch_ns: 1_735_000_000_000_000_000,
        clock_step_ns: 25_000,
        rng_seed: seed,
        ..SandboxPolicy::default()
    });

    let baseline = engine
        .execute_wasm(&wasm, &policy)
        .expect("baseline execution");
    assert_eq!(baseline.termination, TerminationReason::Completed);
    assert_eq!(baseline.exit_code, 0);
    assert!(!baseline.stdout.is_empty());

    let threads = 8usize;
    let total_runs = 500usize;
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let count = total_runs / threads + usize::from(t < total_runs % threads);
        let wasm = Arc::clone(&wasm);
        let engine = Arc::clone(&engine);
        let policy = Arc::clone(&policy);
        let expected_stdout = baseline.stdout.clone();
        let expected_fuel = baseline.fuel_consumed;

        handles.push(thread::spawn(move || {
            for _ in 0..count {
                let r = engine.execute_wasm(&wasm, &policy).expect("threaded run");
                assert_eq!(r.termination, TerminationReason::Completed);
                assert_eq!(r.exit_code, 0);
                assert_eq!(r.stdout, expected_stdout, "stdout diverged across threads");
                assert_eq!(
                    r.fuel_consumed, expected_fuel,
                    "fuel_consumed diverged across threads"
                );
            }
            count
        }));
    }

    let completed: usize = handles.into_iter().map(|h| h.join().expect("join")).sum();
    assert_eq!(completed, 500);
}

#[test]
fn distinct_seeds_and_epochs_shift_outputs_deterministically() {
    let wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "random_get" (func $rng (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (drop (call $rng (i32.const 64) (i32.const 16)))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 16))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 128)))
            )
        )
        "#,
    )
    .expect("valid wat");

    let engine = SandboxEngine::new().expect("engine");
    let p_a = SandboxPolicy {
        rng_seed: [0x11; 32],
        ..SandboxPolicy::default()
    };
    let p_b = SandboxPolicy {
        rng_seed: [0x22; 32],
        ..SandboxPolicy::default()
    };

    let r_a1 = engine.execute_wasm(&wasm, &p_a).expect("run a1");
    let r_a2 = engine.execute_wasm(&wasm, &p_a).expect("run a2");
    let r_b = engine.execute_wasm(&wasm, &p_b).expect("run b");

    assert_eq!(r_a1.stdout.len(), 16);
    assert_eq!(r_a1.stdout, r_a2.stdout);
    assert_ne!(r_a1.stdout, r_b.stdout);
}
