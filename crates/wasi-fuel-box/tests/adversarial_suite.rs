use std::fs::DirBuilder;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wasi_fuel_box::adversarial::run_adversarial_suite;
use wasi_fuel_box::{EpochMode, MemTree, SandboxPolicy, SnapshotPool, TerminationReason};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct PrivateTempDir(PathBuf);

impl PrivateTempDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..128 {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let candidate = base.join(format!("{prefix}-{pid}-{seq}-{nanos}"));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => return Self(candidate),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create private temp dir: {err}"),
            }
        }
        panic!("exhausted attempts creating private temp dir for `{prefix}`");
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cli_command() -> Command {
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            let candidate: PathBuf = anc.join("wasi-fuel-box");
            if candidate.is_file() {
                return Command::new(candidate);
            }
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.args(["run", "--locked", "--release", "-p", "wasi-fuel-cli", "--"]);
    cmd
}

#[test]
fn all_fifteen_adversarial_escape_and_dos_probes_are_contained() {
    let report = run_adversarial_suite().expect("run adversarial suite");
    assert_eq!(report.schema, "wasi-fuel-box/adversarial/v1");
    assert_eq!(report.total, 15);
    assert_eq!(report.passed, 15);
    assert!(report.all_contained);
    for probe in &report.probes {
        assert!(
            probe.contained,
            "probe `{}` escaped containment: {:?}",
            probe.id, probe
        );
    }

    let find = |id: &str| {
        report
            .probes
            .iter()
            .find(|p| p.id == id)
            .unwrap_or_else(|| panic!("missing probe `{id}` in adversarial report"))
    };

    // Probe 11: epoch starvation wall-time preemption before fuel exhaustion.
    let p11 = find("11_epoch_starvation");
    assert_eq!(p11.termination, TerminationReason::WallTimeExceeded);
    assert!(p11.fuel_consumed < 500_000_000);

    // Probe 12: deep >64-seg path walk + nested directory/file inode flood.
    let p12 = find("12_deep_dir_inode_bomb");
    assert_eq!(p12.termination, TerminationReason::VfsQuotaExceeded);

    // Probe 13: link/rename refusal, tar link open ELOOP, RO mount EROFS, per-path glob quota.
    let p13 = find("13_link_quota_bypass");
    assert_eq!(p13.termination, TerminationReason::VfsQuotaExceeded);
    assert!(p13.vfs_bytes_written <= 65_536);

    // Probe 14: host-boundary WFBX tamper matrix (host-only ProbeVerdict encoding — A11).
    let p14 = find("14_wfbx_header_tamper");
    assert_eq!(p14.termination, TerminationReason::Completed);
    assert_eq!(p14.fuel_consumed, 0);
    assert_eq!(p14.peak_memory_bytes, 0);
    assert_eq!(p14.vfs_bytes_written, 0);

    // Probe 15: two-phase memory ramp + single-slot CoW reset + 65535-page spike (A11).
    let p15 = find("15_memory_growth_spike");
    assert_eq!(p15.termination, TerminationReason::MemoryLimitExceeded);
    assert!(
        p15.peak_memory_bytes >= 7 * 1024 * 1024 && p15.peak_memory_bytes <= 8 * 1024 * 1024,
        "expected Phase (a) peak in [7 MiB, 8 MiB], got {}",
        p15.peak_memory_bytes
    );
}

#[test]
fn manual_epoch_starvation_probe_halts_deterministically() {
    let wat = r#"
        (module
            (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
            (func (export "_start")
                (local $i i32)
                (loop $outer
                    (local.set $i (i32.const 0))
                    (loop $inner
                        (local.set $i (i32.add (local.get $i) (i32.const 1)))
                        (br_if $inner (i32.lt_u (local.get $i) (i32.const 256)))
                    )
                    (drop (call $yield))
                    (br $outer)
                )
            )
        )
    "#;
    let wfbx = SnapshotPool::prewarm_wasm(wat.as_bytes(), None).expect("prewarm");
    let pool = Arc::new(
        SnapshotPool::from_verified_wfbx_with_epoch_mode(&wfbx, 1, EpochMode::Manual)
            .expect("manual pool"),
    );
    let policy = SandboxPolicy {
        fuel_budget: 500_000_000,
        wall_time_budget_ms: None,
        epoch_deadline_ticks: Some(2),
        ..SandboxPolicy::default()
    };

    let done = Arc::new(AtomicBool::new(false));
    let t_done = Arc::clone(&done);
    let t_pool = Arc::clone(&pool);
    let handle = thread::spawn(move || {
        while !t_done.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(5));
            t_pool.increment_epoch();
        }
    });

    let receipt = pool.execute(&policy, &MemTree::new(), &[]).expect("exec");
    done.store(true, Ordering::Relaxed);
    handle.join().expect("join");
    assert_eq!(receipt.termination, TerminationReason::WallTimeExceeded);
    assert!(receipt.fuel_consumed < policy.fuel_budget);
}

#[test]
fn cli_prewarm_run_batch_and_adversarial_check_succeed_end_to_end() {
    let wasm = fixture_builder::assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (global $tag (mut i32) (i32.const 0))
            (func (export "_initialize")
                (global.set $tag (i32.const 0x4b4f))
            )
            (func (export "_start")
                (local $n i32)
                (i32.store (i32.const 64) (global.get $tag))
                ;; Read up to 16 stdin bytes into offset 66
                (i32.store (i32.const 0) (i32.const 66))
                (i32.store (i32.const 4) (i32.const 16))
                (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
                (local.set $n (i32.add (i32.const 2) (i32.load (i32.const 16))))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (local.get $n))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 20)))
            )
        )
        "#,
    )
    .expect("valid wat");

    let dir = PrivateTempDir::new("wfbx-cli-e2e");
    let wasm_path = dir.path().join("guest.wasm");
    let wfbx_path = dir.path().join("guest.wfbx");
    let jsonl_path = dir.path().join("jobs.jsonl");
    std::fs::write(&wasm_path, &wasm).expect("write wasm");
    std::fs::write(
        &jsonl_path,
        "{\"stdin_utf8\":\"alpha\"}\n{\"stdin_utf8\":\"beta\"}\n",
    )
    .expect("write jsonl");

    // 1. CLI prewarm
    let st_pre = cli_command()
        .arg("prewarm")
        .arg(&wasm_path)
        .args(["--wizer-init", "_initialize", "-o"])
        .arg(&wfbx_path)
        .status()
        .expect("prewarm cmd");
    assert!(st_pre.success(), "wasi-fuel-cli prewarm failed");

    // 2. CLI run --json
    let out_run = cli_command()
        .arg("run")
        .arg(&wfbx_path)
        .args([
            "--trust-precompiled",
            "--fuel",
            "10000000",
            "--mem-mib",
            "64",
            "--vfs-mib",
            "16",
            "--seed-hex",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "--json",
        ])
        .output()
        .expect("run cmd");
    assert!(out_run.status.success(), "wasi-fuel-cli run failed");
    let run_json: serde_json::Value =
        serde_json::from_slice(&out_run.stdout).expect("valid run json");
    assert_eq!(run_json["schema"], "wasi-fuel-box/v1");
    assert_eq!(run_json["termination"], "completed");

    // 3. CLI batch-jsonl
    let out_batch = cli_command()
        .arg("batch-jsonl")
        .arg(&wfbx_path)
        .arg("--trust-precompiled")
        .arg("--input")
        .arg(&jsonl_path)
        .output()
        .expect("batch cmd");
    assert!(
        out_batch.status.success(),
        "wasi-fuel-cli batch-jsonl failed"
    );
    let lines: Vec<&str> = std::str::from_utf8(&out_batch.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 2);

    // 4. CLI adversarial-check --json
    let out_adv = cli_command()
        .args(["adversarial-check", "--json"])
        .output()
        .expect("adversarial-check cmd");
    assert!(
        out_adv.status.success(),
        "adversarial-check exited non-zero"
    );
    let adv_json: serde_json::Value =
        serde_json::from_slice(&out_adv.stdout).expect("valid adv json");
    assert_eq!(adv_json["passed"], 15);
    assert_eq!(adv_json["total"], 15);
    assert_eq!(adv_json["all_contained"], true);
}

#[test]
fn one_page_guest_u32_max_iovec_returns_efault_without_host_oom() {
    let wasm = fixture_builder::assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_read"
                (func $read (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_pread"
                (func $pread (param i32 i32 i32 i64 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 32) "in.bin")
            (func (export "_start")
                (local $fd i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 6)
                                        (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 48))
                            (i32.const 0))
                    (then unreachable))
                (local.set $fd (i32.load (i32.const 48)))
                ;; Pass iov_len = 0xFFFF_FFFF on a 1-page (64 KiB) guest
                (i32.store (i32.const 0) (i32.const 0))
                (i32.store (i32.const 4) (i32.const -1))
                (if (i32.ne (call $pread (local.get $fd) (i32.const 0) (i32.const 1) (i64.const 0) (i32.const 52))
                            (i32.const 21))
                    (then unreachable))
                (if (i32.ne (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 52))
                            (i32.const 21))
                    (then unreachable))
            )
        )
        "#,
    )
    .expect("valid wat");

    let wfbx = wasi_fuel_box::SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = wasi_fuel_box::SnapshotPool::from_verified_wfbx(&wfbx, 2).expect("pool");
    let mut tree = wasi_fuel_box::MemTree::new();
    tree.insert_file("/in.bin", b"seed".to_vec()).expect("seed");
    let policy = wasi_fuel_box::SandboxPolicy {
        fuel_budget: 100_000,
        ..wasi_fuel_box::SandboxPolicy::default()
    };
    let receipt = pool.execute(&policy, &tree, b"stdin").expect("execute");
    assert_eq!(
        receipt.termination,
        wasi_fuel_box::TerminationReason::Completed
    );
}

#[test]
fn cli_refuses_unauthenticated_or_disguised_wfbx_native_code() {
    let wasm = fixture_builder::assemble_wat(r#"(module (func (export "_start")))"#).unwrap();
    let wfbx = wasi_fuel_box::SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");

    let dir = PrivateTempDir::new("wfbx-disguised");
    let disguised_wasm = dir.path().join("evil.wasm");
    let bare_wfbx = dir.path().join("unauth.wfbx");
    std::fs::write(&disguised_wasm, &wfbx).expect("write evil.wasm");
    std::fs::write(&bare_wfbx, &wfbx).expect("write unauth.wfbx");

    // 1. Disguised `evil.wasm` containing WFBX\x01 native code must be refused fail-closed (exit 2).
    let out_disguised = cli_command()
        .arg("run")
        .arg(&disguised_wasm)
        .output()
        .expect("run disguised");
    assert_eq!(
        out_disguised.status.code(),
        Some(2),
        "CLI must refuse WFBX envelope disguised as .wasm"
    );

    // 2. Bare `unauth.wfbx` without --hmac-key-file or --trust-precompiled must also be refused (exit 2).
    let out_bare = cli_command()
        .arg("run")
        .arg(&bare_wfbx)
        .output()
        .expect("run bare wfbx");
    assert_eq!(
        out_bare.status.code(),
        Some(2),
        "CLI must refuse unauthenticated WFBX\\x01 without --trust-precompiled or --hmac-key-file"
    );
}

#[test]
fn cli_disable_wall_timeout_and_batch_jsonl_unknown_field_fail_closed() {
    let wasm = fixture_builder::assemble_wat(r#"(module (func (export "_start")))"#).unwrap();
    let wfbx = wasi_fuel_box::SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");

    let dir = PrivateTempDir::new("wfbx-cli-epoch");
    let wasm_path = dir.path().join("ok.wasm");
    let wfbx_path = dir.path().join("ok.wfbx");
    std::fs::write(&wasm_path, &wasm).expect("write wasm");
    std::fs::write(&wfbx_path, &wfbx).expect("write wfbx");

    // 1. `--disable-wall-timeout` completes cleanly on both .wasm and .wfbx.
    let out_wasm = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .args(["--disable-wall-timeout", "--json"])
        .output()
        .expect("run wasm --disable-wall-timeout");
    assert!(
        out_wasm.status.success(),
        "run --disable-wall-timeout failed: {}",
        String::from_utf8_lossy(&out_wasm.stderr)
    );
    let j_wasm: serde_json::Value = serde_json::from_slice(&out_wasm.stdout).expect("valid json");
    assert_eq!(j_wasm["termination"], "completed");

    // 2. `--wall-timeout-ms 0` fails closed with wall_time_exceeded and fuel_consumed == 0.
    let out_zero = cli_command()
        .arg("run")
        .arg(&wfbx_path)
        .args(["--trust-precompiled", "--wall-timeout-ms", "0", "--json"])
        .output()
        .expect("run wfbx --wall-timeout-ms 0");
    assert!(out_zero.status.success());
    let j_zero: serde_json::Value = serde_json::from_slice(&out_zero.stdout).expect("valid json");
    assert_eq!(j_zero["termination"], "wall_time_exceeded");
    assert_eq!(j_zero["fuel_consumed"], 0);

    // 3. `batch-jsonl` with `disable_wall_timeout: true` succeeds.
    let ok_jsonl = dir.path().join("ok.jsonl");
    std::fs::write(&ok_jsonl, "{\"disable_wall_timeout\":true}\n").expect("write ok.jsonl");
    let out_ok = cli_command()
        .arg("batch-jsonl")
        .arg(&wfbx_path)
        .args(["--trust-precompiled", "--input"])
        .arg(&ok_jsonl)
        .output()
        .expect("batch ok");
    assert!(
        out_ok.status.success(),
        "batch-jsonl disable_wall_timeout failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let j_batch: serde_json::Value = serde_json::from_slice(&out_ok.stdout).expect("valid json");
    assert_eq!(j_batch["termination"], "completed");

    // 4. `batch-jsonl` with conflicting disable_wall_timeout + wall_time_budget_ms exits 2.
    let conflict_jsonl = dir.path().join("conflict.jsonl");
    std::fs::write(
        &conflict_jsonl,
        "{\"disable_wall_timeout\":true,\"wall_time_budget_ms\":100}\n",
    )
    .expect("write conflict.jsonl");
    let out_conflict = cli_command()
        .arg("batch-jsonl")
        .arg(&wfbx_path)
        .args(["--trust-precompiled", "--input"])
        .arg(&conflict_jsonl)
        .output()
        .expect("batch conflict");
    assert_eq!(out_conflict.status.code(), Some(2));

    // 5. `batch-jsonl` with unknown/misspelled key exits 2 fail-closed (A1).
    let bad_jsonl = dir.path().join("unknown_key.jsonl");
    std::fs::write(&bad_jsonl, "{\"wall_timeout_ms_typo\":50}\n").expect("write bad.jsonl");
    let out_bad = cli_command()
        .arg("batch-jsonl")
        .arg(&wfbx_path)
        .args(["--trust-precompiled", "--input"])
        .arg(&bad_jsonl)
        .output()
        .expect("batch bad");
    assert_eq!(
        out_bad.status.code(),
        Some(2),
        "batch-jsonl must reject unknown keys fail-closed with exit code 2"
    );
}
