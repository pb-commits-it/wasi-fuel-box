use std::fs::DirBuilder;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use fixture_builder::{assemble_wat, compile_rust_wasi};
use sha2::{Digest, Sha256};
use wasi_fuel_box::{
    ExecReceipt, MemTree, SandboxEngine, SandboxPolicy, SandboxRunReceipt, SnapshotPool,
    TerminationReason, TrapClass, VfsDiffCounts, RECEIPT_SCHEMA_V1, RECEIPT_SCHEMA_V2,
};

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
        panic!("exhausted attempts creating private temp dir");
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
fn sandbox_run_receipt_json_roundtrips_and_rejects_unknown_fields_and_bad_schema() {
    let wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 64) "hello-v2")
            (func (export "_start")
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 8))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
            )
        )
        "#,
    )
    .expect("wat");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 250_000,
        ..SandboxPolicy::default()
    };

    let run_receipt = engine
        .execute_run_receipt(&wasm, &policy, &MemTree::new(), &[])
        .expect("execute_run_receipt");
    assert_eq!(run_receipt.schema, RECEIPT_SCHEMA_V2);
    assert_eq!(run_receipt.exit_code, 0);
    assert_eq!(run_receipt.termination, TerminationReason::Completed);
    assert_eq!(run_receipt.trap_class, TrapClass::None);
    assert_eq!(run_receipt.fuel_budget, 250_000);
    assert_eq!(run_receipt.stdout_len, 8);
    assert_eq!(run_receipt.stderr_len, 0);

    let compact = run_receipt.to_json().expect("to_json");
    let pretty = run_receipt.to_json_pretty().expect("to_json_pretty");
    assert_eq!(
        SandboxRunReceipt::from_json(&compact).expect("roundtrip compact"),
        run_receipt
    );
    assert_eq!(
        SandboxRunReceipt::from_json(&pretty).expect("roundtrip pretty"),
        run_receipt
    );

    // Reject unknown field fail-closed (#[serde(deny_unknown_fields)]).
    let mut val: serde_json::Value = serde_json::from_str(&compact).unwrap();
    val["unexpected_telemetry"] = serde_json::json!(123);
    assert!(SandboxRunReceipt::from_json(&val.to_string()).is_err());

    // Reject bad schema version.
    let mut bad_schema: serde_json::Value = serde_json::from_str(&compact).unwrap();
    bad_schema["schema"] = serde_json::json!("wasi-fuel-box/run-receipt/v99");
    assert!(SandboxRunReceipt::from_json(&bad_schema.to_string()).is_err());

    // Reject malformed hex digest.
    let mut bad_hex: serde_json::Value = serde_json::from_str(&compact).unwrap();
    bad_hex["output_sha256"] = serde_json::json!("not-64-hex");
    assert!(SandboxRunReceipt::from_json(&bad_hex.to_string()).is_err());

    // Legacy v0.1 ExecReceipt JSON without new v0.2 fields must still deserialize via #[serde(default)].
    let legacy_v1 = serde_json::json!({
        "schema": RECEIPT_SCHEMA_V1,
        "exit_code": 0,
        "termination": "completed",
        "fuel_consumed": 42,
        "peak_memory_bytes": 65536,
        "vfs_bytes_written": 0,
        "stdout": [],
        "stderr": [],
        "vfs_diff_sha256": vec![0u8; 32]
    });
    let parsed_v1: ExecReceipt =
        serde_json::from_value(legacy_v1).expect("v0.1 ExecReceipt JSON must remain compatible");
    assert_eq!(parsed_v1.schema, RECEIPT_SCHEMA_V1);
    assert_eq!(parsed_v1.trap_class, TrapClass::None);
    assert_eq!(parsed_v1.fuel_budget, 0);
    assert_eq!(parsed_v1.vfs_inodes_written, 0);
}

#[test]
fn trap_class_maps_every_containment_and_wasm_trap_deterministically() {
    let engine = SandboxEngine::new().expect("engine");
    let tree = MemTree::new();

    // 1. None (Completed)
    let ok_wasm = assemble_wat(r#"(module (func (export "_start")))"#).unwrap();
    let r = engine
        .execute_run_receipt(&ok_wasm, &SandboxPolicy::default(), &tree, &[])
        .unwrap();
    assert_eq!(r.trap_class, TrapClass::None);

    // 2. OutOfFuel
    let spin_wasm = assemble_wat(r#"(module (func (export "_start") (loop $l br $l)))"#).unwrap();
    let r = engine
        .execute_run_receipt(
            &spin_wasm,
            &SandboxPolicy {
                fuel_budget: 1_000,
                ..SandboxPolicy::default()
            },
            &tree,
            &[],
        )
        .unwrap();
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
    assert_eq!(r.trap_class, TrapClass::OutOfFuel);

    // 3. WallTimeExceeded (zero budget short-circuit)
    let r = engine
        .execute_run_receipt(
            &ok_wasm,
            &SandboxPolicy {
                wall_time_budget_ms: Some(0),
                ..SandboxPolicy::default()
            },
            &tree,
            &[],
        )
        .unwrap();
    assert_eq!(r.termination, TerminationReason::WallTimeExceeded);
    assert_eq!(r.trap_class, TrapClass::WallTimeExceeded);

    // 4. MemoryLimitExceeded
    let oom_wasm = assemble_wat(
        r#"(module (memory (export "memory") 1) (func (export "_start") (drop (memory.grow (i32.const 2048)))))"#,
    )
    .unwrap();
    let r = engine
        .execute_run_receipt(&oom_wasm, &SandboxPolicy::default(), &tree, &[])
        .unwrap();
    assert_eq!(r.termination, TerminationReason::MemoryLimitExceeded);
    assert_eq!(r.trap_class, TrapClass::MemoryLimitExceeded);

    // 5. TableLimitExceeded
    let tbl_wasm = assemble_wat(
        r#"(module (table 1 funcref) (func (export "_start") (drop (table.grow (ref.null func) (i32.const 32768)))))"#,
    )
    .unwrap();
    let r = engine
        .execute_run_receipt(
            &tbl_wasm,
            &SandboxPolicy {
                max_table_elements: 16_384,
                ..SandboxPolicy::default()
            },
            &tree,
            &[],
        )
        .unwrap();
    assert_eq!(r.trap_class, TrapClass::TableLimitExceeded);

    // 6. StackOverflow
    let stack_wasm = assemble_wat(
        r#"(module (func $f (param i64) (result i64) (i64.add (local.get 0) (call $f (i64.add (local.get 0) (i64.const 1))))) (func (export "_start") (drop (call $f (i64.const 1)))))"#,
    )
    .unwrap();
    let r = engine
        .execute_run_receipt(&stack_wasm, &SandboxPolicy::default(), &tree, &[])
        .unwrap();
    assert_eq!(r.trap_class, TrapClass::StackOverflow);

    // 7. VfsQuotaExceeded
    let vfs_wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "x.bin")
            (func (export "_start")
                (drop (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 5)
                                  (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32)))
            )
        )
        "#,
    )
    .unwrap();
    let r = engine
        .execute_run_receipt(
            &vfs_wasm,
            &SandboxPolicy {
                max_vfs_inodes: 1,
                ..SandboxPolicy::default()
            },
            &tree,
            &[],
        )
        .unwrap();
    assert_eq!(r.termination, TerminationReason::VfsQuotaExceeded);
    assert_eq!(r.trap_class, TrapClass::VfsQuotaExceeded);

    // 8. StdioQuotaExceeded
    let stdio_wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 128))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
            )
        )
        "#,
    )
    .unwrap();
    let r = engine
        .execute_run_receipt(
            &stdio_wasm,
            &SandboxPolicy {
                max_stdio_bytes: 16,
                ..SandboxPolicy::default()
            },
            &tree,
            &[],
        )
        .unwrap();
    assert_eq!(r.termination, TerminationReason::StdioQuotaExceeded);
    assert_eq!(r.trap_class, TrapClass::StdioQuotaExceeded);

    // 9. Unreachable
    let unreach_wasm = assemble_wat(r#"(module (func (export "_start") unreachable))"#).unwrap();
    let r = engine
        .execute_run_receipt(&unreach_wasm, &SandboxPolicy::default(), &tree, &[])
        .unwrap();
    assert_eq!(r.trap_class, TrapClass::Unreachable);

    // 10. IntegerDivideByZero
    let div0_wasm = assemble_wat(
        r#"(module (func (export "_start") (drop (i32.div_s (i32.const 1) (i32.const 0)))))"#,
    )
    .unwrap();
    let r = engine
        .execute_run_receipt(&div0_wasm, &SandboxPolicy::default(), &tree, &[])
        .unwrap();
    assert_eq!(r.trap_class, TrapClass::IntegerDivideByZero);
}

#[test]
fn output_sha256_vfs_diff_sha256_and_vfs_inodes_written_match_canonical_spec_across_threaded_runs()
{
    let guest_rs = r#"
use std::fs;
fn main() {
    // 1. No-op rewrite of /keep.txt must NOT count toward vfs_inodes_written or modified!
    fs::write("/keep.txt", b"same").unwrap();
    // 2. Modify /mod.txt -> modified = 1
    fs::write("/mod.txt", b"updated-content").unwrap();
    // 3. Create /out dir + /out/new.txt -> created = 2
    fs::create_dir("/out").unwrap();
    fs::write("/out/new.txt", b"fresh").unwrap();
    // 4. Delete /del.txt -> deleted = 1 (NOT counted in vfs_inodes_written)
    fs::remove_file("/del.txt").unwrap();
    print!("out-ok");
    eprint!("err-ok");
}
"#;
    let wasm = compile_rust_wasi("receipt_spec_guest", guest_rs, false).expect("compile");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = Arc::new(SnapshotPool::from_verified_wfbx(&wfbx, 8).expect("pool"));

    let mut base = MemTree::new();
    base.insert_file("/keep.txt", b"same".to_vec()).unwrap();
    base.insert_file("/mod.txt", b"old".to_vec()).unwrap();
    base.insert_file("/del.txt", b"bye".to_vec()).unwrap();
    let base = Arc::new(base);

    let policy = Arc::new(SandboxPolicy {
        fuel_budget: 5_000_000,
        wall_time_budget_ms: None,
        ..SandboxPolicy::default()
    });

    let exec_receipt = pool.execute(&policy, &base, &[]).expect("execute");
    let run_receipt = exec_receipt.to_run_receipt();
    let direct_run = pool
        .execute_run_receipt(&policy, &base, &[])
        .expect("execute_run_receipt");
    assert_eq!(run_receipt, direct_run);

    // Exact A9 counts & unified digest checks.
    assert_eq!(
        exec_receipt.vfs_diff_counts,
        VfsDiffCounts {
            created: 2,
            modified: 1,
            deleted: 1,
        }
    );
    assert_eq!(exec_receipt.vfs_inodes_written, 3);
    assert_eq!(run_receipt.vfs_inodes_written, 3);
    assert_eq!(run_receipt.vfs_diff_counts, exec_receipt.vfs_diff_counts);
    assert_eq!(run_receipt.vfs_diff_sha256, exec_receipt.vfs_diff_sha256);

    // Independently verify canonical output_sha256 formula.
    let mut h = Sha256::new();
    h.update(b"wasi-fuel-box/output/v1");
    h.update(0i32.to_le_bytes());
    h.update((6u64).to_le_bytes());
    h.update(b"out-ok");
    h.update((6u64).to_le_bytes());
    h.update(b"err-ok");
    h.update(exec_receipt.vfs_diff_sha256);
    let expected_out_sha: [u8; 32] = h.finalize().into();
    assert_eq!(run_receipt.output_sha256, expected_out_sha);
    assert_eq!(
        run_receipt.stdout_sha256,
        Sha256::digest(b"out-ok").as_slice()
    );
    assert_eq!(
        run_receipt.stderr_sha256,
        Sha256::digest(b"err-ok").as_slice()
    );

    // Verify bit-identical JSON across 8 concurrent threads x 16 runs.
    let baseline_json = run_receipt.to_json().expect("json");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&pool);
        let pol = Arc::clone(&policy);
        let b = Arc::clone(&base);
        let exp = baseline_json.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..16 {
                let got = p
                    .execute_run_receipt(&pol, &b, &[])
                    .expect("threaded receipt")
                    .to_json()
                    .expect("json");
                assert_eq!(got, exp, "SandboxRunReceipt JSON drifted across threads");
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
}

#[test]
fn receipt_json_contains_zero_host_telemetry_fields() {
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).unwrap();
    let engine = SandboxEngine::new().expect("engine");
    let receipt = engine
        .execute_run_receipt(&wasm, &SandboxPolicy::default(), &MemTree::new(), &[])
        .expect("receipt");
    let raw = receipt.to_json_pretty().expect("pretty json");
    let val: serde_json::Value = serde_json::from_str(&raw).expect("parse json");
    let obj = val.as_object().expect("json object");

    for forbidden_key in [
        "hostname",
        "pid",
        "timestamp",
        "duration_ns",
        "wall_time_utc",
        "started_at",
        "finished_at",
    ] {
        assert!(
            !obj.contains_key(forbidden_key),
            "receipt must not emit host telemetry field `{forbidden_key}`"
        );
    }

    // Use generic concat! path prefixes (A18: zero rejoinable scrub tokens).
    let users_prefix = concat!("/", "Users", "/");
    let home_prefix = concat!("/", "home", "/");
    assert!(!raw.contains(users_prefix) && !raw.contains(home_prefix));
}

#[test]
fn cli_receipt_json_receipt_out_and_batch_v2_work_without_breaking_v1_json() {
    let wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 64) "guest-stdout")
            (func (export "_start")
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 12))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
            )
        )
        "#,
    )
    .expect("wat");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");

    let dir = PrivateTempDir::new("wfbx-cli-receipt");
    let wasm_path = dir.path().join("g.wasm");
    let wfbx_path = dir.path().join("g.wfbx");
    let out_file = dir.path().join("receipt.v2.json");
    let jsonl_path = dir.path().join("jobs.jsonl");
    std::fs::write(&wasm_path, &wasm).unwrap();
    std::fs::write(&wfbx_path, &wfbx).unwrap();
    std::fs::write(&jsonl_path, "{}\n{\"fuel_budget\":500000}\n").unwrap();

    // 1. `--json` preserves v1 schema.
    let v1_out = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .arg("--json")
        .output()
        .expect("run --json");
    assert!(v1_out.status.success());
    let v1_val: serde_json::Value = serde_json::from_slice(&v1_out.stdout).unwrap();
    assert_eq!(v1_val["schema"], RECEIPT_SCHEMA_V1);

    // 2. `--receipt-json` emits canonical v2 SandboxRunReceipt JSON.
    let v2_out = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .arg("--receipt-json")
        .output()
        .expect("run --receipt-json");
    assert!(
        v2_out.status.success(),
        "run --receipt-json failed: {}",
        String::from_utf8_lossy(&v2_out.stderr)
    );
    let parsed_v2 =
        SandboxRunReceipt::from_json(std::str::from_utf8(&v2_out.stdout).unwrap()).expect("v2");
    assert_eq!(parsed_v2.schema, RECEIPT_SCHEMA_V2);
    assert_eq!(parsed_v2.stdout_len, 12);

    // 3. `--receipt-out <PATH>` writes v2 JSON to file while leaving guest stdout intact.
    let out_split = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .arg("--receipt-out")
        .arg(&out_file)
        .output()
        .expect("run --receipt-out");
    assert!(out_split.status.success());
    assert_eq!(out_split.stdout, b"guest-stdout");
    let file_receipt =
        SandboxRunReceipt::from_json(&std::fs::read_to_string(&out_file).unwrap()).expect("file");
    assert_eq!(file_receipt, parsed_v2);

    // 4. `--json` + `--receipt-json` conflict fails closed with exit 2.
    let conflict = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .args(["--json", "--receipt-json"])
        .output()
        .expect("conflict");
    assert_eq!(conflict.status.code(), Some(2));

    // 5. `batch-jsonl --receipt-v2` emits one compact v2 SandboxRunReceipt per line.
    let batch_out = cli_command()
        .arg("batch-jsonl")
        .arg(&wfbx_path)
        .args(["--trust-precompiled", "--receipt-v2", "--input"])
        .arg(&jsonl_path)
        .output()
        .expect("batch --receipt-v2");
    assert!(
        batch_out.status.success(),
        "batch-jsonl --receipt-v2 failed: {}",
        String::from_utf8_lossy(&batch_out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&batch_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 2);
    let r0 = SandboxRunReceipt::from_json(lines[0]).expect("line 0 v2");
    let r1 = SandboxRunReceipt::from_json(lines[1]).expect("line 1 v2");
    assert_eq!(r0.schema, RECEIPT_SCHEMA_V2);
    assert_eq!(r1.fuel_budget, 500_000);
}
