use std::fs::DirBuilder;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fixture_builder::{assemble_wat, compile_rust_wasi};
use wasi_fuel_box::memvfs::ERRNO_ROFS;
use wasi_fuel_box::{
    CapabilityPolicy, MemTree, PathQuotaRule, PolicyError, SandboxEngine, SandboxPolicy,
    SnapshotPool, TerminationReason, CAPABILITY_POLICY_SCHEMA_V1,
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
fn unknown_json_field_or_bad_schema_fails_closed() {
    // 1. Unknown top-level field rejected fail-closed.
    let unknown_top = r#"{
        "schema": "wasi-fuel-box/capability-policy/v1",
        "read_only_mount_typo": ["/ro"]
    }"#;
    assert!(matches!(
        CapabilityPolicy::from_json(unknown_top),
        Err(PolicyError::JsonParse(_))
    ));

    // 2. Unknown nested PathQuotaRule field rejected fail-closed.
    let unknown_rule = r#"{
        "schema": "wasi-fuel-box/capability-policy/v1",
        "path_quotas": [{"glob": "tmp/**", "max_bytes": 1024, "max_inodes": 8, "extra": true}]
    }"#;
    assert!(matches!(
        CapabilityPolicy::from_json(unknown_rule),
        Err(PolicyError::JsonParse(_))
    ));

    // 3. Unsupported schema rejected fail-closed.
    let bad_schema = r#"{
        "schema": "wasi-fuel-box/capability-policy/v99"
    }"#;
    assert_eq!(
        CapabilityPolicy::from_json(bad_schema),
        Err(PolicyError::UnsupportedSchema(
            "wasi-fuel-box/capability-policy/v99".to_string()
        ))
    );

    // 4. Missing schema rejected fail-closed.
    assert!(matches!(
        CapabilityPolicy::from_json("{}"),
        Err(PolicyError::JsonParse(_))
    ));

    // 5. batch-jsonl with misspelled `capabilites` key fails closed with exit code 2 (A1).
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("wat");
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let dir = PrivateTempDir::new("wfbx-policy-batch");
    let wfbx_path = dir.path().join("ok.wfbx");
    let bad_jsonl = dir.path().join("bad_caps.jsonl");
    std::fs::write(&wfbx_path, &wfbx).unwrap();
    std::fs::write(
        &bad_jsonl,
        r#"{"capabilites":{"schema":"wasi-fuel-box/capability-policy/v1"}}"#,
    )
    .unwrap();
    let out = cli_command()
        .arg("batch-jsonl")
        .arg(&wfbx_path)
        .args(["--trust-precompiled", "--input"])
        .arg(&bad_jsonl)
        .output()
        .expect("batch-jsonl");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn invalid_globs_and_non_allowlisted_env_keys_fail_closed() {
    let base_ok = |glob: &str| {
        let mut p = CapabilityPolicy::default();
        p.path_quotas.push(PathQuotaRule {
            glob: glob.to_string(),
            max_bytes: 4096,
            max_inodes: 8,
        });
        p
    };

    // Embedded `**` inside a segment, `..` traversal, empty glob, >16 wildcards, >256 bytes, NUL.
    assert!(matches!(
        base_ok("foo**bar").validate(),
        Err(PolicyError::InvalidGlob(_))
    ));
    assert!(matches!(
        base_ok("tmp/../etc/*").validate(),
        Err(PolicyError::InvalidGlob(_))
    ));
    assert!(matches!(
        base_ok("").validate(),
        Err(PolicyError::InvalidGlob(_))
    ));
    assert!(matches!(
        base_ok(&"a*".repeat(17)).validate(),
        Err(PolicyError::InvalidGlob(_))
    ));
    assert!(matches!(
        base_ok(&"a".repeat(257)).validate(),
        Err(PolicyError::InvalidGlob(_))
    ));
    assert!(matches!(
        base_ok("tmp/\0bad").validate(),
        Err(PolicyError::NulByteForbidden(_))
    ));

    // Non-allowlisted env_vars key fails closed.
    let mut bad_env = CapabilityPolicy::default();
    bad_env.env_allowlist.insert("ALLOWED".to_string());
    bad_env
        .env_vars
        .insert("SECRET".to_string(), "1".to_string());
    assert_eq!(
        bad_env.validate(),
        Err(PolicyError::EnvKeyNotAllowed("SECRET".to_string()))
    );

    // Invalid env key containing `=` fails closed.
    let mut eq_env = CapabilityPolicy::default();
    eq_env.env_allowlist.insert("BAD=KEY".to_string());
    assert_eq!(
        eq_env.validate(),
        Err(PolicyError::InvalidEnvKey("BAD=KEY".to_string()))
    );

    // Programmatically constructed invalid policy fails closed at execute() on both Engine & Pool.
    let engine = SandboxEngine::new().expect("engine");
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("wat");
    let bad_policy = SandboxPolicy {
        capabilities: bad_env,
        ..SandboxPolicy::default()
    };
    assert!(engine.execute_wasm(&wasm, &bad_policy).is_err());

    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx(&wfbx, 2).expect("pool");
    assert!(pool.execute(&bad_policy, &MemTree::new(), &[]).is_err());
}

#[test]
fn read_only_mount_blocks_direct_dotdot_dirfd_unlink_and_ancestor_rmdir() {
    assert_eq!(ERRNO_ROFS, 69);

    let mut tree = MemTree::new();
    tree.insert_file("/a/ro/file.txt", b"immutable-data".to_vec())
        .unwrap();
    tree.insert_dir("/a/ro/empty_sub").unwrap();
    tree.insert_dir("/a/robot").unwrap();
    tree.insert_dir("/empty_parent/ro_child").unwrap();

    let wat = r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_fdstat_get"
                (func $fdstat (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $write (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_close"
                (func $close (param i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_create_directory"
                (func $mkdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_unlink_file"
                (func $unlink (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_remove_directory"
                (func $rmdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_filestat_set_times"
                (func $utimes (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0)   "a/ro/file.txt")       ;; len 13
            (data (i32.const 32)  "a/ro/../ro/new.txt")  ;; len 18
            (data (i32.const 64)  "a/ro")                ;; len 4
            (data (i32.const 80)  "sub_write.txt")       ;; len 13
            (data (i32.const 112) "a/ro/empty_sub")      ;; len 14
            (data (i32.const 144) "empty_parent")        ;; len 12
            (data (i32.const 176) "a/robot/ok.txt")      ;; len 14
            (data (i32.const 208) "a/.wh.ro")            ;; len 8  (F1 whiteout spoof on RO mount!)
            (data (i32.const 224) "hi")                  ;; len 2
            (func (export "_start")
                (local $ro_fd i32)
                (local $ro_dfd i32)
                (local $ok_fd i32)
                (local $rights i64)

                ;; 1. Direct writable open on RO file -> ERRNO_ROFS (69).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 13)
                                        (i32.const 8) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 300))
                            (i32.const 69))
                    (then unreachable))

                ;; 2. Read-only open on RO file succeeds, and fd_fdstat_get masks out RIGHTS_FD_WRITE (bit 6 = 64).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 13)
                                        (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 300))
                            (i32.const 0))
                    (then unreachable))
                (local.set $ro_fd (i32.load (i32.const 300)))
                (if (i32.ne (call $fdstat (local.get $ro_fd) (i32.const 320)) (i32.const 0))
                    (then unreachable))
                (local.set $rights (i64.load (i32.const 328)))
                (if (i64.ne (i64.and (local.get $rights) (i64.const 64)) (i64.const 0))
                    (then unreachable))
                (drop (call $close (local.get $ro_fd)))

                ;; 3. Dot-dot traversal `a/ro/../ro/new.txt` create -> ERRNO_ROFS (69).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 18)
                                        (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 300))
                            (i32.const 69))
                    (then unreachable))

                ;; 4. Sub-dirfd opened on `a/ro` blocks create inside it -> ERRNO_ROFS (69).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 4)
                                        (i32.const 2) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 300))
                            (i32.const 0))
                    (then unreachable))
                (local.set $ro_dfd (i32.load (i32.const 300)))
                (if (i32.ne (call $open (local.get $ro_dfd) (i32.const 0) (i32.const 80) (i32.const 13)
                                        (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 304))
                            (i32.const 69))
                    (then unreachable))
                (if (i32.ne (call $mkdir (local.get $ro_dfd) (i32.const 80) (i32.const 13))
                            (i32.const 69))
                    (then unreachable))
                (drop (call $close (local.get $ro_dfd)))

                ;; 5. Unlink file & rmdir inside RO mount -> ERRNO_ROFS (69).
                (if (i32.ne (call $unlink (i32.const 3) (i32.const 0) (i32.const 13)) (i32.const 69))
                    (then unreachable))
                (if (i32.ne (call $rmdir (i32.const 3) (i32.const 112) (i32.const 14)) (i32.const 69))
                    (then unreachable))

                ;; 6. Ancestor rmdir of a declared RO mount -> ERRNO_ROFS (69).
                (if (i32.ne (call $rmdir (i32.const 3) (i32.const 144) (i32.const 12)) (i32.const 69))
                    (then unreachable))

                ;; 7. path_filestat_set_times on RO mount -> ERRNO_ROFS (69).
                (if (i32.ne (call $utimes (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 13)
                                          (i64.const 0) (i64.const 0) (i32.const 0))
                            (i32.const 69))
                    (then unreachable))

                ;; 8. F1: Spoofing OCI whiteout `a/.wh.ro` from writable parent `a` -> ERRNO_INVAL (28).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 208) (i32.const 8)
                                        (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 300))
                            (i32.const 28))
                    (then unreachable))

                ;; 9. Sibling `a/robot/ok.txt` (prefix collision check!) MUST remain writable.
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 176) (i32.const 14)
                                        (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 300))
                            (i32.const 0))
                    (then unreachable))
                (local.set $ok_fd (i32.load (i32.const 300)))
                (i32.store (i32.const 400) (i32.const 224))
                (i32.store (i32.const 404) (i32.const 2))
                (if (i32.ne (call $write (local.get $ok_fd) (i32.const 400) (i32.const 1) (i32.const 408))
                            (i32.const 0))
                    (then unreachable))
                (drop (call $close (local.get $ok_fd)))
            )
        )
    "#;

    let wasm = assemble_wat(wat).expect("wat");
    let engine = SandboxEngine::new().expect("engine");
    let caps = CapabilityPolicy {
        read_only_mounts: vec!["/a/ro".to_string(), "/empty_parent/ro_child".to_string()],
        ..CapabilityPolicy::default()
    };

    let policy = SandboxPolicy {
        capabilities: caps,
        ..SandboxPolicy::default()
    };

    let (receipt, diff, exported) = engine
        .execute_with_export(&wasm, &policy, &tree, &[])
        .expect("execute_with_export");
    assert_eq!(receipt.termination, TerminationReason::Completed);
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(diff.entries.len(), 1);
    assert_eq!(diff.entries[0].path, "a/robot/ok.txt");
    let mut expected = tree.clone();
    expected
        .insert_file("/a/robot/ok.txt", b"hi".to_vec())
        .unwrap();
    assert_eq!(exported, expected);
}

#[test]
fn overlapping_per_path_glob_quotas_enforce_strictest_byte_and_inode_cap() {
    let mut caps = CapabilityPolicy::default();
    // Broad rule: 64 KiB, 10 inodes
    caps.path_quotas.push(PathQuotaRule {
        glob: "tmp/**".to_string(),
        max_bytes: 64 * 1024,
        max_inodes: 10,
    });
    // Strict overlapping rule: 1 KiB, 2 inodes
    caps.path_quotas.push(PathQuotaRule {
        glob: "tmp/strict/*.bin".to_string(),
        max_bytes: 1024,
        max_inodes: 2,
    });

    let mut base = MemTree::new();
    base.insert_dir("/tmp/strict").unwrap();
    base.insert_dir("/other").unwrap();

    // 1. Strict byte cap trips at 2 KiB inside `tmp/strict/a.bin` even though `tmp/**` allows 64 KiB.
    let byte_guest = r#"
use std::fs;
fn main() {
    // Non-matching path can write 10 KiB freely.
    fs::write("/other/big.bin", vec![0x11u8; 10_240]).unwrap();
    // Matching strict path exceeds 1024 B -> VfsQuotaExceeded!
    fs::write("/tmp/strict/a.bin", vec![0x22u8; 2_048]).unwrap();
}
"#;
    let byte_wasm = compile_rust_wasi("cap_glob_bytes", byte_guest, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        capabilities: caps.clone(),
        ..SandboxPolicy::default()
    };
    let r_bytes = engine
        .execute_with_vfs(&byte_wasm, &policy, &base, &[])
        .expect("exec bytes");
    assert_eq!(r_bytes.termination, TerminationReason::VfsQuotaExceeded);

    // 2. Strict inode cap (max_inodes = 2): creating 2 files + unlinking 1 + creating 1 succeeds,
    // then creating a 3rd live file trips VfsQuotaExceeded.
    let inode_guest = r#"
use std::fs;
fn main() {
    fs::write("/tmp/strict/1.bin", b"a").unwrap();
    fs::write("/tmp/strict/2.bin", b"b").unwrap();
    fs::remove_file("/tmp/strict/1.bin").unwrap();
    fs::write("/tmp/strict/3.bin", b"c").unwrap();
    println!("REUSE_OK");
    // 3rd live file (`2.bin`, `3.bin`, `4.bin`) exceeds max_inodes=2!
    fs::write("/tmp/strict/4.bin", b"d").unwrap();
}
"#;
    let inode_wasm = compile_rust_wasi("cap_glob_inodes", inode_guest, false).expect("compile");
    let r_inodes = engine
        .execute_with_vfs(&inode_wasm, &policy, &base, &[])
        .expect("exec inodes");
    assert_eq!(r_inodes.stdout, b"REUSE_OK\n");
    assert_eq!(r_inodes.termination, TerminationReason::VfsQuotaExceeded);
}

#[test]
fn worst_case_64_glob_rules_charge_proportional_host_fuel() {
    // Build 64 complex worst-case 256-byte glob rules (16 wildcards each — A2 + F2) vs 64 short rules.
    let mut long_caps = CapabilityPolicy::default();
    let mut short_caps = CapabilityPolicy::default();
    for i in 0..64 {
        // 16 segments separated by `*` totaling ~250 bytes (<= 256 bytes, <= 16 wildcards).
        let long_glob = format!("r{i:02}/**/a*b*c*d*e*f*g*h*i*j*k*l*m*n/{}", "p".repeat(190));
        assert!(long_glob.len() <= 256);
        long_caps.path_quotas.push(PathQuotaRule {
            glob: long_glob,
            max_bytes: 1024 * 1024,
            max_inodes: 1024,
        });
        short_caps.path_quotas.push(PathQuotaRule {
            glob: format!("r{i:02}/*"),
            max_bytes: 1024 * 1024,
            max_inodes: 1024,
        });
    }
    long_caps.validate().expect("long_caps valid");
    short_caps.validate().expect("short_caps valid");

    // 1. Probing unique uncached paths under 64 x 256B rules must charge substantially more fuel
    // than 64 short rules (F2) and halt via OutOfFuel under tight budget (A2).
    let probe_guest = r#"
use std::fs;
fn main() {
    for i in 0..100 {
        let p = format!("/probe_{i:04}_{}.txt", "z".repeat(120));
        let _ = fs::write(&p, b"x");
    }
}
"#;
    let probe_wasm = compile_rust_wasi("cap_glob_fuel_probe", probe_guest, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");

    let r_tight = engine
        .execute_with_vfs(
            &probe_wasm,
            &SandboxPolicy {
                fuel_budget: 250_000,
                capabilities: long_caps.clone(),
                ..SandboxPolicy::default()
            },
            &MemTree::new(),
            &[],
        )
        .expect("tight exec");
    assert_eq!(
        r_tight.termination,
        TerminationReason::OutOfFuel,
        "64 worst-case 256B glob rules must charge proportional fuel and halt via OutOfFuel"
    );

    let r_short = engine
        .execute_with_vfs(
            &probe_wasm,
            &SandboxPolicy {
                fuel_budget: 50_000_000,
                capabilities: short_caps,
                ..SandboxPolicy::default()
            },
            &MemTree::new(),
            &[],
        )
        .expect("short exec");
    let r_long = engine
        .execute_with_vfs(
            &probe_wasm,
            &SandboxPolicy {
                fuel_budget: 50_000_000,
                capabilities: long_caps.clone(),
                ..SandboxPolicy::default()
            },
            &MemTree::new(),
            &[],
        )
        .expect("long exec");
    assert_eq!(r_short.termination, TerminationReason::Completed);
    assert_eq!(r_long.termination, TerminationReason::Completed);
    assert!(
        r_long.fuel_consumed > r_short.fuel_consumed + 500_000,
        "F2: 64x256B patterns ({}) must charge substantially more fuel than 64 short patterns ({})",
        r_long.fuel_consumed,
        r_short.fuel_consumed
    );

    // 2. Cached u64 bitmask: streaming 32 x 8 KiB chunks (256 KiB) to ONE already-cached file
    // under 64 x 256B rules must NOT re-charge glob_match_fuel on each 8 KiB chunk!
    let stream_guest = r#"
use std::fs::OpenOptions;
use std::io::Write;
fn main() {
    let mut f = OpenOptions::new().create(true).write(true).open("/stream.bin").unwrap();
    let chunk = [0x55u8; 8192];
    for _ in 0..32 {
        f.write_all(&chunk).unwrap();
    }
}
"#;
    let stream_wasm =
        compile_rust_wasi("cap_glob_cache_stream", stream_guest, false).expect("compile");
    let r_no_rules = engine
        .execute_with_vfs(
            &stream_wasm,
            &SandboxPolicy {
                fuel_budget: 50_000_000,
                ..SandboxPolicy::default()
            },
            &MemTree::new(),
            &[],
        )
        .expect("stream no rules");
    let r_64_rules = engine
        .execute_with_vfs(
            &stream_wasm,
            &SandboxPolicy {
                fuel_budget: 50_000_000,
                capabilities: long_caps,
                ..SandboxPolicy::default()
            },
            &MemTree::new(),
            &[],
        )
        .expect("stream 64 rules");
    assert_eq!(r_no_rules.termination, TerminationReason::Completed);
    assert_eq!(r_64_rules.termination, TerminationReason::Completed);
    let overhead = r_64_rules
        .fuel_consumed
        .saturating_sub(r_no_rules.fuel_consumed);
    // One-time match for "/stream.bin" is ~5.5k fuel; if all 32 chunks re-matched, overhead would be >170k!
    assert!(
        overhead < 25_000,
        "cached u64 rule bitmask must avoid per-chunk glob re-matching (overhead={overhead})"
    );
}

#[test]
fn virtual_env_allowlist_and_args_are_deterministic_with_zero_host_bleed() {
    let guest_rs = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let vars: Vec<(String, String)> = std::env::vars().collect();
    assert!(std::env::var_os("PATH").is_none(), "host PATH leaked");
    assert!(std::env::var_os("HOME").is_none(), "host HOME leaked");
    assert!(std::env::var_os("USER").is_none(), "host USER leaked");
    println!("args={}", args.join("|"));
    for (k, v) in vars {
        println!("env={k}:{v}");
    }
}
"#;
    let wasm = compile_rust_wasi("cap_virtual_env_args", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");

    let mut caps = CapabilityPolicy::default();
    caps.env_allowlist.insert("APP_MODE".to_string());
    caps.env_allowlist.insert("ALPHA".to_string());
    caps.with_filtered_env([
        ("APP_MODE".to_string(), "strict".to_string()),
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("ALPHA".to_string(), "one".to_string()),
        ("UNLISTED".to_string(), "drop-me".to_string()),
    ])
    .expect("with_filtered_env");
    caps.args = vec![
        "sandbox".to_string(),
        "--mode".to_string(),
        "eval".to_string(),
    ];

    let policy = SandboxPolicy {
        capabilities: caps,
        ..SandboxPolicy::default()
    };

    let r1 = engine.execute_wasm(&wasm, &policy).expect("run 1");
    let r2 = engine.execute_wasm(&wasm, &policy).expect("run 2");
    assert_eq!(r1.termination, TerminationReason::Completed);
    assert_eq!(r1.stdout, r2.stdout);
    assert_eq!(r1.fuel_consumed, r2.fuel_consumed);
    assert_eq!(
        String::from_utf8(r1.stdout).unwrap(),
        "args=sandbox|--mode|eval\nenv=ALPHA:one\nenv=APP_MODE:strict\n"
    );

    // Default policy preserves v0.1 empty env + ["sandbox"] arg.
    let r_def = engine
        .execute_wasm(&wasm, &SandboxPolicy::default())
        .expect("default run");
    assert_eq!(r_def.termination, TerminationReason::Completed);
    assert_eq!(String::from_utf8(r_def.stdout).unwrap(), "args=sandbox\n");
}

#[test]
fn cli_rejects_malformed_policy_json_with_exit_2() {
    let wasm = assemble_wat(r#"(module (func (export "_start")))"#).expect("wat");
    let dir = PrivateTempDir::new("wfbx-cli-policy");
    let wasm_path = dir.path().join("ok.wasm");
    let good_policy = dir.path().join("good.json");
    let bad_policy = dir.path().join("bad.json");
    std::fs::write(&wasm_path, &wasm).unwrap();
    std::fs::write(
        &good_policy,
        format!(
            r#"{{"schema":"{CAPABILITY_POLICY_SCHEMA_V1}","read_only_mounts":["/ro"],"env_allowlist":["MODE"],"env_vars":{{"MODE":"ok"}},"args":["sandbox","--ok"]}}"#
        ),
    )
    .unwrap();
    std::fs::write(
        &bad_policy,
        format!(r#"{{"schema":"{CAPABILITY_POLICY_SCHEMA_V1}","unknown_flag":true}}"#),
    )
    .unwrap();

    let out_good = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .args(["--policy-json"])
        .arg(&good_policy)
        .arg("--json")
        .output()
        .expect("run good policy");
    assert!(
        out_good.status.success(),
        "valid --policy-json failed: {}",
        String::from_utf8_lossy(&out_good.stderr)
    );

    let out_bad = cli_command()
        .arg("run")
        .arg(&wasm_path)
        .args(["--policy-json"])
        .arg(&bad_policy)
        .output()
        .expect("run bad policy");
    assert_eq!(
        out_bad.status.code(),
        Some(2),
        "malformed --policy-json must fail closed with exit code 2"
    );
}
