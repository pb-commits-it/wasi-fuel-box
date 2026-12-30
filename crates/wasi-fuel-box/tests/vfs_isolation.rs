use fixture_builder::compile_rust_wasi;
use wasi_fuel_box::{MemTree, SandboxEngine, SandboxPolicy, TerminationReason};

#[test]
fn traversal_and_symlink_escapes_are_blocked_without_host_openat() {
    let guest_rs = r#"
use std::fs;

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn path_open(
        fd: i32, dirflags: u32, path: *const u8, path_len: usize,
        oflags: u16, rights_base: u64, rights_inh: u64, fdflags: u16, ro_fd: *mut i32,
    ) -> u16;
    fn path_symlink(old_p: *const u8, old_l: usize, fd: i32, new_p: *const u8, new_l: usize) -> u16;
}

fn main() {
    // 1. Direct path_open("../../etc/passwd") against root preopen FD 3 -> ENOTCAPABLE (76).
    let escape = b"../../etc/passwd";
    let mut out_fd: i32 = -1;
    let rc_trav = unsafe {
        path_open(3, 0, escape.as_ptr(), escape.len(), 0, 0xFFFF_FFFF, 0xFFFF_FFFF, 0, &mut out_fd)
    };
    assert_eq!(rc_trav, 76, "expected ENOTCAPABLE on .. escape, got {rc_trav}");

    // 2. Host /etc/passwd must not exist in MemVfs.
    assert!(fs::read("/etc/passwd").is_err(), "host /etc/passwd leaked");

    // 3. Opening pre-populated symlink node -> ELOOP (32) or ENOTCAPABLE (76).
    let sym = b"escape_link";
    let rc_sym = unsafe {
        path_open(3, 1, sym.as_ptr(), sym.len(), 0, 0xFFFF_FFFF, 0xFFFF_FFFF, 0, &mut out_fd)
    };
    assert!(rc_sym == 32 || rc_sym == 76, "expected ELOOP/ENOTCAPABLE on symlink, got {rc_sym}");

    // 4. Creating a symlink inside guest -> ENOTCAPABLE (76).
    let target = b"/etc/shadow";
    let link = b"crafted_link";
    let rc_mk = unsafe {
        path_symlink(target.as_ptr(), target.len(), 3, link.as_ptr(), link.len())
    };
    assert_eq!(rc_mk, 76, "path_symlink must return ENOTCAPABLE");

    // 5. Legitimate read from MemTree succeeds.
    let msg = fs::read_to_string("/seed/hello.txt").expect("read seeded file");
    print!("{msg}");
}
"#;

    let wasm = compile_rust_wasi("vfs_escape_probe", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let mut tree = MemTree::new();
    tree.insert_file("/seed/hello.txt", b"isolated-ok".to_vec())
        .expect("insert file");
    tree.insert_symlink("/escape_link", "/etc/passwd")
        .expect("insert symlink");

    let receipt = engine
        .execute_with_vfs(&wasm, &SandboxPolicy::default(), &tree, &[])
        .expect("execute");
    assert_eq!(receipt.termination, TerminationReason::Completed);
    assert_eq!(receipt.stdout, b"isolated-ok");
}

#[test]
fn one_gib_zero_write_zip_bomb_halts_at_vfs_byte_cap() {
    let guest_rs = r#"
use std::fs::OpenOptions;
use std::io::Write;

fn main() {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open("/bomb.bin")
        .expect("open /bomb.bin");
    let block = [0u8; 65_536];
    // Attempt 1 GiB (16,384 * 64 KiB) of zero-byte writes.
    for _ in 0..16_384 {
        f.write_all(&block).expect("write chunk");
    }
}
"#;

    let wasm = compile_rust_wasi("vfs_zip_bomb", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let cap = 2 * 1024 * 1024; // 2 MiB ceiling
    let policy = SandboxPolicy {
        fuel_budget: 200_000_000,
        max_vfs_bytes: cap,
        ..SandboxPolicy::default()
    };

    let receipt = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("execute");
    assert_eq!(receipt.termination, TerminationReason::VfsQuotaExceeded);
    assert!(receipt.vfs_bytes_written <= cap);
}

#[test]
fn fifty_mib_stdout_flood_halts_at_stdio_byte_cap() {
    let guest_rs = r#"
use std::io::{self, Write};

fn main() {
    let mut out = io::stdout().lock();
    let buf = [b'A'; 32_768];
    // Attempt 50 MiB (1600 * 32 KiB) stdout flood.
    for _ in 0..1_600 {
        out.write_all(&buf).expect("stdout write");
    }
}
"#;

    let wasm = compile_rust_wasi("stdout_flood_50m", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let cap = 1024 * 1024; // 1 MiB ceiling
    let policy = SandboxPolicy {
        fuel_budget: 200_000_000,
        max_stdio_bytes: cap,
        ..SandboxPolicy::default()
    };

    let receipt = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("execute");
    assert_eq!(receipt.termination, TerminationReason::StdioQuotaExceeded);
    assert_eq!(receipt.stdout.len(), cap);
}

#[test]
fn cow_overlay_preserves_base_tree_and_computes_deterministic_diff_hash() {
    let guest_rs = r#"
use std::fs;

fn main() {
    let orig = fs::read_to_string("/ro/config.json").expect("read base");
    fs::create_dir("/out").expect("mkdir /out");
    fs::write("/out/summary.txt", format!("len={}", orig.len())).expect("write summary");
    fs::write("/out/temp.txt", b"ephemeral").expect("write temp");
    fs::remove_file("/out/temp.txt").expect("unlink temp");
}
"#;

    let wasm = compile_rust_wasi("vfs_cow_lifecycle", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let mut base = MemTree::new();
    base.insert_file("/ro/config.json", br#"{"mode":"strict"}"#.to_vec())
        .expect("insert");

    let r1 = engine
        .execute_with_vfs(&wasm, &SandboxPolicy::default(), &base, &[])
        .expect("run 1");
    let r2 = engine
        .execute_with_vfs(&wasm, &SandboxPolicy::default(), &base, &[])
        .expect("run 2");

    assert_eq!(r1.termination, TerminationReason::Completed);
    assert_eq!(r2.termination, TerminationReason::Completed);
    assert!(r1.vfs_bytes_written > 0);
    assert_eq!(r1.vfs_diff_sha256, r2.vfs_diff_sha256);
}

#[test]
fn sparse_seek_one_gib_extension_halts_at_vfs_byte_cap() {
    let guest_rs = r#"
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

fn main() {
    let mut f = OpenOptions::new().create(true).write(true).open("/sparse.bin").unwrap();
    f.seek(SeekFrom::Start(1 << 30)).unwrap();
    f.write_all(b"x").unwrap();
}
"#;

    let wasm = compile_rust_wasi("vfs_sparse_bomb", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        max_vfs_bytes: 1024 * 1024,
        ..SandboxPolicy::default()
    };
    let receipt = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("execute");
    assert_eq!(receipt.termination, TerminationReason::VfsQuotaExceeded);
    assert_eq!(receipt.vfs_bytes_written, 0);
}

#[test]
fn u32_max_iovec_in_fd_read_and_fd_pread_returns_efault_without_host_alloc() {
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
            (data (i32.const 32) "a.txt")
            (func (export "_start")
                (local $fd i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 5)
                                        (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 48))
                            (i32.const 0))
                    (then unreachable))
                (local.set $fd (i32.load (i32.const 48)))
                ;; iovec = { ptr: 0, len: 0xFFFF_FFFF } on a 64 KiB 1-page guest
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

    let mut tree = MemTree::new();
    tree.insert_file("/a.txt", b"hello".to_vec()).expect("seed");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 100_000,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &tree, b"hi")
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::Completed);
}

#[test]
fn set_size_grow_shrink_loop_charges_fuel_proportional_to_bytes() {
    // 1,000 iterations of fd_filestat_set_size(4 MiB) -> fd_filestat_set_size(0) under 200k fuel
    // must halt rapidly via OutOfFuel instead of zeroing gigabytes of host RAM.
    let wasm = fixture_builder::assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_filestat_set_size"
                (func $set_size (param i32 i64) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) " churn.bin")
            (func (export "_start")
                (local $fd i32)
                (local $i i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 17) (i32.const 9)
                                        (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                            (i32.const 0))
                    (then unreachable))
                (local.set $fd (i32.load (i32.const 32)))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 1))
                (i32.store8 (i32.const 64) (i32.const 46))
                (loop $lp
                    (drop (call $set_size (local.get $fd) (i64.const 4194304)))
                    (drop (call $set_size (local.get $fd) (i64.const 0)))
                    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 40)))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $lp (i32.lt_u (local.get $i) (i32.const 1000)))
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 200_000,
        max_vfs_bytes: 8 * 1024 * 1024,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
    assert!(
        r.stdout.len() <= 2,
        "expected <=2 completed 4 MiB grow/shrink cycles in 200k fuel, got {}",
        r.stdout.len()
    );
    assert!(r.vfs_bytes_written <= policy.max_vfs_bytes);
}

#[test]
fn shrink_releases_vec_capacity_within_vfs_byte_quota() {
    // 24 distinct files each grown to 2 MiB then shrunk to 1 byte under a 2.5 MiB VFS cap
    // must release backing capacity on shrink and keep resident overlay bytes <= max_vfs_bytes.
    let guest_rs = r#"
use std::fs::OpenOptions;

fn main() {
    for idx in 0..24 {
        let p = format!("/slot_{idx:02}.bin");
        let f = OpenOptions::new().create(true).write(true).open(&p).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
        f.set_len(1).unwrap();
    }
}
"#;
    let wasm = compile_rust_wasi("vfs_cap_shrink", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let cap = 2 * 1024 * 1024 + 512 * 1024;
    let policy = SandboxPolicy {
        fuel_budget: 50_000_000,
        max_vfs_bytes: cap,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::Completed);
    assert_eq!(r.vfs_bytes_written, 24);
}

#[test]
fn oversized_and_quota_exceeding_dir_names_are_rejected() {
    let guest_rs = r#"
use std::fs;

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn path_create_directory(fd: i32, p: *const u8, l: usize) -> u16;
}

fn main() {
    // 1. Single 1024-byte component name must fail with ERRNO_NAMETOOLONG (37).
    let huge = vec![b'x'; 1024];
    let rc = unsafe { path_create_directory(3, huge.as_ptr(), huge.len()) };
    assert_eq!(rc, 37, "expected ENAMETOOLONG (37), got {rc}");

    // 2. Many valid 200-byte directories must charge path bytes against max_vfs_bytes (4096).
    for i in 0..64 {
        let name = format!("/d{i:03}_{}", "a".repeat(190));
        fs::create_dir(&name).unwrap();
    }
}
"#;
    let wasm = compile_rust_wasi("vfs_dir_name_quota", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        max_vfs_bytes: 4_096,
        max_vfs_inodes: 4_096,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::VfsQuotaExceeded);
}

#[test]
fn from_tar_counts_implicit_parent_directories_against_max_inodes() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut hdr = tar::Header::new_ustar();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_mode(0o644);
    hdr.set_size(4);
    hdr.set_cksum();
    // 16 nested segments -> >8 inodes created from a single tar entry.
    let deep_path = (0..16)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/")
        + "/leaf.txt";
    builder
        .append_data(&mut hdr, &deep_path, &b"data"[..])
        .expect("append deep tar path");
    let tar_bytes = builder.into_inner().expect("tar bytes");

    let res = MemTree::from_tar(&tar_bytes, 64 * 1024, 8);
    assert!(
        res.is_err(),
        "from_tar must reject deep parent creation past max_inodes=8"
    );
}

#[test]
fn sparse_pwrite_and_truncate_loop_charges_fuel_proportional_to_bytes() {
    // Regression: sparse fd_pwrite(1B, off=8 MiB) + fd_filestat_set_size(0) must charge fuel
    // proportional to zero-filled and freed bytes rather than ~3 fuel per 8 MiB memset.
    let wasm = fixture_builder::assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_pwrite"
                (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_filestat_set_size"
                (func $set_size (param i32 i64) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "sp.bin")
            (func (export "_start")
                (local $fd i32)
                (local $i i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 6)
                                        (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                            (i32.const 0))
                    (then unreachable))
                (local.set $fd (i32.load (i32.const 32)))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 1))
                (i32.store8 (i32.const 64) (i32.const 0x7a))
                (loop $lp
                    (drop (call $pwrite (local.get $fd) (i32.const 0) (i32.const 1) (i64.const 8000000) (i32.const 40)))
                    (drop (call $set_size (local.get $fd) (i64.const 0)))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $lp (i32.lt_u (local.get $i) (i32.const 20)))
                )
            )
        )
        "#,
    )
    .expect("valid wat");

    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 100_000,
        max_vfs_bytes: 16 * 1024 * 1024,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
    assert_eq!(r.fuel_consumed, policy.fuel_budget);
    assert_eq!(r.vfs_bytes_written, 0);
}

#[test]
fn deep_nested_path_walk_and_mkdir_are_bounded_and_metered() {
    let guest_rs = r#"
use std::fs;

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn path_open(
        fd: i32, dirflags: u32, path: *const u8, path_len: usize,
        oflags: u16, rights_base: u64, rights_inh: u64, fdflags: u16, ro_fd: *mut i32,
    ) -> u16;
}

fn main() {
    // 1. Paths deeper than 64 segments must return ERRNO_NAMETOOLONG (37) in O(1).
    let too_deep = (0..100).map(|_| "a").collect::<Vec<_>>().join("/");
    let mut out_fd: i32 = -1;
    let rc = unsafe {
        path_open(3, 0, too_deep.as_ptr(), too_deep.len(), 0, 2, 2, 0, &mut out_fd)
    };
    assert_eq!(rc, 37, "expected ENAMETOOLONG (37) on >64-segment path, got {rc}");

    // 2. Build a 48-deep directory chain and loop full-depth lookups until fuel halts it cleanly.
    let mut cur = String::new();
    for _ in 0..48 {
        cur.push_str("/d");
        fs::create_dir(&cur).unwrap();
    }
    let probe = format!("{}x", &cur[1..]);
    for _ in 0..5000 {
        let _ = unsafe {
            path_open(3, 0, probe.as_ptr(), probe.len(), 0, 2, 2, 0, &mut out_fd)
        };
        print!(".");
    }
}
"#;
    let wasm = compile_rust_wasi("vfs_deep_path_meter", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 500_000,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &MemTree::new(), &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
    assert!(
        r.stdout.len() < 250,
        "expected <250 48-deep path walks in 500k fuel, got {}",
        r.stdout.len()
    );
}

fn build_deep_populated_tree(siblings: usize) -> (MemTree, String) {
    let seg = "d".repeat(240);
    let deep_dir = (0..15).map(|_| seg.as_str()).collect::<Vec<_>>().join("/");
    let mut tree = MemTree::new();
    tree.insert_dir(&deep_dir).expect("insert deep dir");
    for i in 0..siblings {
        tree.insert_file(&format!("{deep_dir}/s{i:04}"), Vec::new())
            .expect("insert sibling");
    }
    (tree, deep_dir)
}

#[test]
fn rmdir_and_mkdir_under_populated_deep_dirfd_uses_range_and_meters_base_len() {
    let (tree, deep_dir) = build_deep_populated_tree(100);
    let wat = format!(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_create_directory"
                (func $mkdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_remove_directory"
                (func $rmdir (param i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 64) "{deep_dir}")
            (data (i32.const 48) "~")
            (func (export "_start")
                (local $dfd i32)
                (local $i i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const {len})
                                        (i32.const 2) (i64.const 0x1fffff) (i64.const 0x1fffff) (i32.const 0) (i32.const 16))
                            (i32.const 0))
                    (then unreachable))
                (local.set $dfd (i32.load (i32.const 16)))
                (loop $lp
                    (if (i32.ne (call $mkdir (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 0))
                        (then unreachable))
                    (if (i32.ne (call $rmdir (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 0))
                        (then unreachable))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $lp (i32.lt_u (local.get $i) (i32.const 500)))
                )
            )
        )
        "#,
        len = deep_dir.len()
    );
    let wasm = fixture_builder::assemble_wat(&wat).expect("valid wat");
    let engine = SandboxEngine::new().expect("engine");
    let policy = SandboxPolicy {
        fuel_budget: 200_000,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &tree, &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
}

#[test]
fn readdir_under_populated_deep_dirfd_streams_range_and_meters_key_len() {
    // 1. Verify readdir skips nested grandchildren and unlinked whiteouts accurately.
    let mut check_tree = MemTree::new();
    check_tree.insert_file("/dir/a.txt", b"1".to_vec()).unwrap();
    check_tree
        .insert_file("/dir/sub/grandchild.txt", b"2".to_vec())
        .unwrap();
    check_tree.insert_file("/dir/sub0", b"3".to_vec()).unwrap();
    check_tree
        .insert_file("/dir/gone.txt", b"4".to_vec())
        .unwrap();
    let check_rs = r#"
use std::fs;
fn main() {
    fs::remove_file("/dir/gone.txt").unwrap();
    fs::write("/dir/added.txt", b"5").unwrap();
    let mut names: Vec<String> = fs::read_dir("/dir")
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    print!("{}", names.join(","));
}
"#;
    let check_wasm = compile_rust_wasi("vfs_readdir_exact", check_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let check_r = engine
        .execute_with_vfs(&check_wasm, &SandboxPolicy::default(), &check_tree, &[])
        .expect("exec check");
    assert_eq!(check_r.termination, TerminationReason::Completed);
    assert_eq!(check_r.stdout, b"a.txt,added.txt,sub,sub0");

    // 2. Verify deep-dirfd fd_readdir charges key-length-proportional fuel.
    let (tree, deep_dir) = build_deep_populated_tree(100);
    let wat = format!(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_readdir"
                (func $readdir (param i32 i32 i32 i64 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 256) "{deep_dir}")
            (func (export "_start")
                (local $dfd i32)
                (local $i i32)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 256) (i32.const {len})
                                        (i32.const 2) (i64.const 0x1fffff) (i64.const 0x1fffff) (i32.const 0) (i32.const 16))
                            (i32.const 0))
                    (then unreachable))
                (local.set $dfd (i32.load (i32.const 16)))
                (loop $lp
                    (if (i32.ne (call $readdir (local.get $dfd) (i32.const 32) (i32.const 64) (i64.const 0) (i32.const 20))
                                (i32.const 0))
                        (then unreachable))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $lp (i32.lt_u (local.get $i) (i32.const 500)))
                )
            )
        )
        "#,
        len = deep_dir.len()
    );
    let wasm = fixture_builder::assemble_wat(&wat).expect("valid wat");
    let policy = SandboxPolicy {
        fuel_budget: 200_000,
        ..SandboxPolicy::default()
    };
    let r = engine
        .execute_with_vfs(&wasm, &policy, &tree, &[])
        .expect("exec");
    assert_eq!(r.termination, TerminationReason::OutOfFuel);
}

#[test]
fn rust_std_guest_cannot_create_oci_whiteout_files_to_spoof_deletions() {
    let guest_rs = r#"
use std::fs;
use std::io::ErrorKind;

fn main() {
    let err_file = fs::write("/.wh.ro", b"").expect_err(".wh.ro file must fail closed");
    assert_eq!(err_file.kind(), ErrorKind::InvalidInput);
    let err_dir = fs::create_dir("/.wh.dir").expect_err(".wh.dir mkdir must fail closed");
    assert_eq!(err_dir.kind(), ErrorKind::InvalidInput);
    let kept = fs::read_to_string("/ro/keep.txt").expect("seeded file intact");
    print!("{kept}");
}
"#;
    let wasm = compile_rust_wasi("vfs_reject_wh_spoof", guest_rs, false).expect("compile");
    let engine = SandboxEngine::new().expect("engine");
    let mut base = MemTree::new();
    base.insert_file("/ro/keep.txt", b"safe".to_vec()).unwrap();
    let (receipt, diff, exported) = engine
        .execute_with_export(&wasm, &SandboxPolicy::default(), &base, &[])
        .expect("execute_with_export");
    assert_eq!(receipt.termination, TerminationReason::Completed);
    assert_eq!(receipt.stdout, b"safe");
    assert!(diff.is_empty());
    assert_eq!(exported, base);
}
