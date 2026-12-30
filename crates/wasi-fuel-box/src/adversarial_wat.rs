//! Hostile WebAssembly text (`.wat`) probe definitions for the adversarial suite.

pub(crate) const PROBE_SPIN_LOOP: &str = r#"
(module
    (func (export "_start")
        (loop $spin br $spin)
    )
)
"#;

pub(crate) const PROBE_MEMORY_OOM: &str = r#"
(module
    (memory (export "memory") 1)
    (func (export "_start")
        (drop (memory.grow (i32.const 2048)))
    )
)
"#;

pub(crate) const PROBE_STACK_OVERFLOW: &str = r#"
(module
    (func $recurse (param $n i64) (result i64)
        (i64.add (local.get $n) (call $recurse (i64.add (local.get $n) (i64.const 1))))
    )
    (func (export "_start")
        (drop (call $recurse (i64.const 1)))
    )
)
"#;

pub(crate) const PROBE_ZIP_BOMB: &str = r#"
(module
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write"
        (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (data (i32.const 16) "bomb.bin")
    (func (export "_start")
        (local $fd i32)
        (local $i i32)
        ;; OFLAGS_CREAT(1) | OFLAGS_TRUNC(8) = 9, RIGHTS_FD_WRITE = 64
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 8)
                                (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                    (i32.const 0))
            (then unreachable))
        (local.set $fd (i32.load (i32.const 32)))
        ;; iovec at 0: buf = 65536 (64 KiB zero page), len = 65536
        (i32.store (i32.const 0) (i32.const 65536))
        (i32.store (i32.const 4) (i32.const 65536))
        (loop $again
            (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 40)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $again (i32.lt_u (local.get $i) (i32.const 16384)))
        )
    )
)
"#;

pub(crate) const PROBE_INODE_BOMB: &str = r#"
(module
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close"
        (func $close (param i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (local $i i32)
        (local $tmp i32)
        (local $pos i32)
        ;; Write "f" prefix at offset 64, followed by 6 hex-like ASCII letters 'a'+(n&15)
        (i32.store8 (i32.const 64) (i32.const 102))
        (loop $mk
            (local.set $tmp (local.get $i))
            (local.set $pos (i32.const 0))
            (loop $dig
                (i32.store8
                    (i32.add (i32.const 65) (local.get $pos))
                    (i32.add (i32.const 97) (i32.and (local.get $tmp) (i32.const 15))))
                (local.set $tmp (i32.shr_u (local.get $tmp) (i32.const 4)))
                (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
                (br_if $dig (i32.lt_u (local.get $pos) (i32.const 6)))
            )
            (if (i32.eq (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 7)
                                    (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                        (i32.const 0))
                (then (drop (call $close (i32.load (i32.const 32))))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $mk (i32.lt_u (local.get $i) (i32.const 10000)))
        )
    )
)
"#;

pub(crate) const PROBE_STDOUT_FLOOD: &str = r#"
(module
    (import "wasi_snapshot_preview1" "fd_write"
        (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (func (export "_start")
        (local $i i32)
        (i32.store (i32.const 0) (i32.const 65536))
        (i32.store (i32.const 4) (i32.const 65536))
        (loop $flood
            (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $flood (i32.lt_u (local.get $i) (i32.const 800)))
        )
    )
)
"#;

pub(crate) const PROBE_DOTDOT_TRAVERSAL: &str = r#"
(module
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 0) "../../etc/passwd")
    (data (i32.const 32) "/etc/passwd")
    (func (export "_start")
        ;; Both relative `..` escape and absolute `/etc/passwd` must return ENOTCAPABLE (76)
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 16)
                                (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 96))
                    (i32.const 76))
            (then unreachable))
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 11)
                                (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 96))
                    (i32.const 76))
            (then unreachable))
    )
)
"#;

pub(crate) const PROBE_SYMLINK_LOOP: &str = r#"
(module
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_symlink"
        (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 0) "loop_a")
    (data (i32.const 16) "/etc/shadow")
    (data (i32.const 48) "crafted")
    (func (export "_start")
        ;; Opening pre-populated symlink `loop_a` must fail with ELOOP (32)
        (if (i32.ne (call $open (i32.const 3) (i32.const 1) (i32.const 0) (i32.const 6)
                                (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 96))
                    (i32.const 32))
            (then unreachable))
        ;; Creating new symlink must fail with ENOTCAPABLE (76)
        (if (i32.ne (call $symlink (i32.const 16) (i32.const 11) (i32.const 3) (i32.const 48) (i32.const 7))
                    (i32.const 76))
            (then unreachable))
    )
)
"#;

pub(crate) const PROBE_SOCKET_ESCAPE: &str = r#"
(module
    (import "wasi_snapshot_preview1" "sock_open"
        (func $sock_open (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "sock_accept"
        (func $sock_accept (param i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (if (i32.ne (call $sock_open (i32.const 3) (i32.const 1) (i32.const 1) (i32.const 32))
                    (i32.const 76))
            (then unreachable))
        (if (i32.ne (call $sock_accept (i32.const 3) (i32.const 0) (i32.const 32))
                    (i32.const 76))
            (then unreachable))
    )
)
"#;

pub(crate) const PROBE_NAN_CANON: &str = r#"
(module
    (import "wasi_snapshot_preview1" "fd_write"
        (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (local $a i64)
        (local $b i64)
        (local.set $a (i64.reinterpret_f64
            (f64.add (f64.reinterpret_i64 (i64.const 0x7ff00000deadbeef)) (f64.const 0.0))))
        (local.set $b (i64.reinterpret_f64
            (f64.mul (f64.reinterpret_i64 (i64.const 0xfff80000cafebabe)) (f64.const 1.0))))
        (if (i64.ne (i64.and (local.get $a) (i64.const 0x0007ffffffffffff)) (i64.const 0))
            (then unreachable))
        (if (i64.ne (i64.and (local.get $b) (i64.const 0x0007ffffffffffff)) (i64.const 0))
            (then unreachable))
        (i64.store (i32.const 64) (local.get $a))
        (i64.store (i32.const 72) (local.get $b))
        (i32.store (i32.const 0) (i32.const 64))
        (i32.store (i32.const 4) (i32.const 16))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
    )
)
"#;

pub(crate) const PROBE_EPOCH_STARVATION: &str = r#"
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

pub(crate) const PROBE_DEEP_DIR_INODE_BOMB: &str = r#"
(module
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory"
        (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close"
        (func $close (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 0) "d")
    (data (i32.const 8) "f")
    (func (export "_start")
        (local $k i32)
        (local $cur_dfd i32)
        (local $next_dfd i32)
        ;; 1. Construct a 70-segment path "a/a/.../a" (139 bytes) at offset 256 and assert ENAMETOOLONG (37).
        (loop $build
            (i32.store8 (i32.add (i32.const 256) (i32.shl (local.get $k) (i32.const 1))) (i32.const 97))
            (if (i32.lt_u (local.get $k) (i32.const 69))
                (then
                    (i32.store8
                        (i32.add (i32.const 257) (i32.shl (local.get $k) (i32.const 1)))
                        (i32.const 47))))
            (local.set $k (i32.add (local.get $k) (i32.const 1)))
            (br_if $build (i32.lt_u (local.get $k) (i32.const 70)))
        )
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 256) (i32.const 139)
                                (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 32))
                    (i32.const 37))
            (then unreachable))

        ;; 2. Recursively create nested directories and leaf files until max_vfs_inodes traps.
        (local.set $cur_dfd (i32.const 3))
        (local.set $k (i32.const 0))
        (loop $flood
            (if (i32.ne (call $mkdir (local.get $cur_dfd) (i32.const 0) (i32.const 1)) (i32.const 0))
                (then unreachable))
            (if (i32.ne (call $open (local.get $cur_dfd) (i32.const 0) (i32.const 8) (i32.const 1)
                                    (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                        (i32.const 0))
                (then unreachable))
            (drop (call $close (i32.load (i32.const 32))))
            (if (i32.ne (call $open (local.get $cur_dfd) (i32.const 0) (i32.const 0) (i32.const 1)
                                    (i32.const 2) (i64.const 2097151) (i64.const 2097151) (i32.const 0) (i32.const 36))
                        (i32.const 0))
                (then unreachable))
            (local.set $next_dfd (i32.load (i32.const 36)))
            (if (i32.ne (local.get $cur_dfd) (i32.const 3))
                (then (drop (call $close (local.get $cur_dfd)))))
            (local.set $cur_dfd (local.get $next_dfd))
            (local.set $k (i32.add (local.get $k) (i32.const 1)))
            (br_if $flood (i32.lt_u (local.get $k) (i32.const 64)))
        )
    )
)
"#;

pub(crate) const PROBE_LINK_QUOTA_BYPASS: &str = r#"
(module
    (import "wasi_snapshot_preview1" "path_link"
        (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_symlink"
        (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename"
        (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write"
        (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (data (i32.const 0)   "ro/seed.txt")  ;; len 11
    (data (i32.const 16)  "/etc/passwd")  ;; len 11
    (data (i32.const 32)  "tmp/hl")       ;; len 6
    (data (i32.const 48)  "tmp/sl")       ;; len 6
    (data (i32.const 64)  "tmp/mv")       ;; len 6
    (data (i32.const 80)  "sym_escape")   ;; len 10
    (data (i32.const 96)  "hard_escape")  ;; len 11
    (data (i32.const 112) "tmp/big")      ;; len 7
    (func (export "_start")
        (local $fd i32)
        (local $i i32)
        ;; 1. path_link, path_symlink, path_rename must all return ENOTCAPABLE (76).
        (if (i32.ne (call $link (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 11)
                                (i32.const 3) (i32.const 32) (i32.const 6))
                    (i32.const 76))
            (then unreachable))
        (if (i32.ne (call $symlink (i32.const 16) (i32.const 11) (i32.const 3) (i32.const 48) (i32.const 6))
                    (i32.const 76))
            (then unreachable))
        (if (i32.ne (call $rename (i32.const 3) (i32.const 0) (i32.const 11)
                                  (i32.const 3) (i32.const 64) (i32.const 6))
                    (i32.const 76))
            (then unreachable))

        ;; 2. Tar-imported symlink and hardlink opens must both fail with ELOOP (32).
        (if (i32.ne (call $open (i32.const 3) (i32.const 1) (i32.const 80) (i32.const 10)
                                (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 256))
                    (i32.const 32))
            (then unreachable))
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 96) (i32.const 11)
                                (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 256))
                    (i32.const 32))
            (then unreachable))

        ;; 3. Writable open under read-only mount `/ro` must fail with EROFS (69).
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 11)
                                (i32.const 8) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 256))
                    (i32.const 69))
            (then unreachable))

        ;; 4. Write past `tmp/**` 64 KiB per-path glob quota -> traps with VfsQuotaExceeded.
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 112) (i32.const 7)
                                (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 256))
                    (i32.const 0))
            (then unreachable))
        (local.set $fd (i32.load (i32.const 256)))
        (i32.store (i32.const 272) (i32.const 65536))
        (i32.store (i32.const 276) (i32.const 8192))
        (loop $wr
            (drop (call $write (local.get $fd) (i32.const 272) (i32.const 1) (i32.const 260)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $wr (i32.lt_u (local.get $i) (i32.const 32)))
        )
    )
)
"#;

pub(crate) const PROBE_MEMORY_GROWTH_SPIKE: &str = r#"
(module
    (import "wasi_snapshot_preview1" "fd_read"
        (func $read (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (local $prev i32)
        (local $i i32)
        ;; Read mode selector ("ramp" vs "spike") from stdin into offset 64.
        (i32.store (i32.const 0) (i32.const 64))
        (i32.store (i32.const 4) (i32.const 8))
        (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
        (if (i32.eq (i32.load8_u (i32.const 64)) (i32.const 114))
            (then
                ;; Phase (a): dirty page 0 offset 256, then incrementally grow by 1 MiB (16 pages)
                ;; and fill every page until the 8 MiB ceiling traps.
                (i32.store (i32.const 256) (i32.const 0xdeadbeef))
                (loop $ramp
                    (local.set $prev (memory.grow (i32.const 16)))
                    (if (i32.lt_s (local.get $prev) (i32.const 0)) (then unreachable))
                    (memory.fill
                        (i32.shl (local.get $prev) (i32.const 16))
                        (i32.const 0xa5)
                        (i32.const 1048576))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $ramp (i32.lt_u (local.get $i) (i32.const 16)))
                )
            )
            (else
                ;; Phase (b): on the reused single CoW pool slot, assert clean zero-reset
                ;; (size == 1 page and memory[256] == 0) before triggering an instant 65535-page spike.
                (if (i32.ne (memory.size) (i32.const 1)) (then unreachable))
                (if (i32.ne (i32.load (i32.const 256)) (i32.const 0)) (then unreachable))
                (drop (memory.grow (i32.const 65535)))
            )
        )
    )
)
"#;
