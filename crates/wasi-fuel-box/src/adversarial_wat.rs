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
