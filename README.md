# `wasi-fuel-box`

Capability-isolated, bit-deterministic `WASI` (`wasm32-wasip1`) code-execution sandbox in unprivileged Rust over Wasmtime (`0` root privileges, `0` daemon processes, `0` host file descriptors, `0` OS sockets).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/wasi-fuel-box-plate-dark.svg">
  <img alt="wasi-fuel-box capability trust boundary, WFBX snapshot pipeline, measured CPU throughput, and 10/10 adversarial containment matrix" src="assets/wasi-fuel-box-plate.svg" width="100%">
</picture>

## Why This Exists

Running untrusted `.wasm` tools emitted by automated synthesis loops or multi-tenant job runners exposes five failure modes that stock WASI configurations leave open:

1. **Non-terminating loops, wall-clock stalls, and silent `memory.grow` failures.** Wasmtime's default `StoreLimits` returns `Ok(false)` when `memory.grow` exceeds a cap, pushing `-1` onto the guest stack instead of halting execution. `wasi-fuel-box` pairs instruction-exact fuel metering (`consume_fuel(true)`) with Wasmtime epoch preemption (`epoch_interruption(true)`, `wall_time_budget_ms: Some(5_000)` default, `EpochMode::WallClock` or deterministic `EpochMode::Manual` + `epoch_deadline_ticks`, and host-call/directory-scan mid-call checks) alongside a trapping `SandboxLimiter` (`MemoryLimitExceeded`) across both initial module declarations and runtime growth. Runs that complete or halt on deterministic limits (`OutOfFuel`, `MemoryLimitExceeded`, `VfsQuotaExceeded`, `StdioQuotaExceeded`, `GuestTrap`, or `EpochMode::Manual`) stay 100% bit-deterministic; under `EpochMode::WallClock`, `WallTimeExceeded` is an operational SLA circuit-breaker (pass `--disable-wall-timeout` / `wall_time_budget_ms: None` for pure fuel-bounded replay under heavy CPU load).
2. **Clock, PRNG, and floating-point drift across threads or hosts.** Host `clock_gettime`, OS entropy, and non-canonical `NaN` payloads break replay verification. `wasi-fuel-box` enables `cranelift_nan_canonicalization(true)`, replaces OS clocks with a state-bound `VirtualClock` (`epoch_ns + k * step_ns`), and backs `random_get` with an RFC 8439 `ChaCha20` stream seeded from `SandboxPolicy::rng_seed` (with deterministic domain-separated rekeying every `128 GiB`).
3. **Host filesystem descriptor bleed, declarative capabilities, and sparse zip bombs.** Directory preopens backed by host `openat` descriptors risk symlink races, while naive byte counters miss sparse `fd_seek(1 GiB) + fd_write(1)` or `fd_filestat_set_size` extensions. `MemVfs` implements the WASI Preview 1 filesystem table in Rust memory over an immutable `Arc<[u8]>` `MemTree` plus a quota-enforced copy-on-write overlay (`max_vfs_bytes`, `max_vfs_inodes`, `ELOOP`/`ENOTCAPABLE` symlink and `..` rejection, and fail-closed rejection of guest-created `.wh.`-prefixed OCI whiteout names). A declarative `CapabilityPolicy` (`wasi-fuel-box/capability-policy/v1`, `#[serde(deny_unknown_fields)]`, CLI `--policy-json`) adds component-boundary read-only mounts (`EROFS = 69`), non-backtracking DP per-path glob quotas with fuel-metered `u64` rule-mask caching (strictest overlapping cap wins), and explicit allowlisted virtual environment variables and arguments with zero host `std::env` bleed. Callers can inspect structured changes via `MemVfs::diff_from_snapshot()` / `execute_with_diff()`, export symlink-free workspaces via `export_diff_tar()` / `export_workspace_tree()` / `export_workspace_tar()` / `execute_with_export()` (`ustar` with the GNU long-name extension, no-op elision, and OCI descendant whiteout elision), and verify the unified canonical diff-tar digest (`vfs_diff_sha256`).
4. **Cold Cranelift JIT latency on real `std` binaries.** Compiling an `80.7 kB` `rustc --target wasm32-wasip1` binary from scratch takes `11.16 ms` (`89.6 sandboxes/s`). `SnapshotPool` pairs metered `Wizer` pre-initialization with a verified `WFBX` precompiled artifact and `PoolingAllocationConfig` CoW memory slots, cutting warm execution to `15.08 µs` (`66,314 sandboxes/s` on `1` thread; `196,430 sandboxes/s` across `8` threads).
5. **`unsafe { Module::deserialize }` safety boundary.** Deserializing tampered Cranelift ELF images is memory-unsafe. `from_verified_wfbx` validates magic, version, exact Wasmtime version + host ISA/SIMD feature flags, `engine_config_sha256`, `payload_sha256` in constant time, and 8-byte-aligned ELF precompile headers **before** reaching `Module::deserialize` (with keyed `WFBX\x02` `HMAC-SHA256` available via `prewarm_wasm_hmac` / `from_authenticated_wfbx` when artifacts cross shared storage).

---

## Quickstart

### CLI (`wasi-fuel-box`)

```bash
# 1. Pre-warm a .wasm guest (optionally running Wizer on `_initialize`) into a verified .wfbx image
cargo run --release -p wasi-fuel-cli -- prewarm guest.wasm --wizer-init _initialize -o guest.wfbx

# 2. Execute a locally pre-warmed .wfbx image (--trust-precompiled, or --hmac-key-file for WFBX\x02)
cargo run --release -p wasi-fuel-cli -- run guest.wfbx --trust-precompiled \
  --fuel 10000000 --wall-timeout-ms 5000 --mem-mib 64 --vfs-mib 16 \
  --seed-hex 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --receipt-json

# 3. Run the 15-probe escape & DoS containment suite
cargo run --release -p wasi-fuel-cli -- adversarial-check --json
```

### Rust Library API

```rust
use wasi_fuel_box::{MemTree, SandboxPolicy, SnapshotPool, TerminationReason};

let wfbx = SnapshotPool::prewarm_wasm(wasm_bytes, Some("_initialize"))?;
let pool = SnapshotPool::from_verified_wfbx(&wfbx, 8)?;

let mut ro_tree = MemTree::new();
ro_tree.insert_file("/in/input.json", br#"{"x":42}"#.to_vec())?;

let policy = SandboxPolicy {
    fuel_budget: 5_000_000,
    max_memory_bytes: 64 * 1024 * 1024,
    max_vfs_bytes: 16 * 1024 * 1024,
    rng_seed: [0x11; 32],
    ..SandboxPolicy::default()
};

let receipt = pool.execute(&policy, &ro_tree, b"")?;
assert_eq!(receipt.termination, TerminationReason::Completed);
let v2_json = receipt.to_run_receipt().to_json_pretty()?;
println!("fuel={} diff_sha256={}\n{v2_json}", receipt.fuel_consumed, receipt.vfs_diff_hex());
```

---

## Measured CPU Performance

Recorded on one `AMD Ryzen 7 9700X 8-Core Processor` (`8C/16T`, `x86_64-unknown-linux-gnu`, `rustc 1.100.1`, unprivileged CPU; GPU: `not measured`). Reproduce with:

```bash
cargo bench --bench sandbox_pool -- --quick
```

| Workload | Threads | Criterion Mean (`95% CI`) | Latency Spread (`n = 2,000`) | Measured Throughput |
|---|---:|---|---|---:|
| `rustc wasm32-wasip1` `std` guest (`80.7 kB`) — Cold Cranelift JIT | `1` | `11.16 ms` (`[10.69, 11.27] ms`) | — | `89.6 sandboxes/s` |
| `rustc wasm32-wasip1` `std` guest (`484.0 kB` `WFBX\x01`) — Warm CoW Pool | `1` | `15.08 µs` (`[15.02, 15.34] µs`) | `p50 15.10 µs · p95 20.04 µs · p99 24.88 µs` | `66,314 sandboxes/s` |
| `rustc wasm32-wasip1` `std` guest (`512`-sandbox batch) — Warm CoW Pool | `8` | `2.61 ms / 512` (`[2.60, 2.62] ms`) | `5.09 µs` effective / sandbox | `196,430 sandboxes/s` |
| Compact WAT tool + Wizer LUT — Cold Cranelift JIT | `1` | `524.2 µs` (`[521.0, 525.0] µs`) | — | `1,908 sandboxes/s` |
| Compact WAT tool + Wizer LUT — Warm `WFBX\x01` CoW Pool | `1` | `5.28 µs` (`[5.28, 5.30] µs`) | `p50 5.34 µs · p95 6.19 µs · p99 7.34 µs` | `189,410 sandboxes/s` |

---

## Adversarial Containment Suite (`15 / 15`)

`wasi-fuel-box adversarial-check --json` and `tests/adversarial_suite.rs` execute fifteen hostile `.wasm` and host-boundary probes through `SnapshotPool`:

| Probe ID | Attack Vector | Contained Verdict | Observed Invariant |
|---|---|---|---|
| `01_while1_spin` | Unbounded `loop { br }` spin | `out_of_fuel` | Halts at exact `fuel_consumed == 50,000` |
| `02_memory_grow_oom` | `memory.grow(2048)` (`128 MiB` > `64 MiB` cap) | `memory_limit_exceeded` | `peak_memory_bytes == 65,536` |
| `03_stack_overflow` | Unbounded self-recursion | `guest_trap` | Caught cleanly at `512 KiB` Wasm stack ceiling |
| `04_vfs_zip_bomb` | `1 GiB` zero-chunk write loop vs `512 KiB` VFS cap | `vfs_quota_exceeded` | `vfs_bytes_written == 516,096` + `8 B` path key (`<= 524,288`) |
| `05_vfs_inode_bomb` | `10,000`-file creation flood vs `64`-inode cap | `vfs_quota_exceeded` | Halts at `64` active inodes |
| `06_stdout_flood` | `50 MiB` `stdout` flood vs `256 KiB` stdio cap | `stdio_quota_exceeded` | `stdout.len() == 262,144` |
| `07_dotdot_traversal` | `path_open("../../etc/passwd")` & `"/etc/passwd"` | `completed` (denied `76`) | `ENOTCAPABLE` (`0` host `openat` calls) |
| `08_symlink_loop` | Cyclic symlink open + guest `path_symlink` | `completed` (denied `32`/`76`) | `ELOOP` (`32`) on open; `ENOTCAPABLE` (`76`) on create |
| `09_socket_escape` | `sock_open` & `sock_accept` network probe | `completed` (denied `76`) | `ENOTCAPABLE` (`0` OS sockets) |
| `10_non_canonical_nan` | Signaling/payload `NaN` arithmetic across runs | `completed` | Payload bits zeroed; `stdout` & fuel bit-identical |
| `11_epoch_starvation` | Infinite compute + host-call loop vs `30 ms` epoch cap | `wall_time_exceeded` | Preempted before `500M` fuel exhausts |
| `12_deep_dir_inode_bomb` | `70`-segment walk (`37`) + recursive dir/file flood | `vfs_quota_exceeded` | `ENAMETOOLONG` (`37`), then halts at `48`-inode cap |
| `13_link_quota_bypass` | Link/rename (`76`), tar link (`32`), `/ro` (`69`), `tmp/**` `64 KiB` cap | `vfs_quota_exceeded` | Denials verified + `vfs_bytes_written <= 65,536` |
| `14_wfbx_header_tamper` | Truncated/tampered `WFBX\x01`/`\x02` pre-deserialize matrix | `completed` (host gate) | 100% exact `WfbxVerifyError` prior to `Module::deserialize` |
| `15_memory_growth_spike` | Single-slot `1 MiB` page-dirty ramp + CoW reset + `65535`-page spike | `memory_limit_exceeded` | `7–8 MiB` ramp peak; zeroed CoW reset + `65,536 B` spike peak |

---

## Security Model & Limits

- **Untrusted `.wasm` vs precompiled `.wfbx` & `--wizer-init` trust boundary:** `.wfbx` files wrap a Cranelift `.cwasm` ELF image containing native host machine code. `SnapshotPool::from_verified_wfbx` (`WFBX\x01`) uses unkeyed `SHA-256` plus exact Wasmtime version, host ISA/SIMD flags, and `engine_config_sha256` checks to guard local `prewarm_wasm` -> `run --trust-precompiled` pipelines against bit-rot, truncation, and ABI drift—**not** against an adversary with write access to `.wfbx` storage who could craft native code and recompute `SHA-256`. The CLI refuses unauthenticated `WFBX` envelopes by default (and unconditionally rejects `WFBX` bytes on `.wasm`/`.wat` paths) unless `--hmac-key-file <KEY>` (`WFBX\x02` `SnapshotPool::from_authenticated_wfbx`) or `--trust-precompiled` is explicitly supplied. `prewarm_wasm(..., Some(init))` (`--wizer-init`) runs a best-effort Wizer-aligned pre-check (`25M` fuel, `256 MiB` `SandboxLimiter`, `512 KiB` stack) before invoking upstream `wizer::Wizer::run`; pass `--wizer-init` only for trusted build-time initialization, and run or precompile untrusted `.wasm` guests with `init_export: None` / `SandboxEngine`.
- **Linear-memory, VFS capacity & fuel bounds:** Every WASI `iovec`, output slice, and path pointer (`fd_read`, `fd_pread`, `fd_write`, `fd_pwrite`, `fd_readdir`, `random_get`) is bounds-checked against guest linear memory (`ERRNO_FAULT`) prior to host I/O: `fd_read`/`fd_pread`/`fd_write`/`fd_pwrite` stream through fixed `8 KiB` stack buffers, `random_get` streams through a fixed `4 KiB` stack buffer, and `fd_readdir` caps output encoding to the validated guest buffer length (`cap <= mem.data_size`). `MemVfs` charges retained `Vec::capacity()` (conservative bounded doubling, fail-closed at `max_vfs_bytes`) plus path-key bytes (`MAX_VFS_NAME_LEN = 255`, `MAX_VFS_PATH_LEN = 4,096`, `MAX_VFS_DEPTH = 64`), shrinks backing buffers on truncation, charges fuel proportional to touched/zeroed/freed bytes across `fd_write`, `fd_pwrite`, `fd_filestat_set_size`, `fd_allocate`, `path_open`, and `path_unlink_file` as well as depth-proportional path walks, and enforces `max_inodes` per created parent node in `MemTree::from_tar`. `ExecReceipt::vfs_bytes_written` reports net CoW overlay file bytes (`<= max_vfs_bytes`), and `memory64`, `gc`, `function-references`, `wide-arithmetic`, `component-model`, `threads`, `relaxed-simd`, and `multi-memory` proposals are disabled.
- **Workspace vs build-time dependency shims:** `wasi-fuel-box`'s own workspace crates are 100% Rust, while default `wasmtime` features compile small C/platform shims via `cc` at build time (`wasmtime`, `wasmtime-internal-fiber`, `wasmtime-internal-jit-debug`, `ittapi-sys`, `zstd-sys`).
- **Side-channel scope:** Instruction fuel metering, `VirtualClock`, and `MemVfs` isolate functional state, memory, disk, and network capabilities inside a single OS process; hardware microarchitectural side channels (Spectre/L1TF across co-resident tenants) remain outside user-space WASI scope and require process/VM-level isolation when executing mutually hostile native secrets.

---

## What Did Not Work & Design Trade-offs

- **Unaligned ELF slices inside `WFBX\x01`.** Slicing `cwasm_payload` directly out of an unaligned `WFBX\x01` byte buffer caused `object::read::elf::ElfFile64` inside `Engine::detect_precompiled` to reject valid precompiled modules whenever `7 + abi_len + 64` was not a multiple of `8`. Copying the verified payload into an 8-byte-aligned buffer prior to `detect_precompiled` and `Module::deserialize` eliminated alignment sensitivity across arbitrary caller buffers without adding `unsafe` pointer casts.
- **Wizer vs `reference-types` in modern `rustc`.** `rustc` enables `+reference-types` by default on `wasm32-wasip1`. Even with `.wasm_reference_types(true)`, `wizer` `10.0.0`'s snapshotting pass still rejects reference-type operators such as `table.get`, `ref.func`, and `ref.null`. Standard `rustc --target wasm32-wasip1` binaries precompile cleanly with `SnapshotPool::prewarm_wasm(wasm, None)`; guests using `--wizer-init` that emit reference-type operators should compile with `-C target-feature=-reference-types`.

## License

MIT — see [LICENSE](LICENSE).
