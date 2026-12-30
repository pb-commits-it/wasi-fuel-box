//! Pure state-bound virtual WASI clocks, seeded ChaCha20 PRNG, and bounded stdio buffers.

use std::fmt;

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use sha2::{Digest, Sha256};

/// Rekey ChaCha20 every 128 GiB (exact multiple of 64 B and 4 KiB, well below RFC 8439's 256 GiB limit).
const RNG_EPOCH_LIMIT_BYTES: u64 = 1u64 << 37;
const RNG_REKEY_DOMAIN: &[u8] = b"wasi-fuel-box/deterministic-rng/rekey/v1";

pub const ERRNO_SUCCESS: i32 = 0;
pub const ERRNO_BADF: i32 = 8;
pub const ERRNO_FAULT: i32 = 21;
pub const ERRNO_INVAL: i32 = 28;
pub const ERRNO_NOTCAPABLE: i32 = 76;

/// Marker error raised when a guest invokes `proc_exit(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcExitTrap(pub i32);

impl fmt::Display for ProcExitTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wasi proc_exit({})", self.0)
    }
}

impl std::error::Error for ProcExitTrap {}

/// Marker error raised when captured `stdout` or `stderr` exceeds `max_stdio_bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StdioQuotaTrap {
    pub stream: &'static str,
    pub max: usize,
}

impl fmt::Display for StdioQuotaTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} exceeded max_stdio_bytes ceiling ({} bytes)",
            self.stream, self.max
        )
    }
}

impl std::error::Error for StdioQuotaTrap {}

/// Deterministic WASI Preview 1 clock state (`0` host `clock_gettime` calls).
#[derive(Clone, Debug)]
pub struct VirtualClock {
    epoch_ns: u64,
    step_ns: u64,
    reads: u64,
}

impl VirtualClock {
    pub fn new(epoch_ns: u64, step_ns: u64) -> Self {
        Self {
            epoch_ns,
            step_ns,
            reads: 0,
        }
    }

    pub fn resolution_ns(&self, clock_id: u32) -> Result<u64, i32> {
        match clock_id {
            0..=3 => Ok(self.step_ns.max(1)),
            _ => Err(ERRNO_INVAL),
        }
    }

    pub fn read_time_ns(&mut self, clock_id: u32) -> Result<u64, i32> {
        let offset = self.reads.saturating_mul(self.step_ns);
        let value = match clock_id {
            // REALTIME: anchored at policy.clock_epoch_ns
            0 => self.epoch_ns.saturating_add(offset),
            // MONOTONIC, PROCESS_CPUTIME_ID, THREAD_CPUTIME_ID: anchored at step_ns
            1..=3 => self.step_ns.max(1).saturating_add(offset),
            _ => return Err(ERRNO_INVAL),
        };
        self.reads = self.reads.saturating_add(1);
        Ok(value)
    }
}

/// Deterministic RFC 8439 ChaCha20 byte generator seeded strictly from `SandboxPolicy::rng_seed`.
///
/// Epoch 0 uses `(seed, [0u8; 12])` directly for the first `128 GiB` and deterministically rekeys
/// with SHA-256 domain separation before the 32-bit ChaCha20 block counter can overflow.
pub struct DeterministicRng {
    key: [u8; 32],
    epoch: u64,
    remaining_in_epoch: u64,
    cipher: ChaCha20,
}

impl DeterministicRng {
    pub fn new(seed: [u8; 32]) -> Self {
        let nonce = [0u8; 12];
        Self {
            key: seed,
            epoch: 0,
            remaining_in_epoch: RNG_EPOCH_LIMIT_BYTES,
            cipher: ChaCha20::new(&seed.into(), &nonce.into()),
        }
    }

    fn rekey(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        let mut h = Sha256::new();
        h.update(RNG_REKEY_DOMAIN);
        h.update(self.key);
        h.update(self.epoch.to_le_bytes());
        self.key = h.finalize().into();

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&self.epoch.to_le_bytes());
        self.cipher = ChaCha20::new(&self.key.into(), &nonce.into());
        self.remaining_in_epoch = RNG_EPOCH_LIMIT_BYTES;
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
        let mut offset = 0usize;
        while offset < dest.len() {
            if self.remaining_in_epoch == 0 {
                self.rekey();
            }
            let cap = usize::try_from(self.remaining_in_epoch).unwrap_or(usize::MAX);
            let take = (dest.len() - offset).min(cap);
            let head = &mut dest[offset..offset + take];
            match self.cipher.try_apply_keystream(head) {
                Ok(()) => {
                    self.remaining_in_epoch -= take as u64;
                    offset += take;
                }
                Err(_) => {
                    head.fill(0);
                    self.rekey();
                }
            }
        }
    }
}

/// Bounded in-memory `stdin`, `stdout`, and `stderr` buffers.
#[derive(Clone, Debug)]
pub struct StdioBuffers {
    stdin: Vec<u8>,
    stdin_pos: usize,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    max_stdio_bytes: usize,
    pub quota_exceeded: bool,
}

impl StdioBuffers {
    pub fn new(stdin: &[u8], max_stdio_bytes: usize) -> Self {
        Self {
            stdin: stdin.to_vec(),
            stdin_pos: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            max_stdio_bytes,
            quota_exceeded: false,
        }
    }

    pub fn read_stdin(&mut self, dst: &mut [u8]) -> usize {
        let avail = &self.stdin[self.stdin_pos..];
        let n = avail.len().min(dst.len());
        dst[..n].copy_from_slice(&avail[..n]);
        self.stdin_pos += n;
        n
    }

    pub fn write_stream(&mut self, is_stderr: bool, bytes: &[u8]) -> Result<(), StdioQuotaTrap> {
        let (target, label) = if is_stderr {
            (&mut self.stderr, "stderr")
        } else {
            (&mut self.stdout, "stdout")
        };
        let next_len = target.len().saturating_add(bytes.len());
        if next_len > self.max_stdio_bytes {
            let keep = self.max_stdio_bytes.saturating_sub(target.len());
            if keep > 0 {
                target.extend_from_slice(&bytes[..keep]);
            }
            self.quota_exceeded = true;
            return Err(StdioQuotaTrap {
                stream: label,
                max: self.max_stdio_bytes,
            });
        }
        target.extend_from_slice(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
    use chacha20::ChaCha20;
    use wasmtime::{Engine, Linker, Module};

    use super::{DeterministicRng, RNG_EPOCH_LIMIT_BYTES};
    use crate::epoch::{build_sandbox_store, EpochMode, EpochRuntime};
    use crate::{base_wasmtime_config, wasi_p1, MemTree, SandboxPolicy};

    #[test]
    fn fill_bytes_near_chacha20_exhaustion_does_not_panic() {
        let mut rng = DeterministicRng::new([0x42; 32]);
        rng.cipher
            .try_seek((u64::from(u32::MAX) - 1) * 64 + 32)
            .expect("seek near ChaCha20 32-bit block counter exhaustion");

        let mut first = [0u8; 4096];
        let mut second = [0u8; 4096];
        rng.fill_bytes(&mut first);
        rng.fill_bytes(&mut second);

        assert!(first.iter().any(|&b| b != 0), "first fill must be non-zero");
        assert!(
            second.iter().any(|&b| b != 0),
            "second fill must be non-zero"
        );
        assert_ne!(first, second, "subsequent fills must advance the stream");
    }

    #[test]
    fn wasi_random_get_near_chacha20_exhaustion_does_not_panic_host() {
        let wasm = wat::parse_str(
            r#"
            (module
                (import "wasi_snapshot_preview1" "random_get"
                    (func $rng (param i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (if (i32.ne (call $rng (i32.const 0) (i32.const 4096)) (i32.const 0))
                        (then unreachable))
                    (if (i32.ne (call $rng (i32.const 4096) (i32.const 4096)) (i32.const 0))
                        (then unreachable))
                )
            )
            "#,
        )
        .expect("valid wat");

        let engine = Engine::new(&base_wasmtime_config()).expect("engine");
        let epoch = EpochRuntime::new(&engine, EpochMode::Manual).expect("manual epoch");
        epoch.increment_epoch();
        epoch.increment_epoch();
        let module = Module::new(&engine, &wasm).expect("module");
        let mut linker = Linker::new(&engine);
        wasi_p1::add_wasi_preview1(&mut linker).expect("add wasi");

        let policy = SandboxPolicy {
            fuel_budget: 1_000_000,
            rng_seed: [0x42; 32],
            wall_time_budget_ms: None,
            epoch_deadline_ticks: None,
            ..SandboxPolicy::default()
        };
        let mut store = build_sandbox_store(&engine, &epoch, &policy, &MemTree::new(), &[])
            .expect("build sandbox store");
        epoch.increment_epoch();
        store
            .data_mut()
            .rng
            .cipher
            .try_seek((u64::from(u32::MAX) - 1) * 64 + 32)
            .expect("seek near ChaCha20 exhaustion");

        let inst = linker
            .instantiate(&mut store, &module)
            .expect("instantiate");
        let start = inst
            .get_typed_func::<(), ()>(&mut store, "_start")
            .expect("_start");
        start
            .call(&mut store, ())
            .expect("guest random_get across ChaCha20 counter boundary must not panic host");

        let mem = inst.get_memory(&mut store, "memory").expect("memory");
        let data = mem.data(&store);
        assert!(data[..4096].iter().any(|&b| b != 0));
        assert!(data[4096..8192].iter().any(|&b| b != 0));
        assert_ne!(&data[..4096], &data[4096..8192]);
    }

    #[test]
    fn epoch_rollover_is_chunk_size_invariant_and_deterministic() {
        let mut one_shot = DeterministicRng::new([0x17; 32]);
        one_shot.remaining_in_epoch = 20;
        let mut out_one = [0u8; 64];
        one_shot.fill_bytes(&mut out_one);
        assert_eq!(one_shot.epoch, 1);
        assert_eq!(one_shot.remaining_in_epoch, RNG_EPOCH_LIMIT_BYTES - 44);

        let mut two_chunks = DeterministicRng::new([0x17; 32]);
        two_chunks.remaining_in_epoch = 20;
        let mut out_two = [0u8; 64];
        two_chunks.fill_bytes(&mut out_two[..32]);
        two_chunks.fill_bytes(&mut out_two[32..]);
        assert_eq!(out_one, out_two, "1x64B must equal 2x32B across rekey");
        assert_eq!(two_chunks.epoch, 1);

        let mut byte_by_byte = DeterministicRng::new([0x17; 32]);
        byte_by_byte.remaining_in_epoch = 20;
        let mut out_bytes = [0u8; 64];
        for b in &mut out_bytes {
            byte_by_byte.fill_bytes(std::slice::from_mut(b));
        }
        assert_eq!(
            out_one, out_bytes,
            "byte-by-byte fill must match bulk fill across rekey"
        );

        let mut distinct_seed = DeterministicRng::new([0x18; 32]);
        distinct_seed.remaining_in_epoch = 20;
        let mut out_other = [0u8; 64];
        distinct_seed.fill_bytes(&mut out_other);
        assert_ne!(
            &out_one[20..],
            &out_other[20..],
            "distinct seeds must diverge after epoch rekey"
        );

        // Epoch counter wrap at u64::MAX must never panic.
        let mut max_epoch = DeterministicRng::new([0x99; 32]);
        max_epoch.epoch = u64::MAX;
        max_epoch.remaining_in_epoch = 0;
        let mut wrapped = [0u8; 32];
        max_epoch.fill_bytes(&mut wrapped);
        assert_eq!(max_epoch.epoch, 0);
        assert!(wrapped.iter().any(|&b| b != 0));
    }

    #[test]
    fn epoch_zero_matches_rfc8439_chacha20_keystream() {
        let seed = [0x5au8; 32];
        let mut rng = DeterministicRng::new(seed);
        let mut actual = [0xAAu8; 256];
        rng.fill_bytes(&mut actual);

        let mut reference = ChaCha20::new(&seed.into(), &[0u8; 12].into());
        let mut expected = [0u8; 256];
        reference
            .try_apply_keystream(&mut expected)
            .expect("epoch 0 keystream");
        assert_eq!(actual, expected);
    }
}
