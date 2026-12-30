//! Public policy, termination/trap classification, and deterministic receipt types.

use sha2::{Digest, Sha256};

use crate::epoch::DEFAULT_WALL_TIME_BUDGET_MS;
use crate::memvfs_diff::VfsDiffCounts;
use crate::policy::CapabilityPolicy;

/// Canonical schema version tag emitted in every [`ExecReceipt`].
pub const RECEIPT_SCHEMA_V1: &str = "wasi-fuel-box/v1";

/// Canonical schema version tag emitted in every structured [`SandboxRunReceipt`].
pub const RECEIPT_SCHEMA_V2: &str = "wasi-fuel-box/run-receipt/v2";

const OUTPUT_DIGEST_DOMAIN: &[u8] = b"wasi-fuel-box/output/v1";

/// Hand-written lowercase 64-char hex serde codec for `[u8; 32]` (avoids enabling `hex/serde`).
mod hex32_serde {
    use std::borrow::Cow;

    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = <Cow<'de, str> as serde::Deserialize>::deserialize(deserializer)?;
        if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(serde::de::Error::custom(
                "expected 64-character lowercase hex SHA-256 digest",
            ));
        }
        let decoded = hex::decode(raw.as_ref()).map_err(serde::de::Error::custom)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        Ok(out)
    }
}

/// Resource, clock, RNG, and filesystem policy for a single sandbox execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub fuel_budget: u64,
    pub max_memory_bytes: usize,
    pub max_table_elements: usize,
    pub max_vfs_bytes: usize,
    pub max_vfs_inodes: u32,
    pub max_stdio_bytes: usize,
    pub clock_epoch_ns: u64,
    pub clock_step_ns: u64,
    pub rng_seed: [u8; 32],
    /// Optional wall-clock execution budget in milliseconds (`Some(5_000)` by default; `None` disables
    /// wall-clock preemption for pure fuel-bounded replay determinism; `Some(0)` fails closed immediately).
    pub wall_time_budget_ms: Option<u64>,
    /// Optional deterministic epoch tick deadline overriding `wall_time_budget_ms` (must be
    /// `<= MAX_EPOCH_DEADLINE_TICKS`; useful with [`crate::EpochMode::Manual`]).
    pub epoch_deadline_ticks: Option<u64>,
    /// Declarative `MemVfs` read-only mounts, per-path glob quotas, and virtual env/args policy.
    pub capabilities: CapabilityPolicy,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            fuel_budget: 10_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_table_elements: 16_384,
            max_vfs_bytes: 16 * 1024 * 1024,
            max_vfs_inodes: 4_096,
            max_stdio_bytes: 1024 * 1024,
            clock_epoch_ns: 1_700_000_000_000_000_000,
            clock_step_ns: 1_000,
            rng_seed: [0u8; 32],
            wall_time_budget_ms: Some(DEFAULT_WALL_TIME_BUDGET_MS),
            epoch_deadline_ticks: None,
            capabilities: CapabilityPolicy::default(),
        }
    }
}

/// Deterministic classification of why a sandboxed guest stopped executing.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    Completed,
    OutOfFuel,
    WallTimeExceeded,
    MemoryLimitExceeded,
    VfsQuotaExceeded,
    StdioQuotaExceeded,
    GuestTrap(String),
}

/// Structured machine-readable classification of containment and WebAssembly traps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrapClass {
    #[default]
    None,
    OutOfFuel,
    WallTimeExceeded,
    MemoryLimitExceeded,
    TableLimitExceeded,
    StackOverflow,
    VfsQuotaExceeded,
    StdioQuotaExceeded,
    Unreachable,
    MemoryOutOfBounds,
    IntegerOverflow,
    IntegerDivideByZero,
    IndirectCallTypeMismatch,
    GuestTrapOther,
}

/// Auditable execution receipt produced by a completed or contained guest run.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ExecReceipt {
    pub schema: &'static str,
    pub exit_code: i32,
    pub termination: TerminationReason,
    #[serde(default)]
    pub trap_class: TrapClass,
    #[serde(default)]
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
    /// Net file content bytes stored in the CoW in-memory VFS overlay (`<= max_vfs_bytes`).
    pub vfs_bytes_written: usize,
    /// Exact count of created or modified live inodes in the canonical diff (`created + modified`).
    #[serde(default)]
    pub vfs_inodes_written: u32,
    /// Canonical created/modified/deleted entry counts from `MemVfs::diff_from_base()`.
    #[serde(default)]
    pub vfs_diff_counts: VfsDiffCounts,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub vfs_diff_sha256: [u8; 32],
}

#[derive(serde::Deserialize)]
struct ExecReceiptWire {
    schema: String,
    exit_code: i32,
    termination: TerminationReason,
    #[serde(default)]
    trap_class: TrapClass,
    #[serde(default)]
    fuel_budget: u64,
    fuel_consumed: u64,
    peak_memory_bytes: usize,
    vfs_bytes_written: usize,
    #[serde(default)]
    vfs_inodes_written: u32,
    #[serde(default)]
    vfs_diff_counts: VfsDiffCounts,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    vfs_diff_sha256: [u8; 32],
}

impl<'de> serde::Deserialize<'de> for ExecReceipt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = ExecReceiptWire::deserialize(deserializer)?;
        if wire.schema != RECEIPT_SCHEMA_V1 {
            return Err(serde::de::Error::custom(format!(
                "unsupported ExecReceipt schema: {}",
                wire.schema
            )));
        }
        Ok(Self {
            schema: RECEIPT_SCHEMA_V1,
            exit_code: wire.exit_code,
            termination: wire.termination,
            trap_class: wire.trap_class,
            fuel_budget: wire.fuel_budget,
            fuel_consumed: wire.fuel_consumed,
            peak_memory_bytes: wire.peak_memory_bytes,
            vfs_bytes_written: wire.vfs_bytes_written,
            vfs_inodes_written: wire.vfs_inodes_written,
            vfs_diff_counts: wire.vfs_diff_counts,
            stdout: wire.stdout,
            stderr: wire.stderr,
            vfs_diff_sha256: wire.vfs_diff_sha256,
        })
    }
}

impl ExecReceipt {
    /// Return the lowercase 64-char hex encoding of `vfs_diff_sha256`.
    pub fn vfs_diff_hex(&self) -> String {
        hex::encode(self.vfs_diff_sha256)
    }

    /// Derive the canonical zero-host-telemetry [`SandboxRunReceipt`] (`wasi-fuel-box/run-receipt/v2`).
    pub fn to_run_receipt(&self) -> SandboxRunReceipt {
        let stdout_sha256: [u8; 32] = Sha256::digest(&self.stdout).into();
        let stderr_sha256: [u8; 32] = Sha256::digest(&self.stderr).into();

        let mut h = Sha256::new();
        h.update(OUTPUT_DIGEST_DOMAIN);
        h.update(self.exit_code.to_le_bytes());
        h.update((self.stdout.len() as u64).to_le_bytes());
        h.update(&self.stdout);
        h.update((self.stderr.len() as u64).to_le_bytes());
        h.update(&self.stderr);
        h.update(self.vfs_diff_sha256);
        let output_sha256: [u8; 32] = h.finalize().into();

        SandboxRunReceipt {
            schema: RECEIPT_SCHEMA_V2,
            exit_code: self.exit_code,
            termination: self.termination.clone(),
            trap_class: self.trap_class,
            fuel_budget: self.fuel_budget,
            fuel_consumed: self.fuel_consumed,
            peak_memory_bytes: self.peak_memory_bytes,
            vfs_bytes_written: self.vfs_bytes_written,
            vfs_inodes_written: self.vfs_inodes_written,
            vfs_diff_counts: self.vfs_diff_counts,
            stdout_len: self.stdout.len(),
            stderr_len: self.stderr.len(),
            stdout_sha256,
            stderr_sha256,
            vfs_diff_sha256: self.vfs_diff_sha256,
            output_sha256,
        }
    }
}

/// Canonical structured execution-receipt telemetry (`wasi-fuel-box/run-receipt/v2`).
///
/// Emits zero host telemetry (no wall-clock timestamps, `duration_ns`, hostnames, PIDs, or host
/// paths). Receipts are 100% bit-deterministic across threads and hosts for all runs that complete
/// or halt on deterministic caps (`OutOfFuel`, `MemoryLimitExceeded`, `VfsQuotaExceeded`,
/// `StdioQuotaExceeded`, `GuestTrap`, or `EpochMode::Manual`); under `EpochMode::WallClock`, a
/// `WallTimeExceeded` interrupt's `fuel_consumed` reflects host wall-clock scheduling by design.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SandboxRunReceipt {
    pub schema: &'static str,
    pub exit_code: i32,
    pub termination: TerminationReason,
    pub trap_class: TrapClass,
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
    pub vfs_bytes_written: usize,
    pub vfs_inodes_written: u32,
    pub vfs_diff_counts: VfsDiffCounts,
    pub stdout_len: usize,
    pub stderr_len: usize,
    #[serde(with = "hex32_serde")]
    pub stdout_sha256: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub stderr_sha256: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub vfs_diff_sha256: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub output_sha256: [u8; 32],
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxRunReceiptWire {
    schema: String,
    exit_code: i32,
    termination: TerminationReason,
    trap_class: TrapClass,
    fuel_budget: u64,
    fuel_consumed: u64,
    peak_memory_bytes: usize,
    vfs_bytes_written: usize,
    vfs_inodes_written: u32,
    vfs_diff_counts: VfsDiffCounts,
    stdout_len: usize,
    stderr_len: usize,
    #[serde(with = "hex32_serde")]
    stdout_sha256: [u8; 32],
    #[serde(with = "hex32_serde")]
    stderr_sha256: [u8; 32],
    #[serde(with = "hex32_serde")]
    vfs_diff_sha256: [u8; 32],
    #[serde(with = "hex32_serde")]
    output_sha256: [u8; 32],
}

impl<'de> serde::Deserialize<'de> for SandboxRunReceipt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = SandboxRunReceiptWire::deserialize(deserializer)?;
        if wire.schema != RECEIPT_SCHEMA_V2 {
            return Err(serde::de::Error::custom(format!(
                "unsupported SandboxRunReceipt schema: {}",
                wire.schema
            )));
        }
        Ok(Self {
            schema: RECEIPT_SCHEMA_V2,
            exit_code: wire.exit_code,
            termination: wire.termination,
            trap_class: wire.trap_class,
            fuel_budget: wire.fuel_budget,
            fuel_consumed: wire.fuel_consumed,
            peak_memory_bytes: wire.peak_memory_bytes,
            vfs_bytes_written: wire.vfs_bytes_written,
            vfs_inodes_written: wire.vfs_inodes_written,
            vfs_diff_counts: wire.vfs_diff_counts,
            stdout_len: wire.stdout_len,
            stderr_len: wire.stderr_len,
            stdout_sha256: wire.stdout_sha256,
            stderr_sha256: wire.stderr_sha256,
            vfs_diff_sha256: wire.vfs_diff_sha256,
            output_sha256: wire.output_sha256,
        })
    }
}

impl SandboxRunReceipt {
    /// Serialize as compact canonical JSON (ideal for JSONL batch streams).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize as pretty-printed canonical JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Parse and strictly validate a v2 JSON receipt (`#[serde(deny_unknown_fields)]`).
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }
}
