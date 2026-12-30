//! Public policy, termination classification, and deterministic receipt types.

use std::borrow::Cow;

use crate::epoch::DEFAULT_WALL_TIME_BUDGET_MS;
use crate::policy::CapabilityPolicy;

/// Canonical schema version tag emitted in every [`ExecReceipt`].
pub const RECEIPT_SCHEMA_V1: &str = "wasi-fuel-box/v1";

fn deserialize_schema_v1<'de, D>(deserializer: D) -> Result<&'static str, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = <Cow<'de, str> as serde::Deserialize>::deserialize(deserializer)?;
    if value == RECEIPT_SCHEMA_V1 {
        Ok(RECEIPT_SCHEMA_V1)
    } else {
        Err(serde::de::Error::custom(format!(
            "unsupported ExecReceipt schema: {value}"
        )))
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

/// Auditable execution receipt produced by a completed or contained guest run.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExecReceipt {
    #[serde(deserialize_with = "deserialize_schema_v1")]
    pub schema: &'static str,
    pub exit_code: i32,
    pub termination: TerminationReason,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
    /// Net file content bytes stored in the CoW in-memory VFS overlay (`<= max_vfs_bytes`).
    pub vfs_bytes_written: usize,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub vfs_diff_sha256: [u8; 32],
}

impl ExecReceipt {
    /// Return the lowercase 64-char hex encoding of `vfs_diff_sha256`.
    pub fn vfs_diff_hex(&self) -> String {
        hex::encode(self.vfs_diff_sha256)
    }
}
