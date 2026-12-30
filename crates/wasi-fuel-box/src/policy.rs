//! Declarative capability-policy engine: read-only mounts, non-backtracking per-path glob
//! quotas, and zero-host-bleed virtual environment/argument allowlists.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::memvfs::{sanitize_tree_path, MAX_VFS_DEPTH, MAX_VFS_NAME_LEN};

/// Canonical schema version tag required in every serialized [`CapabilityPolicy`].
pub const CAPABILITY_POLICY_SCHEMA_V1: &str = "wasi-fuel-box/capability-policy/v1";

pub const MAX_POLICY_RO_MOUNTS: usize = 64;
pub const MAX_POLICY_PATH_QUOTAS: usize = 64;
pub const MAX_GLOB_LEN: usize = 256;
pub const MAX_GLOB_WILDCARDS: usize = 16;
pub const MAX_ENV_VARS: usize = 64;
pub const MAX_ENV_BYTES: usize = 16_384;
pub const MAX_ARGS: usize = 64;
pub const MAX_ARGS_BYTES: usize = 16_384;

fn default_args() -> Vec<String> {
    vec!["sandbox".to_owned()]
}

/// Fail-closed validation or JSON parsing error for [`CapabilityPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    UnsupportedSchema(String),
    InvalidMountPath(String),
    InvalidGlob(String),
    EnvKeyNotAllowed(String),
    InvalidEnvKey(String),
    NulByteForbidden(String),
    LimitExceeded(String),
    JsonParse(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema(s) => write!(f, "unsupported capability policy schema `{s}`"),
            Self::InvalidMountPath(p) => write!(f, "invalid read-only mount path `{p}`"),
            Self::InvalidGlob(g) => write!(f, "invalid path quota glob `{g}`"),
            Self::EnvKeyNotAllowed(k) => {
                write!(f, "environment variable `{k}` is not in env_allowlist")
            }
            Self::InvalidEnvKey(k) => write!(f, "invalid environment variable key `{k}`"),
            Self::NulByteForbidden(ctx) => write!(f, "NUL byte forbidden in {ctx}"),
            Self::LimitExceeded(msg) => write!(f, "capability policy ceiling exceeded: {msg}"),
            Self::JsonParse(msg) => write!(f, "capability policy JSON error: {msg}"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Declarative per-path byte and inode ceiling matching a canonical path glob.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathQuotaRule {
    pub glob: String,
    pub max_bytes: usize,
    pub max_inodes: u32,
}

/// Declarative capability confinement policy for `MemVfs` and virtual WASI env/args.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityPolicy {
    pub schema: String,
    #[serde(default)]
    pub read_only_mounts: Vec<String>,
    #[serde(default)]
    pub path_quotas: Vec<PathQuotaRule>,
    #[serde(default)]
    pub env_allowlist: BTreeSet<String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_args")]
    pub args: Vec<String>,
}

impl Default for CapabilityPolicy {
    fn default() -> Self {
        Self {
            schema: CAPABILITY_POLICY_SCHEMA_V1.to_owned(),
            read_only_mounts: Vec::new(),
            path_quotas: Vec::new(),
            env_allowlist: BTreeSet::new(),
            env_vars: BTreeMap::new(),
            args: default_args(),
        }
    }
}

fn validate_env_key(key: &str) -> Result<(), PolicyError> {
    if key.contains('\0') {
        return Err(PolicyError::NulByteForbidden("env key".to_owned()));
    }
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes[0].is_ascii_digit()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(PolicyError::InvalidEnvKey(key.to_owned()));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GlobSegment {
    DoubleStar,
    Pattern(Vec<char>),
}

/// Non-backtracking compiled path glob matcher (`*`, `?`, and full-component `**`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompiledGlob {
    segments: Vec<GlobSegment>,
    pub(crate) pattern_len: usize,
}

impl CompiledGlob {
    pub(crate) fn parse(raw: &str) -> Result<Self, PolicyError> {
        if raw.contains('\0') {
            return Err(PolicyError::NulByteForbidden("path quota glob".to_owned()));
        }
        if raw.is_empty() || raw.len() > MAX_GLOB_LEN {
            return Err(PolicyError::InvalidGlob(raw.to_owned()));
        }

        let mut segments = Vec::new();
        let mut wildcards = 0usize;
        let mut raw_seg_count = 0usize;

        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(PolicyError::InvalidGlob(raw.to_owned()));
            }
            if seg.len() > MAX_VFS_NAME_LEN {
                return Err(PolicyError::InvalidGlob(raw.to_owned()));
            }
            raw_seg_count += 1;
            if raw_seg_count > MAX_VFS_DEPTH {
                return Err(PolicyError::InvalidGlob(raw.to_owned()));
            }
            if seg == "**" {
                wildcards += 1;
                if wildcards > MAX_GLOB_WILDCARDS {
                    return Err(PolicyError::InvalidGlob(raw.to_owned()));
                }
                if !matches!(segments.last(), Some(GlobSegment::DoubleStar)) {
                    segments.push(GlobSegment::DoubleStar);
                }
            } else {
                if seg.contains("**") {
                    return Err(PolicyError::InvalidGlob(raw.to_owned()));
                }
                let chars: Vec<char> = seg.chars().collect();
                for &ch in &chars {
                    if ch == '*' || ch == '?' {
                        wildcards += 1;
                        if wildcards > MAX_GLOB_WILDCARDS {
                            return Err(PolicyError::InvalidGlob(raw.to_owned()));
                        }
                    }
                }
                segments.push(GlobSegment::Pattern(chars));
            }
        }

        if segments.is_empty() {
            return Err(PolicyError::InvalidGlob(raw.to_owned()));
        }

        Ok(Self {
            segments,
            pattern_len: raw.len(),
        })
    }

    /// Deterministic bottom-up DP match against a canonical relative VFS path (no leading `/`).
    pub(crate) fn matches(&self, canonical_path: &str) -> bool {
        let path_segs: Vec<&str> = if canonical_path.is_empty() {
            Vec::new()
        } else {
            canonical_path.split('/').collect()
        };
        let t_len = path_segs.len();
        let mut dp = vec![false; t_len + 1];
        dp[0] = true;

        for p_seg in &self.segments {
            let mut next = vec![false; t_len + 1];
            match p_seg {
                GlobSegment::DoubleStar => {
                    next[0] = dp[0];
                    for j in 1..=t_len {
                        next[j] = dp[j] || next[j - 1];
                    }
                }
                GlobSegment::Pattern(pat) => {
                    for j in 1..=t_len {
                        if dp[j - 1] && match_segment_chars(pat, path_segs[j - 1]) {
                            next[j] = true;
                        }
                    }
                }
            }
            dp = next;
        }
        dp[t_len]
    }
}

/// Non-backtracking two-pointer intra-segment glob matcher (`*` and `?`).
fn match_segment_chars(pat: &[char], text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledPathQuota {
    pub(crate) glob: CompiledGlob,
    pub(crate) max_bytes: usize,
    pub(crate) max_inodes: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledCapabilities {
    pub(crate) read_only_mounts: Vec<String>,
    pub(crate) path_quotas: Vec<CompiledPathQuota>,
    pub(crate) total_glob_pattern_bytes: u64,
    pub(crate) env_entries: Vec<Vec<u8>>,
    pub(crate) arg_entries: Vec<Vec<u8>>,
}

impl CapabilityPolicy {
    /// Parse a strict JSON capability policy (`#[serde(deny_unknown_fields)]`) and validate it.
    pub fn from_json(raw: &str) -> Result<Self, PolicyError> {
        let policy: Self =
            serde_json::from_str(raw).map_err(|e| PolicyError::JsonParse(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Filter an explicit caller-provided candidate map strictly through `self.env_allowlist`
    /// without ever touching host `std::env`.
    pub fn with_filtered_env(
        &mut self,
        candidates: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), PolicyError> {
        for key in &self.env_allowlist {
            validate_env_key(key)?;
        }
        for (k, v) in candidates {
            if !self.env_allowlist.contains(&k) {
                continue;
            }
            if v.contains('\0') {
                return Err(PolicyError::NulByteForbidden(format!("env value `{k}`")));
            }
            self.env_vars.insert(k, v);
        }
        self.validate()
    }

    /// Validate all schema, mount, glob, env allowlist, and size/count invariants fail-closed.
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.compile().map(|_| ())
    }

    pub(crate) fn compile(&self) -> Result<CompiledCapabilities, PolicyError> {
        if self.schema != CAPABILITY_POLICY_SCHEMA_V1 {
            return Err(PolicyError::UnsupportedSchema(self.schema.clone()));
        }

        if self.read_only_mounts.len() > MAX_POLICY_RO_MOUNTS {
            return Err(PolicyError::LimitExceeded(format!(
                "read_only_mounts ({}) exceeds max ({MAX_POLICY_RO_MOUNTS})",
                self.read_only_mounts.len()
            )));
        }
        let mut read_only_mounts = Vec::with_capacity(self.read_only_mounts.len());
        for mount in &self.read_only_mounts {
            if mount.contains('\0') {
                return Err(PolicyError::NulByteForbidden("read_only_mounts".to_owned()));
            }
            let norm = sanitize_tree_path(mount)
                .map_err(|_| PolicyError::InvalidMountPath(mount.clone()))?;
            read_only_mounts.push(norm);
        }

        if self.path_quotas.len() > MAX_POLICY_PATH_QUOTAS {
            return Err(PolicyError::LimitExceeded(format!(
                "path_quotas ({}) exceeds max ({MAX_POLICY_PATH_QUOTAS})",
                self.path_quotas.len()
            )));
        }
        let mut path_quotas = Vec::with_capacity(self.path_quotas.len());
        let mut total_glob_pattern_bytes = 0u64;
        for rule in &self.path_quotas {
            let glob = CompiledGlob::parse(&rule.glob)?;
            total_glob_pattern_bytes =
                total_glob_pattern_bytes.saturating_add(glob.pattern_len as u64);
            path_quotas.push(CompiledPathQuota {
                glob,
                max_bytes: rule.max_bytes,
                max_inodes: rule.max_inodes,
            });
        }

        if self.env_allowlist.len() > MAX_ENV_VARS || self.env_vars.len() > MAX_ENV_VARS {
            return Err(PolicyError::LimitExceeded(format!(
                "env count exceeds max ({MAX_ENV_VARS})"
            )));
        }
        for key in &self.env_allowlist {
            validate_env_key(key)?;
        }
        let mut env_entries = Vec::with_capacity(self.env_vars.len());
        let mut env_total_bytes = 0usize;
        for (k, v) in &self.env_vars {
            validate_env_key(k)?;
            if v.contains('\0') {
                return Err(PolicyError::NulByteForbidden(format!("env value `{k}`")));
            }
            if !self.env_allowlist.contains(k) {
                return Err(PolicyError::EnvKeyNotAllowed(k.clone()));
            }
            let encoded_len = k
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_add(v.len()))
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| PolicyError::LimitExceeded("env byte overflow".to_owned()))?;
            env_total_bytes = env_total_bytes.saturating_add(encoded_len);
            if env_total_bytes > MAX_ENV_BYTES {
                return Err(PolicyError::LimitExceeded(format!(
                    "encoded env bytes ({env_total_bytes}) exceeds max ({MAX_ENV_BYTES})"
                )));
            }
            let mut buf = Vec::with_capacity(encoded_len);
            buf.extend_from_slice(k.as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(v.as_bytes());
            buf.push(0);
            env_entries.push(buf);
        }

        if self.args.len() > MAX_ARGS {
            return Err(PolicyError::LimitExceeded(format!(
                "args count ({}) exceeds max ({MAX_ARGS})",
                self.args.len()
            )));
        }
        let mut arg_entries = Vec::with_capacity(self.args.len());
        let mut args_total_bytes = 0usize;
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(PolicyError::NulByteForbidden("args".to_owned()));
            }
            let encoded_len = arg
                .len()
                .checked_add(1)
                .ok_or_else(|| PolicyError::LimitExceeded("args byte overflow".to_owned()))?;
            args_total_bytes = args_total_bytes.saturating_add(encoded_len);
            if args_total_bytes > MAX_ARGS_BYTES {
                return Err(PolicyError::LimitExceeded(format!(
                    "encoded args bytes ({args_total_bytes}) exceeds max ({MAX_ARGS_BYTES})"
                )));
            }
            let mut buf = Vec::with_capacity(encoded_len);
            buf.extend_from_slice(arg.as_bytes());
            buf.push(0);
            arg_entries.push(buf);
        }

        Ok(CompiledCapabilities {
            read_only_mounts,
            path_quotas,
            total_glob_pattern_bytes,
            env_entries,
            arg_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::CompiledGlob;

    #[test]
    fn dp_glob_matcher_handles_star_question_and_double_star() {
        let g1 = CompiledGlob::parse("/tmp/**").unwrap();
        assert!(g1.matches("tmp"));
        assert!(g1.matches("tmp/a"));
        assert!(g1.matches("tmp/a/b/c.bin"));
        assert!(!g1.matches("tmp2/a"));

        let g2 = CompiledGlob::parse("a/**/?.txt").unwrap();
        assert!(g2.matches("a/x.txt"));
        assert!(g2.matches("a/b/c/y.txt"));
        assert!(!g2.matches("a/xy.txt"));

        let g3 = CompiledGlob::parse("out*").unwrap();
        assert!(g3.matches("out.txt"));
        assert!(g3.matches("out"));
        assert!(!g3.matches("dir/out.txt"));

        assert!(CompiledGlob::parse("foo**bar").is_err());
        assert!(CompiledGlob::parse("a/../b").is_err());
    }
}
