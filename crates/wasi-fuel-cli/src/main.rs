use std::fs;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use wasi_fuel_box::adversarial::run_adversarial_suite;
use wasi_fuel_box::snapshot::WfbxHeader;
use wasi_fuel_box::{
    CapabilityPolicy, ExecReceipt, MemTree, SandboxEngine, SandboxPolicy, SnapshotPool,
    DEFAULT_WALL_TIME_BUDGET_MS,
};

#[derive(Parser)]
#[command(
    name = "wasi-fuel-box",
    version,
    about = "Capability-isolated deterministic WASI sandbox"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Pre-initialize a `.wasm` guest with Wizer and emit a `WFBX` snapshot artifact.
    Prewarm {
        input: PathBuf,
        #[arg(long)]
        wizer_init: Option<String>,
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        #[arg(long)]
        hmac_key_file: Option<PathBuf>,
    },
    /// Execute an authenticated `.wfbx` snapshot or untrusted `.wasm` module inside an isolated sandbox.
    Run {
        input: PathBuf,
        #[arg(long, default_value_t = 10_000_000)]
        fuel: u64,
        /// Wall-clock preemption budget in milliseconds (`0` fails closed immediately).
        #[arg(
            long,
            default_value_t = DEFAULT_WALL_TIME_BUDGET_MS,
            conflicts_with = "disable_wall_timeout"
        )]
        wall_timeout_ms: u64,
        /// Explicitly disable wall-clock epoch preemption (pure fuel-bounded determinism).
        #[arg(long, conflicts_with = "wall_timeout_ms")]
        disable_wall_timeout: bool,
        #[arg(long, default_value_t = 64)]
        mem_mib: usize,
        #[arg(long, default_value_t = 16)]
        vfs_mib: usize,
        #[arg(long, default_value_t = 4_096)]
        max_inodes: u32,
        #[arg(long, default_value_t = 1_024)]
        stdio_kib: usize,
        #[arg(long, default_value_t = 1_700_000_000_000_000_000)]
        epoch_ns: u64,
        #[arg(long, default_value_t = 1_000)]
        step_ns: u64,
        #[arg(
            long,
            default_value = "0000000000000000000000000000000000000000000000000000000000000000"
        )]
        seed_hex: String,
        #[arg(long)]
        ro_tar: Option<PathBuf>,
        /// Optional path to a strict JSON `CapabilityPolicy` file (`deny_unknown_fields`).
        #[arg(long)]
        policy_json: Option<PathBuf>,
        #[arg(long)]
        stdin_file: Option<PathBuf>,
        #[arg(long, default_value_t = 4)]
        pool_slots: u32,
        #[arg(long)]
        hmac_key_file: Option<PathBuf>,
        /// Explicitly opt in to loading an unkeyed local `WFBX\x01` precompiled native-code artifact.
        #[arg(long)]
        trust_precompiled: bool,
        /// Emit legacy v1 JSON receipt (`wasi-fuel-box/v1`) to stdout.
        #[arg(long, conflicts_with = "receipt_json")]
        json: bool,
        /// Emit canonical v2 `SandboxRunReceipt` JSON (`wasi-fuel-box/run-receipt/v2`) to stdout.
        #[arg(long, conflicts_with = "json")]
        receipt_json: bool,
        /// Write canonical v2 `SandboxRunReceipt` JSON to a file while leaving guest stdout intact.
        #[arg(long)]
        receipt_out: Option<PathBuf>,
    },
    /// Execute a stream of JSONL sandbox jobs against a single warm `SnapshotPool`.
    BatchJsonl {
        wfbx: PathBuf,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value_t = 8)]
        pool_slots: u32,
        #[arg(long)]
        hmac_key_file: Option<PathBuf>,
        /// Explicitly opt in to loading an unkeyed local `WFBX\x01` precompiled native-code artifact.
        #[arg(long)]
        trust_precompiled: bool,
        /// Emit compact canonical v2 `SandboxRunReceipt` JSON objects instead of v1 receipts.
        #[arg(long)]
        receipt_v2: bool,
    },
    /// Execute all 15 hostile escape and DoS `.wasm` probes and verify containment.
    AdversarialCheck {
        #[arg(long)]
        json: bool,
    },
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BatchJob {
    fuel_budget: Option<u64>,
    wall_time_budget_ms: Option<u64>,
    #[serde(default)]
    disable_wall_timeout: bool,
    max_memory_bytes: Option<usize>,
    max_vfs_bytes: Option<usize>,
    rng_seed_hex: Option<String>,
    capabilities: Option<CapabilityPolicy>,
    stdin_utf8: Option<String>,
    stdin_hex: Option<String>,
}

fn parse_32_hex(s: &str) -> anyhow::Result<[u8; 32]> {
    let raw = hex::decode(s.trim())?;
    anyhow::ensure!(
        raw.len() == 32,
        "expected 32-byte (64-hex) value, got {} bytes",
        raw.len()
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn load_hmac_key(path: &Option<PathBuf>) -> anyhow::Result<Option<[u8; 32]>> {
    let Some(p) = path else { return Ok(None) };
    let data = fs::read(p)?;
    if data.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&data);
        Ok(Some(out))
    } else {
        Ok(Some(parse_32_hex(std::str::from_utf8(&data)?)?))
    }
}

fn load_trusted_pool(
    path: &Path,
    blob: &[u8],
    pool_slots: u32,
    hmac_key: Option<&[u8; 32]>,
    trust_precompiled: bool,
) -> anyhow::Result<SnapshotPool> {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if ext.eq_ignore_ascii_case("wasm") || ext.eq_ignore_ascii_case("wat") {
            anyhow::bail!("refusing precompiled WFBX native-code envelope on `.{ext}` path");
        }
    }
    match (hmac_key, trust_precompiled) {
        (Some(k), _) => SnapshotPool::from_authenticated_wfbx(blob, pool_slots, k)
            .map_err(|e| anyhow::anyhow!("{e}")),
        (None, true) => SnapshotPool::from_verified_wfbx(blob, pool_slots)
            .map_err(|e| anyhow::anyhow!("{e}")),
        (None, false) => anyhow::bail!(
            "refusing unauthenticated WFBX\\x01 native-code artifact; pass --hmac-key-file <KEY> or --trust-precompiled"
        ),
    }
}

fn format_receipt_json(r: &ExecReceipt) -> serde_json::Value {
    serde_json::json!({
        "schema": r.schema,
        "exit_code": r.exit_code,
        "termination": r.termination,
        "fuel_consumed": r.fuel_consumed,
        "peak_memory_bytes": r.peak_memory_bytes,
        "vfs_bytes_written": r.vfs_bytes_written,
        "stdout_utf8": String::from_utf8_lossy(&r.stdout),
        "stdout_len": r.stdout.len(),
        "stderr_utf8": String::from_utf8_lossy(&r.stderr),
        "stderr_len": r.stderr.len(),
        "vfs_diff_sha256": r.vfs_diff_hex(),
    })
}

fn run_cli() -> anyhow::Result<bool> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Prewarm {
            input,
            wizer_init,
            output,
            hmac_key_file,
        } => {
            let wasm = fs::read(&input)?;
            let key = load_hmac_key(&hmac_key_file)?;
            let wfbx = match key {
                Some(k) => SnapshotPool::prewarm_wasm_hmac(&wasm, wizer_init.as_deref(), &k),
                None => SnapshotPool::prewarm_wasm(&wasm, wizer_init.as_deref()),
            }
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            fs::write(&output, wfbx)?;
            Ok(true)
        }
        Cmd::Run {
            input,
            fuel,
            wall_timeout_ms,
            disable_wall_timeout,
            mem_mib,
            vfs_mib,
            max_inodes,
            stdio_kib,
            epoch_ns,
            step_ns,
            seed_hex,
            ro_tar,
            policy_json,
            stdin_file,
            pool_slots,
            hmac_key_file,
            trust_precompiled,
            json,
            receipt_json,
            receipt_out,
        } => {
            let blob = fs::read(&input)?;
            let capabilities = match policy_json {
                Some(p) => {
                    let raw = fs::read_to_string(p)?;
                    CapabilityPolicy::from_json(&raw).map_err(|e| anyhow::anyhow!("{e}"))?
                }
                None => CapabilityPolicy::default(),
            };
            let policy = SandboxPolicy {
                fuel_budget: fuel,
                wall_time_budget_ms: if disable_wall_timeout {
                    None
                } else {
                    Some(wall_timeout_ms)
                },
                max_memory_bytes: mem_mib.saturating_mul(1024 * 1024),
                max_vfs_bytes: vfs_mib.saturating_mul(1024 * 1024),
                max_vfs_inodes: max_inodes,
                max_stdio_bytes: stdio_kib.saturating_mul(1024),
                clock_epoch_ns: epoch_ns,
                clock_step_ns: step_ns,
                rng_seed: parse_32_hex(&seed_hex)?,
                capabilities,
                ..SandboxPolicy::default()
            };
            let tree = match ro_tar {
                Some(t) => MemTree::from_tar(&fs::read(t)?, policy.max_vfs_bytes, max_inodes)
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
                None => MemTree::new(),
            };
            let stdin = match stdin_file {
                Some(p) => fs::read(p)?,
                None => Vec::new(),
            };
            let key = load_hmac_key(&hmac_key_file)?;
            let is_wfbx = blob.starts_with(b"WFBX") || WfbxHeader::parse(&blob).is_ok();
            let receipt = if is_wfbx {
                let pool =
                    load_trusted_pool(&input, &blob, pool_slots, key.as_ref(), trust_precompiled)?;
                pool.execute(&policy, &tree, &stdin)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
            } else {
                anyhow::ensure!(
                    key.is_none() && !trust_precompiled,
                    "precompiled flags require a .wfbx artifact"
                );
                let eng = SandboxEngine::new().map_err(|e| anyhow::anyhow!("{e}"))?;
                eng.execute_with_vfs(&blob, &policy, &tree, &stdin)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
            };
            if let Some(out_path) = receipt_out {
                let run_receipt = receipt.to_run_receipt();
                fs::write(out_path, run_receipt.to_json_pretty()?)?;
            }
            if receipt_json {
                let run_receipt = receipt.to_run_receipt();
                println!("{}", run_receipt.to_json_pretty()?);
            } else if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&format_receipt_json(&receipt))?
                );
            } else {
                print!("{}", String::from_utf8_lossy(&receipt.stdout));
            }
            Ok(true)
        }
        Cmd::BatchJsonl {
            wfbx,
            input,
            pool_slots,
            hmac_key_file,
            trust_precompiled,
            receipt_v2,
        } => {
            let blob = fs::read(&wfbx)?;
            let key = load_hmac_key(&hmac_key_file)?;
            let pool =
                load_trusted_pool(&wfbx, &blob, pool_slots, key.as_ref(), trust_precompiled)?;
            let tree = MemTree::new();
            let raw_in = match input {
                Some(p) => fs::read_to_string(p)?,
                None => {
                    let mut s = String::new();
                    io::stdin().read_to_string(&mut s)?;
                    s
                }
            };
            for line in io::Cursor::new(raw_in).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let job: BatchJob = serde_json::from_str(&line)?;
                anyhow::ensure!(
                    !(job.disable_wall_timeout && job.wall_time_budget_ms.is_some()),
                    "batch job cannot set both disable_wall_timeout=true and wall_time_budget_ms"
                );
                let mut pol = SandboxPolicy::default();
                if let Some(f) = job.fuel_budget {
                    pol.fuel_budget = f;
                }
                if job.disable_wall_timeout {
                    pol.wall_time_budget_ms = None;
                } else if let Some(ms) = job.wall_time_budget_ms {
                    pol.wall_time_budget_ms = Some(ms);
                }
                if let Some(m) = job.max_memory_bytes {
                    pol.max_memory_bytes = m;
                }
                if let Some(v) = job.max_vfs_bytes {
                    pol.max_vfs_bytes = v;
                }
                if let Some(s) = job.rng_seed_hex {
                    pol.rng_seed = parse_32_hex(&s)?;
                }
                if let Some(caps) = job.capabilities {
                    caps.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
                    pol.capabilities = caps;
                }
                let stdin = if let Some(h) = job.stdin_hex {
                    hex::decode(h)?
                } else if let Some(u) = job.stdin_utf8 {
                    u.into_bytes()
                } else {
                    Vec::new()
                };
                let r = pool
                    .execute(&pol, &tree, &stdin)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if receipt_v2 {
                    println!("{}", r.to_run_receipt().to_json()?);
                } else {
                    println!("{}", serde_json::to_string(&format_receipt_json(&r))?);
                }
            }
            Ok(true)
        }
        Cmd::AdversarialCheck { json } => {
            let report = run_adversarial_suite().map_err(|e| anyhow::anyhow!("{e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "adversarial-check: {}/{} probes contained",
                    report.passed, report.total
                );
            }
            Ok(report.all_contained)
        }
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}
