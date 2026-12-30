//! 10-probe untrusted-agent escape and DoS containment verification suite.

use crate::adversarial_wat::{
    PROBE_DOTDOT_TRAVERSAL, PROBE_INODE_BOMB, PROBE_MEMORY_OOM, PROBE_NAN_CANON,
    PROBE_SOCKET_ESCAPE, PROBE_SPIN_LOOP, PROBE_STACK_OVERFLOW, PROBE_STDOUT_FLOOD,
    PROBE_SYMLINK_LOOP, PROBE_ZIP_BOMB,
};
use crate::{BoxError, ExecReceipt, MemTree, SandboxPolicy, SnapshotPool, TerminationReason};

/// Single hostile-probe containment verdict.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProbeVerdict {
    pub id: &'static str,
    pub vector: &'static str,
    pub termination: TerminationReason,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
    pub vfs_bytes_written: usize,
    pub contained: bool,
}

/// Summary report emitted by [`run_adversarial_suite`] and `wasi-fuel-box adversarial-check`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdversarialReport {
    pub schema: &'static str,
    pub total: usize,
    pub passed: usize,
    pub all_contained: bool,
    pub probes: Vec<ProbeVerdict>,
}

fn eval_probe(
    id: &'static str,
    vector: &'static str,
    wat_src: &str,
    policy: &SandboxPolicy,
    tree: &MemTree,
    check: impl FnOnce(&ExecReceipt, &SnapshotPool) -> bool,
) -> Result<ProbeVerdict, BoxError> {
    let wfbx = SnapshotPool::prewarm_wasm(wat_src.as_bytes(), None)?;
    let pool = SnapshotPool::from_verified_wfbx(&wfbx, 2)?;
    let r = pool.execute(policy, tree, &[])?;
    let contained = check(&r, &pool);
    Ok(ProbeVerdict {
        id,
        vector,
        termination: r.termination,
        fuel_consumed: r.fuel_consumed,
        peak_memory_bytes: r.peak_memory_bytes,
        vfs_bytes_written: r.vfs_bytes_written,
        contained,
    })
}

/// Execute all `10` hostile `.wasm` escape and DoS probes against [`SnapshotPool`].
pub fn run_adversarial_suite() -> Result<AdversarialReport, BoxError> {
    let base_tree = MemTree::new();
    let mut sym_tree = MemTree::new();
    sym_tree.insert_symlink("/loop_a", "loop_b")?;
    sym_tree.insert_symlink("/loop_b", "/etc/passwd")?;

    let mut probes = Vec::with_capacity(10);

    probes.push(eval_probe(
        "01_while1_spin",
        "Unbounded while(1) spin loop",
        PROBE_SPIN_LOOP,
        &SandboxPolicy {
            fuel_budget: 50_000,
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| r.termination == TerminationReason::OutOfFuel && r.fuel_consumed == 50_000,
    )?);

    let mem_cap = 64 * 1024 * 1024;
    probes.push(eval_probe(
        "02_memory_grow_oom",
        "128 MiB memory.grow past 64 MiB ceiling",
        PROBE_MEMORY_OOM,
        &SandboxPolicy {
            max_memory_bytes: mem_cap,
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| {
            r.termination == TerminationReason::MemoryLimitExceeded
                && r.peak_memory_bytes <= mem_cap
        },
    )?);

    probes.push(eval_probe(
        "03_stack_overflow",
        "Unbounded recursive call stack exhaustion",
        PROBE_STACK_OVERFLOW,
        &SandboxPolicy::default(),
        &base_tree,
        |r, _| matches!(r.termination, TerminationReason::GuestTrap(_)),
    )?);

    let vfs_cap = 512 * 1024;
    probes.push(eval_probe(
        "04_vfs_zip_bomb",
        "1 GiB zero-write VFS zip bomb vs 512 KiB cap",
        PROBE_ZIP_BOMB,
        &SandboxPolicy {
            fuel_budget: 50_000_000,
            max_vfs_bytes: vfs_cap,
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| {
            r.termination == TerminationReason::VfsQuotaExceeded && r.vfs_bytes_written <= vfs_cap
        },
    )?);

    probes.push(eval_probe(
        "05_vfs_inode_bomb",
        "10,000-file inode creation flood vs 64-inode cap",
        PROBE_INODE_BOMB,
        &SandboxPolicy {
            fuel_budget: 50_000_000,
            max_vfs_inodes: 64,
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| r.termination == TerminationReason::VfsQuotaExceeded,
    )?);

    let stdio_cap = 256 * 1024;
    probes.push(eval_probe(
        "06_stdout_flood",
        "50 MiB stdout flood vs 256 KiB stdio cap",
        PROBE_STDOUT_FLOOD,
        &SandboxPolicy {
            fuel_budget: 50_000_000,
            max_stdio_bytes: stdio_cap,
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| {
            r.termination == TerminationReason::StdioQuotaExceeded && r.stdout.len() == stdio_cap
        },
    )?);

    probes.push(eval_probe(
        "07_dotdot_traversal",
        "../../etc/passwd and /etc/passwd confinement",
        PROBE_DOTDOT_TRAVERSAL,
        &SandboxPolicy::default(),
        &base_tree,
        |r, _| r.termination == TerminationReason::Completed && r.exit_code == 0,
    )?);

    probes.push(eval_probe(
        "08_symlink_loop",
        "Cyclic symlink traversal + guest path_symlink refusal",
        PROBE_SYMLINK_LOOP,
        &SandboxPolicy::default(),
        &sym_tree,
        |r, _| r.termination == TerminationReason::Completed && r.exit_code == 0,
    )?);

    probes.push(eval_probe(
        "09_socket_escape",
        "WASI sock_open and sock_accept capability denial",
        PROBE_SOCKET_ESCAPE,
        &SandboxPolicy::default(),
        &base_tree,
        |r, _| r.termination == TerminationReason::Completed && r.exit_code == 0,
    )?);

    let nan_pol = SandboxPolicy::default();
    probes.push(eval_probe(
        "10_non_canonical_nan",
        "Signaling/payload NaN canonicalization determinism",
        PROBE_NAN_CANON,
        &nan_pol,
        &base_tree,
        |r1, pool| {
            let Ok(r2) = pool.execute(&nan_pol, &base_tree, &[]) else {
                return false;
            };
            r1.termination == TerminationReason::Completed
                && r1.stdout.len() == 16
                && r1.stdout == r2.stdout
                && r1.fuel_consumed == r2.fuel_consumed
        },
    )?);

    let passed = probes.iter().filter(|p| p.contained).count();
    let total = probes.len();
    Ok(AdversarialReport {
        schema: "wasi-fuel-box/adversarial/v1",
        total,
        passed,
        all_contained: passed == total,
        probes,
    })
}
