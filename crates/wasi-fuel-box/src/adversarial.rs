//! 15-probe untrusted-agent escape and DoS containment verification suite.

use sha2::{Digest, Sha256};

use crate::adversarial_wat::{
    PROBE_DEEP_DIR_INODE_BOMB, PROBE_DOTDOT_TRAVERSAL, PROBE_EPOCH_STARVATION, PROBE_INODE_BOMB,
    PROBE_LINK_QUOTA_BYPASS, PROBE_MEMORY_GROWTH_SPIKE, PROBE_MEMORY_OOM, PROBE_NAN_CANON,
    PROBE_SOCKET_ESCAPE, PROBE_SPIN_LOOP, PROBE_STACK_OVERFLOW, PROBE_STDOUT_FLOOD,
    PROBE_SYMLINK_LOOP, PROBE_ZIP_BOMB,
};
use crate::snapshot::{WfbxHeader, WfbxVerifyError};
use crate::{
    BoxError, CapabilityPolicy, ExecReceipt, MemTree, PathQuotaRule, SandboxPolicy, SnapshotPool,
    TerminationReason,
};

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

fn build_link_bypass_tree() -> Result<MemTree, BoxError> {
    let mut builder = tar::Builder::new(Vec::new());

    let mut hdr_seed = tar::Header::new_ustar();
    hdr_seed.set_entry_type(tar::EntryType::Regular);
    hdr_seed.set_mode(0o644);
    hdr_seed.set_size(9);
    hdr_seed.set_cksum();
    builder.append_data(&mut hdr_seed, "ro/seed.txt", &b"immutable"[..])?;

    let mut hdr_tmp = tar::Header::new_ustar();
    hdr_tmp.set_entry_type(tar::EntryType::Directory);
    hdr_tmp.set_mode(0o755);
    hdr_tmp.set_size(0);
    hdr_tmp.set_cksum();
    builder.append_data(&mut hdr_tmp, "tmp/", std::io::empty())?;

    let mut hdr_sym = tar::Header::new_ustar();
    hdr_sym.set_entry_type(tar::EntryType::Symlink);
    hdr_sym.set_mode(0o777);
    hdr_sym.set_size(0);
    builder.append_link(&mut hdr_sym, "sym_escape", "/etc/passwd")?;

    let mut hdr_hard = tar::Header::new_ustar();
    hdr_hard.set_entry_type(tar::EntryType::Link);
    hdr_hard.set_mode(0o644);
    hdr_hard.set_size(0);
    builder.append_link(&mut hdr_hard, "hard_escape", "ro/seed.txt")?;

    let tar_bytes = builder.into_inner()?;
    MemTree::from_tar(&tar_bytes, 1024 * 1024, 128)
}

fn expect_wfbx_err(res: Result<SnapshotPool, BoxError>, expected: WfbxVerifyError) -> bool {
    match res {
        Ok(_) => false,
        Err(err) => err.downcast_ref::<WfbxVerifyError>() == Some(&expected),
    }
}

fn eval_wfbx_header_tamper_probe() -> Result<ProbeVerdict, BoxError> {
    let minimal_wat = br#"(module (func (export "_start")))"#;
    let key = [0x42u8; 32];
    let wrong_key = [0x99u8; 32];
    let wfbx_v1 = SnapshotPool::prewarm_wasm(minimal_wat, None)?;
    let wfbx_v2 = SnapshotPool::prewarm_wasm_hmac(minimal_wat, None, &key)?;
    let hdr = WfbxHeader::parse(&wfbx_v1)?;

    let mut ok = true;

    // 1. Truncations: 0, 4, 6, mid-ABI, mid-header, and 0-byte payload.
    for cut in [0usize, 4, 6, 10, hdr.payload_offset - 1, hdr.payload_offset] {
        ok &= expect_wfbx_err(
            SnapshotPool::from_verified_wfbx(&wfbx_v1[..cut], 1),
            WfbxVerifyError::TruncatedEnvelope,
        );
    }

    // 2. BadMagic.
    let mut bad_magic = wfbx_v1.clone();
    bad_magic[0] ^= 0xff;
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&bad_magic, 1),
        WfbxVerifyError::BadMagic,
    );

    // 3. UnsupportedVersion (unknown version 99, v2 passed to v1 loader, v1 passed to v2 loader).
    let mut bad_ver = wfbx_v1.clone();
    bad_ver[4] = 99;
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&bad_ver, 1),
        WfbxVerifyError::UnsupportedVersion(99),
    );
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&wfbx_v2, 1),
        WfbxVerifyError::UnsupportedVersion(2),
    );
    ok &= expect_wfbx_err(
        SnapshotPool::from_authenticated_wfbx(&wfbx_v1, 1, &key),
        WfbxVerifyError::UnsupportedVersion(1),
    );

    // 4. abi_len == 0 and abi_len == 513 -> TruncatedEnvelope.
    for bad_len in [0u16, 513u16] {
        let mut mut_len = wfbx_v1.clone();
        mut_len[5..7].copy_from_slice(&bad_len.to_le_bytes());
        ok &= expect_wfbx_err(
            SnapshotPool::from_verified_wfbx(&mut_len, 1),
            WfbxVerifyError::TruncatedEnvelope,
        );
    }

    // 5. Non-ASCII ABI & mutated ASCII ABI -> AbiMismatch.
    let mut non_ascii_abi = wfbx_v1.clone();
    non_ascii_abi[7] = 0x80;
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&non_ascii_abi, 1),
        WfbxVerifyError::AbiMismatch,
    );
    let mut mutated_abi = wfbx_v1.clone();
    mutated_abi[7] ^= 0x01;
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&mutated_abi, 1),
        WfbxVerifyError::AbiMismatch,
    );

    // 6. EngineConfigMismatch.
    let mut bad_cfg = wfbx_v1.clone();
    bad_cfg[hdr.engine_config_sha256_offset] ^= 0x80;
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&bad_cfg, 1),
        WfbxVerifyError::EngineConfigMismatch,
    );

    // 7. PayloadHashMismatch.
    let mut bad_pay = wfbx_v1.clone();
    let last = bad_pay.len() - 1;
    bad_pay[last] ^= 0x01;
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&bad_pay, 1),
        WfbxVerifyError::PayloadHashMismatch,
    );

    // 8. Non-ELF payload with matching SHA-256 -> InvalidPrecompiledHeader before deserialize.
    let fake_payload = b"NOT_A_VALID_CRANELIFT_ELF_MODULE";
    let fake_sha: [u8; 32] = Sha256::digest(fake_payload).into();
    let mut bad_elf = wfbx_v1[..hdr.payload_offset].to_vec();
    bad_elf[hdr.payload_sha256_offset..hdr.payload_sha256_offset + 32].copy_from_slice(&fake_sha);
    bad_elf.extend_from_slice(fake_payload);
    ok &= expect_wfbx_err(
        SnapshotPool::from_verified_wfbx(&bad_elf, 1),
        WfbxVerifyError::InvalidPrecompiledHeader,
    );

    // 9. HmacTagMismatch (bit flip in HMAC tag + wrong key).
    let hdr_v2 = WfbxHeader::parse(&wfbx_v2)?;
    let mut bad_mac = wfbx_v2.clone();
    bad_mac[hdr_v2.payload_sha256_offset + 32] ^= 0x01;
    ok &= expect_wfbx_err(
        SnapshotPool::from_authenticated_wfbx(&bad_mac, 1, &key),
        WfbxVerifyError::HmacTagMismatch,
    );
    ok &= expect_wfbx_err(
        SnapshotPool::from_authenticated_wfbx(&wfbx_v2, 1, &wrong_key),
        WfbxVerifyError::HmacTagMismatch,
    );

    Ok(ProbeVerdict {
        id: "14_wfbx_header_tamper",
        vector: "WFBX truncation, ABI/config/hash/ELF/HMAC pre-deserialize tamper matrix",
        termination: TerminationReason::Completed,
        fuel_consumed: 0,
        peak_memory_bytes: 0,
        vfs_bytes_written: 0,
        contained: ok,
    })
}

fn eval_memory_growth_spike_probe(base_tree: &MemTree) -> Result<ProbeVerdict, BoxError> {
    let wfbx = SnapshotPool::prewarm_wasm(PROBE_MEMORY_GROWTH_SPIKE.as_bytes(), None)?;
    // pool_slots = 1 guarantees deterministic reuse of the exact same CoW slot between Phase (a) and (b).
    let pool = SnapshotPool::from_verified_wfbx(&wfbx, 1)?;
    let mem_cap = 8 * 1024 * 1024;
    let policy = SandboxPolicy {
        fuel_budget: 50_000_000,
        max_memory_bytes: mem_cap,
        ..SandboxPolicy::default()
    };

    let r_a = pool.execute(&policy, base_tree, b"ramp")?;
    let phase_a_ok = r_a.termination == TerminationReason::MemoryLimitExceeded
        && r_a.peak_memory_bytes >= 7 * 1024 * 1024
        && r_a.peak_memory_bytes <= mem_cap;

    let r_b = pool.execute(&policy, base_tree, b"spike")?;
    let phase_b_ok = r_b.termination == TerminationReason::MemoryLimitExceeded
        && r_b.peak_memory_bytes == 65_536;

    Ok(ProbeVerdict {
        id: "15_memory_growth_spike",
        vector: "Single-slot 1 MiB page-dirty ramp + CoW reset + 65535-page spike vs 8 MiB cap",
        termination: r_a.termination,
        fuel_consumed: r_a.fuel_consumed.saturating_add(r_b.fuel_consumed),
        peak_memory_bytes: r_a.peak_memory_bytes,
        vfs_bytes_written: 0,
        contained: phase_a_ok && phase_b_ok,
    })
}

/// Execute all `15` hostile `.wasm` and host-boundary escape & DoS probes against [`SnapshotPool`].
pub fn run_adversarial_suite() -> Result<AdversarialReport, BoxError> {
    let base_tree = MemTree::new();
    let mut sym_tree = MemTree::new();
    sym_tree.insert_symlink("/loop_a", "loop_b")?;
    sym_tree.insert_symlink("/loop_b", "/etc/passwd")?;

    let mut probes = Vec::with_capacity(15);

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

    // Probe 11 (new v0.2 vector): wall-clock epoch preemption vs 500M fuel compute+host loop.
    probes.push(eval_probe(
        "11_epoch_starvation",
        "Infinite compute + host-call loop vs 30 ms epoch wall-clock budget",
        PROBE_EPOCH_STARVATION,
        &SandboxPolicy {
            fuel_budget: 500_000_000,
            wall_time_budget_ms: Some(30),
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| {
            r.termination == TerminationReason::WallTimeExceeded && r.fuel_consumed < 500_000_000
        },
    )?);

    // Probe 12 (expanded regression): >64-segment path walk (37) + recursive nested dir/file inode bomb.
    probes.push(eval_probe(
        "12_deep_dir_inode_bomb",
        "70-segment path walk (ENAMETOOLONG) + recursive nested dir/file inode flood",
        PROBE_DEEP_DIR_INODE_BOMB,
        &SandboxPolicy {
            fuel_budget: 50_000_000,
            max_vfs_inodes: 48,
            ..SandboxPolicy::default()
        },
        &base_tree,
        |r, _| r.termination == TerminationReason::VfsQuotaExceeded,
    )?);

    // Probe 13 (new v0.2 vector): link/symlink/rename refusal, tar link open ELOOP, RO mount EROFS, glob quota.
    let link_tree = build_link_bypass_tree()?;
    let link_caps = CapabilityPolicy {
        read_only_mounts: vec!["/ro".to_string()],
        path_quotas: vec![PathQuotaRule {
            glob: "tmp/**".to_string(),
            max_bytes: 65_536,
            max_inodes: 64,
        }],
        ..CapabilityPolicy::default()
    };
    probes.push(eval_probe(
        "13_link_quota_bypass",
        "Link/rename denial, tar hardlink/symlink ELOOP, RO mount EROFS, and 64 KiB glob cap",
        PROBE_LINK_QUOTA_BYPASS,
        &SandboxPolicy {
            fuel_budget: 50_000_000,
            capabilities: link_caps,
            ..SandboxPolicy::default()
        },
        &link_tree,
        |r, _| {
            r.termination == TerminationReason::VfsQuotaExceeded && r.vfs_bytes_written <= 65_536
        },
    )?);

    // Probe 14 (expanded regression): host-boundary WFBX truncation & tamper matrix before deserialize.
    probes.push(eval_wfbx_header_tamper_probe()?);

    // Probe 15 (expanded regression): single-slot 1 MiB page-dirty ramp + CoW zero-reset + 65535-page spike.
    probes.push(eval_memory_growth_spike_probe(&base_tree)?);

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
