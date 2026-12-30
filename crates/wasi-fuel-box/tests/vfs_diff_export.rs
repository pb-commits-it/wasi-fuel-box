use std::io::Read;

use fixture_builder::assemble_wat;
use sha2::{Digest, Sha256};
use wasi_fuel_box::determinism::DeterministicRng;
use wasi_fuel_box::{
    MemTree, MemVfs, SandboxEngine, SandboxPolicy, SnapshotPool, TerminationReason, VfsDiffCounts,
    VfsDiffOp, VfsEntryKind, VfsExportError,
};

fn sha256_bytes(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Apply an OCI-whiteout canonical diff tar onto a `base` snapshot (replaying `.wh.<name>`
/// recursive deletions and directory/file entries) into a fresh `MemTree`.
fn apply_oci_diff_tar(base: &MemTree, diff_tar: &[u8]) -> MemTree {
    // Materialize mutable map of paths via a temporary MemVfs or MemTree rebuild.
    // To stay strictly on public APIs, collect existing entries from base via export_workspace_tar.
    let base_vfs = MemVfs::new(base, 64 * 1024 * 1024, 65_536);
    let base_tar = base_vfs
        .export_workspace_tar(64 * 1024 * 1024, 65_536)
        .expect("export base tar");

    let mut nodes: std::collections::BTreeMap<String, Option<Vec<u8>>> =
        std::collections::BTreeMap::new();
    {
        let mut arch = tar::Archive::new(base_tar.as_slice());
        for entry_res in arch.entries().expect("base entries") {
            let mut entry = entry_res.expect("base entry");
            let raw = entry.path().expect("path").to_string_lossy().into_owned();
            let norm = raw.trim_matches('/').to_string();
            if norm.is_empty() {
                continue;
            }
            if entry.header().entry_type().is_dir() {
                nodes.insert(norm, None);
            } else if entry.header().entry_type().is_file() {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).expect("read base file");
                nodes.insert(norm, Some(data));
            }
        }
    }

    let mut arch = tar::Archive::new(diff_tar);
    for entry_res in arch.entries().expect("diff entries") {
        let mut entry = entry_res.expect("diff entry");
        let raw = entry.path().expect("path").to_string_lossy().into_owned();
        let norm = raw.trim_matches('/').to_string();
        if norm.is_empty() {
            continue;
        }
        let (parent, name) = match norm.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, norm.as_str()),
        };
        if let Some(target_name) = name.strip_prefix(".wh.") {
            let target = match parent {
                Some(p) => format!("{p}/{target_name}"),
                None => target_name.to_string(),
            };
            let prefix = format!("{target}/");
            nodes.retain(|k, _| k != &target && !k.starts_with(&prefix));
        } else if entry.header().entry_type().is_dir() {
            nodes.insert(norm, None);
        } else if entry.header().entry_type().is_file() {
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read diff file");
            // Ensure no stale directory node exists at this exact path.
            nodes.insert(norm, Some(data));
        }
    }

    let mut out = MemTree::new();
    for (k, v) in nodes {
        match v {
            None => out.insert_dir(&k).expect("insert dir"),
            Some(bytes) => out.insert_file(&k, bytes).expect("insert file"),
        }
    }
    out
}

#[test]
fn diff_from_snapshot_emits_sorted_create_modify_delete_with_sha256() {
    let mut base = MemTree::new();
    base.insert_file("/keep.txt", b"unchanged".to_vec())
        .unwrap();
    base.insert_file("/mod.txt", b"old-body".to_vec()).unwrap();
    base.insert_file("/gone.txt", b"farewell".to_vec()).unwrap();

    let mut vfs = MemVfs::new(&base, 1024 * 1024, 1024);
    vfs.create_dir_path("/added_dir").unwrap();
    vfs.write_file_path("/added_dir/new.txt", b"hello-new")
        .unwrap();
    vfs.write_file_path("/mod.txt", b"new-body").unwrap();
    vfs.unlink_file_path("/gone.txt").unwrap();

    let diff = vfs.diff_from_snapshot(&base).expect("diff");
    assert_eq!(diff, vfs.diff_from_base().expect("diff_from_base"));
    assert!(!diff.is_empty());
    assert_eq!(
        diff.counts,
        VfsDiffCounts {
            created: 2,
            modified: 1,
            deleted: 1,
        }
    );

    let summary: Vec<(&str, VfsDiffOp, VfsEntryKind)> = diff
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e.op, e.kind))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("added_dir", VfsDiffOp::Create, VfsEntryKind::Dir),
            ("added_dir/new.txt", VfsDiffOp::Create, VfsEntryKind::File),
            ("gone.txt", VfsDiffOp::Delete, VfsEntryKind::File),
            ("mod.txt", VfsDiffOp::Modify, VfsEntryKind::File),
        ]
    );

    assert_eq!(diff.entries[0].size_bytes, 0);
    assert_eq!(diff.entries[0].sha256, None);
    assert_eq!(diff.entries[1].size_bytes, 9);
    assert_eq!(diff.entries[1].sha256, Some(sha256_bytes(b"hello-new")));
    assert_eq!(diff.entries[1].base_sha256, None);
    assert_eq!(diff.entries[2].size_bytes, 0);
    assert_eq!(diff.entries[2].sha256, None);
    assert_eq!(diff.entries[2].base_sha256, Some(sha256_bytes(b"farewell")));
    assert_eq!(diff.entries[3].size_bytes, 8);
    assert_eq!(diff.entries[3].sha256, Some(sha256_bytes(b"new-body")));
    assert_eq!(diff.entries[3].base_sha256, Some(sha256_bytes(b"old-body")));
    assert_eq!(diff.digest_hex().len(), 64);

    let tar_bytes = vfs
        .export_diff_tar(&base, 1024 * 1024, 1024)
        .expect("export diff tar");
    let replayed = apply_oci_diff_tar(&base, &tar_bytes);
    let expected = vfs
        .export_workspace_tree(1024 * 1024, 1024)
        .expect("export workspace");
    assert_eq!(replayed, expected);

    // Long path (> 255 bytes total) exercises ustar + GNU long-name extension cleanly.
    let long_seg = "s".repeat(120);
    let long_dir1 = long_seg.clone();
    let long_dir2 = format!("{long_seg}/{long_seg}");
    let long_file = format!("{long_dir2}/leaf_payload.txt");
    assert!(long_file.len() > 255);
    vfs.create_dir_path(&long_dir1).unwrap();
    vfs.create_dir_path(&long_dir2).unwrap();
    vfs.write_file_path(&long_file, b"long-name-ok").unwrap();
    let long_diff_tar = vfs
        .export_diff_tar(&base, 1024 * 1024, 1024)
        .expect("long diff tar");
    let long_ws_tar = vfs
        .export_workspace_tar(1024 * 1024, 1024)
        .expect("long ws tar");
    let long_expected = vfs
        .export_workspace_tree(1024 * 1024, 1024)
        .expect("long ws tree");
    assert_eq!(apply_oci_diff_tar(&base, &long_diff_tar), long_expected);
    assert_eq!(
        MemTree::from_tar(&long_ws_tar, 1024 * 1024, 1024).expect("from_tar long"),
        long_expected
    );
}

#[test]
fn noop_cow_rewrite_and_ephemeral_file_elided_from_diff() {
    let mut base = MemTree::new();
    base.insert_file("/seed.txt", b"identical".to_vec())
        .unwrap();

    let mut vfs = MemVfs::new(&base, 1024 * 1024, 1024);
    // 1. Overwrite with identical bytes -> no-op.
    vfs.write_file_path("/seed.txt", b"identical").unwrap();
    // 2. Create then delete ephemeral file -> no-op.
    vfs.write_file_path("/temp.txt", b"ephemeral").unwrap();
    vfs.unlink_file_path("/temp.txt").unwrap();
    // 3. Delete base file then recreate with identical bytes -> no-op.
    vfs.unlink_file_path("/seed.txt").unwrap();
    vfs.write_file_path("/seed.txt", b"identical").unwrap();

    let diff = vfs.diff_from_snapshot(&base).expect("diff");
    assert!(diff.is_empty(), "expected empty diff, got {diff:?}");
    assert_eq!(
        diff.counts,
        VfsDiffCounts {
            created: 0,
            modified: 0,
            deleted: 0,
        }
    );

    // Unified diff_tar_sha256 must match Sha256(export_diff_tar(&base, ...))!
    let engine = SandboxEngine::new().expect("engine");
    let wasm = assemble_wat(
        r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "seed.txt")
            (data (i32.const 64) "identical")
            (func (export "_start")
                (local $fd i32)
                ;; Open existing seed.txt writable+trunc and rewrite identical bytes
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 8)
                                        (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 32))
                            (i32.const 0))
                    (then unreachable))
                (local.set $fd (i32.load (i32.const 32)))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 9))
                (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 40)))
            )
        )
        "#,
    )
    .expect("wat");
    let (receipt, exec_diff) = engine
        .execute_with_diff(&wasm, &SandboxPolicy::default(), &base, &[])
        .expect("execute_with_diff");
    assert_eq!(receipt.termination, TerminationReason::Completed);
    assert!(exec_diff.is_empty());
    let empty_tar = vfs
        .export_diff_tar(&base, 1024 * 1024, 1024)
        .expect("empty tar");
    assert_eq!(receipt.vfs_diff_sha256, sha256_bytes(&empty_tar));
}

#[test]
fn kind_flip_file_to_dir_and_dir_with_children_to_file_emit_delete_then_create_and_valid_tar() {
    let mut base = MemTree::new();
    base.insert_file("/flip_f2d", b"was-file".to_vec()).unwrap();
    base.insert_file("/flip_d2f/child.txt", b"nested".to_vec())
        .unwrap();
    base.insert_file("/flip_d2f/sub/leaf.txt", b"deep".to_vec())
        .unwrap();
    // Sibling with punctuation `-` and `.` sorting between `flip_d2f` and `flip_d2f/...`
    base.insert_file("/flip_d2f-sibling.txt", b"keep".to_vec())
        .unwrap();

    let mut vfs = MemVfs::new(&base, 1024 * 1024, 1024);
    // Flip file -> dir with new child
    vfs.unlink_file_path("/flip_f2d").unwrap();
    vfs.create_dir_path("/flip_f2d").unwrap();
    vfs.write_file_path("/flip_f2d/inside.txt", b"inside")
        .unwrap();

    // Flip dir (with nested children) -> file
    vfs.unlink_file_path("/flip_d2f/sub/leaf.txt").unwrap();
    vfs.remove_dir_path("/flip_d2f/sub").unwrap();
    vfs.unlink_file_path("/flip_d2f/child.txt").unwrap();
    vfs.remove_dir_path("/flip_d2f").unwrap();
    vfs.write_file_path("/flip_d2f", b"now-file").unwrap();

    let diff = vfs.diff_from_snapshot(&base).expect("diff");
    // Verify Delete precedes Create at both flipped paths.
    let f2d_ops: Vec<(VfsDiffOp, VfsEntryKind)> = diff
        .entries
        .iter()
        .filter(|e| e.path == "flip_f2d")
        .map(|e| (e.op, e.kind))
        .collect();
    assert_eq!(
        f2d_ops,
        vec![
            (VfsDiffOp::Delete, VfsEntryKind::File),
            (VfsDiffOp::Create, VfsEntryKind::Dir),
        ]
    );

    let d2f_ops: Vec<(VfsDiffOp, VfsEntryKind)> = diff
        .entries
        .iter()
        .filter(|e| e.path == "flip_d2f")
        .map(|e| (e.op, e.kind))
        .collect();
    assert_eq!(
        d2f_ops,
        vec![
            (VfsDiffOp::Delete, VfsEntryKind::Dir),
            (VfsDiffOp::Create, VfsEntryKind::File),
        ]
    );

    // Verify OCI descendant whiteout elision in diff tar (no `flip_d2f/.wh.child.txt`!).
    let diff_tar = vfs
        .export_diff_tar(&base, 1024 * 1024, 1024)
        .expect("export diff tar");
    let mut tar_paths = Vec::new();
    {
        let mut arch = tar::Archive::new(diff_tar.as_slice());
        for entry in arch.entries().expect("entries") {
            let e = entry.expect("entry");
            tar_paths.push(e.path().expect("path").to_string_lossy().into_owned());
        }
    }
    assert!(
        !tar_paths.iter().any(|p| p.starts_with("flip_d2f/")),
        "redundant descendant whiteouts beneath kind-flipped dir must be elided: {tar_paths:?}"
    );
    assert!(tar_paths.iter().any(|p| p == ".wh.flip_d2f"));
    assert!(tar_paths.iter().any(|p| p == "flip_d2f"));

    // Replay onto base must equal export_workspace_tree verbatim (and preserve sibling!).
    let replayed = apply_oci_diff_tar(&base, &diff_tar);
    let expected = vfs
        .export_workspace_tree(1024 * 1024, 1024)
        .expect("workspace tree");
    assert_eq!(replayed, expected);

    // Workspace tar roundtrip must also match.
    let ws_tar = vfs
        .export_workspace_tar(1024 * 1024, 1024)
        .expect("workspace tar");
    let roundtripped = MemTree::from_tar(&ws_tar, 1024 * 1024, 1024).expect("from_tar");
    assert_eq!(roundtripped, expected);
}

#[test]
fn export_diff_tar_and_workspace_enforce_byte_and_entry_quotas_fail_closed() {
    let base = MemTree::new();
    let mut vfs = MemVfs::new(&base, 1024 * 1024, 1024);
    vfs.write_file_path("/a.bin", &[0xAB; 2048]).unwrap();
    vfs.write_file_path("/b.bin", &[0xCD; 2048]).unwrap();

    // 1. Entry quota exceeded (max_entries = 1 for 2 files).
    assert!(matches!(
        vfs.export_diff_tar(&base, 1024 * 1024, 1),
        Err(VfsExportError::EntryQuotaExceeded { desired: 2, max: 1 })
    ));
    assert!(matches!(
        vfs.export_workspace_tar(1024 * 1024, 1),
        Err(VfsExportError::EntryQuotaExceeded { desired: 2, max: 1 })
    ));
    assert!(matches!(
        vfs.export_workspace_tree(1024 * 1024, 2),
        Err(VfsExportError::EntryQuotaExceeded { .. })
    ));

    // 2. Byte quota exceeded (exact 1-byte below required tar size).
    let full_diff_tar = vfs.export_diff_tar(&base, 1024 * 1024, 100).unwrap();
    assert!(matches!(
        vfs.export_diff_tar(&base, full_diff_tar.len() - 1, 100),
        Err(VfsExportError::ByteQuotaExceeded { .. })
    ));
    let full_ws_tar = vfs.export_workspace_tar(1024 * 1024, 100).unwrap();
    assert!(matches!(
        vfs.export_workspace_tar(full_ws_tar.len() - 1, 100),
        Err(VfsExportError::ByteQuotaExceeded { .. })
    ));
    assert!(matches!(
        vfs.export_workspace_tree(100, 100),
        Err(VfsExportError::ByteQuotaExceeded { .. })
    ));
}

#[test]
fn export_rejects_symlinks_and_traversal_paths() {
    let mut base = MemTree::new();
    base.insert_symlink("/escape", "/etc/passwd").unwrap();
    let mut vfs = MemVfs::new(&base, 1024 * 1024, 1024);

    // Traversal paths rejected on MemVfs mutation helpers.
    assert!(vfs.write_file_path("../escape.txt", b"x").is_err());
    assert!(vfs.create_dir_path("a/../../b").is_err());

    // Symlink in workspace fails closed on export_workspace_tree, export_workspace_tar, and diff tar.
    assert_eq!(
        vfs.export_workspace_tree(1024 * 1024, 1024),
        Err(VfsExportError::SymlinkForbidden("escape".to_string()))
    );
    assert_eq!(
        vfs.export_workspace_tar(1024 * 1024, 1024),
        Err(VfsExportError::SymlinkForbidden("escape".to_string()))
    );
    let empty = MemTree::new();
    assert_eq!(
        vfs.export_diff_tar(&empty, 1024 * 1024, 1024),
        Err(VfsExportError::SymlinkForbidden("escape".to_string()))
    );
}

#[test]
fn guest_and_export_reject_oci_whiteout_prefix_spoofing() {
    // F1 HARD SECURITY REQUIREMENT: a guest must NEVER be able to create `.wh.`-prefixed
    // filenames to spoof an OCI whiteout deletion on a read-only or seeded subtree!
    let mut base = MemTree::new();
    base.insert_file("/ro/secret.txt", b"protected".to_vec())
        .unwrap();
    base.insert_dir("/sub").unwrap();

    // 1. Guest attempting path_open(".wh.ro", OFLAGS_CREAT), path_create_directory(".wh.ro"),
    // and path_open("sub/.wh.secret", OFLAGS_CREAT) must be denied with ERRNO_INVAL (28).
    let wat = r#"
        (module
            (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_create_directory"
                (func $mkdir (param i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) ".wh.ro")
            (data (i32.const 16) "sub/.wh.secret")
            (func (export "_start")
                ;; Creating `.wh.ro` file -> ERRNO_INVAL (28)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 6)
                                        (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 64))
                            (i32.const 28))
                    (then unreachable))
                ;; Creating `.wh.ro` directory -> ERRNO_INVAL (28)
                (if (i32.ne (call $mkdir (i32.const 3) (i32.const 0) (i32.const 6))
                            (i32.const 28))
                    (then unreachable))
                ;; Creating nested `sub/.wh.secret` -> ERRNO_INVAL (28)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 14)
                                        (i32.const 1) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 64))
                            (i32.const 28))
                    (then unreachable))
            )
        )
    "#;
    let wasm = assemble_wat(wat).expect("wat");
    let engine = SandboxEngine::new().expect("engine");
    let (receipt, diff, exported) = engine
        .execute_with_export(&wasm, &SandboxPolicy::default(), &base, &[])
        .expect("execute_with_export");
    assert_eq!(receipt.termination, TerminationReason::Completed);
    assert!(diff.is_empty(), "spoofed whiteout must produce empty diff");
    assert_eq!(exported, base, "protected /ro subtree must remain intact");

    // Also test on warm SnapshotPool::execute_with_diff / execute_with_export.
    let wfbx = SnapshotPool::prewarm_wasm(&wasm, None).expect("prewarm");
    let pool = SnapshotPool::from_verified_wfbx(&wfbx, 2).expect("pool");
    let (pr, pdiff, pexp) = pool
        .execute_with_export(&SandboxPolicy::default(), &base, &[])
        .expect("pool execute_with_export");
    assert_eq!(pr.termination, TerminationReason::Completed);
    assert!(pdiff.is_empty());
    assert_eq!(pexp, base);

    // 2. Host-side MemVfs mutation helpers also refuse `.wh.` components fail-closed.
    let mut vfs = MemVfs::new(&base, 1024 * 1024, 1024);
    assert!(vfs.write_file_path("/.wh.ro", b"").is_err());
    assert!(vfs.create_dir_path("/.wh.dir").is_err());
    assert!(vfs.write_file_path("/sub/.wh.secret", b"").is_err());

    // 3. Defense-in-depth at export boundary: even a pre-seeded `.wh.` node in a MemTree
    // is rejected fail-closed with VfsExportError::InvalidPath by export_diff_tar & export_workspace_tar.
    let mut poisoned = MemTree::new();
    poisoned.insert_file("/.wh.ro", b"spoof".to_vec()).unwrap();
    let poisoned_vfs = MemVfs::new(&poisoned, 1024 * 1024, 1024);
    assert_eq!(
        poisoned_vfs.export_diff_tar(&MemTree::new(), 1024 * 1024, 1024),
        Err(VfsExportError::InvalidPath(".wh.ro".to_string()))
    );
    assert_eq!(
        poisoned_vfs.export_workspace_tar(1024 * 1024, 1024),
        Err(VfsExportError::InvalidPath(".wh.ro".to_string()))
    );
}

#[test]
fn property_256_random_cow_sequences_preserve_sort_digest_and_tar_replay() {
    let mut rng = DeterministicRng::new([0xC2; 32]);
    let next_u32 = |r: &mut DeterministicRng| -> u32 {
        let mut b = [0u8; 4];
        r.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    };

    let names = ["a", "b", "c", "a-sib", "a.ext"];
    let subs = ["x", "y", "sub"];

    for trial in 0..256u32 {
        // 1. Construct a randomized base MemTree with files, dirs, and nested subtrees.
        let mut base = MemTree::new();
        for &n in &names {
            match next_u32(&mut rng) % 4 {
                0 => {}
                1 => {
                    let payload = format!("base-{trial}-{n}").into_bytes();
                    base.insert_file(n, payload).unwrap();
                }
                2 => {
                    base.insert_dir(n).unwrap();
                    for &s in &subs {
                        match next_u32(&mut rng) % 3 {
                            0 => {}
                            1 => {
                                let p = format!("{n}/{s}");
                                base.insert_file(&p, format!("sub-{trial}-{s}").into_bytes())
                                    .unwrap();
                            }
                            _ => {
                                let p = format!("{n}/{s}/leaf");
                                base.insert_file(&p, format!("leaf-{trial}-{s}").into_bytes())
                                    .unwrap();
                            }
                        }
                    }
                }
                _ => {
                    base.insert_dir(n).unwrap();
                }
            }
        }

        // 2. Apply randomized CoW operations including overwrites, identical rewrites,
        // deletes, and full file<->dir kind flips (with nested children).
        let mut vfs = MemVfs::new(&base, 4 * 1024 * 1024, 4_096);
        let ops_count = 6 + (next_u32(&mut rng) % 14);
        for step in 0..ops_count {
            let n = names[(next_u32(&mut rng) as usize) % names.len()];
            let s = subs[(next_u32(&mut rng) as usize) % subs.len()];
            match next_u32(&mut rng) % 7 {
                0 => {
                    // Write or overwrite top-level file (ignore if currently a dir)
                    let body = format!("val-{trial}-{step}").into_bytes();
                    let _ = vfs.write_file_path(n, &body);
                }
                1 => {
                    // Write identical base bytes if file (tests no-op elision)
                    let body = format!("base-{trial}-{n}").into_bytes();
                    let _ = vfs.write_file_path(n, &body);
                }
                2 => {
                    // Create nested file under dir `n`
                    let _ = vfs.create_dir_path(n);
                    let p = format!("{n}/{s}");
                    let _ =
                        vfs.write_file_path(&p, format!("nested-{step}").into_bytes().as_slice());
                }
                3 => {
                    // Delete top-level file or nested child
                    let p = format!("{n}/{s}");
                    if vfs.unlink_file_path(&p).is_err() {
                        let _ = vfs.unlink_file_path(n);
                    }
                }
                4 => {
                    // Force Dir (with nested children) -> File kind flip!
                    for &sub in &subs {
                        let _ = vfs.unlink_file_path(&format!("{n}/{sub}/leaf"));
                        let _ = vfs.remove_dir_path(&format!("{n}/{sub}"));
                        let _ = vfs.unlink_file_path(&format!("{n}/{sub}"));
                    }
                    if vfs.remove_dir_path(n).is_ok() {
                        let _ = vfs.write_file_path(n, format!("flipped-file-{step}").as_bytes());
                    }
                }
                5 => {
                    // Force File -> Dir (with child) kind flip!
                    if vfs.unlink_file_path(n).is_ok() && vfs.create_dir_path(n).is_ok() {
                        let _ = vfs.write_file_path(
                            &format!("{n}/after_flip"),
                            format!("dir-child-{step}").as_bytes(),
                        );
                    }
                }
                _ => {
                    // Create ephemeral file and immediately unlink it
                    let eph = format!("ephemeral_{step}");
                    let _ = vfs.write_file_path(&eph, b"tmp");
                    let _ = vfs.unlink_file_path(&eph);
                }
            }
        }

        // Property 1: diff_from_base == diff_from_snapshot(&base), strictly sorted & duplicate-free.
        let diff_snap = vfs.diff_from_snapshot(&base).expect("diff_from_snapshot");
        let diff_base = vfs.diff_from_base().expect("diff_from_base");
        assert_eq!(diff_snap, diff_base);
        for w in diff_snap.entries.windows(2) {
            let lhs = (&w[0].path, w[0].op);
            let rhs = (&w[1].path, w[1].op);
            assert!(
                lhs < rhs,
                "trial {trial}: entries not strictly sorted: {lhs:?} vs {rhs:?}"
            );
        }

        // Property 2 & 4: export_diff_tar replay onto `base` == export_workspace_tree,
        // and MemTree::from_tar(export_workspace_tar) == export_workspace_tree.
        let diff_tar = vfs
            .export_diff_tar(&base, 4 * 1024 * 1024, 4_096)
            .expect("export_diff_tar");
        let ws_tree = vfs
            .export_workspace_tree(4 * 1024 * 1024, 4_096)
            .expect("export_workspace_tree");
        let replayed = apply_oci_diff_tar(&base, &diff_tar);
        assert_eq!(
            replayed, ws_tree,
            "trial {trial}: diff tar replay diverged from workspace tree"
        );

        let ws_tar = vfs
            .export_workspace_tar(4 * 1024 * 1024, 4_096)
            .expect("export_workspace_tar");
        let from_ws_tar =
            MemTree::from_tar(&ws_tar, 4 * 1024 * 1024, 4_096).expect("from_tar workspace");
        assert_eq!(
            from_ws_tar, ws_tree,
            "trial {trial}: workspace tar roundtrip diverged"
        );

        // Property 3: order-independent determinism against a fresh MemVfs reconstructed from ws_tree.
        let rebuilt_vfs = MemVfs::new(&ws_tree, 4 * 1024 * 1024, 4_096);
        let diff_rebuilt = rebuilt_vfs.diff_from_snapshot(&base).expect("rebuilt diff");
        assert_eq!(
            diff_snap, diff_rebuilt,
            "trial {trial}: diff not order-independent"
        );
        let tar_rebuilt = rebuilt_vfs
            .export_diff_tar(&base, 4 * 1024 * 1024, 4_096)
            .expect("rebuilt tar");
        assert_eq!(
            diff_tar, tar_rebuilt,
            "trial {trial}: diff tar bytes not order-independent"
        );

        // Property 5: counts match entries & sha256 fields are consistent.
        let c_create = diff_snap
            .entries
            .iter()
            .filter(|e| e.op == VfsDiffOp::Create)
            .count() as u32;
        let c_mod = diff_snap
            .entries
            .iter()
            .filter(|e| e.op == VfsDiffOp::Modify)
            .count() as u32;
        let c_del = diff_snap
            .entries
            .iter()
            .filter(|e| e.op == VfsDiffOp::Delete)
            .count() as u32;
        assert_eq!(
            diff_snap.counts,
            VfsDiffCounts {
                created: c_create,
                modified: c_mod,
                deleted: c_del,
            }
        );
    }
}
