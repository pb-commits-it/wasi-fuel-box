//! Guest WebAssembly assembly and `wasm32-wasip1` compilation helpers.

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);
static FALLBACK_CACHE_DIR: OnceLock<PathBuf> = OnceLock::new();

const CACHE_DIR_NAME: &str = "wasi-fuel-box-guest-cache";
const CACHE_KEY_DOMAIN: &[u8] = b"wasi-fuel-box/fixture-cache/v1";

/// Assemble WebAssembly text (`.wat`) into binary `.wasm` bytes.
pub fn assemble_wat(source: &str) -> anyhow::Result<Vec<u8>> {
    Ok(wat::parse_str(source)?)
}

fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            anyhow::ensure!(
                meta.file_type().is_dir(),
                "refusing non-directory or symlink cache path: {}",
                dir.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
                }
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn infer_cargo_target_dir_from_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;

    // Standard Cargo layout: `<target>/<profile>/deps/<bin>`
    if parent.file_name().is_some_and(|n| n == "deps") {
        let target = parent.parent()?.parent()?;
        if target.is_dir() {
            return Some(target.to_path_buf());
        }
    }

    // Cargo build-dir layout: `<target>/<profile>/build/<pkg>/<hash>/out/<bin>`
    for anc in exe.ancestors().skip(1) {
        if anc.file_name().is_some_and(|n| n == "build") {
            let profile = anc.parent()?;
            let target = profile.parent()?;
            if target.is_dir() {
                return Some(target.to_path_buf());
            }
        }
    }

    // Direct profile binary layout: `<target>/<profile>/<bin>`
    if parent
        .file_name()
        .is_some_and(|n| n == "debug" || n == "release")
    {
        let target = parent.parent()?;
        if target.join("CACHEDIR.TAG").is_file() {
            return Some(target.to_path_buf());
        }
    }

    None
}

fn create_unique_private_temp_dir() -> anyhow::Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..128 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let candidate = base.join(format!("{CACHE_DIR_NAME}-{pid}-{seq}-{nanos}"));
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    anyhow::bail!("failed to create unique private guest cache directory")
}

fn resolve_cache_dir() -> anyhow::Result<PathBuf> {
    if let Some(target_var) = std::env::var_os("CARGO_TARGET_DIR") {
        if !target_var.is_empty() {
            let target = PathBuf::from(target_var);
            fs::create_dir_all(&target)?;
            let cache_dir = target.join(CACHE_DIR_NAME);
            ensure_private_dir(&cache_dir)?;
            return Ok(cache_dir);
        }
    }

    if let Some(target) = infer_cargo_target_dir_from_exe() {
        let cache_dir = target.join(CACHE_DIR_NAME);
        ensure_private_dir(&cache_dir)?;
        return Ok(cache_dir);
    }

    if let Some(existing) = FALLBACK_CACHE_DIR.get() {
        ensure_private_dir(existing)?;
        return Ok(existing.clone());
    }

    let created = create_unique_private_temp_dir()?;
    let chosen = FALLBACK_CACHE_DIR.get_or_init(|| created.clone());
    if chosen != &created {
        let _ = fs::remove_dir(&created);
    }
    Ok(chosen.clone())
}

fn rustc_version_string(rustc: &str) -> anyhow::Result<String> {
    let output = Command::new(rustc).arg("-V").output()?;
    anyhow::ensure!(
        output.status.success(),
        "`{rustc} -V` failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn cache_key_hex(rustc_ver: &str, wizer_compatible: bool, rust_source: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CACHE_KEY_DOMAIN);
    hasher.update((rustc_ver.len() as u64).to_le_bytes());
    hasher.update(rustc_ver.as_bytes());
    hasher.update([u8::from(wizer_compatible)]);
    hasher.update((rust_source.len() as u64).to_le_bytes());
    hasher.update(rust_source.as_bytes());
    let digest = hasher.finalize();

    let mut hex_out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex_out, "{byte:02x}");
    }
    hex_out
}

fn create_exclusive_source_file(
    cache_dir: &Path,
    label: &str,
    rust_source: &str,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let pid = std::process::id();
    for _ in 0..128 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let src_path = cache_dir.join(format!("{label}-{pid}-{seq}-{nanos}.rs"));
        let tmp_wasm = cache_dir.join(format!("{label}-{pid}-{seq}-{nanos}.wasm.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&src_path) {
            Ok(mut file) => {
                file.write_all(rust_source.as_bytes())?;
                file.flush()?;
                return Ok((src_path, tmp_wasm));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    anyhow::bail!("failed to allocate unique temporary source file for `{label}`")
}

/// Compile a standalone Rust `wasm32-wasip1` guest program into `.wasm` bytes.
///
/// Passes `-C target-feature=-reference-types` when `wizer_compatible` is true so
/// `wizer` 10.0.0 pre-initialization does not fail on emitted reference-type operators
/// (`table.get`/`ref.func`/`ref.null`) when snapshotting linear memory and globals.
pub fn compile_rust_wasi(
    label: &str,
    rust_source: &str,
    wizer_compatible: bool,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid fixture label `{label}`"
    );

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_ver = rustc_version_string(&rustc)?;
    let hash_hex = cache_key_hex(&rustc_ver, wizer_compatible, rust_source);
    let cache_dir = resolve_cache_dir()?;

    let final_wasm = cache_dir.join(format!("{label}-{hash_hex}.wasm"));
    if let Ok(meta) = fs::symlink_metadata(&final_wasm) {
        if meta.file_type().is_file() {
            if let Ok(existing) = fs::read(&final_wasm) {
                if !existing.is_empty() {
                    return Ok(existing);
                }
            }
        }
    }

    let (src_path, tmp_wasm) = create_exclusive_source_file(&cache_dir, label, rust_source)?;

    let mut cmd = Command::new(&rustc);
    cmd.arg("--edition=2021")
        .arg("--target=wasm32-wasip1")
        .arg("-C")
        .arg("opt-level=2")
        .arg("-C")
        .arg("strip=symbols");
    if wizer_compatible {
        cmd.arg("-C").arg("target-feature=-reference-types");
    }
    let output = cmd.arg(&src_path).arg("-o").arg(&tmp_wasm).output()?;
    let _ = fs::remove_file(&src_path);

    if !output.status.success() {
        let _ = fs::remove_file(&tmp_wasm);
        anyhow::bail!(
            "rustc wasm32-wasip1 compilation failed for `{label}`:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let bytes = fs::read(&tmp_wasm)?;
    if fs::rename(&tmp_wasm, &final_wasm).is_err() {
        let _ = fs::remove_file(&tmp_wasm);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{compile_rust_wasi, CACHE_DIR_NAME};

    const CHILD_ENV: &str = "WFB_FIXTURE_CACHE_CHILD";
    const LABEL_ENV: &str = "WFB_FIXTURE_CACHE_LABEL";

    #[test]
    fn compile_rust_wasi_uses_cargo_target_dir_not_shared_tmp_cache() {
        if std::env::var_os(CHILD_ENV).is_some() {
            let target_dir = PathBuf::from(
                std::env::var_os("CARGO_TARGET_DIR").expect("CARGO_TARGET_DIR set by parent test"),
            );
            let label = std::env::var(LABEL_ENV).expect("label set by parent test");
            let wasm = compile_rust_wasi(&label, "fn main() {}", false)
                .expect("compile minimal wasm32-wasip1 guest");
            assert!(!wasm.is_empty(), "compiled wasm must be non-empty");

            let expected_cache = target_dir.join(CACHE_DIR_NAME);
            assert!(
                expected_cache.is_dir(),
                "expected cache directory at {}",
                expected_cache.display()
            );

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&expected_cache)
                    .expect("stat cache dir")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    mode,
                    0o700,
                    "cache directory {} must have 0700 permissions, got {:o}",
                    expected_cache.display(),
                    mode
                );
            }

            let found_in_target = fs::read_dir(&expected_cache)
                .expect("read target cache dir")
                .filter_map(Result::ok)
                .any(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.starts_with(&format!("{label}-")) && name.ends_with(".wasm")
                });
            assert!(
                found_in_target,
                "expected cached .wasm for `{label}` inside {}",
                expected_cache.display()
            );

            let legacy_shared = std::env::temp_dir().join(CACHE_DIR_NAME);
            if legacy_shared.is_dir() {
                let leaked = fs::read_dir(&legacy_shared)
                    .expect("read legacy cache dir")
                    .filter_map(Result::ok)
                    .any(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with(&format!("{label}-"))
                    });
                assert!(
                    !leaked,
                    "compile_rust_wasi must not write into shared {}",
                    legacy_shared.display()
                );
            }
            return;
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let label = format!("cache_isolation_probe_{pid}_{nanos}");
        let isolated_target =
            std::env::temp_dir().join(format!("wfb-fixture-target-{pid}-{nanos}"));
        fs::create_dir_all(&isolated_target).expect("create isolated target dir");

        let exe = std::env::current_exe().expect("current test binary");
        let output = Command::new(exe)
            .args([
                "--exact",
                "tests::compile_rust_wasi_uses_cargo_target_dir_not_shared_tmp_cache",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env(LABEL_ENV, &label)
            .env("CARGO_TARGET_DIR", &isolated_target)
            .output()
            .expect("spawn child test");

        let _ = fs::remove_dir_all(&isolated_target);

        assert!(
            output.status.success(),
            "child cache isolation test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
