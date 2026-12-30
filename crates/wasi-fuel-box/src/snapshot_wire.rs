//! `WFBX` snapshot envelope codec: unkeyed SHA-256 (`WFBX\x01`) checksummed ABI/config checks
//! and keyed `HMAC-SHA256` (`WFBX\x02`) producer authentication.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::MAX_WASM_STACK_BYTES;

pub const WFBX_MAGIC: [u8; 4] = *b"WFBX";
pub const WFBX_VERSION_V1: u8 = 1;
pub const WFBX_VERSION_HMAC_V2: u8 = 2;
/// Exact Wasmtime ABI version coupled to workspace `Cargo.toml` (`wasmtime = "=36.0.25"`).
pub const WASMTIME_ABI_VERSION: &str = "36.0.25";

pub(crate) const POOL_MAX_MEMORY_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const POOL_MAX_TABLE_ELEMENTS: usize = 65_536;

/// Verification failures raised **before** `unsafe { Module::deserialize }` is ever reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WfbxVerifyError {
    TruncatedEnvelope,
    BadMagic,
    UnsupportedVersion(u8),
    AbiMismatch,
    EngineConfigMismatch,
    PayloadHashMismatch,
    HmacTagMismatch,
    InvalidPrecompiledHeader,
}

impl fmt::Display for WfbxVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TruncatedEnvelope => write!(f, "WFBX envelope is truncated or malformed"),
            Self::BadMagic => write!(f, "WFBX magic header mismatch"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported WFBX envelope version {v}"),
            Self::AbiMismatch => write!(f, "WFBX Wasmtime ABI or host ISA target mismatch"),
            Self::EngineConfigMismatch => write!(f, "WFBX engine_config_sha256 mismatch"),
            Self::PayloadHashMismatch => write!(f, "WFBX cwasm payload SHA-256 mismatch"),
            Self::HmacTagMismatch => write!(f, "WFBX HMAC-SHA256 authentication tag mismatch"),
            Self::InvalidPrecompiledHeader => {
                write!(
                    f,
                    "WFBX payload failed Wasmtime precompiled ELF header check"
                )
            }
        }
    }
}

impl std::error::Error for WfbxVerifyError {}

/// Parsed `WFBX` envelope layout offsets and metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfbxHeader {
    pub version: u8,
    pub target_triple_ascii: String,
    pub engine_config_sha256_offset: usize,
    pub payload_sha256_offset: usize,
    pub payload_offset: usize,
}

pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub(crate) fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

pub(crate) fn current_abi_target_string() -> String {
    #[cfg(target_arch = "x86_64")]
    let isa_features = format!(
        "sse42={},avx={},avx2={},fma={},bmi1={},bmi2={},lzcnt={},popcnt={}",
        u8::from(std::arch::is_x86_feature_detected!("sse4.2")),
        u8::from(std::arch::is_x86_feature_detected!("avx")),
        u8::from(std::arch::is_x86_feature_detected!("avx2")),
        u8::from(std::arch::is_x86_feature_detected!("fma")),
        u8::from(std::arch::is_x86_feature_detected!("bmi1")),
        u8::from(std::arch::is_x86_feature_detected!("bmi2")),
        u8::from(std::arch::is_x86_feature_detected!("lzcnt")),
        u8::from(std::arch::is_x86_feature_detected!("popcnt")),
    );
    #[cfg(not(target_arch = "x86_64"))]
    let isa_features = "generic".to_string();

    format!(
        "wasmtime-{WASMTIME_ABI_VERSION}|{}-{}-{}|{isa_features}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        std::env::consts::FAMILY
    )
}

pub(crate) fn expected_engine_config_sha256() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wasi-fuel-box/engine-config/v2|");
    h.update(current_abi_target_string().as_bytes());
    h.update(MAX_WASM_STACK_BYTES.to_le_bytes());
    h.update(POOL_MAX_MEMORY_BYTES.to_le_bytes());
    h.update(POOL_MAX_TABLE_ELEMENTS.to_le_bytes());
    h.update(
        b"|fuel=1,nan_canon=1,threads=0,relaxed_simd=0,multi_mem=0,mem64=0,gc=0,funcref=0,custom_page=0,wide_arith=0,component=0,epoch=1",
    );
    h.finalize().into()
}

impl WfbxHeader {
    /// Parse a `WFBX` envelope's structural offsets without trusting its payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, WfbxVerifyError> {
        if bytes.len() < 7 {
            return Err(WfbxVerifyError::TruncatedEnvelope);
        }
        if bytes[..4] != WFBX_MAGIC {
            return Err(WfbxVerifyError::BadMagic);
        }
        let version = bytes[4];
        if version != WFBX_VERSION_V1 && version != WFBX_VERSION_HMAC_V2 {
            return Err(WfbxVerifyError::UnsupportedVersion(version));
        }
        let abi_len = u16::from_le_bytes([bytes[5], bytes[6]]) as usize;
        if abi_len == 0 || abi_len > 512 {
            return Err(WfbxVerifyError::TruncatedEnvelope);
        }
        let cfg_off = 7usize
            .checked_add(abi_len)
            .ok_or(WfbxVerifyError::TruncatedEnvelope)?;
        let pay_sha_off = cfg_off
            .checked_add(32)
            .ok_or(WfbxVerifyError::TruncatedEnvelope)?;
        let extra_mac = if version == WFBX_VERSION_HMAC_V2 {
            32
        } else {
            0
        };
        let pay_off = pay_sha_off
            .checked_add(32 + extra_mac)
            .ok_or(WfbxVerifyError::TruncatedEnvelope)?;
        if bytes.len() <= pay_off {
            return Err(WfbxVerifyError::TruncatedEnvelope);
        }
        let abi_slice = &bytes[7..cfg_off];
        if !abi_slice.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(WfbxVerifyError::AbiMismatch);
        }
        let target_triple_ascii = std::str::from_utf8(abi_slice)
            .map_err(|_| WfbxVerifyError::AbiMismatch)?
            .to_owned();
        Ok(Self {
            version,
            target_triple_ascii,
            engine_config_sha256_offset: cfg_off,
            payload_sha256_offset: pay_sha_off,
            payload_offset: pay_off,
        })
    }
}

pub(crate) fn encode_wfbx(cwasm: &[u8], hmac_key: Option<&[u8; 32]>) -> Vec<u8> {
    let abi = current_abi_target_string();
    let abi_bytes = abi.as_bytes();
    let cfg_sha = expected_engine_config_sha256();
    let pay_sha: [u8; 32] = Sha256::digest(cwasm).into();
    let ver = if hmac_key.is_some() {
        WFBX_VERSION_HMAC_V2
    } else {
        WFBX_VERSION_V1
    };

    let mut out = Vec::with_capacity(7 + abi_bytes.len() + 96 + cwasm.len());
    out.extend_from_slice(&WFBX_MAGIC);
    out.push(ver);
    out.extend_from_slice(&(abi_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(abi_bytes);
    out.extend_from_slice(&cfg_sha);
    out.extend_from_slice(&pay_sha);
    if let Some(key) = hmac_key {
        let mut mac_input = out.clone();
        mac_input.extend_from_slice(cwasm);
        let tag = hmac_sha256(key, &mac_input);
        out.extend_from_slice(&tag);
    }
    out.extend_from_slice(cwasm);
    out
}

pub(crate) fn verify_wfbx<'a>(
    bytes: &'a [u8],
    hmac_key: Option<&[u8; 32]>,
) -> Result<&'a [u8], WfbxVerifyError> {
    let hdr = WfbxHeader::parse(bytes)?;
    let expected_ver = if hmac_key.is_some() {
        WFBX_VERSION_HMAC_V2
    } else {
        WFBX_VERSION_V1
    };
    if hdr.version != expected_ver {
        return Err(WfbxVerifyError::UnsupportedVersion(hdr.version));
    }
    if hdr.target_triple_ascii != current_abi_target_string() {
        return Err(WfbxVerifyError::AbiMismatch);
    }
    let mut stored_cfg = [0u8; 32];
    stored_cfg.copy_from_slice(&bytes[hdr.engine_config_sha256_offset..hdr.payload_sha256_offset]);
    if !ct_eq_32(&stored_cfg, &expected_engine_config_sha256()) {
        return Err(WfbxVerifyError::EngineConfigMismatch);
    }
    let payload = &bytes[hdr.payload_offset..];
    let mut stored_pay = [0u8; 32];
    stored_pay.copy_from_slice(&bytes[hdr.payload_sha256_offset..hdr.payload_sha256_offset + 32]);
    let actual_pay: [u8; 32] = Sha256::digest(payload).into();
    if !ct_eq_32(&stored_pay, &actual_pay) {
        return Err(WfbxVerifyError::PayloadHashMismatch);
    }
    if let Some(key) = hmac_key {
        let tag_off = hdr.payload_sha256_offset + 32;
        let mut stored_tag = [0u8; 32];
        stored_tag.copy_from_slice(&bytes[tag_off..tag_off + 32]);
        let mut mac_input = Vec::with_capacity(tag_off + payload.len());
        mac_input.extend_from_slice(&bytes[..tag_off]);
        mac_input.extend_from_slice(payload);
        let expected_tag = hmac_sha256(key, &mac_input);
        if !ct_eq_32(&stored_tag, &expected_tag) {
            return Err(WfbxVerifyError::HmacTagMismatch);
        }
    }
    Ok(payload)
}
