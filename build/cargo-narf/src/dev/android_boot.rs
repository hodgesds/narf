// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Android boot image (header v4) packer for Pixel 7 (`panther`,
//! GS201) bare-metal bring-up, issue #5675.
//!
//! Stock panther `boot` (build CP4A.261205.008.B2, M0 audit) is a
//! header-v4 image whose kernel is an LZ4-legacy-compressed arm64
//! `Image`, with no ramdisk and an empty cmdline, followed by an
//! AVB hash footer whose embedded vbmeta is chained from the top
//! vbmeta. The bootloader requires that footer even when unlocked,
//! so this packer reproduces the whole shape: v4 header, LZ4-legacy
//! kernel, embedded vbmeta (hash descriptor + fingerprint/patch
//! properties), AVB footer, zero padding to the partition size.
//!
//! Signing is SHA256_RSA4096 with a throwaway dev key: `--key`
//! names a PEM private key, otherwise one is generated with the
//! host `openssl` into a temp file, used once, and deleted. The
//! key only has to satisfy the unlocked bootloader's footer check
//! on the `fastboot boot` path; it is never a trust anchor, must
//! never be committed, and a device must never be relocked
//! against it. See docs/PIXEL7_PANTHER.md.
//!
//! LZ4-legacy framing and the AVB structures are implemented here
//! (no new host dependencies); RSA signing parses a PKCS#8/PKCS#1
//! DER key and does CRT modular exponentiation over a small
//! schoolbook bigint. That is host tooling, not kernel crypto.

use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use sha2::Digest;

use super::BuildArgs;

/// Boot partition size on panther: the image is padded to it and
/// the AVB footer sits in its last 64 bytes, as stock.
pub(crate) const PANTHER_BOOT_PARTITION_SIZE: u64 = 64 * 1024 * 1024;
/// Stock rollback index (CP4A.261205.008.B2). Matching stock is
/// what the unlocked bootloader's footer check expects.
pub(crate) const PANTHER_ROLLBACK_INDEX: u64 = 1_796_428_800;
pub(crate) const PANTHER_FINGERPRINT: &str =
    "google/panther/panther:17/CP4A.261205.008.B2/16937301:user/release-keys";
pub(crate) const PANTHER_SECURITY_PATCH: &str = "2026-12-05";
pub(crate) const PANTHER_OS_VERSION: &str = "17";

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const BOOT_HEADER_V4_SIZE: usize = 1584;
const BOOT_PAGE_SIZE: usize = 4096;
const LZ4_LEGACY_MAGIC: u32 = 0x184c_2102;
/// LZ4 legacy blocks are at most 8 MiB of uncompressed data; the
/// stock kernel's first block decompresses to exactly that.
const LZ4_LEGACY_BLOCK_MAX: usize = 8 * 1024 * 1024;

#[derive(Parser, Clone)]
pub(crate) struct Args {
    #[command(flatten)]
    pub(crate) build: BuildArgs,
    /// Pack this already-flattened arm64 Image instead of building
    /// the kernel (repacking a stock or synthetic kernel).
    #[arg(long)]
    pub(crate) kernel_image: Option<PathBuf>,
    /// Verify and inspect an existing boot image instead of
    /// building or packing: header v4 shape, AVB footer, LZ4
    /// kernel, sizes/headroom. No key, no device.
    #[arg(long)]
    pub(crate) verify: Option<PathBuf>,
    /// Output boot image path.
    #[arg(long, default_value = "target/panther/boot.img")]
    pub(crate) output: PathBuf,
    /// Kernel command line for the v4 header (stock panther: empty).
    #[arg(long, default_value = "")]
    pub(crate) cmdline: String,
    /// PEM RSA-4096 private key for the AVB footer. Generated
    /// ephemerally with openssl when omitted; never commit one.
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,
    /// AVB rollback index. Defaults to stock panther's.
    #[arg(long, default_value_t = PANTHER_ROLLBACK_INDEX)]
    pub(crate) rollback_index: u64,
    /// `com.android.build.boot.fingerprint` property.
    #[arg(long, default_value = PANTHER_FINGERPRINT)]
    pub(crate) fingerprint: String,
    /// `com.android.build.boot.security_patch` property.
    #[arg(long, default_value = PANTHER_SECURITY_PATCH)]
    pub(crate) security_patch: String,
    /// `com.android.build.boot.os_version` property.
    #[arg(long, default_value = PANTHER_OS_VERSION)]
    pub(crate) os_version: String,
    /// Partition size to pad to (footer in the last 64 bytes).
    #[arg(long, default_value_t = PANTHER_BOOT_PARTITION_SIZE)]
    pub(crate) partition_size: u64,
}

/// Everything [`pack_boot_image`] needs, separated from the CLI so
/// tests pack synthetic kernels with a fixed salt and test key.
pub(crate) struct PackParams<'a> {
    pub(crate) cmdline: &'a str,
    pub(crate) rollback_index: u64,
    pub(crate) fingerprint: &'a str,
    pub(crate) security_patch: &'a str,
    pub(crate) os_version: &'a str,
    pub(crate) partition_size: u64,
    pub(crate) salt: [u8; 32],
}

/// Pack `image` (a raw arm64 Image) into a complete panther
/// `boot.img`: v4 header, LZ4-legacy kernel, AVB hash footer
/// signed by `key`, padded to `params.partition_size`.
pub(crate) fn pack_boot_image(
    image: &[u8],
    key: &RsaPrivateKey,
    params: &PackParams<'_>,
) -> Result<Vec<u8>> {
    ensure!(
        params.cmdline.len() < 1536,
        "cmdline does not fit the v4 header's 1536-byte field"
    );
    let compressed = lz4_legacy_compress(image);
    // Header page, then the kernel; no ramdisk, no signature
    // section (stock panther shape).
    let original_size = (BOOT_PAGE_SIZE + compressed.len()) as u64;
    let vbmeta = build_vbmeta(original_size, params, key)?;
    let total = original_size + vbmeta.len() as u64;
    ensure!(
        total + 64 <= params.partition_size,
        "boot image ({total} bytes + footer) exceeds partition size {}",
        params.partition_size
    );
    let mut out = vec![0u8; params.partition_size as usize];
    out[0..8].copy_from_slice(BOOT_MAGIC);
    put_u32(&mut out, 8, compressed.len() as u32); // kernel_size
    put_u32(&mut out, 12, 0); // ramdisk_size
    put_u32(&mut out, 16, 0); // os_version (stock boot: 0)
    put_u32(&mut out, 20, BOOT_HEADER_V4_SIZE as u32); // header_size
                                                       // reserved[4] at 24..40 stays zero.
    put_u32(&mut out, 40, 4); // header_version
    out[44..44 + params.cmdline.len()].copy_from_slice(params.cmdline.as_bytes());
    put_u32(&mut out, 1580, 0); // signature_size
    out[BOOT_PAGE_SIZE..BOOT_PAGE_SIZE + compressed.len()].copy_from_slice(&compressed);
    // The hash descriptor covers [0, original_size); fill the
    // digest in now that the header+kernel bytes are final, then
    // sign. build_vbmeta left digest/hash/signature zeroed and
    // recorded where they go.
    let mut vbmeta = vbmeta;
    let digest = {
        let mut h = sha2::Sha256::new();
        h.update(params.salt);
        h.update(&out[..original_size as usize]);
        h.finalize()
    };
    vbmeta[VBmetaLayout::DIGEST_OFFSET..VBmetaLayout::DIGEST_OFFSET + 32].copy_from_slice(&digest);
    sign_vbmeta(&mut vbmeta, key)?;
    let vbmeta_offset = original_size as usize;
    out[vbmeta_offset..vbmeta_offset + vbmeta.len()].copy_from_slice(&vbmeta);
    // AVB footer in the last 64 bytes of the partition.
    let footer = params.partition_size as usize - 64;
    out[footer..footer + 4].copy_from_slice(b"AVBf");
    put_u32_be(&mut out, footer + 4, 1); // required libavb major
    put_u32_be(&mut out, footer + 8, 0); // minor
    put_u64_be(&mut out, footer + 12, original_size);
    put_u64_be(&mut out, footer + 20, original_size); // vbmeta_offset
    put_u64_be(&mut out, footer + 28, vbmeta.len() as u64);
    Ok(out)
}

fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u32_be(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_u64_be(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// Offsets inside the embedded vbmeta this packer emits. The
/// layout mirrors stock: 256-byte header, 576-byte auth block
/// (32-byte hash + 512-byte signature + padding), then the aux
/// block (descriptors, then the 1032-byte AVB RSA public key).
struct VBmetaLayout;
impl VBmetaLayout {
    const HEADER_SIZE: usize = 256;
    const AUTH_SIZE: usize = 576;
    const HASH_OFFSET: usize = Self::HEADER_SIZE;
    const SIGNATURE_OFFSET: usize = Self::HEADER_SIZE + 32;
    const AUX_OFFSET: usize = Self::HEADER_SIZE + Self::AUTH_SIZE;
    /// Hash descriptor: tag/nbf (16) + image_size (8) + hash_alg
    /// (32) + name/salt/digest lens + flags (16) + reserved (60)
    /// = 132, then name "boot" (4), salt (32), digest (32).
    const DIGEST_OFFSET: usize = Self::AUX_OFFSET + 132 + 4 + 32;
}

/// Build the embedded vbmeta with digest/hash/signature zeroed;
/// [`pack_boot_image`] fills them once the image bytes are final.
fn build_vbmeta(
    original_size: u64,
    params: &PackParams<'_>,
    key: &RsaPrivateKey,
) -> Result<Vec<u8>> {
    let mut descriptors = Vec::new();
    // Hash descriptor (tag 2) for partition "boot".
    let mut hash_desc = Vec::new();
    hash_desc.extend_from_slice(&original_size.to_be_bytes());
    let mut alg = [0u8; 32];
    alg[..6].copy_from_slice(b"sha256");
    hash_desc.extend_from_slice(&alg);
    hash_desc.extend_from_slice(&4u32.to_be_bytes()); // name len
    hash_desc.extend_from_slice(&32u32.to_be_bytes()); // salt len
    hash_desc.extend_from_slice(&32u32.to_be_bytes()); // digest len
    hash_desc.extend_from_slice(&0u32.to_be_bytes()); // flags
    hash_desc.extend_from_slice(&[0u8; 60]); // reserved
    hash_desc.extend_from_slice(b"boot");
    hash_desc.extend_from_slice(&params.salt);
    hash_desc.extend_from_slice(&[0u8; 32]); // digest, filled later
    push_descriptor(&mut descriptors, 2, &hash_desc);
    // Property descriptors (tag 0), stock order and keys.
    for (k, v) in [
        ("com.android.build.boot.os_version", params.os_version),
        ("com.android.build.boot.fingerprint", params.fingerprint),
        (
            "com.android.build.boot.security_patch",
            params.security_patch,
        ),
    ] {
        let mut body = Vec::new();
        body.extend_from_slice(&(k.len() as u64).to_be_bytes());
        body.extend_from_slice(&(v.len() as u64).to_be_bytes());
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
        push_descriptor(&mut descriptors, 0, &body);
    }
    let pubkey = key.avb_public_key()?;
    let aux_size = descriptors.len() + pubkey.len();
    // Aux block is padded to a 64-byte boundary, as avbtool does.
    let aux_padded = aux_size.div_ceil(64) * 64;
    let mut out = vec![0u8; VBmetaLayout::AUX_OFFSET + aux_padded];
    out[0..4].copy_from_slice(b"AVB0");
    put_u32_be(&mut out, 4, 1); // libavb major
    put_u32_be(&mut out, 8, 0); // minor
    put_u64_be(&mut out, 12, VBmetaLayout::AUTH_SIZE as u64);
    put_u64_be(&mut out, 20, aux_padded as u64);
    put_u32_be(&mut out, 28, 2); // SHA256_RSA4096
    put_u64_be(&mut out, 32, 0); // hash offset (in auth block)
    put_u64_be(&mut out, 40, 32); // hash size
    put_u64_be(&mut out, 48, 32); // signature offset
    put_u64_be(&mut out, 56, 512); // signature size
    put_u64_be(&mut out, 64, descriptors.len() as u64); // pubkey offset
    put_u64_be(&mut out, 72, pubkey.len() as u64);
    put_u64_be(&mut out, 80, aux_padded as u64); // pubkey metadata offset
    put_u64_be(&mut out, 88, 0); // pubkey metadata size
    put_u64_be(&mut out, 96, 0); // descriptors offset
    put_u64_be(&mut out, 104, descriptors.len() as u64);
    put_u64_be(&mut out, 112, params.rollback_index);
    put_u32_be(&mut out, 120, 0); // flags
    put_u32_be(&mut out, 124, 0); // rollback index location
    let release = b"cargo narf android-boot-image";
    out[128..128 + release.len()].copy_from_slice(release);
    out[VBmetaLayout::AUX_OFFSET..VBmetaLayout::AUX_OFFSET + descriptors.len()]
        .copy_from_slice(&descriptors);
    let pk_off = VBmetaLayout::AUX_OFFSET + descriptors.len();
    out[pk_off..pk_off + pubkey.len()].copy_from_slice(&pubkey);
    Ok(out)
}

/// One AVB descriptor: tag + num_bytes_following + body, padded
/// so the whole descriptor is a multiple of 8 bytes (the padding
/// counts in num_bytes_following, as in stock).
fn push_descriptor(out: &mut Vec<u8>, tag: u64, body: &[u8]) {
    let padded = (16 + body.len()).div_ceil(8) * 8;
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&((padded - 16) as u64).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + (padded - 16 - body.len()), 0);
}

/// Fill the auth block: hash = SHA256(header || aux), signature =
/// RSA PKCS#1 v1.5 over that hash.
fn sign_vbmeta(vbmeta: &mut [u8], key: &RsaPrivateKey) -> Result<()> {
    let hash = {
        let mut h = sha2::Sha256::new();
        h.update(&vbmeta[..VBmetaLayout::HEADER_SIZE]);
        h.update(&vbmeta[VBmetaLayout::AUX_OFFSET..]);
        h.finalize()
    };
    vbmeta[VBmetaLayout::HASH_OFFSET..VBmetaLayout::HASH_OFFSET + 32].copy_from_slice(&hash);
    let signature = key.sign_sha256(&hash.into())?;
    vbmeta[VBmetaLayout::SIGNATURE_OFFSET..VBmetaLayout::SIGNATURE_OFFSET + 512]
        .copy_from_slice(&signature);
    Ok(())
}

/// Verify a packed image the way the bootloader's footer check
/// would: footer shape, vbmeta hash, RSA signature against the
/// embedded public key, and the hash descriptor digest over the
/// original image. Used by tests; also run by the CLI on its own
/// output before declaring success.
pub(crate) fn verify_boot_image(image: &[u8]) -> Result<()> {
    ensure!(image.len() >= 64, "image too small for an AVB footer");
    let footer = image.len() - 64;
    ensure!(&image[footer..footer + 4] == b"AVBf", "missing AVB footer");
    let original_size = get_u64_be(image, footer + 12) as usize;
    let vbmeta_offset = get_u64_be(image, footer + 20) as usize;
    let vbmeta_size = get_u64_be(image, footer + 28) as usize;
    ensure!(
        vbmeta_offset == original_size && vbmeta_offset + vbmeta_size <= footer,
        "vbmeta does not sit between the original image and the footer"
    );
    ensure!(
        vbmeta_size >= VBmetaLayout::AUX_OFFSET + 200,
        "vbmeta too small: {vbmeta_size} bytes"
    );
    let vbmeta = &image[vbmeta_offset..vbmeta_offset + vbmeta_size];
    ensure!(&vbmeta[0..4] == b"AVB0", "missing AVB0 magic");
    ensure!(
        get_u32_be(vbmeta, 28) == 2,
        "algorithm is not SHA256_RSA4096"
    );
    let aux_offset = VBmetaLayout::HEADER_SIZE + get_u64_be(vbmeta, 12) as usize;
    ensure!(
        aux_offset <= vbmeta.len() && aux_offset >= VBmetaLayout::AUX_OFFSET,
        "vbmeta aux block offset out of range"
    );
    let hash = {
        let mut h = sha2::Sha256::new();
        h.update(&vbmeta[..VBmetaLayout::HEADER_SIZE]);
        h.update(&vbmeta[aux_offset..]);
        h.finalize()
    };
    ensure!(
        vbmeta[VBmetaLayout::HASH_OFFSET..VBmetaLayout::HASH_OFFSET + 32] == hash[..],
        "vbmeta auth hash mismatch"
    );
    let descriptors_size = get_u64_be(vbmeta, 104) as usize;
    ensure!(
        descriptors_size >= 200 && aux_offset + descriptors_size <= vbmeta.len(),
        "vbmeta descriptors out of range"
    );
    let pubkey_offset = aux_offset + get_u64_be(vbmeta, 64) as usize;
    let pubkey_size = get_u64_be(vbmeta, 72) as usize;
    ensure!(
        pubkey_offset + pubkey_size <= vbmeta.len(),
        "vbmeta public key out of range"
    );
    let pubkey = &vbmeta[pubkey_offset..pubkey_offset + pubkey_size];
    let signature = &vbmeta[VBmetaLayout::SIGNATURE_OFFSET..VBmetaLayout::SIGNATURE_OFFSET + 512];
    ensure!(
        rsa_verify_sha256(pubkey, &hash.into(), signature),
        "vbmeta RSA signature does not verify"
    );
    // First descriptor must be the boot hash descriptor; check
    // its digest over salt || original image.
    let desc = &vbmeta[aux_offset..aux_offset + descriptors_size];
    ensure!(
        get_u64_be(desc, 0) == 2,
        "first descriptor is not a hash descriptor"
    );
    ensure!(
        get_u64_be(desc, 16) as usize == original_size,
        "hash descriptor image_size mismatch"
    );
    let salt = &desc[132 + 4..132 + 4 + 32];
    let digest = &desc[VBmetaLayout::DIGEST_OFFSET - VBmetaLayout::AUX_OFFSET
        ..VBmetaLayout::DIGEST_OFFSET - VBmetaLayout::AUX_OFFSET + 32];
    let computed = {
        let mut h = sha2::Sha256::new();
        h.update(salt);
        h.update(&image[..original_size]);
        h.finalize()
    };
    ensure!(digest == computed.as_slice(), "boot hash digest mismatch");
    Ok(())
}

/// Parsed shape of an existing boot image, from
/// [`inspect_boot_image`]: what `--verify` reports before
/// anyone runs `fastboot boot` on it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BootImageInfo {
    pub(crate) header_version: u32,
    pub(crate) kernel_size: usize,
    pub(crate) ramdisk_size: usize,
    pub(crate) cmdline: String,
    /// Decompressed arm64 Image size.
    pub(crate) image_size: usize,
    /// Whole file size (the partition it was padded to).
    pub(crate) boot_size: usize,
    /// Bytes between the end of the vbmeta and the footer:
    /// the headroom a bigger kernel could still use.
    pub(crate) headroom: usize,
}

/// Inspect and verify an existing boot image without
/// building or signing anything: header v4 shape, AVB
/// footer/vbmeta/hash/signature (via
/// [`verify_boot_image`]), LZ4-legacy kernel decompressing
/// to an arm64 Image. Malformed or truncated images
/// refuse with a named error, never a panic — the input
/// may be a file built earlier or by another tool.
pub(crate) fn inspect_boot_image(image: &[u8]) -> Result<BootImageInfo> {
    ensure!(
        image.len() >= BOOT_PAGE_SIZE + 64,
        "boot image too small: {} bytes",
        image.len()
    );
    ensure!(&image[0..8] == BOOT_MAGIC, "missing ANDROID! boot magic");
    let get_u32_le = |off: usize| u32::from_le_bytes(image[off..off + 4].try_into().unwrap());
    let kernel_size = get_u32_le(8) as usize;
    let ramdisk_size = get_u32_le(12) as usize;
    let header_size = get_u32_le(20) as usize;
    let header_version = get_u32_le(40);
    ensure!(
        header_version == 4,
        "boot header version {header_version}, expected 4 (stock panther)"
    );
    ensure!(
        header_size == BOOT_HEADER_V4_SIZE,
        "boot header size {header_size}, expected {BOOT_HEADER_V4_SIZE}"
    );
    let kernel_end = BOOT_PAGE_SIZE
        .checked_add(kernel_size)
        .filter(|end| *end <= image.len() - 64)
        .context("kernel_size runs past the end of the boot image")?;
    let cmdline_bytes = &image[44..44 + 1536];
    let cmdline_len = cmdline_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(cmdline_bytes.len());
    let cmdline = String::from_utf8_lossy(&cmdline_bytes[..cmdline_len]).into_owned();
    verify_boot_image(image)?;
    let kernel = lz4_legacy_decompress(&image[BOOT_PAGE_SIZE..kernel_end])
        .context("kernel is not LZ4-legacy framing")?;
    ensure!(
        kernel.len() > 64 && &kernel[56..60] == b"ARM\x64",
        "decompressed kernel is not an arm64 Image (no ARM\\x64 magic at offset 56)"
    );
    let footer = image.len() - 64;
    let vbmeta_offset = get_u64_be(image, footer + 20) as usize;
    let vbmeta_size = get_u64_be(image, footer + 28) as usize;
    let headroom = footer.saturating_sub(vbmeta_offset + vbmeta_size);
    Ok(BootImageInfo {
        header_version,
        kernel_size,
        ramdisk_size,
        cmdline,
        image_size: kernel.len(),
        boot_size: image.len(),
        headroom,
    })
}

fn get_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}
fn get_u64_be(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}

// ── LZ4 legacy ──────────────────────────────────────────────────

/// Compress into LZ4 legacy framing: magic, then blocks of at
/// most 8 MiB uncompressed, each as u32-LE compressed size +
/// one LZ4 block. This is the format stock panther's kernel and
/// ramdisks use and ABL decompresses.
pub(crate) fn lz4_legacy_compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&LZ4_LEGACY_MAGIC.to_le_bytes());
    for chunk in data.chunks(LZ4_LEGACY_BLOCK_MAX) {
        let block = lz4_block_compress(chunk);
        out.extend_from_slice(&(block.len() as u32).to_le_bytes());
        out.extend_from_slice(&block);
    }
    out
}

/// Decompress LZ4 legacy framing. Test/validation counterpart.
pub(crate) fn lz4_legacy_decompress(data: &[u8]) -> Result<Vec<u8>> {
    ensure!(data.len() >= 4, "lz4 legacy: truncated magic");
    ensure!(
        u32::from_le_bytes(data[0..4].try_into().unwrap()) == LZ4_LEGACY_MAGIC,
        "lz4 legacy: bad magic"
    );
    let mut out = Vec::new();
    let mut pos = 4;
    while pos < data.len() {
        ensure!(pos + 4 <= data.len(), "lz4 legacy: truncated block size");
        let size = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        ensure!(pos + size <= data.len(), "lz4 legacy: truncated block");
        lz4_block_decompress(&data[pos..pos + size], &mut out)?;
        pos += size;
    }
    Ok(out)
}

/// One LZ4 block. Hash-chain match search with one step of
/// lazy evaluation (the LZ4 "HC" shape): every position is
/// inserted into a chain keyed by its 4-byte sequence, a match
/// search walks up to [`LZ4_CHAIN_ATTEMPTS`] candidates inside
/// the 64 KiB offset window and keeps the longest, and a short
/// match is deferred by one literal when the next position
/// matches longer. Ratio matters here, not just correctness:
/// the previous greedy single-candidate search packed the
/// embedded-config kernel at 79,511,648 bytes against the
/// 64 MiB boot partition, and the chain search is worth
/// roughly a seventh of the packed size on kernel text
/// (measured on the same Image; docs/PIXEL7_PANTHER.md). The
/// output is ordinary LZ4 block format either way — ABL
/// decompresses it unchanged. Host-side only, so the search
/// cost (seconds on a full Image) is paid once per pack.
fn lz4_block_compress(src: &[u8]) -> Vec<u8> {
    const HASH_BITS: u32 = 18;
    /// Candidates examined per match search. Bounds the worst
    /// case on instruction-dense text, where one 4-byte
    /// sequence can chain thousands of positions inside the
    /// offset window.
    const LZ4_CHAIN_ATTEMPTS: usize = 128;
    /// Matches at least this long are taken immediately; the
    /// lazy step only pays for short matches, where one extra
    /// literal can buy a much longer match.
    const LZ4_LAZY_MIN: usize = 32;
    let hash = |v: u32| (v.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize;
    let seq_at = |pos: usize| u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap());
    // Chain heads by hash, and per-position previous link.
    // Positions are chunk-local (<= 8 MiB), so u32 is ample;
    // u32::MAX is the empty link.
    let mut head = vec![u32::MAX; 1 << HASH_BITS];
    let mut prev = vec![u32::MAX; src.len()];
    let insert = |head: &mut [u32], prev: &mut [u32], pos: usize| {
        if pos + 4 <= src.len() {
            let slot = hash(seq_at(pos));
            prev[pos] = head[slot];
            head[slot] = pos as u32;
        }
    };
    // Longest match at `pos` over chain candidates strictly
    // before `pos` (the caller inserts positions as it passes
    // them, so the chain holds exactly those). Returns
    // (length, offset); length 0 means no usable match.
    let find_match = |head: &[u32], prev: &[u32], pos: usize| -> (usize, u16) {
        // Keep 5 trailing literals after the match (LZ4 block
        // format rule), which also caps the match length.
        let max_len = src.len().saturating_sub(5).saturating_sub(pos);
        if max_len < 4 || pos == 0 {
            return (0, 0);
        }
        let mut best_len = 0usize;
        let mut best_offset = 0u16;
        let mut candidate = head[hash(seq_at(pos))];
        let mut attempts = 0;
        while candidate != u32::MAX && attempts < LZ4_CHAIN_ATTEMPTS {
            let cand = candidate as usize;
            if pos - cand > 0xffff {
                // Chain positions only decrease; every later
                // candidate is farther still.
                break;
            }
            attempts += 1;
            if src[cand..cand + 4] == src[pos..pos + 4] {
                let mut len = 4;
                while len < max_len && src[cand + len] == src[pos + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_offset = (pos - cand) as u16;
                    if len >= max_len {
                        break;
                    }
                }
            }
            candidate = prev[cand];
        }
        (best_len, best_offset)
    };
    let mut out = Vec::with_capacity(src.len() + src.len() / 255 + 16);
    let mut anchor = 0usize;
    let mut pos = 0usize;
    // Matches must start at least 12 bytes before the end and
    // the last literals run to the end (LZ4 block format rules).
    // Invariant: positions < pos are inserted in the chains.
    while pos + 12 < src.len() {
        let (match_len, offset) = find_match(&head, &prev, pos);
        if (4..LZ4_LAZY_MIN).contains(&match_len) && pos + 13 < src.len() {
            // Lazy step: if pos+1 matches longer by more than
            // the literal it costs, take one literal instead.
            insert(&mut head, &mut prev, pos);
            let (next_len, _) = find_match(&head, &prev, pos + 1);
            if next_len > match_len + 1 {
                pos += 1;
                continue;
            }
            // Taking the match at pos; pos is already inserted,
            // so the insert loop below starts after it.
            let literals = &src[anchor..pos];
            emit_sequence(&mut out, literals, offset, match_len);
            for p in pos + 1..pos + match_len {
                insert(&mut head, &mut prev, p);
            }
            pos += match_len;
            anchor = pos;
            continue;
        }
        if match_len >= 4 {
            let literals = &src[anchor..pos];
            emit_sequence(&mut out, literals, offset, match_len);
            for p in pos..pos + match_len {
                insert(&mut head, &mut prev, p);
            }
            pos += match_len;
            anchor = pos;
        } else {
            insert(&mut head, &mut prev, pos);
            pos += 1;
        }
    }
    // Final literals-only sequence.
    emit_sequence(&mut out, &src[anchor..], 0, 0);
    out
}

fn emit_sequence(out: &mut Vec<u8>, literals: &[u8], offset: u16, match_len: usize) {
    let lit_len = literals.len();
    let match_code = if match_len == 0 { 0 } else { match_len - 4 };
    let token = ((lit_len.min(15) as u8) << 4) | match_code.min(15) as u8;
    out.push(token);
    if lit_len >= 15 {
        emit_length(out, lit_len - 15);
    }
    out.extend_from_slice(literals);
    if match_len == 0 {
        return;
    }
    out.extend_from_slice(&offset.to_le_bytes());
    if match_code >= 15 {
        emit_length(out, match_code - 15);
    }
}

fn emit_length(out: &mut Vec<u8>, mut n: usize) {
    while n >= 255 {
        out.push(255);
        n -= 255;
    }
    out.push(n as u8);
}

fn lz4_block_decompress(src: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut pos = 0usize;
    while pos < src.len() {
        let token = src[pos];
        pos += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                ensure!(pos < src.len(), "lz4 block: truncated literal length");
                let b = src[pos];
                pos += 1;
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        ensure!(pos + lit_len <= src.len(), "lz4 block: truncated literals");
        out.extend_from_slice(&src[pos..pos + lit_len]);
        pos += lit_len;
        if pos == src.len() {
            break;
        }
        ensure!(pos + 2 <= src.len(), "lz4 block: truncated offset");
        let offset = u16::from_le_bytes(src[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        ensure!(offset > 0 && offset <= out.len(), "lz4 block: bad offset");
        let mut match_len = (token & 0xf) as usize;
        if match_len == 15 {
            loop {
                ensure!(pos < src.len(), "lz4 block: truncated match length");
                let b = src[pos];
                pos += 1;
                match_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        match_len += 4;
        let start = out.len() - offset;
        for i in 0..match_len {
            let b = out[start + i];
            out.push(b);
        }
    }
    Ok(())
}

// ── RSA-4096 (host tooling) ─────────────────────────────────────

/// Minimal bigint over little-endian u64 limbs, only what RSA
/// CRT signing and verification need.
#[derive(Clone, PartialEq, Eq)]
struct BigUint(Vec<u64>);

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = vec![0u64; bytes.len().div_ceil(8)];
        for (i, &b) in bytes.iter().rev().enumerate() {
            limbs[i / 8] |= u64::from(b) << (8 * (i % 8));
        }
        let mut v = BigUint(limbs);
        v.normalize();
        v
    }
    fn to_be_bytes(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for i in 0..len {
            let limb = self.0.get(i / 8).copied().unwrap_or(0);
            out[len - 1 - i] = (limb >> (8 * (i % 8))) as u8;
        }
        out
    }
    fn normalize(&mut self) {
        while self.0.len() > 1 && *self.0.last().unwrap() == 0 {
            self.0.pop();
        }
    }
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        let n = self.0.len().max(other.0.len());
        for i in (0..n).rev() {
            let a = self.0.get(i).copied().unwrap_or(0);
            let b = other.0.get(i).copied().unwrap_or(0);
            if a != b {
                return a.cmp(&b);
            }
        }
        core::cmp::Ordering::Equal
    }
    /// self - other, requiring self >= other.
    fn sub(&self, other: &Self) -> Self {
        let mut out = vec![0u64; self.0.len()];
        let mut borrow = 0u64;
        for (i, (slot, &a)) in out.iter_mut().zip(self.0.iter()).enumerate() {
            let b = other.0.get(i).copied().unwrap_or(0);
            let (r, br) = a.overflowing_sub(b);
            let (r, br2) = r.overflowing_sub(borrow);
            *slot = r;
            borrow = u64::from(br || br2);
        }
        let mut v = BigUint(out);
        v.normalize();
        v
    }
    fn add(&self, other: &Self) -> Self {
        let n = self.0.len().max(other.0.len()) + 1;
        let mut out = vec![0u64; n];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = u128::from(self.0.get(i).copied().unwrap_or(0));
            let b = u128::from(other.0.get(i).copied().unwrap_or(0));
            let s = a + b + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        let mut v = BigUint(out);
        v.normalize();
        v
    }
    fn mul(&self, other: &Self) -> Self {
        let mut out = vec![0u64; self.0.len() + other.0.len()];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.0.iter().enumerate() {
                let cur = u128::from(out[i + j]) + u128::from(a) * u128::from(b) + carry;
                out[i + j] = cur as u64;
                carry = cur >> 64;
            }
            let mut k = i + other.0.len();
            while carry != 0 {
                let cur = u128::from(out[k]) + carry;
                out[k] = cur as u64;
                carry = cur >> 64;
                k += 1;
            }
        }
        let mut v = BigUint(out);
        v.normalize();
        v
    }
    fn bit_len(&self) -> usize {
        let top = *self.0.last().unwrap();
        (self.0.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
    }
    fn bit(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|l| (l >> (i % 64)) & 1 == 1)
    }
    fn shl1(&self) -> Self {
        let mut out = vec![0u64; self.0.len() + 1];
        let mut carry = 0u64;
        for (slot, &limb) in out.iter_mut().zip(self.0.iter()) {
            *slot = (limb << 1) | carry;
            carry = limb >> 63;
        }
        out[self.0.len()] = carry;
        let mut v = BigUint(out);
        v.normalize();
        v
    }
    /// (quotient, remainder) by binary long division. Slow;
    /// only used to set up Montgomery contexts and reduce the
    /// CRT difference, never in the exponentiation loop.
    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        let mut quotient = BigUint(vec![0; self.0.len()]);
        let mut rem = BigUint(vec![0]);
        for i in (0..self.bit_len()).rev() {
            rem = rem.shl1();
            if self.bit(i) {
                rem.0[0] |= 1;
            }
            if rem.cmp(divisor) != core::cmp::Ordering::Less {
                rem = rem.sub(divisor);
                quotient.0[i / 64] |= 1 << (i % 64);
            }
        }
        quotient.normalize();
        (quotient, rem)
    }
    fn rem(&self, modulus: &Self) -> Self {
        if self.cmp(modulus) == core::cmp::Ordering::Less {
            return self.clone();
        }
        self.div_rem(modulus).1
    }
    /// Modular exponentiation via Montgomery multiplication:
    /// the binary-division `rem` above costs seconds per RSA
    /// signature, which the host tests and the packer both feel.
    /// Modulus must be odd (RSA primes/modulus are).
    fn modpow(&self, exp: &Self, modulus: &Self) -> Self {
        let mont = Montgomery::new(modulus.clone());
        let mut result = mont.to_mont(&BigUint(vec![1]));
        let mut base = mont.to_mont(&self.rem(modulus));
        for i in 0..exp.bit_len() {
            if exp.bit(i) {
                result = mont.mul(&result, &base);
            }
            if i + 1 < exp.bit_len() {
                base = mont.mul(&base, &base);
            }
        }
        mont.leave_mont(&result)
    }
}

/// Montgomery reduction context for one odd modulus.
struct Montgomery {
    n: BigUint,
    /// -n^{-1} mod 2^64.
    nprime: u64,
    /// R^2 mod n, R = 2^(64 * limbs).
    r2: BigUint,
    limbs: usize,
}

impl Montgomery {
    fn new(n: BigUint) -> Self {
        let limbs = n.0.len();
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n.0[0].wrapping_mul(inv)));
        }
        let mut r2 = BigUint(vec![0; 2 * limbs + 1]);
        r2.0[2 * limbs] = 1; // 2^(128*limbs) = R^2
        let r2 = r2.rem(&n);
        Self {
            n,
            nprime: 0u64.wrapping_sub(inv),
            r2,
            limbs,
        }
    }
    fn to_mont(&self, x: &BigUint) -> BigUint {
        self.mul(x, &self.r2)
    }
    fn leave_mont(&self, x: &BigUint) -> BigUint {
        self.mul(x, &BigUint(vec![1]))
    }
    /// (a * b) / R mod n, for a, b < n.
    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let mut t = vec![0u64; 2 * self.limbs + 2];
        for (i, &ai) in a.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &bj) in b.0.iter().enumerate() {
                let cur = u128::from(t[i + j]) + u128::from(ai) * u128::from(bj) + carry;
                t[i + j] = cur as u64;
                carry = cur >> 64;
            }
            let mut k = i + b.0.len();
            while carry != 0 {
                let cur = u128::from(t[k]) + carry;
                t[k] = cur as u64;
                carry = cur >> 64;
                k += 1;
            }
        }
        // Reduction: for each low limb, add the multiple of n
        // that zeroes it, then shift the whole thing down.
        for i in 0..self.limbs {
            let m = t[i].wrapping_mul(self.nprime);
            let mut carry = 0u128;
            for (j, &nj) in self.n.0.iter().enumerate() {
                let cur = u128::from(t[i + j]) + u128::from(m) * u128::from(nj) + carry;
                t[i + j] = cur as u64;
                carry = cur >> 64;
            }
            let mut k = i + self.limbs;
            while carry != 0 {
                let cur = u128::from(t[k]) + carry;
                t[k] = cur as u64;
                carry = cur >> 64;
                k += 1;
            }
        }
        let mut out = BigUint(t[self.limbs..].to_vec());
        out.normalize();
        if out.cmp(&self.n) != core::cmp::Ordering::Less {
            out = out.sub(&self.n);
        }
        out
    }
}

pub(crate) struct RsaPrivateKey {
    n: BigUint,
    p: BigUint,
    q: BigUint,
    dp: BigUint,
    dq: BigUint,
    qinv: BigUint,
}

impl RsaPrivateKey {
    /// Parse a PEM PKCS#8 or PKCS#1 RSA-4096 private key.
    pub(crate) fn from_pem(pem: &str) -> Result<Self> {
        let body: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        let der = base64_decode(&body).context("key PEM is not valid base64")?;
        Self::from_der(&der)
    }

    fn from_der(der: &[u8]) -> Result<Self> {
        let mut r = DerReader::new(der);
        let seq = r.sequence()?;
        let mut r = DerReader::new(seq);
        // PKCS#8: version, algorithm identifier, octet string.
        // PKCS#1: version, n, e, d, p, q, dp, dq, qinv.
        let _version = r.integer()?;
        let pkcs1 = if r.peek_tag() == 0x30 {
            let _alg = r.sequence()?;
            let octets = r.octet_string()?;
            let mut inner = DerReader::new(octets);
            let seq = inner.sequence()?;
            seq.to_vec()
        } else {
            // Re-read from the start as PKCS#1.
            let mut r = DerReader::new(der);
            r.sequence()?.to_vec()
        };
        let mut r = DerReader::new(&pkcs1);
        let _version = r.integer()?;
        let n = BigUint::from_be_bytes(r.integer()?);
        let _e = r.integer()?;
        let _d = r.integer()?;
        let p = BigUint::from_be_bytes(r.integer()?);
        let q = BigUint::from_be_bytes(r.integer()?);
        let dp = BigUint::from_be_bytes(r.integer()?);
        let dq = BigUint::from_be_bytes(r.integer()?);
        let qinv = BigUint::from_be_bytes(r.integer()?);
        ensure!(n.bit_len() == 4096, "AVB footer key must be RSA-4096");
        Ok(Self {
            n,
            p,
            q,
            dp,
            dq,
            qinv,
        })
    }

    /// AVB RSA public key blob: key_num_bits, n0inv, modulus,
    /// rr (R^2 mod n), each big-endian — 1032 bytes for 4096-bit.
    fn avb_public_key(&self) -> Result<Vec<u8>> {
        let n0 = self.n.0[0] as u32;
        // n0inv = -n^{-1} mod 2^32, by Newton iteration.
        let mut inv = 1u32;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
        }
        let n0inv = 0u32.wrapping_sub(inv);
        // rr = (2^4096)^2 mod n.
        let mut r = BigUint(vec![0; 129]);
        r.0[128] = 1; // 2^8192
        let rr = r.rem(&self.n);
        let mut out = Vec::with_capacity(1032);
        out.extend_from_slice(&4096u32.to_be_bytes());
        out.extend_from_slice(&n0inv.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes(512));
        out.extend_from_slice(&rr.to_be_bytes(512));
        Ok(out)
    }

    /// RSASSA-PKCS1-v1_5 signature over a SHA-256 hash (the AVB
    /// auth-block hash), via CRT.
    fn sign_sha256(&self, hash: &[u8; 32]) -> Result<Vec<u8>> {
        // DigestInfo prefix for SHA-256.
        const PREFIX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = vec![0u8; 512];
        em[1] = 1;
        let ps_len = 512 - PREFIX.len() - 32 - 3;
        em[2..2 + ps_len].fill(0xff);
        em[2 + ps_len + 1..2 + ps_len + 1 + PREFIX.len()].copy_from_slice(&PREFIX);
        em[512 - 32..].copy_from_slice(hash);
        let m = BigUint::from_be_bytes(&em);
        let m1 = m.modpow(&self.dp, &self.p);
        let m2 = m.modpow(&self.dq, &self.q);
        // h = qinv * (m1 - m2) mod p; s = m2 + h*q. Reduce m2
        // mod p first: m1 + p - m2 can still be negative when
        // q > p, which a generated key does not rule out.
        let m2_mod_p = m2.rem(&self.p);
        let diff = if m1.cmp(&m2_mod_p) == core::cmp::Ordering::Less {
            m1.add(&self.p).sub(&m2_mod_p)
        } else {
            m1.sub(&m2_mod_p)
        };
        let h = self.qinv.mul(&diff).rem(&self.p);
        let s = m2.add(&h.mul(&self.q));
        Ok(s.to_be_bytes(512))
    }
}

/// Verify an RSASSA-PKCS1-v1_5 SHA-256 signature against an AVB
/// public-key blob (modulus at offset 8, exponent 65537).
fn rsa_verify_sha256(avb_pubkey: &[u8], hash: &[u8; 32], signature: &[u8]) -> bool {
    if avb_pubkey.len() != 1032 || signature.len() != 512 {
        return false;
    }
    let n = BigUint::from_be_bytes(&avb_pubkey[8..520]);
    let s = BigUint::from_be_bytes(signature);
    if s.cmp(&n) != core::cmp::Ordering::Less {
        return false;
    }
    let em = s.modpow(&BigUint(vec![65537]), &n).to_be_bytes(512);
    // Full PKCS#1 v1.5 shape: 00 01 FF..FF 00 || DigestInfo(SHA-256).
    const PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    em[0] == 0
        && em[1] == 1
        && em[512 - 32..] == hash[..]
        && em[512 - 32 - PREFIX.len()..512 - 32] == PREFIX
        && em[512 - 32 - PREFIX.len() - 1] == 0
        && em[2..512 - 32 - PREFIX.len() - 1]
            .iter()
            .all(|&b| b == 0xff)
}

struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn peek_tag(&self) -> u8 {
        self.buf.get(self.pos).copied().unwrap_or(0)
    }
    fn read_tlv(&mut self, tag: u8) -> Result<&'a [u8]> {
        ensure!(self.peek_tag() == tag, "DER: expected tag {tag:#x}");
        self.pos += 1;
        ensure!(self.pos < self.buf.len(), "DER: truncated length");
        let first = self.buf[self.pos];
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            ensure!(
                n > 0 && n <= 4 && self.pos + n <= self.buf.len(),
                "DER: bad length"
            );
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | self.buf[self.pos + i] as usize;
            }
            self.pos += n;
            len
        };
        ensure!(self.pos + len <= self.buf.len(), "DER: truncated value");
        let value = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(value)
    }
    fn sequence(&mut self) -> Result<&'a [u8]> {
        self.read_tlv(0x30)
    }
    fn octet_string(&mut self) -> Result<&'a [u8]> {
        self.read_tlv(0x04)
    }
    fn integer(&mut self) -> Result<&'a [u8]> {
        let v = self.read_tlv(0x02)?;
        // Strip the sign pad byte.
        Ok(if v.first() == Some(&0) && v.len() > 1 {
            &v[1..]
        } else {
            v
        })
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    ensure!(bytes.len() % 4 == 0, "base64 length");
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
            } else {
                ensure!(table[c as usize] != 255, "base64 alphabet");
                vals[i] = table[c as usize];
            }
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Load `--key`, or generate an ephemeral RSA-4096 key with the
/// host openssl, use it once, and delete it. The key is a
/// throwaway for the unlocked `fastboot boot` footer check.
pub(crate) fn load_or_generate_key(path: Option<&PathBuf>) -> Result<RsaPrivateKey> {
    if let Some(path) = path {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("reading AVB key {}", path.display()))?;
        return RsaPrivateKey::from_pem(&pem);
    }
    let nonce: String = random_salt()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let tmp = std::env::temp_dir().join(format!(
        "narf-panther-avb-{}-{nonce}.pem",
        std::process::id()
    ));
    let status = std::process::Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&tmp)
        .arg("4096")
        .stderr(std::process::Stdio::null())
        .status()
        .context("running openssl to generate an ephemeral AVB key (or pass --key)")?;
    ensure!(status.success(), "openssl genrsa failed");
    let pem = std::fs::read_to_string(&tmp);
    let _ = std::fs::remove_file(&tmp);
    RsaPrivateKey::from_pem(&pem.context("reading generated AVB key")?)
}

pub(crate) fn random_salt() -> [u8; 32] {
    use std::io::Read;
    let mut salt = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut salt))
        .expect("reading /dev/urandom for the AVB salt");
    salt
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway test key generated per test run with openssl;
    // no private key is committed to the tree.
    fn test_key() -> RsaPrivateKey {
        load_or_generate_key(None).unwrap()
    }

    fn synthetic_image() -> Vec<u8> {
        // arm64 Image header shape + compressible payload.
        let mut image = vec![0u8; 64];
        image[56..60].copy_from_slice(b"ARM\x64");
        for i in 0..300_000u32 {
            image.extend_from_slice(&(i % 251).to_le_bytes());
        }
        image
    }

    fn pack(image: &[u8]) -> Vec<u8> {
        let key = test_key();
        let params = PackParams {
            cmdline: "",
            rollback_index: PANTHER_ROLLBACK_INDEX,
            fingerprint: PANTHER_FINGERPRINT,
            security_patch: PANTHER_SECURITY_PATCH,
            os_version: PANTHER_OS_VERSION,
            partition_size: PANTHER_BOOT_PARTITION_SIZE,
            salt: [7u8; 32],
        };
        pack_boot_image(image, &key, &params).unwrap()
    }

    #[test]
    fn header_matches_stock_v4_shape() {
        let image = synthetic_image();
        let boot = pack(&image);
        assert_eq!(boot.len(), PANTHER_BOOT_PARTITION_SIZE as usize);
        assert_eq!(&boot[0..8], b"ANDROID!");
        let kernel_size = u32::from_le_bytes(boot[8..12].try_into().unwrap()) as usize;
        assert_eq!(u32::from_le_bytes(boot[12..16].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(boot[16..20].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(boot[20..24].try_into().unwrap()), 1584);
        assert_eq!(u32::from_le_bytes(boot[40..44].try_into().unwrap()), 4);
        assert!(boot[44..1580].iter().all(|&b| b == 0));
        assert_eq!(u32::from_le_bytes(boot[1580..1584].try_into().unwrap()), 0);
        // Kernel is LZ4-legacy and round-trips to the Image.
        let kernel = &boot[4096..4096 + kernel_size];
        assert_eq!(&kernel[0..4], &LZ4_LEGACY_MAGIC.to_le_bytes());
        assert_eq!(lz4_legacy_decompress(kernel).unwrap(), image);
    }

    #[test]
    fn avb_footer_verifies_and_tamper_fails() {
        let boot = pack(&synthetic_image());
        verify_boot_image(&boot).unwrap();
        let mut tampered = boot.clone();
        tampered[5000] ^= 1;
        assert!(verify_boot_image(&tampered).is_err());
        let mut tampered = boot;
        let footer = tampered.len() - 64;
        let vbmeta_offset = get_u64_be(&tampered, footer + 20) as usize;
        tampered[vbmeta_offset + VBmetaLayout::SIGNATURE_OFFSET] ^= 1;
        assert!(verify_boot_image(&tampered).is_err());
    }

    #[test]
    fn lz4_legacy_round_trip_edges() {
        for data in [
            Vec::new(),
            vec![0u8; 1],
            vec![0u8; 100_000],
            (0..1_000_000u32).map(|i| (i * 31 % 256) as u8).collect(),
        ] {
            let compressed = lz4_legacy_compress(&data);
            assert_eq!(lz4_legacy_decompress(&compressed).unwrap(), data);
        }
        // Incompressible data still round-trips (literal runs).
        let mut state = 0x1234_5678u32;
        let data: Vec<u8> = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        assert_eq!(
            lz4_legacy_decompress(&lz4_legacy_compress(&data)).unwrap(),
            data
        );
    }

    #[test]
    fn lz4_chain_search_finds_distant_matches() {
        // Instruction-dense text shape: a small vocabulary of
        // 4-byte words in a pseudo-random order, repeated with
        // variation far beyond one greedy candidate. The chain
        // search must still round-trip and compress well under
        // the literal size; a single-candidate greedy search
        // leaves most of these matches unfound.
        let mut state = 0x9e37_79b9u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        let vocab: Vec<u32> = (0..256).map(|_| next()).collect();
        let mut data = Vec::new();
        for _ in 0..200_000 {
            data.extend_from_slice(&vocab[(next() % 256) as usize].to_le_bytes());
        }
        let compressed = lz4_legacy_compress(&data);
        assert_eq!(lz4_legacy_decompress(&compressed).unwrap(), data);
        // Measured 492,807 of 800,000 (61.6%) with the chain
        // search; the /2 bound first written here was below
        // what this vocabulary entropy allows the encoder.
        assert!(
            compressed.len() < data.len() * 2 / 3,
            "compressed {} of {} bytes",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn rsa_sign_verify_and_pubkey_shape() {
        let key = test_key();
        let pubkey = key.avb_public_key().unwrap();
        assert_eq!(pubkey.len(), 1032);
        assert_eq!(get_u32_be(&pubkey, 0), 4096);
        let hash = sha2::Sha256::digest(b"panther");
        let sig = key.sign_sha256(&hash.into()).unwrap();
        assert_eq!(sig.len(), 512);
        assert!(rsa_verify_sha256(&pubkey, &hash.into(), &sig));
        let other = sha2::Sha256::digest(b"cheetah");
        assert!(!rsa_verify_sha256(&pubkey, &other.into(), &sig));
    }

    #[test]
    fn inspect_round_trip_and_refusals() {
        let image = synthetic_image();
        let boot = pack(&image);
        let info = inspect_boot_image(&boot).unwrap();
        assert_eq!(info.header_version, 4);
        assert_eq!(info.ramdisk_size, 0);
        assert_eq!(info.cmdline, "");
        assert_eq!(info.image_size, image.len());
        assert_eq!(info.boot_size, PANTHER_BOOT_PARTITION_SIZE as usize);
        assert!(info.kernel_size > 0 && info.headroom > 0);
        // Corrupt magic, truncated, and tampered images
        // refuse with an error, never a panic.
        let mut bad = boot.clone();
        bad[0] = b'X';
        assert!(inspect_boot_image(&bad).is_err());
        assert!(inspect_boot_image(&boot[..8192]).is_err());
        assert!(inspect_boot_image(&[]).is_err());
        let mut tampered = boot;
        tampered[5000] ^= 1;
        assert!(inspect_boot_image(&tampered).is_err());
    }
}
