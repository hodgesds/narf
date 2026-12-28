//! Kernel tests for `request()`: lazy lookup in a usr-merged root
//! filesystem (`lib -> usr/lib`, `.bin.zst` files, per-file symlinks), the
//! Linux candidate order through the real VFS resolver, admission under
//! both policies, and tier priority. Group `firmware/request`.
//!
//! The roots are in-memory (`MemFs`), built by
//! `__test_support::usr_merged_root`. All payloads are synthetic.

use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{DirOps, FsInstance, MemFs};
use narf_firmware_lookup::search::Miss;
use narf_firmware_lookup::zstd::ZstdError;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::__test_support::{
    cpio_newc, signed_blob, stored_frame, synthetic, test_fingerprint, unsigned_blob,
    usr_merged_root, TestSigner,
};
use crate::registry::__reset_for_test;
use crate::request::{load, Policy};
use crate::{
    __request_from, bootstrap_authority, install, scan_initramfs, source_for, view_of, BlobSource,
    FirmwareError,
};

const NAME: &str = "vendor/chip_fw.bin";
const FW_DIR: &str = "usr/lib/firmware";

fn path(suffix: &str) -> alloc::string::String {
    alloc::format!("{FW_DIR}/{NAME}{suffix}")
}

fn root_with(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Option<(MemFs, TcbArc<dyn DirOps>)> {
    let fs = usr_merged_root(files, links).ok()?;
    let root = fs.root();
    Some((fs, root))
}

/// The bytes `request` hands out for `NAME`, and their signer.
fn requested(
    root: &TcbArc<dyn DirOps>,
    policy: Policy,
) -> Result<(Vec<u8>, Option<[u8; 32]>), FirmwareError> {
    let (_write, read) = bootstrap_authority();
    let cap = __request_from(root.clone(), NAME, &read, policy)?;
    let view = view_of(&cap)?;
    Ok((view.bytes.to_vec(), view.signer))
}

fn finish(result: TestResult) -> TestResult {
    __reset_for_test();
    result
}

fn smoke_firmware_request_signed_zst_through_lib_symlink() -> TestResult {
    let payload = synthetic(70_000, 21);
    let file = stored_frame(&signed_blob(&payload));
    let Some((_fs, root)) = root_with(&[(&path(".zst"), &file)], &[]) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    let _signer = TestSigner::trust();
    __reset_for_test();
    // SignedOnly: a signed blob loads under the production policy.
    let result = match requested(&root, Policy::SignedOnly) {
        Ok((bytes, signer)) if bytes == payload && signer == Some(test_fingerprint()) => {
            if source_for(NAME) == Some(BlobSource::Rootfs) {
                TestResult::Pass
            } else {
                TestResult::Fail("rootfs blob not registered in the Rootfs tier")
            }
        }
        Ok(_) => TestResult::Fail("signed .zst handed out other bytes or signer"),
        Err(_) => TestResult::Fail("signed .zst behind lib -> usr/lib not found"),
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_signed_zst_through_lib_symlink
);

fn smoke_firmware_request_follows_per_file_symlink() -> TestResult {
    // linux-firmware: psp_13_0_4_toc.bin.zst -> psp_13_0_11_toc.bin.zst.
    let payload = synthetic(2560, 22);
    let target = alloc::format!("{FW_DIR}/vendor/other_fw.bin.zst");
    let Some((_fs, root)) = root_with(
        &[(&target, &stored_frame(&signed_blob(&payload)))],
        &[(&path(".zst"), "other_fw.bin.zst")],
    ) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    let _signer = TestSigner::trust();
    __reset_for_test();
    let result = match requested(&root, Policy::SignedOnly) {
        Ok((bytes, _)) if bytes == payload => TestResult::Pass,
        Ok(_) => TestResult::Fail("symlinked .zst handed out other bytes"),
        Err(_) => TestResult::Fail("relative per-file symlink not followed"),
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_follows_per_file_symlink
);

fn smoke_firmware_request_plain_name_before_zst() -> TestResult {
    let plain = synthetic(1000, 23);
    let compressed = synthetic(1000, 24);
    let Some((_fs, root)) = root_with(
        &[
            (&path(""), &signed_blob(&plain)),
            (&path(".zst"), &stored_frame(&signed_blob(&compressed))),
        ],
        &[],
    ) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    let _signer = TestSigner::trust();
    __reset_for_test();
    let result = match requested(&root, Policy::SignedOnly) {
        Ok((bytes, _)) if bytes == plain => TestResult::Pass,
        Ok(_) => TestResult::Fail("<name>.zst won over <name>"),
        Err(_) => TestResult::Fail("plain blob not found"),
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_plain_name_before_zst
);

fn smoke_firmware_request_updates_dir_first() -> TestResult {
    let update = synthetic(900, 25);
    let base = synthetic(900, 26);
    let updates = alloc::format!("{FW_DIR}/updates/{NAME}.zst");
    let Some((_fs, root)) = root_with(
        &[
            (&updates, &stored_frame(&signed_blob(&update))),
            (&path(".zst"), &stored_frame(&signed_blob(&base))),
        ],
        &[],
    ) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    let _signer = TestSigner::trust();
    __reset_for_test();
    let result = match requested(&root, Policy::SignedOnly) {
        Ok((bytes, _)) if bytes == update => TestResult::Pass,
        Ok(_) => TestResult::Fail("/lib/firmware won over /lib/firmware/updates"),
        Err(_) => TestResult::Fail("updates blob not found"),
    };
    finish(result)
}
kernel_test_in!("firmware/request", smoke_firmware_request_updates_dir_first);

fn smoke_firmware_request_missing_name_is_not_found() -> TestResult {
    let Some((_fs, root)) = root_with(&[], &[]) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    __reset_for_test();
    let miss = load(root.clone(), NAME, Policy::Build);
    let result = if !matches!(miss, Err(ref m) if m.is_not_found()) {
        TestResult::Fail("missing firmware is not ENOENT")
    } else if requested(&root, Policy::Build).err() != Some(FirmwareError::NotFound) {
        TestResult::Fail("missing firmware did not surface NotFound")
    } else {
        TestResult::Pass
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_missing_name_is_not_found
);

fn smoke_firmware_request_corrupt_zst_is_refused() -> TestResult {
    let mut file = stored_frame(&signed_blob(&synthetic(4000, 27)));
    let last = file.len() - 1;
    file[last] ^= 0x10; // content checksum
    let mut truncated = stored_frame(&signed_blob(&synthetic(4000, 28)));
    truncated.truncate(truncated.len() / 2);
    let _signer = TestSigner::trust();
    let mut result = TestResult::Pass;
    for (bytes, want) in [
        (file, ZstdError::ChecksumMismatch),
        (truncated, ZstdError::Corrupt),
    ] {
        let Some((_fs, root)) = root_with(&[(&path(".zst"), &bytes)], &[]) else {
            return TestResult::Fail("could not build the usr-merged root");
        };
        __reset_for_test();
        if load(root.clone(), NAME, Policy::Build) != Err(Miss::Zstd(want)) {
            result = TestResult::Fail("corrupt .zst not refused with the decoder's reason");
        } else if source_for(NAME).is_some() {
            result = TestResult::Fail("corrupt .zst reached the registry");
        }
    }
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_corrupt_zst_is_refused
);

fn smoke_firmware_request_unsigned_refused_under_signed_policy() -> TestResult {
    let raw = synthetic(5000, 29);
    __reset_for_test();
    let mut result = TestResult::Pass;
    for (file, want) in [
        // A raw distro file.
        (stored_frame(&raw), FirmwareError::UnsignedRejected),
        // What the importer writes: an NRFW blob with the unsigned sentinel.
        (
            stored_frame(&unsigned_blob(&raw)),
            FirmwareError::UnsignedRejected,
        ),
        // Signed by a key nobody trusts.
        (
            stored_frame(&signed_blob(&raw)),
            FirmwareError::SignatureInvalid,
        ),
    ] {
        let Some((_fs, root)) = root_with(&[(&path(".zst"), &file)], &[]) else {
            return TestResult::Fail("could not build the usr-merged root");
        };
        __reset_for_test();
        if load(root.clone(), NAME, Policy::SignedOnly) != Err(Miss::Refused(want)) {
            result = TestResult::Fail("signed-only policy admitted an unsigned or untrusted blob");
        } else if source_for(NAME).is_some() {
            result = TestResult::Fail("refused blob reached the registry");
        }
    }
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_unsigned_refused_under_signed_policy
);

fn smoke_firmware_request_raw_zst_under_build_policy() -> TestResult {
    // A distro's raw `.bin.zst`, compressed by the reference zstd CLI.
    const WINDOWED: &[u8] = include_bytes!("../lookup/src/fixtures/windowed.zst");
    let Some((_fs, root)) = root_with(&[(&path(".zst"), WINDOWED)], &[]) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    __reset_for_test();
    let got = requested(&root, Policy::Build);
    let result = if cfg!(feature = "firmware-allow-unsigned") {
        match got {
            Ok((bytes, None)) if bytes == synthetic(24_000, 2) => TestResult::Pass,
            Ok(_) => TestResult::Fail("raw .zst handed out wrong bytes or a signer"),
            Err(_) => TestResult::Fail("allow-unsigned build refused a raw distro blob"),
        }
    } else if got.err() == Some(FirmwareError::NotFound) && source_for(NAME).is_none() {
        TestResult::Pass
    } else {
        TestResult::Fail("signed-only build admitted a raw distro blob")
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_raw_zst_under_build_policy
);

fn smoke_firmware_request_policy_never_loosens_the_build() -> TestResult {
    if Policy::SignedOnly.allow_unsigned() {
        return TestResult::Fail("SignedOnly admits unsigned blobs");
    }
    if Policy::Build.allow_unsigned() != cfg!(feature = "firmware-allow-unsigned") {
        return TestResult::Fail("Build policy differs from the firmware-allow-unsigned feature");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_policy_never_loosens_the_build
);

fn smoke_firmware_request_rootfs_shadows_initramfs() -> TestResult {
    let early = synthetic(800, 30);
    let late = synthetic(800, 31);
    let _signer = TestSigner::trust();
    __reset_for_test();
    let (write, _read) = bootstrap_authority();
    let cpio_path = alloc::format!("firmware/{NAME}");
    let archive = cpio_newc(&[(&cpio_path, &signed_blob(&early))]);
    let archive: &'static [u8] = alloc::boxed::Box::leak(archive.into_boxed_slice());
    let Ok(initramfs) = narf_filesystem::Initramfs::from_cpio("fw-request", archive) else {
        return finish(TestResult::Fail("CPIO parse"));
    };
    if scan_initramfs(&initramfs, &write) != Ok(1) {
        return finish(TestResult::Fail("initramfs blob not registered"));
    }
    // Rootfs copy refused: the initramfs copy is still handed out.
    let Some((_fs, bad_root)) = root_with(&[(&path(".zst"), b"\x28\xb5\x2f\xfd junk")], &[]) else {
        return finish(TestResult::Fail("could not build the usr-merged root"));
    };
    match requested(&bad_root, Policy::Build) {
        Ok((bytes, _)) if bytes == early => {}
        _ => {
            return finish(TestResult::Fail(
                "refused rootfs file hid the initramfs copy",
            ))
        }
    }
    // Good rootfs copy: it shadows the initramfs one.
    let Some((_fs, root)) = root_with(&[(&path(".zst"), &stored_frame(&signed_blob(&late)))], &[])
    else {
        return finish(TestResult::Fail("could not build the usr-merged root"));
    };
    match requested(&root, Policy::Build) {
        Ok((bytes, _)) if bytes == late && source_for(NAME) == Some(BlobSource::Rootfs) => {}
        _ => {
            return finish(TestResult::Fail(
                "rootfs copy did not shadow the initramfs copy",
            ))
        }
    }
    // HotInstall stays on top, and a held name is not looked up again.
    if install("vendor/chip_fw.bin", &signed_blob(&early), &write).is_err() {
        return finish(TestResult::Fail("hot install failed"));
    }
    if load(bad_root.clone(), NAME, Policy::Build).is_err() {
        return finish(TestResult::Fail(
            "a hot-installed name was looked up on disk again",
        ));
    }
    let result = match requested(&root, Policy::Build) {
        Ok((bytes, _)) if bytes == early && source_for(NAME) == Some(BlobSource::HotInstall) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("rootfs shadowed a hot-installed blob"),
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_rootfs_shadows_initramfs
);

fn smoke_firmware_request_oversized_declaration_refused() -> TestResult {
    // 13 bytes claiming 200 MiB: refused from the header, nothing allocated.
    let bomb = crate::__test_support::rle_frame(200 << 20, 0, 16);
    let Some((_fs, root)) = root_with(&[(&path(".zst"), &bomb)], &[]) else {
        return TestResult::Fail("could not build the usr-merged root");
    };
    __reset_for_test();
    let result = if load(root, NAME, Policy::Build) == Err(Miss::Zstd(ZstdError::TooLarge)) {
        TestResult::Pass
    } else {
        TestResult::Fail("oversized .zst declaration not refused")
    };
    finish(result)
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_request_oversized_declaration_refused
);

fn smoke_firmware_zstd_compressed_blocks_decode_in_kernel() -> TestResult {
    // The CLI fixtures use Huffman/FSE blocks; decode them on the kernel
    // target, not only on the host.
    const SINGLE: &[u8] = include_bytes!("../lookup/src/fixtures/single.zst");
    const WINDOWED: &[u8] = include_bytes!("../lookup/src/fixtures/windowed.zst");
    const NOSIZE: &[u8] = include_bytes!("../lookup/src/fixtures/nosize.zst");
    let limit = narf_firmware_lookup::MAX_FIRMWARE_BYTES;
    let decode = narf_firmware_lookup::zstd::decompress;
    if decode(SINGLE, limit).ok() != Some(synthetic(160_000, 1)) {
        return TestResult::Fail("single-segment CLI frame");
    }
    if decode(WINDOWED, limit).ok() != Some(synthetic(24_000, 2)) {
        return TestResult::Fail("windowed CLI frame");
    }
    if decode(NOSIZE, limit) != Err(ZstdError::UnknownContentSize) {
        return TestResult::Fail("frame without content size accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/request",
    smoke_firmware_zstd_compressed_blocks_decode_in_kernel
);
