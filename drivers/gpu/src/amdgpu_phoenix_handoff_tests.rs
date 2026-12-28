//! Kernel tests for the Phoenix display-handoff gate and its firmware.
//! Group `drivers/gpu/amdgpu/phoenix-handoff`.
//!
//! The controller is a synthetic HawkPoint1 with null MMIO: anything that
//! touched a register would fault rather than pass. Firmware payloads are
//! synthetic; the roots are in-memory and laid out as CachyOS lays out
//! linux-firmware (`lib -> usr/lib`, `.bin.zst` files, per-file aliases).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{DirOps, FsInstance, MemFs};
use narf_firmware::__test_support::{
    cpio_newc, signed_blob, stored_frame, synthetic, unsigned_blob, usr_merged_root, TestSigner,
};
use narf_firmware::registry::__reset_for_test as reset_registry;
use narf_firmware::{BlobSource, FirmwareError, Policy};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::amdgpu::{AmdGpu, Family, AMD_VENDOR, PHOENIX1, PHOENIX2, PHOENIX_HAWKPOINT1};
use crate::amdgpu_discovery as ip;

const TOC: &str = "amdgpu/psp_13_0_4_toc.bin";
const DMCUB: &str = "amdgpu/dcn_3_1_4_dmcub.bin";
const ON: &str = "quiet amdgpu.phoenix_native_display=1";

/// A HawkPoint1 as IP discovery reports it on the target ThinkPad
/// (`/sys/class/drm/card1/device/ip_discovery`): GC 11.0.1, MP0/MP1
/// 13.0.4, DCN 3.1.4, SDMA 6.0.1, VCN 4.0.2.
fn phoenix_gpu(did: u16) -> AmdGpu {
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: 0,
        len: 0,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let block = |hw_id, v: (u8, u8, u8)| ip::IpBlock {
        hw_id,
        instance: 0,
        major: v.0,
        minor: v.1,
        revision: v.2,
        sub_revision: 0,
        variant: 0,
        base_addrs: [0; ip::MAX_BASE_ADDRS],
        num_bases: 1,
    };
    AmdGpu {
        regs: map,
        fb_bar: map,
        chip: crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, did)
            .expect("Phoenix-family id"),
        vram: crate::amdgpu::VramInfo {
            base: 0,
            size: 512 << 20,
            visible_size: 512 << 20,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        vbios: None,
        ip_blocks: alloc::vec![
            block(ip::HW_ID_GC, (11, 0, 1)),
            block(ip::HW_ID_MP0, (13, 0, 4)),
            block(ip::HW_ID_MP1, (13, 0, 4)),
            block(ip::HW_ID_DCN, (3, 1, 4)),
            block(ip::HW_ID_SDMA0, (6, 0, 1)),
            block(ip::HW_ID_VCN, (4, 0, 2)),
        ],
    }
}

/// Every name the Phoenix family requests (`PHOENIX_FW`).
fn phoenix_set() -> Vec<&'static str> {
    crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, PHOENIX_HAWKPOINT1)
        .map(|chip| chip.fw_list.iter().map(|entry| entry.name).collect())
        .unwrap_or_default()
}

/// A distinct synthetic payload per name.
fn payload(name: &str) -> Vec<u8> {
    let seed = name
        .bytes()
        .fold(7u32, |h, b| h.wrapping_mul(31) ^ u32::from(b));
    synthetic(1500 + name.len() * 37, seed)
}

/// linux-firmware's Phoenix aliases (as installed on CachyOS): the name
/// requested and the file it links to, in the same directory.
const ALIASES: [(&str, &str); 3] = [
    ("amdgpu/psp_13_0_4_toc.bin", "amdgpu/psp_13_0_11_toc.bin"),
    ("amdgpu/psp_13_0_4_ta.bin", "amdgpu/psp_13_0_11_ta.bin"),
    ("amdgpu/vcn_4_0_2.bin", "amdgpu/vcn_4_0_0.bin"),
];

/// A usr-merged root holding `names` as `<name>.zst`, each made by `file`
/// from the name's payload. Aliased names are symlinks to the file they
/// link to, which holds the payload.
fn cachyos_root(
    names: &[&str],
    file: impl Fn(&[u8]) -> Vec<u8>,
) -> Option<(MemFs, TcbArc<dyn DirOps>)> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut links: Vec<(String, String)> = Vec::new();
    for name in names {
        let bytes = file(&payload(name));
        match ALIASES.iter().find(|(alias, _)| alias == name) {
            Some((_, target)) => {
                files.push((alloc::format!("usr/lib/firmware/{target}.zst"), bytes));
                let target_file = target.rsplit('/').next().unwrap_or(target);
                links.push((
                    alloc::format!("usr/lib/firmware/{name}.zst"),
                    alloc::format!("{target_file}.zst"),
                ));
            }
            None => files.push((alloc::format!("usr/lib/firmware/{name}.zst"), bytes)),
        }
    }
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let links: Vec<(&str, &str)> = links
        .iter()
        .map(|(path, target)| (path.as_str(), target.as_str()))
        .collect();
    let fs = usr_merged_root(&files, &links).ok()?;
    let root = fs.root();
    Some((fs, root))
}

/// Register `names` from an initramfs CPIO of signed blobs, as
/// `--initramfs-firmware` stages them (`firmware/<name>`).
fn stage_initramfs(names: &[&str]) -> Result<usize, FirmwareError> {
    let entries: Vec<(String, Vec<u8>)> = names
        .iter()
        .map(|name| {
            (
                alloc::format!("firmware/{name}"),
                signed_blob(&payload(name)),
            )
        })
        .collect();
    let entries: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let archive: &'static [u8] = alloc::boxed::Box::leak(cpio_newc(&entries).into_boxed_slice());
    let initramfs = narf_filesystem::Initramfs::from_cpio("phoenix-fw", archive)
        .map_err(|_| FirmwareError::NotFound)?;
    let (write, _) = narf_firmware::bootstrap_authority();
    narf_firmware::scan_initramfs(&initramfs, &write)
}

/// The payload `name` resolves to and its tier, if it resolves.
fn resolved(name: &str) -> Option<(Vec<u8>, BlobSource)> {
    let (_, read) = narf_firmware::bootstrap_authority();
    let cap = narf_firmware::open(name, &read).ok()?;
    let view = narf_firmware::view_of(&cap).ok()?;
    Some((view.bytes.to_vec(), narf_firmware::source_for(name)?))
}

fn request_from(
    root: &TcbArc<dyn DirOps>,
    name: &str,
    policy: Policy,
) -> Result<(), FirmwareError> {
    let (_, read) = narf_firmware::bootstrap_authority();
    narf_firmware::__request_from(root.clone(), name, &read, policy).map(drop)
}

fn finish(result: TestResult) -> TestResult {
    reset_registry();
    DEFERRED.store(false, Ordering::Release);
    result
}

fn phoenix_native_display_gate_defaults_on() -> TestResult {
    for cmdline in [
        "",
        "quiet splash",
        "amdgpu.native_display=1",
        "amdgpu.phoenix_native_display=maybe",
    ] {
        if !enabled(cmdline) {
            return TestResult::Fail("the Phoenix handoff is off without an explicit opt-out");
        }
    }
    for cmdline in [
        "amdgpu.phoenix_native_display",
        "amdgpu.phoenix_native_display=1",
        "quiet amdgpu.phoenix_native_display=on",
        "amdgpu.phoenix_native_display=y",
        "amdgpu.phoenix_native_display=yes",
        "amdgpu.phoenix_native_display=true",
    ] {
        if !enabled(cmdline) {
            return TestResult::Fail("an opt-in spelling did not enable the Phoenix handoff");
        }
    }
    for cmdline in [
        "amdgpu.phoenix_native_display=0",
        "amdgpu.phoenix_native_display=off",
        "amdgpu.phoenix_native_display=n",
        "amdgpu.phoenix_native_display=no",
        "amdgpu.phoenix_native_display=false",
    ] {
        if enabled(cmdline) {
            return TestResult::Fail("an explicit opt-out enabled the Phoenix handoff");
        }
    }
    // The other amdgpu options keep their defaults.
    let want = crate::amdgpu_rdna2::options::BootOptions {
        phoenix_native_display: true,
        ..Default::default()
    };
    if crate::amdgpu_rdna2::options::BootOptions::parse(ON) != want {
        return TestResult::Fail("the Phoenix switch changed another amdgpu option");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_native_display_gate_defaults_on
);

fn phoenix_handoff_firmware_follows_discovery() -> TestResult {
    let set = phoenix_set();
    for did in [PHOENIX_HAWKPOINT1, PHOENIX1, PHOENIX2] {
        let gpu = phoenix_gpu(did);
        if gpu.chip.family != Family::Phoenix {
            return TestResult::Fail("a Phoenix-family id is not Family::Phoenix");
        }
        if firmware(&gpu) != Some([TOC, DMCUB]) {
            return TestResult::Fail(
                "the handoff firmware is not the PSP 13.0.4 TOC + DCN 3.1.4 DMCUB",
            );
        }
    }
    // Both are in the family's set, so staging the set stages them.
    if !set.contains(&TOC) || !set.contains(&DMCUB) {
        return TestResult::Fail("the handoff firmware is not in PHOENIX_FW");
    }
    // Discovery, not the PCI id, names them.
    let mut gpu = phoenix_gpu(PHOENIX_HAWKPOINT1);
    gpu.ip_blocks.retain(|block| block.hw_id != ip::HW_ID_MP0);
    if firmware(&gpu).is_some() {
        return TestResult::Fail("a handoff firmware name was guessed without MP0 discovery");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_handoff_firmware_follows_discovery
);

fn phoenix_handoff_plan_matrix() -> TestResult {
    let names = Some([TOC, DMCUB]);
    let all = |_: &str| true;
    let none = |_: &str| false;
    let only_toc = |name: &str| name == TOC;
    type HandoffCase<'a> = (
        Family,
        bool,
        Option<[&'static str; 2]>,
        &'a dyn Fn(&str) -> bool,
        Plan,
    );
    let cases: [HandoffCase<'_>; 9] = [
        // Other families never reach the gate, whatever the switch says.
        (Family::Navi2, false, names, &none, Plan::Other),
        (Family::Navi3, true, names, &none, Plan::Other),
        (Family::Strix, false, names, &all, Plan::Other),
        // Phoenix, off: refused, with or without the firmware.
        (Family::Phoenix, false, names, &all, Plan::Refused),
        (Family::Phoenix, false, names, &none, Plan::Refused),
        // Phoenix, on.
        (Family::Phoenix, true, names, &all, Plan::Now),
        (Family::Phoenix, true, names, &none, Plan::AfterRootfs),
        (Family::Phoenix, true, names, &only_toc, Plan::AfterRootfs),
        (Family::Phoenix, true, None, &none, Plan::Now),
    ];
    for (family, on, names, held, want) in cases {
        if plan(family, on, names, held) != want {
            return TestResult::Fail("handoff plan differs from the documented matrix");
        }
    }
    if gate(Family::Phoenix, false) != Err(Error::Unsupported)
        || gate(Family::Phoenix, true).is_err()
        || gate(Family::Navi2, false).is_err()
        || gate(Family::Strix, false).is_err()
    {
        return TestResult::Fail("the prepare gate refuses the wrong handoffs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_handoff_plan_matrix
);

/// Gate off (opted out): `prepare()` refuses at its first step even with
/// the firmware in the registry, and `amdgpu-usbc` does not defer, so it
/// takes the DAL attach it takes without firmware. The same controller
/// under another family gets past the gate (to a later, firmware-free
/// refusal), which is what shows the gate refused the Phoenix one. This
/// runs only on a boot that opts out: `prepare()` reads the live command
/// line, and there is no seam to inject one.
fn phoenix_gate_off_refuses_before_any_firmware() -> TestResult {
    if crate::amdgpu::is_probed() {
        return TestResult::Skip("a real controller owns the global slot");
    }
    let cmdline = narf_boot::args().raw();
    if enabled(cmdline) {
        return TestResult::Skip("this boot does not opt out of the Phoenix handoff");
    }
    let _signer = TestSigner::trust();
    reset_registry();
    if stage_initramfs(&[TOC, DMCUB]) != Ok(2) {
        return finish(TestResult::Fail("handoff firmware not staged"));
    }
    let prior = crate::amdgpu::__test_swap_controller(Some(phoenix_gpu(PHOENIX_HAWKPOINT1)));
    let refused = crate::amdgpu_platform::prepare();
    let deferred = defer_with(cmdline);
    let mut other = phoenix_gpu(PHOENIX_HAWKPOINT1);
    other.chip.family = Family::Navi3;
    // No firmware for the contrast run: past the gate it stops at the PSP
    // TOC open at the latest, before any register access.
    reset_registry();
    crate::amdgpu::__test_swap_controller(Some(other));
    let other = crate::amdgpu_platform::prepare();
    crate::amdgpu::__test_swap_controller(prior);
    if !matches!(refused, Err(Error::Unsupported)) {
        return finish(TestResult::Fail(
            "gate off: the Phoenix handoff was not refused at the gate",
        ));
    }
    if deferred || DEFERRED.load(Ordering::Acquire) {
        return finish(TestResult::Fail(
            "gate off: amdgpu-usbc deferred instead of taking the DAL attach",
        ));
    }
    if other.is_ok() || matches!(other, Err(Error::Unsupported)) {
        return finish(TestResult::Fail(
            "the gate refused a non-Phoenix handoff, so it proves nothing",
        ));
    }
    finish(TestResult::Pass)
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_gate_off_refuses_before_any_firmware
);

/// Gate on (the default), firmware not in the initramfs: `amdgpu-usbc`
/// defers, the deferred start requests both blobs from the root
/// filesystem (`.bin.zst` through `lib -> usr/lib` and linux-firmware's
/// alias), and the handoff can then start. Gate on with the initramfs
/// copy: no deferral. An explicit opt-out never defers.
fn phoenix_gate_on_requests_firmware_after_rootfs_scan() -> TestResult {
    if crate::amdgpu::is_probed() {
        return TestResult::Skip("a real controller owns the global slot");
    }
    let _signer = TestSigner::trust();
    reset_registry();
    let prior = crate::amdgpu::__test_swap_controller(Some(phoenix_gpu(PHOENIX_HAWKPOINT1)));
    let result = (|| {
        if defer_with("amdgpu.phoenix_native_display=0") {
            return TestResult::Fail("deferred despite the opt-out");
        }
        if !defer_with("quiet") {
            return TestResult::Fail("default-on did not defer without firmware");
        }
        if !defer_with(ON) || !DEFERRED.load(Ordering::Acquire) {
            return TestResult::Fail("gate on, firmware missing: amdgpu-usbc did not defer");
        }
        let Some((_fs, root)) = cachyos_root(&[TOC, DMCUB], |p| stored_frame(&signed_blob(p)))
        else {
            return TestResult::Fail("could not build the CachyOS-shaped root");
        };
        let names = crate::amdgpu::with_controller(firmware).flatten();
        let mut asked = Vec::new();
        let found = fetch(names, |name| {
            asked.push(String::from(name));
            request_from(&root, name, Policy::SignedOnly)
        });
        if found != 2 || asked != [TOC, DMCUB] {
            return TestResult::Fail("the deferred start did not request both handoff blobs");
        }
        for name in [TOC, DMCUB] {
            match resolved(name) {
                Some((bytes, BlobSource::Rootfs)) if bytes == payload(name) => {}
                _ => return TestResult::Fail("a handoff blob did not load from /lib/firmware"),
            }
        }
        let held = |name: &str| narf_firmware::source_for(name).is_some();
        if plan(Family::Phoenix, true, names, held) != Plan::Now {
            return TestResult::Fail("the handoff still waits after its firmware loaded");
        }
        // Initramfs copy present: started at once, no deferral.
        DEFERRED.store(false, Ordering::Release);
        reset_registry();
        let set = phoenix_set();
        if stage_initramfs(&set) != Ok(set.len()) {
            return TestResult::Fail("handoff and graphics firmware not staged");
        }
        if defer_with(ON) {
            return TestResult::Fail("deferred although the initramfs carried the firmware");
        }
        TestResult::Pass
    })();
    crate::amdgpu::__test_swap_controller(prior);
    finish(result)
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_gate_on_requests_firmware_after_rootfs_scan
);

/// Failed requests leave the handoff waiting, so its start refuses and falls
/// back: a missing blob, a corrupt `.zst`, and a raw vendor file under the
/// signed-only policy each fail to resolve and register nothing.
fn phoenix_deferred_request_negatives() -> TestResult {
    let _signer = TestSigner::trust();
    reset_registry();
    let names = Some([TOC, DMCUB]);
    let held = |name: &str| narf_firmware::source_for(name).is_some();
    // Missing: only the TOC is on disk.
    let Some((_fs, root)) = cachyos_root(&[TOC], |p| stored_frame(&signed_blob(p))) else {
        return finish(TestResult::Fail("could not build the CachyOS-shaped root"));
    };
    if fetch(names, |name| request_from(&root, name, Policy::SignedOnly)) != 1
        || narf_firmware::source_for(DMCUB).is_some()
        || plan(Family::Phoenix, true, names, held) != Plan::AfterRootfs
    {
        return finish(TestResult::Fail(
            "a missing DMCUB resolved or let the handoff start",
        ));
    }
    reset_registry();
    // Corrupt: one payload byte of each stored frame flipped.
    let corrupt = |p: &[u8]| {
        let mut frame = stored_frame(&signed_blob(p));
        let at = frame.len() / 2;
        frame[at] ^= 0x40;
        frame
    };
    let Some((_fs, root)) = cachyos_root(&[TOC, DMCUB], corrupt) else {
        return finish(TestResult::Fail("could not build the CachyOS-shaped root"));
    };
    if fetch(names, |name| request_from(&root, name, Policy::SignedOnly)) != 0
        || held(TOC)
        || held(DMCUB)
    {
        return finish(TestResult::Fail("a corrupt .zst resolved"));
    }
    // Unsigned: the raw vendor files, and the importer's unsigned wrapper,
    // under the signed-only policy.
    for make in [
        (|p: &[u8]| stored_frame(p)) as fn(&[u8]) -> Vec<u8>,
        |p: &[u8]| stored_frame(&unsigned_blob(p)),
    ] {
        reset_registry();
        let Some((_fs, root)) = cachyos_root(&[TOC, DMCUB], make) else {
            return finish(TestResult::Fail("could not build the CachyOS-shaped root"));
        };
        if fetch(names, |name| request_from(&root, name, Policy::SignedOnly)) != 0
            || held(TOC)
            || held(DMCUB)
        {
            return finish(TestResult::Fail(
                "an unsigned blob resolved under the signed-only policy",
            ));
        }
    }
    finish(TestResult::Pass)
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_deferred_request_negatives
);

/// Every name of the Phoenix set resolves from (a) the initramfs, as
/// `--initramfs-firmware` stages it, and (b) a CachyOS root's `.bin.zst`
/// (through `lib -> usr/lib` and linux-firmware's aliases).
fn phoenix_firmware_set_resolves_from_initramfs_and_rootfs_zst() -> TestResult {
    let set = phoenix_set();
    if set.len() != 13 {
        return TestResult::Fail("the Phoenix set is not the 13 PHOENIX_FW names");
    }
    let _signer = TestSigner::trust();
    reset_registry();
    if stage_initramfs(&set) != Ok(set.len()) {
        return finish(TestResult::Fail(
            "the initramfs did not register the whole set",
        ));
    }
    for name in &set {
        match resolved(name) {
            Some((bytes, BlobSource::Initramfs)) if bytes == payload(name) => {}
            _ => {
                return finish(TestResult::Fail(
                    "a Phoenix blob did not resolve from the initramfs",
                ))
            }
        }
    }
    reset_registry();
    let Some((_fs, root)) = cachyos_root(&set, |p| stored_frame(&signed_blob(p))) else {
        return finish(TestResult::Fail("could not build the CachyOS-shaped root"));
    };
    for name in &set {
        if request_from(&root, name, Policy::SignedOnly).is_err() {
            return finish(TestResult::Fail(
                "a Phoenix blob was not found as /lib/firmware/<name>.zst",
            ));
        }
        match resolved(name) {
            Some((bytes, BlobSource::Rootfs)) if bytes == payload(name) => {}
            _ => {
                return finish(TestResult::Fail(
                    "a Phoenix blob from the rootfs has the wrong bytes or tier",
                ))
            }
        }
    }
    finish(TestResult::Pass)
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_firmware_set_resolves_from_initramfs_and_rootfs_zst
);

/// `--initramfs-firmware` matches a glob against `target/firmware`-relative
/// paths, `*` within one path component (cargo-narf `glob_match`).
fn glob_match(glob: &str, path: &str) -> bool {
    match glob.split_once('*') {
        None => glob == path,
        Some((prefix, suffix)) => {
            path.len() >= prefix.len() + suffix.len()
                && path.starts_with(prefix)
                && path.ends_with(suffix)
                && !path[prefix.len()..path.len() - suffix.len()].contains('/')
        }
    }
}

/// The documented globs stage exactly the Phoenix set: each name matches,
/// and each glob is needed.
fn phoenix_initramfs_globs_cover_the_set() -> TestResult {
    let set = phoenix_set();
    if set.is_empty() {
        return TestResult::Fail("no Phoenix set");
    }
    if !set
        .iter()
        .all(|name| INITRAMFS_GLOBS.iter().any(|glob| glob_match(glob, name)))
    {
        return TestResult::Fail("a Phoenix blob is not matched by the documented globs");
    }
    if !INITRAMFS_GLOBS
        .iter()
        .all(|glob| set.iter().any(|name| glob_match(glob, name)))
    {
        return TestResult::Fail("a documented glob matches no Phoenix blob");
    }
    // Nothing outside the family: no other IP version's blobs.
    for other in [
        "amdgpu/psp_13_0_5_toc.bin",
        "amdgpu/gc_11_0_4_me.bin",
        "amdgpu/dcn_3_1_5_dmcub.bin",
    ] {
        if INITRAMFS_GLOBS.iter().any(|glob| glob_match(glob, other)) {
            return TestResult::Fail("a documented glob stages another chip's firmware");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_initramfs_globs_cover_the_set
);

/// `amdgpu-usbc` runs before the rootfs firmware scan; the deferred start
/// runs after it (`Stage::Late` runs in registration order).
fn phoenix_deferred_start_runs_after_rootfs_scan() -> TestResult {
    let late = narf_init::registered_names(narf_init::Stage::Late);
    let pos = |name: &str| late.iter().position(|n| *n == name);
    let (Some(usbc), Some(rootfs), Some(deferred)) = (
        pos("amdgpu-usbc"),
        pos("firmware-scan-rootfs"),
        pos(INITCALL),
    ) else {
        return TestResult::Skip("boot initcalls not registered in this build");
    };
    if !(usbc < rootfs && rootfs < deferred) {
        return TestResult::Fail(
            "the deferred Phoenix start does not run after the rootfs firmware scan",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_deferred_start_runs_after_rootfs_scan
);

fn phoenix_graphics_assets_defer_even_when_display_is_staged() -> TestResult {
    if crate::amdgpu::is_probed() {
        return TestResult::Skip("a real controller owns the global slot");
    }
    let _signer = TestSigner::trust();
    reset_registry();
    assert_eq!(stage_initramfs(&[TOC, DMCUB]), Ok(2));
    let prior = crate::amdgpu::__test_swap_controller(Some(phoenix_gpu(PHOENIX_HAWKPOINT1)));
    let result = (|| {
        assert!(!defer_with(
            "amdgpu.phoenix_native_display=1 amdgpu.rdna2_accel=0"
        ));
        assert!(defer_with(ON));
        let set = phoenix_set();
        let Some((_fs, root)) = cachyos_root(&set, |p| stored_frame(&signed_blob(p))) else {
            return TestResult::Fail("root fixture");
        };
        assert_eq!(
            fetch_graphics(|name| request_from(&root, name, Policy::SignedOnly)),
            10
        );
        assert!(graphics_ready(
            |name| narf_firmware::source_for(name).is_some()
        ));
        DEFERRED.store(false, Ordering::Release);
        assert!(!defer_with(ON));
        TestResult::Pass
    })();
    crate::amdgpu::__test_swap_controller(prior);
    finish(result)
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_graphics_assets_defer_even_when_display_is_staged
);

fn phoenix_mes_filename_fallback_is_only_for_missing_sched() -> TestResult {
    use crate::amdgpu_phoenix_firmware::Source;
    const LEGACY: &str = "amdgpu/gc_11_0_1_mes.bin";
    for error in [
        FirmwareError::NotFound,
        FirmwareError::SignatureInvalid,
        FirmwareError::BadFormat,
        FirmwareError::AuthorityRevoked,
    ] {
        let mut legacy = 0;
        let found = fetch_graphics(|name| {
            if name == Source::Mes.name() {
                Err(error)
            } else {
                if name == LEGACY {
                    legacy += 1;
                }
                Ok(())
            }
        });
        assert_eq!(legacy, usize::from(error == FirmwareError::NotFound));
        assert_eq!(
            found,
            if error == FirmwareError::NotFound {
                10
            } else {
                9
            }
        );
    }
    assert!(graphics_ready(|name| name != Source::Mes.name()));
    assert!(!graphics_ready(
        |name| name != Source::Mes.name() && name != LEGACY
    ));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/phoenix-handoff",
    phoenix_mes_filename_fallback_is_only_for_missing_sched
);

fn native_graphics_excludes_a_second_smu_producer() -> TestResult {
    let native = "amdgpu.phoenix_native_display=1 amdgpu.rdna2_accel=1";
    // Default-on: a bare accel request engages native display too.
    let default_on = "amdgpu.rdna2_accel=1";
    let opted_out = "amdgpu.phoenix_native_display=0 amdgpu.rdna2_accel=1";
    for did in [
        crate::amdgpu::PHOENIX_HAWKPOINT1,
        crate::amdgpu::PHOENIX1,
        crate::amdgpu::PHOENIX2,
    ] {
        if !owns_graphics_mailbox(crate::amdgpu::AMD_VENDOR, did, native)
            || !owns_graphics_mailbox(crate::amdgpu::AMD_VENDOR, did, default_on)
            || owns_graphics_mailbox(
                crate::amdgpu::AMD_VENDOR,
                did,
                "amdgpu.phoenix_native_display=1 amdgpu.rdna2_accel=0",
            )
            || owns_graphics_mailbox(crate::amdgpu::AMD_VENDOR, did, opted_out)
        {
            return TestResult::Fail("native graphics mailbox ownership policy");
        }
    }
    if owns_graphics_mailbox(
        crate::amdgpu::AMD_VENDOR,
        crate::amdgpu::STRIX_POINT,
        native,
    ) || owns_graphics_mailbox(0x8086, crate::amdgpu::PHOENIX1, native)
    {
        return TestResult::Fail("Phoenix mailbox gate changed another GPU family");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-handoff",
    native_graphics_excludes_a_second_smu_producer
);
