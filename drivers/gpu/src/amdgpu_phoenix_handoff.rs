//! The opt-in gate for the native Phoenix / HawkPoint display handoff, and
//! the deferred start that loads its firmware from the root filesystem.
//!
//! Phoenix1 (PCI `1002:15BF`), Phoenix2 (`15C8`) and HawkPoint1 (`1900`)
//! are one `Family::Phoenix`: GC 11.0.1, DCN 3.1.4, PSP (MP0) 13.0.4. NARF's
//! native handoff for that family (`amdgpu_platform::start`: PSP TOC
//! session, DMCUB reload, VRAM pool, native modeset) is on by default
//! since the 2026-12-04 Radeon 780M checkpoint (six native pixel checks,
//! SDDM login, Plasma Wayland); the command line opts out with
//! `amdgpu.phoenix_native_display=0` (or `=off`, `=n`, `=no`, `=false`).
//!
//! * **Off (opted out).** `amdgpu_platform::prepare` refuses the handoff
//!   at its first step, before any firmware is opened. That is the path a
//!   boot takes when the firmware is absent: `amdgpu-usbc` attaches
//!   to the running DAL firmware's mailbox and the boot framebuffer keeps
//!   the display. Staging the Phoenix firmware changes nothing.
//! * **On, firmware in the registry** (the initramfs carried it, or a
//!   driver already requested it): `amdgpu-usbc` starts the handoff, as it
//!   does for every other family.
//! * **On, firmware missing.** `amdgpu-usbc` runs before the root
//!   filesystem is mounted, so it neither starts the handoff nor attaches
//!   to DAL (the attach would keep the mailbox for the rest of boot).
//!   [`INITCALL`], registered after `firmware-scan-rootfs`, requests both
//!   blobs through [`narf_firmware::request`] (`/lib/firmware/<name>` then
//!   `<name>.zst`, as Linux's `request_firmware`) and then runs the same
//!   start: the handoff if it takes, the DAL attach if it does not.
//!
//! Other families never reach this gate.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::amdgpu::{AmdGpu, Family};
use crate::amdgpu_dmub_boot::Error;

/// The command-line switch. On by default; `=0` opts out.
pub const OPTION: &str = "amdgpu.phoenix_native_display";

/// The `Stage::Late` initcall that runs a deferred handoff.
pub const INITCALL: &str = "amdgpu-phoenix-display";

/// `--initramfs-firmware` globs that stage the Phoenix set (every
/// `PHOENIX_FW` name, which is Linux's `MODULE_FIRMWARE` list for these IP
/// versions) into the initramfs. Quoted in `docs/BOOTING_ON_CACHYOS.md`;
/// a kernel test pins the two against each other.
pub const INITRAMFS_GLOBS: [&str; 5] = [
    "amdgpu/psp_13_0_4_*",
    "amdgpu/gc_11_0_1_*",
    "amdgpu/sdma_6_0_1.bin",
    "amdgpu/vcn_4_0_2.bin",
    "amdgpu/dcn_3_1_4_dmcub.bin",
];

/// Set by `amdgpu-usbc` when it leaves the start to [`INITCALL`].
static DEFERRED: AtomicBool = AtomicBool::new(false);

/// Whether `cmdline` leaves the native handoff on (the default;
/// `amdgpu.phoenix_native_display=0` opts out).
// Out of line: the parsed options stay out of `prepare`'s frame.
#[inline(never)]
pub fn enabled(cmdline: &str) -> bool {
    crate::amdgpu_rdna2::options::BootOptions::parse(cmdline).phoenix_native_display
}

/// The native graphics owner exclusively holds MP1 C2PMSG66/82/90.
/// Telemetry must not create a second command producer on that mailbox.
pub(crate) fn owns_graphics_mailbox(vid: u16, did: u16, cmdline: &str) -> bool {
    vid == crate::amdgpu::AMD_VENDOR
        && matches!(
            did,
            crate::amdgpu::PHOENIX_HAWKPOINT1 | crate::amdgpu::PHOENIX1 | crate::amdgpu::PHOENIX2
        )
        && enabled(cmdline)
        && crate::amdgpu_rdna2::options::BootOptions::parse(cmdline).accel
}

/// The blobs the handoff opens on `gpu`: its PSP image (named by MP0) and
/// its DMCUB (named by DCN). Phoenix: `amdgpu/psp_13_0_4_toc.bin` and
/// `amdgpu/dcn_3_1_4_dmcub.bin`. `None` when discovery names neither.
pub(crate) fn firmware(gpu: &AmdGpu) -> Option<[&'static str; 2]> {
    let (psp, _) = crate::amdgpu_platform::psp_image_name(gpu)?;
    let dmcub = crate::amdgpu_dmub::Firmware::name(gpu).ok()?;
    Some([psp, dmcub])
}

/// What `amdgpu-usbc` does with a display handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Not Phoenix: this gate does not apply.
    Other,
    /// Phoenix with the gate off (opted out): refused before any firmware is opened.
    Refused,
    /// Start now: the gate is on and the firmware is in the registry (or
    /// discovery names none, which the handoff refuses by itself).
    Now,
    /// The gate is on and the firmware is missing: request it after the
    /// rootfs firmware scan.
    AfterRootfs,
}

/// Decide the handoff for a `family` controller whose handoff firmware is
/// `names`; `held` says whether the registry already holds a name.
pub(crate) fn plan(
    family: Family,
    enabled: bool,
    names: Option<[&str; 2]>,
    held: impl Fn(&str) -> bool,
) -> Plan {
    if family != Family::Phoenix {
        return Plan::Other;
    }
    if !enabled {
        return Plan::Refused;
    }
    match names {
        Some(names) if !names.iter().all(|name| held(name)) => Plan::AfterRootfs,
        _ => Plan::Now,
    }
}

/// `amdgpu_platform::prepare`'s first step: refuse a Phoenix handoff the
/// command line opted out of.
pub(crate) fn gate(family: Family, enabled: bool) -> Result<(), Error> {
    if plan(family, enabled, None, |_| true) != Plan::Refused {
        return Ok(());
    }
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: native Phoenix display handoff is off ({OPTION}=1 enables it); \
         the boot framebuffer keeps the display"
    );
    Err(Error::Unsupported)
}

/// Called by `amdgpu-usbc` before it starts anything: `true` when the start
/// is left to [`INITCALL`].
pub(crate) fn defer_until_rootfs() -> bool {
    defer_with(narf_boot::args().raw())
}

pub(crate) fn defer_with(cmdline: &str) -> bool {
    let Some((family, names)) =
        crate::amdgpu::with_controller(|gpu| (gpu.chip.family, firmware(gpu)))
    else {
        return false;
    };
    // Consult the registry outside the controller lock. Starting with only
    // TOC/DMCUB would permanently miss graphics assets available on rootfs.
    let options = crate::amdgpu_rdna2::options::BootOptions::parse(cmdline);
    let graphics_held =
        !options.accel || graphics_ready(|name| narf_firmware::source_for(name).is_some());
    let held = |name: &str| graphics_held && narf_firmware::source_for(name).is_some();
    if plan(family, enabled(cmdline), names, held) != Plan::AfterRootfs {
        return false;
    }
    DEFERRED.store(true, Ordering::Release);
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: native Phoenix display handoff waits for /lib/firmware \
         (firmware not in the initramfs)"
    );
    true
}

/// Request each of `names` with `request` (which returns whether it
/// resolved), logging each outcome. Returns how many resolved.
pub(crate) fn fetch(
    names: Option<[&'static str; 2]>,
    mut request: impl FnMut(&str) -> Result<(), narf_firmware::FirmwareError>,
) -> usize {
    let mut found = 0;
    for name in names.into_iter().flatten() {
        match request(name) {
            Ok(()) => found += 1,
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: Phoenix display handoff firmware '{name}' unavailable: {error:?}"
                );
            }
        }
    }
    found
}

/// Whether every graphics source is staged, including Linux's sched MES
/// filename alternative. Presence is not structural validation or readiness.
pub(crate) fn graphics_ready(mut held: impl FnMut(&str) -> bool) -> bool {
    use crate::amdgpu_phoenix_firmware::Source;
    Source::ALL
        .into_iter()
        .all(|s| held(s.name()) || s == Source::Mes && held("amdgpu/gc_11_0_1_mes.bin"))
}

/// Resolve the complete graphics set after root mounting, outside GPU locks.
/// The immutable set's structural preflight remains the loader's job.
pub(crate) fn fetch_graphics(
    mut request: impl FnMut(&str) -> Result<(), narf_firmware::FirmwareError>,
) -> usize {
    use crate::amdgpu_phoenix_firmware::Source;
    let mut found = 0;
    for source in Source::ALL {
        let first = request(source.name());
        let result = match first {
            Err(narf_firmware::FirmwareError::NotFound) if source == Source::Mes => {
                request("amdgpu/gc_11_0_1_mes.bin")
            }
            other => other,
        };
        match result {
            Ok(()) => found += 1,
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: Phoenix graphics firmware '{}' unavailable: {error:?}",
                    source.name()
                );
            }
        }
    }
    found
}

/// [`INITCALL`]: the start `amdgpu-usbc` deferred, once the root filesystem
/// is mounted and scanned. Runs in `Stage::Late`, outside any executor poll
/// and with no lock held, so `request` may read the disk.
fn run_deferred() -> narf_init::InitResult {
    if !DEFERRED.swap(false, Ordering::AcqRel) {
        return narf_init::InitResult::NotPresent;
    }
    let auth = narf_firmware::trusted_loader_authority().and_then(|write| write.derive().ok());
    if let Some(auth) = auth {
        // Names are read under the controller lock; the requests run after
        // it is released.
        let names = crate::amdgpu::with_controller(firmware).flatten();
        fetch(names, |name| narf_firmware::request(name, &auth).map(drop));
        if crate::amdgpu_rdna2::options::BootOptions::parse(narf_boot::args().raw()).accel {
            fetch_graphics(|name| narf_firmware::request(name, &auth).map(drop));
        }
    }
    // Missing firmware makes the handoff refuse, and the start falls back
    // to the DAL attach exactly as it does without the gate.
    crate::amdgpu_usbc::bring_up()
}

/// Register [`INITCALL`]. `bare_main` calls this after
/// `narf_firmware::register_rootfs_scan_initcall()`: `Stage::Late` runs in
/// registration order, and this crate's [`crate::register_initcalls`] runs
/// before the root filesystem is mounted.
pub fn register_initcalls() {
    narf_init::register(narf_init::Stage::Late, INITCALL, run_deferred);
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_handoff_tests.rs"]
mod tests;
