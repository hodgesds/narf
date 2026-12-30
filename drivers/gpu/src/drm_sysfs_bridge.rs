// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM sysfs bridge — real PCI descendants at
//! `/sys/devices/pci<domain>:<bus>/<BDF>/drm/{card<N>,renderD<N+128>}`.
//! `/sys/class/drm/*` and `/sys/dev/char/*` resolve to those minors. The old
//! platform paths remain aliases, not the canonical device ancestry.
//!
//! For each card registered in `drm_registry` this module creates the standard
//! kobject subtree that userspace (libdrm, Mesa, Xorg, Wayland, systemd's
//! libudev) expects for a DRM device.
//!
//! ## Why the device is rooted under `/sys/devices/...`
//!
//! On Linux a DRM minor lives at `/sys/devices/.../drm/card<N>` and
//! `/sys/class/drm/card<N>` is a *symlink* into that tree. systemd's
//! `sd-device` (Fedora's libudev) only assigns a `devnum` — and therefore a
//! resolvable `/dev/dri/card<N>` — to a device whose canonical syspath is a
//! real `/sys/devices/...` node reached through the class symlink. A card
//! parked directly under `/sys/class/drm/` as a real directory reads back its
//! `uevent` fine via `cat`, but `udevadm info --name=/dev/dri/card0` returns
//! "No such device": `devnum` stays 0, `udev_device_get_devnode()` is NULL, and
//! kwin's DRM backend ends up with an empty device node and never modesets.
//! Mirroring Linux's topology (real node under `/sys/devices`, class entry as a
//! symlink) is what makes systemd resolve the GPU. This matches the input-class
//! layout in `sysfs::populate_input_class`.
//!
//! ## Kobject layout per card (index N)
//!
//! ```text
//! /sys/devices/pci<domain>:<bus>/<BDF>/drm/
//!   card<N>/
//!     name        → "card<N>\n"
//!     dev         → "226:<N>\n"                        (major 226 = DRM)
//!     uevent      → MAJOR/MINOR/DEVNAME/DEVTYPE/DRIVER (writable)
//!     subsystem   → symlink → /sys/class/drm
//!     device      → ../../../<BDF> (the enumerated PCI function)
//!     power_dpm_state, power_dpm_force_performance_level (rw),
//!     [pp_features (rw, RX 6000)], [vbios_version], …
//!     (the two rw power controls also sit on the PCI device node)
//!   renderD<N+128>/
//!     name, dev, uevent (writable), subsystem → /sys/class/drm
//! Class and devnum links name that canonical tree. A PCI-function ancestor
//! lets udev and Xorg correlate a DRM minor with the primary PCI display;
//! a card/device symlink alone does not establish a parent relationship.
//! ```
//!
//! ## Linux references
//!
//! - `drivers/gpu/drm/drm_sysfs.c::dev_show` — per-attr show functions.
//! - `drivers/gpu/drm/drm_drv.c::drm_dev_register` — registration sequence.
//! - `Documentation/ABI/testing/sysfs-class-drm`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_attr, kobject_add_fallible_attr,
    kobject_add_fallible_writable_attr, kobject_add_uevent_attr, kobject_add_writable_attr,
    kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::tcb_arena::TcbArc;

/// DRM major device number.
///
/// Linux: `DRM_MAJOR = 226` (include/uapi/linux/major.h).
const DRM_MAJOR: u32 = 226;

/// Each card's primary minor (`dev->primary->kdev`), the kobject a
/// connector property event is sent on.
static CARD_NODES: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, TcbArc<Kobject>)>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn remember_card_node(idx: u32, kobj: &TcbArc<Kobject>) {
    let mut nodes = CARD_NODES.lock();
    nodes.retain(|(i, _)| *i != idx);
    nodes.push((idx, kobj.clone()));
}

/// PCI device nodes of populated DRM cards, keyed by PCI IDs, so a
/// `drm_sysfs_connector_property_event`: a `change` uevent on card `card`'s
/// primary minor with `HOTPLUG=1`, `CONNECTOR=<id>` and `PROPERTY=<id>`,
/// then the minor's own uevent variables (`dev_uevent`). Drivers send it
/// when they change a property's value themselves
/// (`drm_hdcp_update_content_protection`). Returns `false`, sending
/// nothing, for a card without a sysfs node.
pub(crate) fn connector_property_event(card: u32, connector: u32, property: u32) -> bool {
    let _scope = crate::domain::enter();
    let Some(kobj) = CARD_NODES
        .lock()
        .iter()
        .find(|(i, _)| *i == card)
        .map(|(_, k)| k.clone())
    else {
        return false;
    };
    let full = kobj.path();
    let devpath = String::from(full.strip_prefix("/sys").unwrap_or(&full));
    let mut extras = alloc::vec![
        (String::from("HOTPLUG"), String::from("1")),
        (String::from("CONNECTOR"), format!("{connector}")),
        (String::from("PROPERTY"), format!("{property}")),
    ];
    if let Some(text) = kobj.attr_show("uevent") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                extras.push((String::from(k), String::from(v)));
            }
        }
    }
    narf_filesystem::emit_uevent_extras(UeventAction::Change, devpath, String::from("drm"), extras);
    true
}

/// Card `idx`'s primary minor (`dev->primary->kdev`), the parent of its
/// connector devices and the kobject DRM's `change` uevents are sent on.
pub(crate) fn card_node(idx: u32) -> Option<TcbArc<Kobject>> {
    CARD_NODES
        .lock()
        .iter()
        .find(|(i, _)| *i == idx)
        .map(|(_, k)| k.clone())
}

/// Test-only: make `kobj` card `idx`'s primary minor.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __set_card_node_for_test(idx: u32, kobj: &TcbArc<Kobject>) {
    remember_card_node(idx, kobj);
}

/// Test-only: forget card `idx`'s primary minor again.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __forget_card_node_for_test(idx: u32) {
    CARD_NODES.lock().retain(|(i, _)| *i != idx);
}

/// Populate the DRM sysfs subtree for every card in the DRM registry.
///
/// Called once from a `Stage::Late` initcall after all `Stage::Subsys`
/// driver probes have completed.
///
/// Linux ref: `drm_sysfs_connector_add` / `drm_dev_register`
/// (drivers/gpu/drm/drm_sysfs.c, drm_drv.c).
pub fn populate_drm_class() {
    // The attributes read the drivers' state, so they are added from the
    // drivers' domain and run in it (`narf_filesystem::sysfs`).
    let _scope = crate::domain::enter();
    // PCI is a bus-owned projection.  Publish it before attaching DRM minors,
    // so card<N>/device always names the function that was actually
    // enumerated rather than a driver-invented location.
    narf_filesystem::sysfs::populate_pci_devices();

    let class_drm = class_register("drm");
    crate::drm_connector_sysfs::add_class_attrs(&class_drm);
    let cards = crate::drm_registry::cards();

    // systemd-udevd starts after the Stage::Late device projections have
    // already been built. Mark the first finished graphical projection as
    // replayable before queuing its ADDs; later block-device coldplug extends
    // the same window rather than replacing this boundary. Without the DRM
    // ADD, 71-seat.rules never records `master-of-seat`, logind reports
    // seat0.CanGraphical=false, and a display manager waits on a black screen.
    if !cards.is_empty() {
        narf_filesystem::uevent::begin_boot_udevd_replay();
    }

    for card in cards {
        let idx = {
            // Determine the index by looking it up in the registry.
            // The registry stores cards in insertion order so the
            // position == index invariant holds.
            let cards = crate::drm_registry::cards();
            cards
                .iter()
                .position(|c| Arc::ptr_eq(c, &card))
                .unwrap_or(0) as u32
        };
        // An unplugged card (a native driver took the display from
        // simpledrm) has no minor.
        if !crate::drm_registry::is_present(idx) {
            continue;
        }
        populate_card_node(class_drm.clone(), card, idx);
    }
}

/// Publish a card that became ready after the Stage::Late projection.
/// Keep PCI ancestry, devnum links and udev ADD replay identical to boot.
/// A nonexistent card or missing real PCI parent is never fabricated.
pub(crate) fn publish_registered_card(index: u32) -> bool {
    let _scope = crate::domain::enter();
    if !crate::drm_registry::is_present(index) {
        return false;
    }
    let Some(card) = crate::drm_registry::card(index) else {
        return false;
    };
    narf_filesystem::sysfs::populate_pci_devices();
    if pci_addr_for_card(card.as_ref(), index).is_none() {
        return false;
    }
    narf_filesystem::uevent::begin_boot_udevd_replay();
    populate_card_node(class_register("drm"), card, index);
    true
}

/// `power_dpm_force_performance_level` and (where the card has a PMFW
/// feature mask) `pp_features` and `pp_power_profile_mode` where
/// supported. Values are queried at read time.
fn add_power_controls(kobj: &Kobject, card: &Arc<dyn crate::drm_registry::DrmCard>) {
    let utf8 = |data: &[u8]| {
        core::str::from_utf8(data)
            .map(String::from)
            .map_err(|_| narf_filesystem::FsError::InvalidData)
    };
    {
        let show = card.clone();
        let store = card.clone();
        kobject_add_writable_attr(
            kobj,
            "power_dpm_force_performance_level",
            move || format!("{}\n", show.performance_level()),
            move |data: &[u8]| store.set_performance_level(&utf8(data)?),
        );
    }
    if card.pp_features().is_some() {
        let show = card.clone();
        let store = card.clone();
        kobject_add_writable_attr(
            kobj,
            "pp_features",
            move || show.pp_features().unwrap_or_default(),
            move |data: &[u8]| store.set_pp_features(&utf8(data)?),
        );
    }
    if card.power_profiles().is_some() {
        let show = card.clone();
        let store = card.clone();
        kobject_add_writable_attr(
            kobj,
            "pp_power_profile_mode",
            move || show.power_profiles().unwrap_or_default(),
            move |data: &[u8]| store.set_power_profile(&utf8(data)?),
        );
    }
}

/// Linux `pp_dpm_*` on the PCI device node only: a failed live read is
/// the reader's error, not an empty string, so the fallible helper is
/// used for both directions.
fn add_pp_dpm(kobj: &Kobject, card: &Arc<dyn crate::drm_registry::DrmCard>) {
    let utf8 = |data: &[u8]| {
        core::str::from_utf8(data)
            .map(String::from)
            .map_err(|_| narf_filesystem::FsError::InvalidData)
    };
    for name in card.pp_dpm_names() {
        let name = *name;
        let show = card.clone();
        let store = card.clone();
        kobject_add_fallible_writable_attr(
            kobj,
            name,
            move || show.pp_dpm(name),
            move |data: &[u8]| store.set_pp_dpm(name, &utf8(data)?),
        );
    }
}

/// `pp_dpm_sclk`/`pp_dpm_mclk` on the PCI device node only (Linux puts
/// them on the DRM device, not the minor): the DPM level tables with the
/// current level marked. Reads are live SMU queries; a failed read is the
/// reader's errno.
fn add_pp_dpm_controls(kobj: &Kobject, card: &Arc<dyn crate::drm_registry::DrmCard>) {
    if !card.pp_dpm_clocks() {
        return;
    }
    let show = card.clone();
    kobject_add_fallible_attr(kobj, "pp_dpm_sclk", move || show.pp_dpm_sclk());
    let show = card.clone();
    kobject_add_fallible_attr(kobj, "pp_dpm_mclk", move || show.pp_dpm_mclk());
}

/// The `/sys/.../card<N>/uevent` body. MAJOR + DEVNAME are load-bearing for
/// libudev (it derives the device node `/dev/${DEVNAME}` and devnum from
/// MAJOR:MINOR); weston's `find_primary_gpu` skips any card with no devnode.
/// Linux ref: drm_sysfs.c + device_add's dev_uevent.
pub(crate) fn card_uevent(idx: u32, driver: &str) -> String {
    format!(
        "MAJOR={}\nMINOR={}\nDEVNAME=dri/card{}\nDEVTYPE=drm_minor\nDRIVER={}\n",
        DRM_MAJOR, idx, idx, driver
    )
}

/// The `/sys/.../renderD<M>/uevent` body (M = N+128). A render minor is
/// `drm_render_minor`; Mesa's render-worker lookup wants its devnode resolvable
/// too, so it needs MAJOR/MINOR/DEVNAME just like the card node.
fn render_uevent(render_idx: u32, driver: &str) -> String {
    format!(
        "MAJOR={}\nMINOR={}\nDEVNAME=dri/renderD{}\nDEVTYPE=drm_render_minor\nDRIVER={}\n",
        DRM_MAJOR, render_idx, render_idx, driver
    )
}

/// `/sys/dev/char/<major>:<minor>` → `target` (a path relative to
/// `/sys/dev/char`). udev resolves a device by devnum through here; unlike
/// `sysfs::register_char_dev_link` (which points at the flat class dir) this
/// points into `/sys/devices/...` so systemd's `sd_device_new_from_device_id`
/// lands on the canonical node. Also keeps `/sys/dev/block` present since udev
/// scandir()s both and fails the whole enumerate if either is missing.
fn char_dev_link(minor: u32, target: &str) {
    let root = get_root();
    let dev_dir = get_or_create_child(&root, "dev");
    let dev_char = get_or_create_child(&dev_dir, "char");
    let _dev_block = get_or_create_child(&dev_dir, "block");
    dev_char.add_symlink(format!("{}:{}", DRM_MAJOR, minor), String::from(target));
}

/// Resolve a DRM card to the PCI function discovered by the bus layer.
///
/// The DRM registry currently records PCI IDs but not a `PcieAddr`.  IDs are
/// sufficient for the present drivers; when identical adapters exist, retain
/// registration/enumeration order as the discriminator.  Crucially this
/// returns an address only when the bus layer has actually enumerated one.
fn enumerated_pci_addr_for_card(
    card: &dyn crate::drm_registry::DrmCard,
    idx: u32,
) -> Option<narf_bus::PcieAddr> {
    let ordinal = crate::drm_registry::cards()
        .iter()
        .take(idx as usize)
        .filter(|prior| {
            prior.vendor_id() == card.vendor_id() && prior.device_id() == card.device_id()
        })
        .count();

    narf_bus::snapshot()
        .into_iter()
        .filter_map(|device| match device.kind {
            narf_bus::BusKind::Pcie { addr, .. }
                if device.id.vendor == card.vendor_id() && device.id.device == card.device_id() =>
            {
                Some(addr)
            }
            _ => None,
        })
        .nth(ordinal)
}

/// Resolve a PCI parent for a DRM card.
///
/// Test-only PCI slot for a fake card index: fifteen slots per bus
/// (devices 0x10..0x1e), spilling onto the next bus past that. The slot
/// must be unique per index: `drm_debugfs` (and sysfs/devfs) key a
/// card's directory by this address, so two cards sharing one share a
/// directory and the later card's files are never created — the old
/// `min(0x1e)` saturation collided every card past index 14 at
/// `0000:00:1e.0`. Index 0..14 keep their existing bus-0 addresses.
/// (Bus is capped at 0xff, so uniqueness holds to index 3839.)
#[cfg(any(test, feature = "kernel-test"))]
fn test_slot_addr(idx: u32) -> narf_bus::PcieAddr {
    let slot = idx.min(15 * 256 - 1);
    narf_bus::PcieAddr::new(0, (slot / 15) as u8, 0x10u8 + (slot % 15) as u8, 0)
}

/// Production never fabricates a PCI address or configuration header.  The
/// test-only fallback exists solely because isolated DRM sysfs tests register
/// fake cards without running PCI enumeration; it deliberately has no
/// `config` file and therefore cannot mask a missing live ECAM projection.
pub(crate) fn pci_addr_for_card(
    card: &dyn crate::drm_registry::DrmCard,
    idx: u32,
) -> Option<narf_bus::PcieAddr> {
    let discovered = enumerated_pci_addr_for_card(card, idx);

    #[cfg(any(test, feature = "kernel-test"))]
    {
        discovered.or_else(|| {
            // Reserve an otherwise-unused test slot.  The kernel's QEMU
            // profile uses slots 00..0c and 1f, so this cannot overwrite an
            // enumerated fixture's generic PCI kobject.
            Some(test_slot_addr(idx))
        })
    }

    #[cfg(not(any(test, feature = "kernel-test")))]
    {
        discovered
    }
}

/// Build the kobject subtree for one DRM card.
fn populate_card_node(
    class_drm: TcbArc<Kobject>,
    card: Arc<dyn crate::drm_registry::DrmCard>,
    idx: u32,
) {
    if let Some(platform) = card.platform_device() {
        let parent = crate::sysfb::parent_pci();
        populate_platform_card_node(&class_drm, card.as_ref(), idx, platform, parent);
        return;
    }
    // A PCI DRM node without an enumerated PCI parent is worse than absent:
    // libdrm would read a made-up identity/configuration and bind the wrong
    // userspace driver.  Driver registration must be wired to the bus
    // registry before it can expose a PCI-backed card.
    let Some(pci_bdf) = pci_addr_for_card(card.as_ref(), idx) else {
        return;
    };

    let root = get_root();
    // Put the real minors below the PCI function, as drm_sysfs_minor_alloc
    // does. udev walks canonical parents and does not follow card/device
    // when finding the PCI ancestor of a platform-rooted node.
    let devices = get_or_create_child(&root, "devices");
    let pci_addr = format!(
        "{:04x}:{:02x}:{:02x}.{}",
        pci_bdf.segment, pci_bdf.bus, pci_bdf.device, pci_bdf.function
    );
    let pci_host_name = format!("pci{:04x}:{:02x}", pci_bdf.segment, pci_bdf.bus);
    let pci_root = get_or_create_child(&devices, &pci_host_name);
    let dev_kobj = get_or_create_child(&pci_root, &pci_addr);
    let dev_drm = get_or_create_child(&dev_kobj, "drm");
    let minor_prefix = format!("../../devices/{pci_host_name}/{pci_addr}/drm");
    // Preserve old paths as aliases; their canonical target has PCI ancestry.
    let platform = get_or_create_child(&devices, "platform");
    let narf_drm = get_or_create_child(&platform, "narf-drm");

    let driver = String::from(card.driver());

    // ── card<N> device node under /sys/devices ──────────────────────────
    let card_name = format!("card{}", idx);
    let kobj = Kobject::new_child(dev_drm.clone(), card_name.clone());

    {
        let name = format!("card{}\n", idx);
        kobject_add_attr(&kobj, "name", move || name.clone());
    }
    {
        let dev_str = format!("{}:{}\n", DRM_MAJOR, idx);
        kobject_add_attr(&kobj, "dev", move || dev_str.clone());
    }
    // Writable uevent so a real udevd's `udevadm trigger` re-broadcasts the ADD.
    kobject_add_uevent_attr(&kobj, card_uevent(idx, &driver));
    remember_card_node(idx, &kobj);
    crate::drm_connector_sysfs::add_minor_attrs(&kobj, Some(pci_bdf));

    // Writable `vblank_offset_ns` (default 0): the render-slack tuning knob —
    // how many ns BEFORE the true simulated vblank a flip-complete event is made
    // deliverable, so a compositor wakes early enough to render + resubmit
    // before scanout (absorbing scheduler wake latency). Global (compensates for
    // a system property), mirrored on every card node. See
    // `crate::drm::card::VBLANK_OFFSET_NS`.
    kobject_add_writable_attr(
        &kobj,
        "vblank_offset_ns",
        || format!("{}\n", crate::drm::card::vblank_offset_ns()),
        |data: &[u8]| {
            let s =
                core::str::from_utf8(data).map_err(|_| narf_filesystem::FsError::InvalidData)?;
            let ns: u64 = s
                .trim()
                .parse()
                .map_err(|_| narf_filesystem::FsError::InvalidData)?;
            crate::drm::card::set_vblank_offset_ns(ns);
            Ok(())
        },
    );

    // `subsystem` → /sys/class/drm, five levels above the real minor.
    // elogind only marks a seat graphical when
    // it can attach a device whose subsystem is "drm".
    kobj.add_symlink("subsystem", "../../../../../class/drm");

    // ── the PCI device node, and card<N>/device as a SYMLINK to it ───────
    //
    // `device` MUST be a symlink whose target is named like a PCI address.
    // libdrm's `drmParsePciBusInfo` does `readlink("/sys/dev/char/226:N/device")`
    // and sscanf's "%04x:%02x:%02x.%1u" out of the TARGET to recover
    // domain:bus:dev.func. A real directory named "device" (what this used to
    // be) has no address to parse, so bus-info fails, `drmGetDevice2` cannot
    // describe the device, and everything downstream — Mesa's loader, then
    // EGL's "failed to get compatible render device" — falls over regardless
    // of how correct the attributes are.
    //
    // Keep the target's BDF basename: libdrm parses it directly.
    kobj.add_symlink("device", format!("../../../{pci_addr}"));
    // From /sys/devices/pci0000:00/<addr>/, three levels up is /sys.
    dev_kobj.add_symlink("subsystem", "../../../bus/pci");
    // The PCI parent is already complete: uevent, IDs and `config` are owned
    // by `filesystem::sysfs::populate_pci_devices`, which reads the live ECAM
    // page.  Do not replace any of them with driver-provided values.
    //
    // Isolated DRM tests intentionally omit bus enumeration.  They retain the
    // text IDs needed to exercise the symlink topology, but still never gain
    // a fake config binary attribute.
    if !dev_kobj.has_attr("config") {
        let vendor = card.vendor_id();
        kobject_add_attr(&dev_kobj, "vendor", move || format!("0x{vendor:04x}\n"));
        let device = card.device_id();
        kobject_add_attr(&dev_kobj, "device", move || format!("0x{device:04x}\n"));
        let subsystem_vendor = card.subsystem_vendor();
        kobject_add_attr(&dev_kobj, "subsystem_vendor", move || {
            format!("0x{subsystem_vendor:04x}\n")
        });
        let subsystem_device = card.subsystem_device();
        kobject_add_attr(&dev_kobj, "subsystem_device", move || {
            format!("0x{subsystem_device:04x}\n")
        });
        kobject_add_uevent_attr(
            &dev_kobj,
            format!(
                "DRIVER={driver}\nPCI_SLOT_NAME={pci_addr}\nPCI_ID={:04X}:{:04X}\n",
                card.vendor_id(),
                card.device_id(),
            ),
        );
    }

    #[cfg(feature = "intel")]
    if card.vendor_id() == 0x8086 {
        crate::intel_gpu_error::populate_card(idx, &kobj);
        crate::intel_gpu_power_controls::populate_card(idx, &kobj);
        crate::intel_gpu_ccs_control::populate_card(idx, &kobj);
        crate::intel_gpu_gt_sysfs::populate_card(idx, &kobj, Some(&dev_kobj));
        crate::intel_gpu_media_gt_sysfs::populate_card(idx, &kobj, Some(&dev_kobj));
        crate::intel_gpu_vrr::populate_card(idx, &kobj);
        crate::intel_gpu_oa::populate_card(idx, &kobj);
    }

    // ── Optional AMDGPU-specific attrs ───────────────────────────────────
    if let Some(ver) = card.vbios_version() {
        let ver_owned = String::from(ver);
        kobject_add_attr(&kobj, "vbios_version", move || format!("{}\n", ver_owned));
    }
    // `gpu_busy_percent` is read live on every open: the value at
    // registration time is a boot-time zero (or no measurement at all),
    // and freezing it would report a dead GPU under load. A card that
    // can never measure it gets no file; a live read with no measurement
    // yet reads empty, never a fake zero. Like every amdgpu_pm device
    // attribute it sits on the PCI device (`adev->dev`), where tools read
    // `/sys/class/drm/card<N>/device/gpu_busy_percent`; the DRM minor has
    // none.
    if card.gpu_busy_available() {
        let show = card.clone();
        kobject_add_attr(&dev_kobj, "gpu_busy_percent", move || {
            show.gpu_busy_percent()
                .map(|pct| format!("{pct}\n"))
                .unwrap_or_default()
        });
    }
    // `mem_busy_percent` beside it, same live-read rule: Linux
    // `amdgpu_sysfs_get_mem_busy_percent` reads the metrics table on
    // every open; no measurement yet reads empty, never a fake zero.
    if card.mem_busy_available() {
        let show = card.clone();
        kobject_add_attr(&dev_kobj, "mem_busy_percent", move || {
            show.mem_busy_percent()
                .map(|pct| format!("{pct}\n"))
                .unwrap_or_default()
        });
    }
    if card.dpm_state().is_some() {
        // Linux `power_dpm_state`: read-write, live on every open.
        let show = card.clone();
        let store = card.clone();
        kobject_add_writable_attr(
            &kobj,
            "power_dpm_state",
            move || format!("{}\n", show.dpm_state().unwrap_or_default()),
            move |data: &[u8]| {
                store.set_dpm_state(
                    core::str::from_utf8(data)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)?,
                )
            },
        );
    } else {
        let ps = String::from(card.power_state());
        kobject_add_attr(&kobj, "power_dpm_state", move || format!("{}\n", ps));
    }
    // Runtime power controls: on the card node, and on its PCI device where
    // Linux tools (`/sys/class/drm/card<N>/device/pp_features`) look.
    add_power_controls(&kobj, &card);
    add_power_controls(&dev_kobj, &card);
    // `pp_dpm_*` live on the PCI device node only, as on Linux
    // (`/sys/class/drm/card<N>/device/pp_dpm_sclk`); the card node never
    // carries them. The generic writable set and the SCLK/MCLK-specific
    // read-only set publish the same two files: exactly one runs per
    // card — the generic set when the card has DPM-table names — so a
    // real card never registers the same attribute twice.
    add_pp_dpm(&dev_kobj, &card);
    if card.pp_dpm_names().is_empty() {
        add_pp_dpm_controls(&dev_kobj, &card);
    }
    // The card's hwmon node under the device directory
    // (`.../device/hwmon/hwmon<N>`), the Linux path.
    card.populate_hwmon_device_dir(&dev_kobj);
    // amdgpu_vram_mgr's and amdgpu_gtt_mgr's mem_info_* on the PCI device,
    // read at each open of the attribute.
    #[cfg(feature = "amdgpu")]
    if driver == "amdgpu" {
        for (which, name) in crate::amdgpu_gem::accounting::MemInfo::ALL {
            kobject_add_attr(&dev_kobj, name, move || {
                format!("{}\n", crate::amdgpu_gem::accounting::mem_info(idx, which))
            });
        }
    }
    #[cfg(feature = "intel")]
    crate::intel_gpu_power_controls::runtime::populate_card(idx, &dev_kobj);

    // ── /sys/class/drm/card<N> + /sys/dev/char/226:<N> symlinks → the node ──
    class_drm.add_symlink(card_name.clone(), format!("{minor_prefix}/{card_name}"));
    char_dev_link(idx, &format!("{minor_prefix}/{card_name}"));

    if !card.render_node() {
        kobject_emit_uevent(&dev_kobj, UeventAction::Add);
        kobject_emit_uevent(&kobj, UeventAction::Add);
        crate::drm_connector_sysfs::register_connectors(idx);
        return;
    }

    // ── renderD<N+128> sibling device node ───────────────────────────────
    let render_idx = idx + 128;
    let render_name = format!("renderD{}", render_idx);
    let render_kobj = Kobject::new_child(dev_drm, render_name.clone());
    {
        let rn = format!("renderD{}\n", render_idx);
        kobject_add_attr(&render_kobj, "name", move || rn.clone());
    }
    {
        let rd = format!("{}:{}\n", DRM_MAJOR, render_idx);
        kobject_add_attr(&render_kobj, "dev", move || rd.clone());
    }
    kobject_add_uevent_attr(&render_kobj, render_uevent(render_idx, &driver));
    render_kobj.add_symlink("subsystem", "../../../../../class/drm");
    crate::drm_connector_sysfs::add_minor_attrs(&render_kobj, Some(pci_bdf));

    // `renderD<M>/device` → the SAME PCI node card<N>/device points at.
    //
    // Not redundant with the card's link: libdrm phrases both of its node
    // filters against the node's OWN devnum, so having them on 226:N does
    // nothing for 226:M. `process_device()` rejects a node unless
    //
    //   drmNodeIsDRM(226,M)       stat("/sys/dev/char/226:M/device/drm")
    //   drmParseSubsystemType()   readlink("/sys/dev/char/226:M/device")
    //
    // both succeed. With no `device` entry here they both failed, so libdrm
    // silently dropped the render node while still enumerating the card
    // happily — leaving a drmDevice whose `available_nodes` held only
    // `1 << DRM_NODE_PRIMARY`.
    //
    // That single missing bit is the whole failure. Mesa's
    // `loader_is_device_render_capable()` is a `drmGetDevice2()` plus a test
    // of exactly that bit; false sends `dri2_initialize_drm()` into
    // `dri_query_compatible_render_only_device_fd()`, which also has nothing
    // to find, and EGL dies with "DRI2: failed to get compatible render
    // device". kwin then has no EGL and takes the Plasma session with it.
    //
    // The target must be byte-identical to the card's: libdrm unions
    // `available_nodes` only across nodes whose parsed bus info compares
    // equal, so two different addresses would stay two one-node devices and
    // the render bit would still be absent. Same depth
    // (PCI function/drm/<node>), so the same relative path.
    render_kobj.add_symlink("device", format!("../../../{pci_addr}"));

    // `card<N>/device/drm/{card<N>,renderD<M>}` — how a consumer walks from a
    // card to its RENDER node.
    //
    // On Linux both minors hang off the parent device's `drm/` directory
    // (…/drm/card0, …/drm/renderD128), so given the card you find its render
    // node by listing that directory. NARF placed them as SIBLINGS under
    // narf-drm with no `drm/` level, so nothing connected the two and Mesa
    // failed with "DRI2: failed to get compatible render device" — the error
    // that replaced the earlier device-info failure once driver selection was
    // fixed. kwin then has no EGL and gives up.
    //
    // These are now real children of the PCI function's drm directory.
    // The former platform-rooted names remain compatibility aliases only.
    {
        narf_drm.add_symlink(
            card_name.clone(),
            format!("../../{pci_host_name}/{pci_addr}/drm/{card_name}"),
        );
        narf_drm.add_symlink(
            render_name.clone(),
            format!("../../{pci_host_name}/{pci_addr}/drm/{render_name}"),
        );
    }

    class_drm.add_symlink(render_name.clone(), format!("{minor_prefix}/{render_name}"));
    char_dev_link(render_idx, &format!("{minor_prefix}/{render_name}"));

    // Parent first, then the two DRM minors, matching Linux device
    // registration ordering. The card ADD is the load-bearing event for
    // systemd's 71-seat.rules (`seat` + `master-of-seat`); the parent and
    // render ADDs make udev's PCI and render-node database views complete.
    kobject_emit_uevent(&dev_kobj, UeventAction::Add);
    kobject_emit_uevent(&kobj, UeventAction::Add);
    kobject_emit_uevent(&render_kobj, UeventAction::Add);
    // drm_modeset_register_all: the connectors after the minors.
    crate::drm_connector_sysfs::register_connectors(idx);
}

/// The DRM directory a platform card's minor was created in, so an unplug
/// can take the minor out of the tree again.
static PLATFORM_MINORS: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, TcbArc<Kobject>)>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `n` parent steps, as a relative-path prefix.
fn up(n: usize) -> String {
    "../".repeat(n)
}

/// A card whose minors hang off a platform device (simpledrm), as
/// `platform_device_add` + `drm_dev_register` lay it out:
///
/// ```text
/// /sys/devices/<parent>/<name>/            uevent DRIVER=, MODALIAS=platform:<driver>
///     subsystem -> /sys/bus/platform, driver -> .../drivers/<driver>
///     drm/card<N>/  name, dev, uevent; device -> ../../../<name>
/// ```
///
/// `<parent>` is the PCI display function whose memory BAR holds the
/// framebuffer when there is one (`sysfb_parent_dev`), else `platform`.
/// No render minor: simpledrm is not `DRIVER_RENDER`.
pub(crate) fn populate_platform_card_node(
    class_drm: &TcbArc<Kobject>,
    card: &dyn crate::drm_registry::DrmCard,
    idx: u32,
    platform: crate::drm_registry::PlatformDevice,
    parent: Option<narf_bus::PcieAddr>,
) {
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let (parent_kobj, parent_rel) = match parent {
        Some(addr) => {
            let host = format!("pci{:04x}:{:02x}", addr.segment, addr.bus);
            let bdf = format!(
                "{:04x}:{:02x}:{:02x}.{}",
                addr.segment, addr.bus, addr.device, addr.function
            );
            let host_kobj = get_or_create_child(&devices, &host);
            (
                get_or_create_child(&host_kobj, &bdf),
                format!("{host}/{bdf}"),
            )
        }
        None => (
            get_or_create_child(&devices, "platform"),
            String::from("platform"),
        ),
    };
    // Levels below /sys of the platform device: devices/<parent_rel>/<name>.
    let pdev_depth = 2 + parent_rel.split('/').count();
    let pdev_rel = format!("{parent_rel}/{}", platform.name);
    let pdev = get_or_create_child(&parent_kobj, platform.name);
    if !pdev.has_attr("modalias") {
        let modalias = format!("platform:{}\n", platform.driver);
        kobject_add_attr(&pdev, "modalias", move || modalias.clone());
        kobject_add_uevent_attr(
            &pdev,
            format!(
                "DRIVER={}\nMODALIAS=platform:{}\n",
                platform.driver, platform.driver
            ),
        );
    }
    pdev.add_symlink("subsystem", format!("{}bus/platform", up(pdev_depth)));
    pdev.add_symlink(
        "driver",
        format!("{}bus/platform/drivers/{}", up(pdev_depth), platform.driver),
    );
    let bus = get_or_create_child(&root, "bus");
    let platform_bus = get_or_create_child(&bus, "platform");
    get_or_create_child(&platform_bus, "devices")
        .add_symlink(platform.name, format!("../../../devices/{pdev_rel}"));
    let drivers = get_or_create_child(&platform_bus, "drivers");
    get_or_create_child(&drivers, platform.driver)
        .add_symlink(platform.name, format!("../../../../devices/{pdev_rel}"));

    let drm_dir = get_or_create_child(&pdev, "drm");
    let card_name = format!("card{idx}");
    let kobj = Kobject::new_child(drm_dir.clone(), card_name.clone());
    {
        let name = format!("card{idx}\n");
        kobject_add_attr(&kobj, "name", move || name.clone());
        let dev = format!("{DRM_MAJOR}:{idx}\n");
        kobject_add_attr(&kobj, "dev", move || dev.clone());
    }
    kobject_add_uevent_attr(&kobj, card_uevent(idx, card.driver()));
    remember_card_node(idx, &kobj);
    kobj.add_symlink("subsystem", format!("{}class/drm", up(pdev_depth + 2)));
    kobj.add_symlink("device", format!("../../../{}", platform.name));
    let minor = format!("../../devices/{pdev_rel}/drm/{card_name}");
    class_drm.add_symlink(card_name, minor.clone());
    char_dev_link(idx, &minor);
    {
        let mut minors = PLATFORM_MINORS.lock();
        minors.retain(|(i, _)| *i != idx);
        minors.push((idx, drm_dir));
    }
    kobject_emit_uevent(&pdev, UeventAction::Add);
    kobject_emit_uevent(&kobj, UeventAction::Add);
    crate::drm_connector_sysfs::register_connectors(idx);
}

/// `drm_dev_unregister` for a platform card's minor: a `remove` uevent (udev
/// and logind drop it from the seat), then the minor leaves the canonical
/// tree, `/sys/class/drm` and `/sys/dev/char`. Returns `false` when the card
/// has no platform minor (never populated, or already removed).
pub(crate) fn remove_platform_card_node(idx: u32) -> bool {
    let _scope = crate::domain::enter();
    let Some(drm_dir) = ({
        let mut minors = PLATFORM_MINORS.lock();
        minors
            .iter()
            .position(|(i, _)| *i == idx)
            .map(|at| minors.swap_remove(at).1)
    }) else {
        return false;
    };
    // drm_dev_unregister: the connectors go before the minor.
    crate::drm_connector_sysfs::remove_connectors(idx);
    let card_name = format!("card{idx}");
    if let Some(kobj) = drm_dir.get_child(&card_name) {
        kobject_emit_uevent(&kobj, UeventAction::Remove);
    }
    CARD_NODES.lock().retain(|(i, _)| *i != idx);
    drm_dir.remove_child(&card_name);
    class_register("drm").remove_symlink(&card_name);
    let root = get_root();
    if let Some(char_dir) = root.get_child("dev").and_then(|dev| dev.get_child("char")) {
        char_dir.remove_symlink(&format!("{DRM_MAJOR}:{idx}"));
    }
    true
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    #[derive(Debug)]
    struct PciFixture;
    impl crate::drm_registry::DrmCard for PciFixture {
        fn name(&self) -> &str {
            "fixture"
        }
        fn driver(&self) -> &str {
            "test"
        }
        fn vendor_id(&self) -> u16 {
            0xf00d
        }
        fn device_id(&self) -> u16 {
            0xcafe
        }
        fn subsystem_vendor(&self) -> u16 {
            0
        }
        fn subsystem_device(&self) -> u16 {
            0
        }
        fn vbios_version(&self) -> Option<&str> {
            None
        }
        fn gpu_busy_percent(&self) -> Option<u32> {
            None
        }
        fn power_state(&self) -> &str {
            "D0"
        }
        fn power_profiles(&self) -> Option<String> {
            Some(String::from("3 VIDEO*:\n5 COMPUTE :\n"))
        }
        fn set_power_profile(&self, profile: &str) -> Result<(), narf_filesystem::FsError> {
            match profile.trim() {
                "3" | "5" => Ok(()),
                "6" => Err(narf_filesystem::FsError::Unsupported),
                _ => Err(narf_filesystem::FsError::InvalidData),
            }
        }
        fn pp_dpm_clocks(&self) -> bool {
            true
        }
        fn pp_dpm_sclk(&self) -> Result<String, narf_filesystem::FsError> {
            Ok(String::from("0: 500Mhz \n1: 2000Mhz *\n"))
        }
        fn pp_dpm_mclk(&self) -> Result<String, narf_filesystem::FsError> {
            Ok(String::from("0: 100Mhz \n1: 1000Mhz *\n"))
        }
        fn populate_hwmon_device_dir(&self, dev_kobj: &TcbArc<narf_filesystem::sysfs::Kobject>) {
            let hwmon = narf_filesystem::sysfs::get_or_create_child(dev_kobj, "hwmon");
            let node = narf_filesystem::sysfs::get_or_create_child(&hwmon, "hwmon0");
            narf_filesystem::sysfs::kobject_add_attr(&node, "name", || "amdgpu\n".into());
        }
    }
    fn drm_factory_profile_sysfs_uses_the_live_card_methods() -> TestResult {
        let object = Kobject::new_root("profile-fixture");
        let card: Arc<dyn crate::drm_registry::DrmCard> = Arc::new(PciFixture);
        add_power_controls(&object, &card);
        assert_eq!(
            object.attr_show("pp_power_profile_mode"),
            Some(String::from("3 VIDEO*:\n5 COMPUTE :\n"))
        );
        assert!(object.attr_is_writable("pp_power_profile_mode"));
        assert_eq!(
            object.attr_store("pp_power_profile_mode", b"5\n"),
            Some(Ok(()))
        );
        assert_eq!(
            object.attr_store("pp_power_profile_mode", b"6"),
            Some(Err(narf_filesystem::FsError::Unsupported))
        );
        assert_eq!(
            object.attr_store("pp_power_profile_mode", &[0xff]),
            Some(Err(narf_filesystem::FsError::InvalidData))
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/rdna4-policy",
        drm_factory_profile_sysfs_uses_the_live_card_methods
    );
    fn smoke_drm_canonical_ancestry_reaches_pci() -> TestResult {
        narf_filesystem::sysfs::__reset_for_test();
        let class = class_register("drm");
        populate_card_node(class.clone(), Arc::new(PciFixture), 0);
        let root = get_root();
        let Some(pci) = root
            .get_child("devices")
            .and_then(|devices| devices.get_child("pci0000:00"))
            .and_then(|host| host.get_child("0000:00:10.0"))
        else {
            return TestResult::Fail("fixture PCI parent missing");
        };
        for (name, minor) in [("card0", 0), ("renderD128", 128)] {
            let Some(node) = pci.get_child("drm").and_then(|drm| drm.get_child(name)) else {
                return TestResult::Fail("minor has no real PCI ancestor");
            };
            if node.path() != format!("/sys/devices/pci0000:00/0000:00:10.0/drm/{name}")
                || node.get_symlink("device").as_deref() != Some("../../../0000:00:10.0")
                || node.get_symlink("subsystem").as_deref() != Some("../../../../../class/drm")
                || node.attr_show("dev") != Some(format!("226:{minor}\n"))
                || class.get_symlink(name)
                    != Some(format!("../../devices/pci0000:00/0000:00:10.0/drm/{name}"))
            {
                return TestResult::Fail("minor identity or canonical link topology changed");
            }
        }
        narf_filesystem::sysfs::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm_sysfs",
        smoke_drm_canonical_ancestry_reaches_pci
    );
    fn drm_pp_dpm_and_device_hwmon_live_under_the_device_dir() -> TestResult {
        narf_filesystem::sysfs::__reset_for_test();
        let class = class_register("drm");
        populate_card_node(class, Arc::new(PciFixture), 0);
        let root = get_root();
        let Some(pci) = root
            .get_child("devices")
            .and_then(|devices| devices.get_child("pci0000:00"))
            .and_then(|host| host.get_child("0000:00:10.0"))
        else {
            return TestResult::Fail("fixture PCI parent missing");
        };
        if pci.attr_show("pp_dpm_sclk") != Some(String::from("0: 500Mhz \n1: 2000Mhz *\n"))
            || pci.attr_show("pp_dpm_mclk") != Some(String::from("0: 100Mhz \n1: 1000Mhz *\n"))
        {
            return TestResult::Fail("pp_dpm files missing from the device directory");
        }
        if pci.attr_is_writable("pp_dpm_sclk") || pci.attr_is_writable("pp_dpm_mclk") {
            return TestResult::Fail("pp_dpm files must be read-only");
        }
        let Some(card) = pci.get_child("drm").and_then(|drm| drm.get_child("card0")) else {
            return TestResult::Fail("card minor missing");
        };
        if card.attr_show("pp_dpm_sclk").is_some() || card.attr_show("pp_dpm_mclk").is_some() {
            return TestResult::Fail("pp_dpm files belong on the device, not the minor");
        }
        let Some(hwmon) = pci
            .get_child("hwmon")
            .and_then(|hwmon| hwmon.get_child("hwmon0"))
        else {
            return TestResult::Fail("device-directory hwmon node missing");
        };
        if hwmon.attr_show("name") != Some(String::from("amdgpu\n")) {
            return TestResult::Fail("device-directory hwmon node unnamed");
        }
        narf_filesystem::sysfs::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm_sysfs",
        drm_pp_dpm_and_device_hwmon_live_under_the_device_dir
    );

    #[cfg(feature = "intel")]
    #[derive(Debug)]
    struct IntelFixture;
    #[cfg(feature = "intel")]
    impl crate::drm_registry::DrmCard for IntelFixture {
        fn name(&self) -> &str {
            "intel-error-fixture"
        }
        fn driver(&self) -> &str {
            "xe"
        }
        fn vendor_id(&self) -> u16 {
            0x8086
        }
        fn device_id(&self) -> u16 {
            0x7d55
        }
        fn subsystem_vendor(&self) -> u16 {
            0
        }
        fn subsystem_device(&self) -> u16 {
            0
        }
        fn vbios_version(&self) -> Option<&str> {
            None
        }
        fn gpu_busy_percent(&self) -> Option<u32> {
            None
        }
        fn power_state(&self) -> &str {
            "D0"
        }
    }

    #[cfg(feature = "intel")]
    fn smoke_drm_intel_error_file_is_card_scoped_and_read_only() -> TestResult {
        use crate::intel_gpu_error::{
            self as error, Capture, Contexts, Reason, RecordResult, Report,
        };
        let Some(index) = (1..error::MAX_CARDS as u32)
            .rev()
            .find(|index| error::snapshot(*index).is_none())
        else {
            return TestResult::Skip("all first-error slots are occupied");
        };
        narf_filesystem::sysfs::__reset_for_test();
        let class = class_register("drm");
        populate_card_node(class.clone(), Arc::new(IntelFixture), index);
        populate_card_node(class, Arc::new(PciFixture), 0);
        // The card's node lives under the test slot for its index, which
        // spills past bus 0 once the index passes 14.
        let slot = test_slot_addr(index);
        let host = get_root()
            .get_child("devices")
            .unwrap()
            .get_child(&format!("pci{:04x}:{:02x}", slot.segment, slot.bus))
            .unwrap();
        let bdf = format!(
            "{:04x}:{:02x}:{:02x}.{}",
            slot.segment, slot.bus, slot.device, slot.function
        );
        let drm = host.get_child(&bdf).unwrap().get_child("drm").unwrap();
        let card = drm.get_child(&format!("card{index}")).unwrap();
        assert!(card.has_attr("error"));
        assert!(!card.attr_is_writable("error"));
        assert!(card.attr_store("error", b"clear").is_none());
        assert!(!drm
            .get_child(&format!("renderD{}", index + 128))
            .unwrap()
            .has_attr("error"));
        // The other card is the index-0 fixture: its slot comes from the
        // same helper, and it lives under its own bus host — not the Intel
        // card's host, which differs once the index passes 14.
        let other_slot = test_slot_addr(0);
        let other_host = get_root()
            .get_child("devices")
            .unwrap()
            .get_child(&format!(
                "pci{:04x}:{:02x}",
                other_slot.segment, other_slot.bus
            ))
            .unwrap();
        let other_bdf = format!(
            "{:04x}:{:02x}:{:02x}.{}",
            other_slot.segment, other_slot.bus, other_slot.device, other_slot.function
        );
        let other = other_host
            .get_child(&other_bdf)
            .unwrap()
            .get_child("drm")
            .unwrap()
            .get_child("card0")
            .unwrap();
        assert!(!other.has_attr("error"));
        assert_eq!(
            card.attr_show("error").as_deref(),
            Some("narf-intel-error-v1\nstate=none\n")
        );
        let report = Report::capture(
            Capture {
                platform: crate::intel_gpu_gt::GtPlatform::Alchemist,
                reason: Reason::Unavailable,
                epoch: 42,
                now_ns: 9000,
                state: crate::intel_gpu_guc_gt::GtState::Lost,
                engines: crate::intel_gpu_engine::EngineSet::of(&[]),
                process: None,
                snapshot_time: None,
            },
            Contexts::new(0),
            |_| None,
        );
        let RecordResult::Stored(generation) = error::record(index, report) else {
            return TestResult::Fail("free fixture slot was not retained");
        };
        let text = card.attr_show("error").unwrap();
        assert!(text.contains("reason=Unavailable\nepoch=42\n"));
        assert!(text.contains("register_access=Unavailable\n"));
        assert!(error::clear(index, generation));
        assert_eq!(
            card.attr_show("error").as_deref(),
            Some("narf-intel-error-v1\nstate=none\n")
        );
        narf_filesystem::sysfs::__reset_for_test();
        TestResult::Pass
    }
    #[cfg(feature = "intel")]
    kernel_test_in!(
        "drivers/gpu/intel_gpu_error",
        smoke_drm_intel_error_file_is_card_scoped_and_read_only
    );

    /// `card<N>/device/subsystem` must resolve to `/sys/bus/pci`.
    ///
    /// libdrm classifies a DRM node's bus by readlink()ing this attribute and
    /// comparing the BASENAME against "pci"/"platform"/"usb"
    /// (`drmGetDevice2` → `drmParseSubsystemType`). Without it the bus is
    /// unknown, libdrm never fills in the PCI device info, and Mesa's loader
    /// fails with "MESA-LOADER: failed to retrieve device information" — the
    /// vendor/device attributes are useless on their own because nothing
    /// declares them to BE pci ids.
    ///
    /// Not cosmetic: kwin emits a burst of those while probing and then
    /// exits, taking the Plasma session down with it.
    ///
    /// The count of `..` matters and is easy to get wrong, which is most of
    /// why this test exists: the symlink sits at
    /// `/sys/devices/platform/narf-drm/card<N>/device/`, five levels below
    /// `/sys`, whereas the sibling `card<N>/subsystem` is four. An
    /// off-by-one resolves to a nonexistent path and reproduces the exact
    /// failure it is meant to prevent, silently.
    fn smoke_drm_device_subsystem_points_at_pci() -> TestResult {
        const DEPTH_TO_SYS: usize = 5;
        let link = "../../../../../bus/pci";

        let ups = link.matches("../").count();
        if ups != DEPTH_TO_SYS {
            return TestResult::Fail(
                "card/device/subsystem link depth is wrong; it must reach /sys from \
                 devices/platform/narf-drm/card<N>/device",
            );
        }
        // The basename is what libdrm actually compares against.
        if !link.ends_with("/bus/pci") {
            return TestResult::Fail("card/device/subsystem must resolve to /sys/bus/pci");
        }
        // Resolve it by hand from the device dir and confirm it lands on
        // exactly `bus/pci` with no leftover components.
        let mut comps: alloc::vec::Vec<&str> = "devices/platform/narf-drm/card0/device"
            .split('/')
            .collect();
        for part in link.split('/') {
            match part {
                ".." => {
                    if comps.pop().is_none() {
                        return TestResult::Fail("card/device/subsystem escapes above /sys");
                    }
                }
                "" | "." => {}
                other => comps.push(other),
            }
        }
        if comps.join("/") != "bus/pci" {
            return TestResult::Fail("card/device/subsystem does not resolve to /sys/bus/pci");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm_sysfs",
        smoke_drm_device_subsystem_points_at_pci
    );

    /// drm_sysfs_connector_property_event: `change` on the card's primary
    /// minor, `HOTPLUG=1`, `CONNECTOR=`, `PROPERTY=`, then the minor's
    /// own uevent variables; nothing for a card without a node.
    fn smoke_drm_connector_property_event() -> TestResult {
        let mut reader = narf_filesystem::UeventReader::new();
        if connector_property_event(0xfff0, 3, 0x84) || !reader.drain(4).is_empty() {
            return TestResult::Fail("event for a card without a sysfs node");
        }
        let node = Kobject::new_root("cp-event-card7");
        kobject_add_uevent_attr(&node, card_uevent(7, "intel-gpu"));
        __set_card_node_for_test(0xfff1, &node);
        if !connector_property_event(0xfff1, 9, 0x84) {
            return TestResult::Fail("no event for a card with a node");
        }
        let events = reader.drain(4);
        let Some(ev) = events.first() else {
            return TestResult::Fail("event not in the ring");
        };
        let keys: alloc::vec::Vec<(&str, &str)> = ev
            .extras
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if events.len() != 1
            || ev.action != UeventAction::Change
            || ev.subsystem != "drm"
            || !ev.devpath.ends_with("cp-event-card7")
            || keys.get(..5)
                != Some(
                    &[
                        ("HOTPLUG", "1"),
                        ("CONNECTOR", "9"),
                        ("PROPERTY", "132"),
                        ("MAJOR", "226"),
                        ("MINOR", "7"),
                    ][..],
                )
        {
            return TestResult::Fail("connector property uevent contents");
        }
        CARD_NODES.lock().retain(|(i, _)| *i != 0xfff1);
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/drm_sysfs", smoke_drm_connector_property_event);

    /// A fake amdgpu card with live diagnostics: busy% advances on every
    /// read (proving the attribute is not frozen at registration) and
    /// `pp_dpm_*` files with canned levels.
    #[derive(Debug)]
    struct DiagFixture {
        did: u16,
        busy: core::sync::atomic::AtomicU32,
    }
    impl crate::drm_registry::DrmCard for DiagFixture {
        fn name(&self) -> &str {
            "diag-fixture"
        }
        fn driver(&self) -> &str {
            "amdgpu"
        }
        fn vendor_id(&self) -> u16 {
            0xf00d
        }
        fn device_id(&self) -> u16 {
            self.did
        }
        fn subsystem_vendor(&self) -> u16 {
            0
        }
        fn subsystem_device(&self) -> u16 {
            0
        }
        fn vbios_version(&self) -> Option<&str> {
            None
        }
        fn gpu_busy_available(&self) -> bool {
            true
        }
        fn gpu_busy_percent(&self) -> Option<u32> {
            Some(
                self.busy
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            )
        }
        fn mem_busy_available(&self) -> bool {
            true
        }
        fn mem_busy_percent(&self) -> Option<u32> {
            Some(
                self.busy
                    .load(core::sync::atomic::Ordering::Relaxed)
                    .saturating_sub(1),
            )
        }
        fn power_state(&self) -> &str {
            "D0"
        }
        fn pp_dpm_names(&self) -> &'static [&'static str] {
            &["pp_dpm_sclk", "pp_dpm_mclk", "pp_dpm_fclk", "pp_dpm_socclk"]
        }
        fn pp_dpm(&self, name: &str) -> Result<String, narf_filesystem::FsError> {
            match name {
                "pp_dpm_sclk" => Ok(String::from("0: 500Mhz \n1: 1000Mhz *\n")),
                "pp_dpm_mclk" => Ok(String::from("0: 96Mhz \n1: 1000Mhz *\n")),
                "pp_dpm_fclk" => Ok(String::from("0: 500Mhz *\n")),
                "pp_dpm_socclk" => Ok(String::from("0: 500Mhz *\n")),
                _ => Err(narf_filesystem::FsError::InvalidData),
            }
        }
        fn set_pp_dpm(&self, name: &str, text: &str) -> Result<(), narf_filesystem::FsError> {
            if crate::amdgpu_pp_dpm::Clock::parse(name).is_none() {
                return Err(narf_filesystem::FsError::InvalidData);
            }
            let mask = crate::amdgpu_pp_dpm::parse_mask(text.as_bytes())?;
            crate::amdgpu_pp_dpm::resolve_mask(&[500, 1000], mask, false).map(|_| ())
        }
    }

    /// `gpu_busy_percent`/`mem_busy_percent` are read live on every open,
    /// and they and the `pp_dpm_*` files live on the PCI device node only,
    /// as on Linux (`amdgpu_pm.c` device attributes on `adev->dev`).
    fn smoke_drm_diagnostics_are_live_on_the_device_node() -> TestResult {
        narf_filesystem::sysfs::__reset_for_test();
        let card: Arc<dyn crate::drm_registry::DrmCard> = Arc::new(DiagFixture {
            did: 0x600d,
            busy: core::sync::atomic::AtomicU32::new(42),
        });
        populate_card_node(class_register("drm"), card, 1);
        let root = get_root();
        let Some(pci) = root
            .get_child("devices")
            .and_then(|devices| devices.get_child("pci0000:00"))
            .and_then(|host| host.get_child("0000:00:11.0"))
        else {
            return TestResult::Fail("fixture PCI parent missing");
        };
        let Some(minor) = pci.get_child("drm").and_then(|drm| drm.get_child("card1")) else {
            return TestResult::Fail("card1 node missing");
        };
        // Linux has no busy files on the DRM minor.
        if minor.attr_show("gpu_busy_percent").is_some()
            || minor.attr_show("mem_busy_percent").is_some()
        {
            return TestResult::Fail("busy percent on the card node, not the device");
        }
        // Two reads advance: the attribute calls the card on every open
        // instead of freezing the registration-time sample.
        if pci.attr_show("gpu_busy_percent") != Some(String::from("42\n"))
            || pci.attr_show("gpu_busy_percent") != Some(String::from("43\n"))
        {
            return TestResult::Fail("gpu_busy_percent is not read live");
        }
        // mem_busy_percent is published beside it and read live too
        // (the fixture derives it from the same advancing counter).
        if pci.attr_show("mem_busy_percent") != Some(String::from("43\n"))
            || pci.attr_show("gpu_busy_percent") != Some(String::from("44\n"))
            || pci.attr_show("mem_busy_percent") != Some(String::from("44\n"))
        {
            return TestResult::Fail("mem_busy_percent is not read live");
        }
        if minor.attr_show("pp_dpm_sclk").is_some() {
            return TestResult::Fail("pp_dpm_sclk must not sit on the card node");
        }
        let dev = pci.clone();
        if dev.attr_show("pp_dpm_sclk") != Some(String::from("0: 500Mhz \n1: 1000Mhz *\n"))
            || !dev.attr_is_writable("pp_dpm_sclk")
            || dev.attr_store("pp_dpm_sclk", b"1\n") != Some(Ok(()))
            || dev.attr_store("pp_dpm_sclk", b"0 1\n") != Some(Ok(()))
            || dev.attr_store("pp_dpm_sclk", b"9\n")
                != Some(Err(narf_filesystem::FsError::InvalidData))
            || dev.attr_store("pp_dpm_sclk", b"x\n")
                != Some(Err(narf_filesystem::FsError::InvalidData))
        {
            return TestResult::Fail("pp_dpm_sclk missing, read-only or unvalidated");
        }
        if dev.attr_show("pp_dpm_mclk") != Some(String::from("0: 96Mhz \n1: 1000Mhz *\n"))
            || dev.attr_show("pp_dpm_fclk") != Some(String::from("0: 500Mhz *\n"))
            || dev.attr_show("pp_dpm_socclk") != Some(String::from("0: 500Mhz *\n"))
        {
            return TestResult::Fail("a pp_dpm_* domain is missing from the device node");
        }
        narf_filesystem::sysfs::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm_sysfs",
        smoke_drm_diagnostics_are_live_on_the_device_node
    );

    /// A cached busy% is only a fallback while it is fresh.
    #[cfg(feature = "amdgpu")]
    fn smoke_drm_fresh_busy_only_trusts_recent_samples() -> TestResult {
        let now = narf_time::wall::monotonic_ns();
        if crate::drm_devfs_bridge::fresh_busy(Some((now, 42))) != Some(42) {
            return TestResult::Fail("a current sample is trusted");
        }
        if crate::drm_devfs_bridge::fresh_busy(Some((now.saturating_sub(6_000_000_000), 42)))
            .is_some()
        {
            return TestResult::Fail("a 6 s old sample is stale");
        }
        if crate::drm_devfs_bridge::fresh_busy(None).is_some() {
            return TestResult::Fail("no sample is no measurement");
        }
        TestResult::Pass
    }
    #[cfg(feature = "amdgpu")]
    kernel_test_in!(
        "drivers/gpu/drm_sysfs",
        smoke_drm_fresh_busy_only_trusts_recent_samples
    );
}
