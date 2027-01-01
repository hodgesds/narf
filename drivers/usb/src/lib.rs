// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB host controllers.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
#![feature(arbitrary_self_types)]

extern crate alloc;

pub mod asix;
pub mod attach;
mod autosuspend;
pub mod ax88179;
pub mod bluetooth_hooks;
mod boot_root;
pub mod bos;
#[cfg(feature = "kernel-test")]
mod bos_tests;
pub mod bulk;
pub mod ccid;
pub mod cdc;
pub mod cdc_acm;
pub mod cdc_acm_bridge;
pub mod cdc_ecm;
pub mod cdc_ncm;
pub mod class_registry;
pub mod control;
mod creator;
pub mod ctap;
pub mod ctap_fixture;
pub mod ctap_hmac_secret;
pub mod device;
pub mod dfu;
pub mod dwc2;
pub mod dwc2_host;
pub mod dwc3;
pub mod dwc3_core;
pub mod dwc3_exynos;
pub mod dwc3_gadget;
pub mod dwc3_glue;
pub mod dwc3_otg;
pub mod ehci;
pub mod ehci_qh;
pub mod ehci_qtd;
pub mod ehci_schedule;
mod enumeration_wait;
pub mod fingerprint;
pub mod firmware;
pub mod gadget_cdc_acm;
pub mod gadget_cdc_ncm;
mod giveback;
pub mod hid;
mod host_shutdown;
pub mod hub;
pub mod intr;
pub mod iso;
pub mod lan95xx;
pub mod legacy;
pub mod module_datapath;
pub mod module_video;
pub mod msc;
pub mod ohci;
pub mod ohci_ed;
pub mod ohci_schedule;
pub mod ohci_td;
pub mod r8152;
mod reset_resume;
pub mod rndis;
pub mod roles;
pub mod serial;
mod supervisor_wait;
mod system_sleep;
pub mod uac;
pub mod uac_card;
pub mod uas;
pub mod uas_queue;
pub mod uas_streams;
pub mod uas_task_mgmt;
pub mod uas_transport;
pub mod uhci;
pub mod uhci_schedule;
pub mod uhci_td;
mod usb2_lpm;
mod usb3_lpm;
pub mod usb_authorization;
#[cfg(feature = "kernel-test")]
mod usb_authorization_tests;
pub mod usb_devices_debugfs;
pub mod usb_intf;
pub mod usb_port;
#[cfg(feature = "kernel-test")]
mod usb_port_tests;
pub mod usb_power;
pub mod usb_quirks;
mod usb_quirks_table;
#[cfg(feature = "kernel-test")]
mod usb_quirks_tests;
pub mod usb_sysfs;
pub mod usb_sysfs_ext;
#[cfg(feature = "kernel-test")]
mod usb_sysfs_ext_tests;
#[cfg(feature = "kernel-test")]
mod usb_sysfs_tests;
pub mod usbdev;
#[cfg(feature = "kernel-test")]
mod usbdev_tests;
pub mod usbfs;
mod usbnet;
pub mod uvc;
mod uvc_button;
pub mod uvc_ctrl;
mod uvc_names;
mod uvc_params;
mod uvc_probe;
mod uvc_status;
pub mod uvc_xu;
pub mod wbdi;
pub mod xhci;
pub mod xpad;

#[cfg(feature = "kernel-test")]
mod e2e_tests;
#[cfg(test)]
mod host_test_shims;
#[cfg(any(feature = "kernel-test", target_arch = "x86_64"))]
mod ioctl_fixture;
mod tests;

/// Stage::Subsys initcalls for this driver crate.
/// Open firmware blob `name` from the firmware registry through the
/// trusted loader authority. `None` when the authority or the blob is
/// unavailable; callers whose chip cannot run without its firmware treat
/// that as a hard failure. Shared by r8152 and the btusb vendor setups.
pub fn firmware_cap(
    name: &str,
) -> Option<narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>> {
    use narf_capabilities::Cap;
    let write = narf_firmware::trusted_loader_authority()?;
    let read: Cap<narf_firmware::FirmwareRegistry, narf_capabilities::Read> =
        write.derive().ok()?;
    narf_firmware::open(name, &read).ok()
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    // Let loadable modules register USB class matches
    // (`narf_register_usb_driver`). Installed now, not from an initcall:
    // it only publishes a kernel-resident adapter, and must be in place
    // before the module loader can run any module init.
    class_registry::install_module_host();
    // /sys/kernel/debug/usb/devices (usb_debugfs_init): reads the live
    // device records, so creating it before any controller probes is fine.
    usb_devices_debugfs::init();
    // Install devfs hooks so /dev/ttyUSB<N> nodes resolve.
    // Linux ref: `drivers/usb/serial/usb-serial.c:usb_serial_register_drivers`.
    // /sys/devices/.../usbN for every root hub, once the controllers have
    // probed (Stage::Device), so empty buses are listed too.
    // /dev/bus/usb (usbfs): resolves per lookup, so one registration
    // serves devices that attach later.
    narf_init::register(Stage::Subsys, "usbfs-devfs", || {
        usbfs::register_devfs();
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "usb-sysfs-root-hubs", || {
        if usb_sysfs::publish_all_root_hubs() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Subsys, "usb-serial-devfs", || {
        narf_filesystem::devfs::install_tty_usb_hooks(
            serial::devfs_bridge::lookup_tty_usb,
            serial::devfs_bridge::enumerate_tty_usb,
        );
        InitResult::Ok
    });
    // The USB buses sleep after every driver of a USB device has prepared, and
    // wake before the first one resumes. So this registers before all of them,
    // also those of other crates, whose own Subsys initcalls run before the
    // ones here.
    narf_init::register(Stage::PostCore, "usb-bus-pm", || {
        system_sleep::register();
        host_shutdown::register();
        InitResult::Ok
    });
    // Suspend/resume state replay for the serial classes (#763):
    // async system-PM hooks whose prepare quiesces the pumps and
    // whose resume replays each bound device's saved line/modem
    // state after the controller fan-out restores xHCI.
    narf_init::register(Stage::Subsys, "usb-serial-pm", || {
        cdc_acm::register_pm();
        serial::port::register_pm();
        InitResult::Ok
    });
    // Touchpads: quiet them before the controllers halt, write their
    // modes and registers again once the controllers run.
    narf_init::register(Stage::Subsys, "usb-hid-touchpad-pm", || {
        hid::touchpad::register_pm();
        InitResult::Ok
    });
    // Network adapters: their tasks and transfers end before the buses go
    // down, and their chips get their Wake-on-LAN setting.
    narf_init::register(Stage::Subsys, "usbnet-pm", || {
        usbnet::register_pm();
        InitResult::Ok
    });
    // Install devfs hooks so /dev/ccid<N> nodes resolve for every
    // reader the CCID class driver binds.
    narf_init::register(Stage::Subsys, "usb-ccid-devfs", || {
        narf_filesystem::devfs::install_ccid_hooks(
            ccid::devfs_bridge::lookup_ccid,
            ccid::devfs_bridge::enumerate_ccid,
        );
        InitResult::Ok
    });
    // Install devfs hooks so /dev/fp<N> nodes resolve for every
    // bound fingerprint reader (#920). The provider lookup builds
    // nodes on demand from the fingerprint registry, so no
    // first-only special case remains.
    narf_init::register(Stage::Subsys, "usb-fp-devfs", || {
        narf_filesystem::devfs::install_fp_hooks(
            crate::fingerprint::lookup_fp,
            crate::fingerprint::enumerate_fp,
        );
        InitResult::Ok
    });
    // Install devfs hooks so /dev/ttyACM<N> nodes resolve for
    // every CDC-ACM function the class driver binds (#753).
    narf_init::register(Stage::Subsys, "usb-cdc-acm-devfs", || {
        narf_filesystem::devfs::install_tty_acm_hooks(
            cdc_acm_bridge::lookup_tty_acm,
            cdc_acm_bridge::enumerate_tty_acm,
        );
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-uac", || {
        uac::register_initcalls();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-uvc", || {
        uvc::register_initcalls();
        uvc_params::register();
        InitResult::Ok
    });
    // UVC suspend/resume (#807): the class suspend hook for the
    // supervisor's hub idle-suspend pass (vetoes gating a live
    // stream) and the system-PM hooks (prepare quiesces, resume
    // re-negotiates) plus the synchronous device-PM backstop.
    narf_init::register(Stage::Subsys, "usb-uvc-suspend", || {
        uvc::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-uvc-pm", || {
        uvc::register_pm();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-r8152", || {
        // With `r8152-module-only` the parts belong to r8152.ko.
        #[cfg(not(feature = "r8152-module-only"))]
        r8152::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-ax88179", || {
        // With `ax88179-module-only` the part belongs to ax88179.ko.
        #[cfg(not(feature = "ax88179-module-only"))]
        ax88179::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-lan95xx", || {
        lan95xx::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-asix", || {
        asix::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-cdc-ncm", || {
        #[cfg(not(feature = "ncm-module-only"))]
        cdc_ncm::register_initcalls();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-cdc-ecm", || {
        // With `ecm-module-only` the function belongs to cdc_ecm.ko.
        #[cfg(not(feature = "ecm-module-only"))]
        cdc_ecm::register_initcalls();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-rndis", || {
        #[cfg(not(feature = "rndis-module-only"))]
        rndis::register_initcalls();
        InitResult::Ok
    });
    // MSC binds through the attach cascade, not the class registry;
    // this registration exists so the registry's unbind dispatch
    // (detach path) can reach msc::detach_msc.
    narf_init::register(Stage::Subsys, "usb-msc", || {
        // The registry entry only routes unbinds to the built-in MSC
        // binder; with `msc-module-only` the stick belongs to a module.
        #[cfg(not(feature = "msc-module-only"))]
        msc::register_initcalls();
        InitResult::Ok
    });
    // btusb lives in `narf-drivers-bluetooth-btusb`; it registers its own
    // `usb-btusb` initcalls and installs `bluetooth_hooks` (attach binder,
    // wake watch).
    // Fingerprint binds through the attach cascade, not the class
    // registry; this registration exists so the registry's unbind
    // dispatch (detach path) can reach fingerprint::detach_fp for
    // both vendor-matched and WBDI-bridged readers. The async system-PM
    // hook re-arms ELAN devices on resume (#922).
    narf_init::register(Stage::Subsys, "usb-fp-lifecycle", || {
        fingerprint::register_initcalls();
        fingerprint::register_pm();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-xpad", || {
        xpad::register_initcalls();
        InitResult::Ok
    });
    // `/sys/module/usbcore/parameters/*`, before any controller probes:
    // registering a built-in parameter applies its `usbcore.<name>=` from
    // the kernel command line, which Linux's boot-time `parse_args` has
    // done before usbcore initialises.
    narf_init::register(Stage::Subsys, "usbcore-params", || {
        usb_authorization::register_module_params();
        usb_quirks::register_module_param();
        hid::params::register_module_params();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "xhci", || {
        xhci::register_pci_driver();
        InitResult::Ok
    });
    // EHCI / OHCI / UHCI live host controllers (#749): PCI
    // probe brings the controller up (ownership hand-off,
    // schedules, run); the Late supervisor below enumerates
    // its ports. Companion routing: EHCI releases full/low
    // root ports to a bound OHCI/UHCI companion.
    narf_init::register(Stage::Subsys, "ehci", || {
        ehci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "ohci", || {
        ohci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "uhci", || {
        uhci::register_pci_driver();
        InitResult::Ok
    });
    // DWC2 (Pi 4 USB-C OTG port): DT claim + core
    // identification; binds nothing where the node is absent.
    narf_init::register(Stage::Subsys, "dwc2", || {
        dwc2::register_dt_driver();
        InitResult::Ok
    });
    // DWC3 (SoC USB3, #1061): DT claim; host mode fronts the
    // xHCI stack, peripheral mode runs the UDC + CDC-ACM
    // gadget. Binds nothing where the node is absent.
    narf_init::register(Stage::Subsys, "dwc3", || {
        dwc3_core::register_dt_driver();
        InitResult::Ok
    });
    // Stage::Device runs after Stage::Subsys, so the xHCI controller
    // (probed by the bus walker once `register_pci_driver` runs) is
    // up by the time this fires. If no xHCI is present, skip.
    // One Stage::Device initcall arms the USB HID pipeline. It used
    // to be split into "keyboard" + "mouse" and each ran a one-shot
    // `enumerate_and_attach_*` plus a per-class pump task — but USB
    // device-detection lags xHCI bring-up: PORTSC.CCS for an attached
    // device hasn't necessarily flipped to 1 by the time
    // `Stage::Device` initcalls run. The result was a perfectly-
    // cabled keyboard / mouse silently NotPresent. The new shape
    // spawns one long-running supervisor task that:
    //
    //   1. retries `enumerate_and_attach_*` whenever the controller
    //      reports a port we haven't bound yet, and
    //   2. drains every already-bound device's interrupt-IN endpoint
    //      via `pump_all`, pushing translated events onto the
    //      `narf_input` global ring.
    //
    // The retry loop runs every ~16 ms (HID `bInterval` ballpark);
    // a real device that finishes its USB reset before the Nth tick
    // gets attached then. On real silicon devices typically appear
    // within ~50 ms of run-bit go.
    // Stage::Late so this runs AFTER `pci-probe-all` in
    // Stage::Device — `xhci::is_probed()` is then accurate. Per
    // the no-block-on-missing-hardware rule we early-return
    // NotPresent when no xHCI controller is bound, which avoids
    // spawning a forever-sleeping supervisor task on systems
    // without USB 3.0.
    narf_init::register(Stage::Late, "usb-hid-supervisor", || {
        let legacy = start_legacy_supervisors();
        if !xhci::is_probed() {
            return if legacy > 0 {
                InitResult::Ok
            } else {
                InitResult::NotPresent
            };
        }
        start_supervisors();
        InitResult::Ok
    });
    // The CCID slot-change pump starts with the first bound reader
    // (`ccid::devfs_bridge::register_reader`), not here: with no reader it
    // would poll nothing every few milliseconds for the life of the system.
    // Stage::Subsys banner for the HID vendor quirk tables (Apple /
    // Microsoft / Logitech DJ + HID++). These modules don't bind
    // their own xHCI / interrupt-IN endpoints — they hang off the
    // standard HID supervisor's per-port attach via VID/PID lookups
    // into their device tables. The initcall just emits a one-line
    // klog banner so a real-HW boot makes the vendor coverage
    // visible.
    narf_init::register(Stage::Subsys, "usb-hid-vendor-quirks", || {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  usb-hid-vendor: apple={} ms={} logi-recv={} (HID++ table-driven)",
            hid::apple::APPLE_DEVICES.len(),
            hid::microsoft::MICROSOFT_DEVICES.len(),
            hid::logitech_dj::LOGITECH_RECEIVERS.len(),
        );
        InitResult::Ok
    });
    // The legacy "usb-mass-storage" Stage::Device initcall used to
    // call msc::enumerate_and_attach_msc once. That path was a
    // one-shot: USB sticks plugged in after boot never got bound.
    // The HID supervisor's per-port try_attach now handles MSC via
    // AttachOutcome::MassStorage — same retry / hot-plug semantics
    // as keyboard and mouse. Removed cleanly per the no-shims rule.
    narf_init::register(Stage::Subsys, "usb-r8152", || {
        // With `r8152-module-only` the parts belong to r8152.ko.
        #[cfg(not(feature = "r8152-module-only"))]
        r8152::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-ax88179", || {
        // With `ax88179-module-only` the part belongs to ax88179.ko.
        #[cfg(not(feature = "ax88179-module-only"))]
        ax88179::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-lan95xx", || {
        lan95xx::register();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "usb-asix", || {
        asix::register();
        InitResult::Ok
    });
}

/// Number of enumeration-future polls across the supervisor's lifetime.
/// Surfaced on the FB panel under the historical `yt` label. A growing
/// count while phase=5 distinguishes a pending hardware operation from a
/// supervisor that is never polled. Hardware operations own their deadlines;
/// the supervisor keeps their future alive through terminal cleanup.
pub static YIELD_TIMEOUT_POLLS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Liveness counter for the USB HID supervisor. Incremented at the
/// VERY TOP of every loop iteration, before any controller lookup,
/// any lock acquisition, any MMIO. A stuck 0 with `xhci::is_probed()
/// == true` is conclusive evidence that the supervisor task was
/// either (a) never enqueued, (b) enqueued on a CPU that isn't
/// polling, or (c) preempted at every dispatch before reaching
/// this increment. Surfaced on the FB status panel.
pub static SUPERVISOR_TICKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Most-recent phase marker the supervisor reached inside the
/// current loop iteration. Updated as the supervisor crosses each
/// internal boundary. Combined with `SUPERVISOR_TICKS` this
/// pinpoints WHERE the iteration wedges if `pumps` doesn't grow.
///
/// 0 = not entered yet
/// 1 = entered loop body
/// 2 = got Arc<Xhci> handle
/// 3 = about to call connected_ports()
/// 4 = connected_ports returned; about to enter Phase 1 for-loop
/// 5 = inside Phase 1 for-loop, about to try_attach_root
/// 6 = Phase 1 done; about to take HUBS snapshot for Phase 2
/// 7 = Phase 2 done; about to call hid::pump_all
/// 8 = pump_all done; about to call idle_suspend_pass
/// 9 = about to .await wait_for_irq_until / sleep_cycles
pub static SUPERVISOR_PHASE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Port number the supervisor is currently trying to attach (if
/// inside try_attach_root). 0 = not in try_attach_root. Lets us
/// see which specific port wedged when phase=5.
pub static SUPERVISOR_ATTACHING_PORT: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);

/// Nonblocking report pumps; callers resume suspended bound ports first.
fn pump_bound_devices(controller: &xhci::Xhci) {
    // Runtime phase: HID/serial/xpad pumps are DRIVER_3 family. The
    // bindings that they update were made, and will be taken apart, by the
    // FRAME phase of the supervisor, so what they add to them is shared
    // memory.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    hid::pump_all(controller);
    hid::mouse::pump_all(controller);
    hid::touchpad::pump_all(controller);
    hid::wacom::pump_all(controller);
    hid::rmi_elan::pump_all(controller);
    hid::consumer::pump_all(controller);
    // Generic HID was bound but never pumped until #1681 wired it
    // in: the RMI/Elan vendor-probe fallback binds generic devices,
    // and a bound-but-unpumped generic device would be silently
    // dead. Pump it alongside the other HID classes.
    hid::generic::pump_all(controller);
    // Raw HID (FIDO, vendor HID): every interface no input binder
    // took, feeding /dev/hidrawN.
    hid::raw::pump_all(controller);
    cdc_acm::pump_all(controller);
    serial::port::pump_all(controller);
    xpad::pump_all(controller);
}

async fn resume_bound_ports(controller: &xhci::Xhci) {
    in_input_family(async {
        usb_power::resume_forbidden(controller).await;
        hid::resume_suspended_hub_ports(controller).await;
        cdc_acm::resume_suspended_hub_ports(controller).await;
        serial::port::resume_suspended_hub_ports(controller).await;
    })
    .await;
}

/// A waiting runtime phase of the supervisor, in the domain and with the
/// allocations of [`pump_bound_devices`].
pub(crate) async fn in_input_family<F: core::future::Future>(phase: F) -> F::Output {
    let _scope =
        narf_scheduler::domain_scope::StackfulNestedScope::enter(narf_lib::id::DomainId::DRIVER_3);
    narf_lib::shared_alloc::SharedAllocFuture::new(phase).await
}

/// One boxed supervisor future.
type Supervisor = core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = ()> + Send>>;

/// Start one supervisor per bound xHCI controller, and arrange for a
/// controller bound later to get its own. Every supervisor owns its
/// controller's ports, hubs and bindings; slot ids and port numbers are
/// only unique within a controller.
fn start_supervisors() {
    let mut supervisors: alloc::vec::Vec<Supervisor> =
        xhci::on_controller_bound(spawn_supervisor_for)
            .into_iter()
            .map(supervisor)
            .collect();
    // Root mounting runs before the executor. Prime these same futures
    // when the requested root has not appeared yet (it may sit behind any
    // controller), then retain them for hot-plug.
    // Priming polls run in this FRAME initcall context.
    boot_root::prepare(&mut supervisors);
    for supervisor in supervisors {
        // Split phases (#4011 S4): the supervisor task is the
        // FRAME bind-all phase (attach/detach/authorization
        // registration escapes to every family); its runtime
        // phases nest their family domain — input/serial pumps,
        // resume and LED sync in DRIVER_3, NIC wake in DRIVER_0,
        // Bluetooth wake in DRIVER_3. See `pump_bound_devices`,
        // `resume_bound_ports`, `wake_suspended_nic_ports` and
        // `enumeration_wait::run`.
        narf_scheduler::spawn_stackful(supervisor);
    }
}

/// Spawn the supervisor of a controller bound after
/// [`start_supervisors`].
fn spawn_supervisor_for(controller: alloc::sync::Arc<xhci::Xhci>) {
    // FRAME bind-all task; runtime phases nest (see
    // `start_supervisors`).
    narf_scheduler::spawn_stackful(supervisor(controller));
}

/// Start one supervisor per bound legacy (EHCI/OHCI/UHCI)
/// controller and arrange for a late-bound one to get its
/// own, even on legacy-only systems with no xHCI. Returns
/// how many were already bound.
fn start_legacy_supervisors() -> usize {
    let bound = legacy::on_controller_bound(spawn_legacy_supervisor_for);
    let n = bound.len();
    for controller in bound {
        // FRAME bind-all task; the raw-HID runtime pump nests
        // DRIVER_3 (see `legacy::supervisor`).
        narf_scheduler::spawn_stackful(legacy::supervisor(controller));
    }
    n
}

fn spawn_legacy_supervisor_for(controller: alloc::sync::Arc<legacy::LegacyController>) {
    narf_scheduler::spawn_stackful(legacy::supervisor(controller));
}

/// NIC wake-watch (#1256): resume parked NIC ports that
/// signaled a remote-wakeup edge. Each family's step reads its
/// own parked ports and resumes only on an observed edge;
/// without this step, WoL arming would be unobservable — the
/// device would wake, but the host would never notice until
/// TX demand. See the supervisor-cycle comment at the call
/// site for why this step is conditional while
/// `resume_bound_ports` is unconditional.
async fn wake_suspended_nic_ports(controller: &xhci::Xhci) {
    // NIC family crossing out of the DRIVER_3 supervisor: the
    // wake watches touch DRIVER_0 net-device state, so they run
    // nested in DRIVER_0 across their awaits.
    let _scope =
        narf_scheduler::domain_scope::StackfulNestedScope::enter(narf_lib::id::DomainId::DRIVER_0);
    // What a resume rebuilds, a queue or a control buffer, belongs to an
    // interface that syscalls and the receive tasks use: shared memory. The
    // bindings are made and taken apart in FRAME.
    narf_lib::shared_alloc::SharedAllocFuture::new(async {
        r8152::wake_suspended_ports(controller).await;
        cdc_ncm::wake_suspended_ports(controller).await;
        cdc_ecm::wake_suspended_ports(controller).await;
    })
    .await;
}

/// [`usbdev::still_there`] for the device at `route` below `root_port`, with
/// the reports of the others delivered meanwhile.
async fn device_stays(
    controller: &xhci::Xhci,
    root_port: u8,
    route: xhci::Route,
    reconnected: bool,
) -> bool {
    let Some(slot) = controller.slot_for_route(root_port, route) else {
        return false;
    };
    let asked = alloc::boxed::Box::pin(async move {
        // hub_port_connect_change: usb_remote_wakeup.
        if let Some(dev) = usbdev::find(controller.id(), slot) {
            usb_power::autoresume(&dev).await;
        }
        usbdev::still_there(controller, slot, reconnected).await
    });
    enumeration_wait::run(asked, || pump_bound_devices(controller)).await
}

/// Retry interval for a controller reset that could not run.
const RECOVERY_RETRY_NS: u64 = 100_000_000;

/// The long-running USB supervisor of one controller. Walks every
/// root-hub port the controller reports as connected, then every
/// downstream port of every hub bound on it, attempting to bind one
/// of {HID Boot Keyboard, HID Boot Mouse, USB Hub, ...} per device.
/// Loops pumping interrupt-IN reports onto the global input ring
/// between wakes.
fn supervisor(controller: alloc::sync::Arc<xhci::Xhci>) -> Supervisor {
    // Stackful: USB HID supervisor's enumeration loop polls xHCI
    // MMIO + per-port reset state. Preemption-capped at the
    // default 10 ms slice so a stuck port can't starve init.
    alloc::boxed::Box::pin(async move {
        use crate::attach::{self, AttachOutcome, HUBS};
        // Cap per-port enumeration attempts. After this many
        // consecutive failures (typically all PortResetTimeout on a
        // dead USB3 port the rate-matching hub has internally
        // routed elsewhere, OR a port whose attached device doesn't
        // match any class driver we have), back off — but never
        // permanently. A port stuck in Polling for a while can
        // recover (cable wiggle, dock re-energise, hub re-train),
        // so the supervisor checks PORTSC.PLS each iteration: a
        // transition to U0 (link active, 0x0) clears the fail
        // counter so enumeration retries the now-healthy port.
        // Without this a port that fails 8 reset attempts during
        // a power-glitch is dead until reboot.
        //
        // Linux's equivalent flow lives in `drivers/usb/core/hub.c`:
        // `hub_port_connect_change` re-runs `hub_port_init` every
        // time the connect-status bit toggles. We don't have
        // PORTSC-change interrupts wired up cleanly today, so we
        // poll PORTSC.PLS each supervisor cycle as a near-equivalent.
        const MAX_PER_PORT_RETRIES: u8 = 8;
        /// PORTSC.PLS shift (bits 5..8 — xHCI 1.2 §5.4.8 Table 5-27).
        const PORTSC_PLS_SHIFT: u32 = 5;
        const PORTSC_PLS_MASK: u32 = 0xF << PORTSC_PLS_SHIFT;
        // xHCI 1.2 §5.4.8 PLS values. Only the ones we care about
        // for the supervisor's hot-plug-vs-our-reset disambiguation.
        const PORTSC_PLS_DISABLED: u8 = 0x4;
        const PORTSC_PLS_RXDETECT: u8 = 0x5;
        /// PORTSC.PLS encoding for U0 — link active, ready to transfer.
        const PORTSC_PLS_U0: u32 = 0x0;
        let mut irq_vector: Option<u8> = None;
        // Per-root-port claimed mask: 1 = something is bound to
        // that port and we don't need to re-try.
        let mut claimed_root: u128 = 0;
        // Per-root-port consecutive-failure counter.
        let mut root_fail_count = [0u8; 128];
        // Downstream hub ports get the same retry budget as root ports;
        // keyed by (hub slot, port), forgotten when the port disconnects.
        let mut hub_fail_count: alloc::collections::BTreeMap<(u8, u8), u8> =
            alloc::collections::BTreeMap::new();
        // Per-root-port last-observed PLS encoding. Sentinel value
        // 0xFF means "not yet sampled" so the first sample doesn't
        // trip a spurious "PLS changed" reset.
        let mut last_pls = [0xFFu8; 128];
        // Last controller recovery epoch observed. u64::MAX is the
        // not-yet-sampled sentinel: the first sample just records
        // the epoch (bindings are empty at boot anyway). A later
        // change means `recover_controller` wiped every slot, so
        // all bindings + claims are dropped wholesale.
        let mut last_epoch: u64 = u64::MAX;
        // Cursor into the connected-ports list — try ONE port per
        // loop iteration, then advance + pump + sleep. The earlier
        // "for &p in &connected_root" body ran try_attach_root for
        // every connected port BEFORE pump_all, so the first
        // iteration on a laptop with N connected ports took N ×
        // (~430ms port_reset + several × ~250ms command waits) =
        // multiple seconds wall-clock with sup-ticks stuck at 1.
        // Moving to one-port-per-iteration: sup-ticks advances
        // visibly, pump_all runs after every port attempt, and a
        // long-stalling port can't starve pump_all for other,
        // already-bound devices.
        let mut next_root_idx: usize = 0;
        loop {
            SUPERVISOR_TICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            SUPERVISOR_PHASE.store(1, core::sync::atomic::Ordering::Relaxed);
            // This supervisor's own controller; Phase 1 / Phase 2 /
            // pump_all calls all operate on the same `&Xhci` borrow.
            let c: &xhci::Xhci = &controller;
            let hubs = HUBS.of(c.id());
            // Waits here through a system suspend, which waits for this
            // cycle to end first.
            let working = c.begin_work().await;
            let slept = c.take_port_check();
            // Kicks and port events this cycle's wait looks past: any that
            // land while the cycle runs end that wait at once.
            let cycle_kicks = c.supervisor_kicks();
            let cycle_port_events = c.port_status_events();
            let mut recovery_retry_at: Option<u64> = None;
            SUPERVISOR_PHASE.store(2, core::sync::atomic::Ordering::Relaxed);
            if irq_vector.is_none() {
                irq_vector = c.irq_vector;
            }

            // ── Controller recovery (HCE) + epoch invalidation ───
            // If the controller signalled an internal error, drive
            // the with-devices recovery (queue 10): it invalidates
            // every generation and resets the hardware. Its epoch
            // bump then tells us every binding/claim we hold names
            // a dead slot — drop them all and let the normal attach
            // phases re-enumerate from scratch.
            if c.needs_recovery() && c.recover_controller().is_err() {
                // Retry the reset shortly rather than park on a dead
                // controller that nothing will kick again.
                recovery_retry_at = Some(narf_time::monotonic_ns() + RECOVERY_RETRY_NS);
            }
            let epoch = c.recovery_epoch();
            if epoch != last_epoch {
                if last_epoch != u64::MAX {
                    claimed_root = match reset_resume::claimed_after_reset(c, epoch) {
                        // The resume from a system sleep reset the
                        // controller and set up what goes on.
                        Some(ports) => ports,
                        None => {
                            use core::fmt::Write as _;
                            let _ = writeln!(
                                narf_console::Writer,
                                "  usb-supervisor: controller recovery epoch {}→{} — dropping all bindings for re-enumeration",
                                last_epoch,
                                epoch
                            );
                            // Binds in tasks of their own fail now that
                            // their slots are gone; what they published
                            // until then has to be there for the detach
                            // to find.
                            class_registry::wait_for_probes(c.id(), None).await;
                            usb_authorization::controller_reset(c.id());
                            attach::detach_all_bindings(c.id());
                            0
                        }
                    };
                    root_fail_count = [0u8; 128];
                    last_pls = [0xFFu8; 128];
                    next_root_idx = 0;
                }
                last_epoch = epoch;
            }

            // ── Phase 1: try ONE root-hub port, then move on. ──────
            SUPERVISOR_PHASE.store(3, core::sync::atomic::Ordering::Relaxed);
            // Acknowledge every root port's change bits (Linux: the hub
            // driver's ClearPortFeature(C_*) → `xhci_clear_port_change_bit`)
            // so the next change raises a new Port Status Change Event.
            // Claimed ports with a new connection: their device may have been
            // replaced before the port was seen empty.
            let mut reconnected_root: u128 = 0;
            for p in 1..=c.max_ports() {
                let acked = c.ack_root_port_changes(p);
                usb_port::note_root_changes(c, p, acked);
                if acked & xhci::PORTSC_CSC == 0 {
                    continue;
                }
                let bit = 1u128 << (p as u32 & 127);
                if claimed_root & bit == 0 {
                    usb_authorization::root_port_changed(c.id(), p);
                } else {
                    reconnected_root |= bit;
                }
            }
            // port_event: a USB 3 port that hangs gets a warm reset.
            enumeration_wait::run(c.reset_stuck_ports(), || pump_bound_devices(c)).await;
            let mut connected_root: alloc::vec::Vec<u8> =
                c.connected_ports().iter().map(|(p, _)| *p).collect();
            // Ports of a deauthorized or hub-less root hub, and disabled
            // ports, count as empty: the disconnect pass detaches them.
            usb_port::usable_root_ports(c, &mut connected_root);
            SUPERVISOR_PHASE.store(4, core::sync::atomic::Ordering::Relaxed);
            // Disconnect pass: a claimed root port that no longer
            // reports a connection was unplugged. Tear the binding
            // down (class unbind → Disable Slot → slot reclaim) and
            // clear the claim + retry budget, so a replug re-runs
            // attach from scratch. The bit position in
            // `claimed_root` IS the port number (attach claims
            // `1 << (port & 127)`).
            if claimed_root != 0 {
                let mut gone: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
                let mut mask = claimed_root;
                while mask != 0 {
                    let p = mask.trailing_zeros() as u8;
                    mask &= mask - 1;
                    // hub_port_connect_change, and hub_activate(HUB_RESUME)
                    // after a sleep: a device that is off, or no longer the
                    // one that was enumerated, has to be found again.
                    let reconnected = reconnected_root & (1u128 << (p as u32 & 127)) != 0;
                    let stays = connected_root.contains(&p)
                        && (!(slept || reconnected)
                            || c.root_port_enabled(p) && device_stays(c, p, 0, reconnected).await);
                    if !stays {
                        gone.push(p);
                    }
                }
                for p in gone {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  usb-supervisor: root port {} disconnected — detaching",
                        p
                    );
                    if let Some(slot) = c.slot_for_route(p, 0) {
                        attach::detach_slot(c, slot).await;
                    }
                    usb_authorization::port_disconnected(c.id(), p, 0);
                    claimed_root &= !(1u128 << (p as u32 & 127));
                    root_fail_count[(p as usize) & 127] = 0;
                }
            }
            // A device that signals a wakeup, or a hub that does so for a
            // port behind it, before anything looks at the hubs.
            autosuspend::wake_from_root_ports(c).await;
            // A port without a device keeps no decision, whether its last
            // device was attached or not.
            usb_authorization::root_ports_seen(c.id(), &connected_root);
            // A written `disable` switches its port's power once the
            // child is gone (usb_port).
            usb_port::apply_root_power(c).await;
            usb2_lpm::run_pending(c).await;
            usb3_lpm::run_pending(c).await;
            // Written `authorized` values (usb_authorization): root hubs,
            // devices and interfaces are (un)configured and (un)bound in
            // place.
            let auth_rerun =
                usb_authorization::run_pending(c, &mut claimed_root, &mut root_fail_count).await;
            // PLS-transition decay pass: for every connected port,
            // sample PORTSC.PLS. If it transitioned into U0 (link
            // active) since we last looked, clear the per-port fail
            // counter so the now-healthy port gets a fresh round of
            // enumeration attempts. Without this, a transient
            // failure (port in Polling for too long, cable wiggle
            // mid-reset, dock re-energise) permanently burned the
            // port out at 8 retries.
            for &p in connected_root.iter() {
                let pi = (p as usize) & 127;
                if let Some(v) = c.portsc(p) {
                    let pls = ((v & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT) as u8;
                    let prev = last_pls[pi];
                    // Reset the per-port retry counter ONLY when the
                    // port has gone through a real hot-plug cycle —
                    // that is, the previous PLS was Disabled (4) or
                    // RxDetect (5), the two states a disconnected
                    // port sits in. Polling → U0 transitions also
                    // hit U0, but those are produced by our own
                    // `try_attach_root` calling `port_reset`; if we
                    // cleared the counter there, a device like a
                    // USB-HID tablet that legitimately fails
                    // `find_boot_kbd` would retry forever and burn
                    // CPU on a sub-1s loop.
                    if prev != 0xFF
                        && prev != pls
                        && pls == PORTSC_PLS_U0 as u8
                        && (prev == PORTSC_PLS_DISABLED || prev == PORTSC_PLS_RXDETECT)
                        && root_fail_count[pi] != 0
                    {
                        use core::fmt::Write as _;
                        let _ = writeln!(
                            narf_console::Writer,
                            "  usb-supervisor: port {} PLS {:x}→U0 (hot-plug), retry budget reset",
                            p,
                            prev
                        );
                        root_fail_count[pi] = 0;
                    }
                    last_pls[pi] = pls;
                }
            }
            // Find the next unbound, not-yet-burned port starting
            // from `next_root_idx`. Wrap at end so on later passes
            // we revisit ports whose `root_fail_count` reset.
            // Enumeration also pumps existing bindings while waiting. Resume
            // their ports before the first such pump, just as in Phase 7.
            resume_bound_ports(c).await;
            let mut attempted = false;
            // One port per cycle, so the hubs' ports (Phase 2) are walked
            // between root ports; the cycle does not park while another
            // port is still to be tried (see the end of the loop).
            let mut attempts = enumeration_wait::root_ports_to_attempt(
                &connected_root,
                claimed_root,
                &root_fail_count,
                MAX_PER_PORT_RETRIES,
                next_root_idx,
            );
            // early_stop: a port that failed twice is left alone.
            usb_port::retain_attemptable_root(c, &mut attempts);
            if let Some(&p) = attempts.first() {
                let idx = connected_root.iter().position(|q| *q == p).unwrap_or(0);
                let bit = 1u128 << (p as u32 & 127);
                let pi = (p as usize) & 127;
                SUPERVISOR_PHASE.store(5, core::sync::atomic::Ordering::Relaxed);
                SUPERVISOR_ATTACHING_PORT.store(p, core::sync::atomic::Ordering::Relaxed);
                let timeouts_before = c.timeout_count();
                let outcome = enumeration_wait::run(attach::try_attach_root(c, p), || {
                    pump_bound_devices(c);
                })
                .await;
                SUPERVISOR_ATTACHING_PORT.store(0, core::sync::atomic::Ordering::Relaxed);
                match outcome {
                    AttachOutcome::Keyboard
                    | AttachOutcome::Mouse
                    | AttachOutcome::Touchpad
                    | AttachOutcome::RmiElanTouchpad
                    | AttachOutcome::GenericHid
                    | AttachOutcome::ConsumerControl
                    | AttachOutcome::SerialAcm
                    | AttachOutcome::SerialVendor
                    | AttachOutcome::MassStorage
                    | AttachOutcome::AudioClass
                    | AttachOutcome::VideoClass
                    | AttachOutcome::NetworkClass
                    | AttachOutcome::Bluetooth
                    | AttachOutcome::WbdiFingerprint
                    | AttachOutcome::Fingerprint
                    | AttachOutcome::CcidReader
                    | AttachOutcome::RawHid
                    | AttachOutcome::Unbound
                    | AttachOutcome::UsbClassDriver
                    | AttachOutcome::WacomTablet
                    | AttachOutcome::Hub => {
                        claimed_root |= bit;
                        root_fail_count[pi] = 0;
                        usb_port::note_attempt_root(c, p, true);
                    }
                    AttachOutcome::UnknownClass => {
                        usb_authorization::attach_failed((c.id(), p, 0));
                        usb_port::note_attempt_root(c, p, false);
                        let before = root_fail_count[pi];
                        root_fail_count[pi] = enumeration_wait::charge_failure(
                            before,
                            MAX_PER_PORT_RETRIES,
                            c.timeout_count() != timeouts_before,
                        );
                        if before < MAX_PER_PORT_RETRIES
                            && root_fail_count[pi] >= MAX_PER_PORT_RETRIES
                        {
                            use core::fmt::Write as _;
                            let _ = writeln!(
                                narf_console::Writer,
                                "  usb-supervisor: root port {} gave up, retry budget {} spent (a timed-out attempt costs {}) (portsc={:?})",
                                p,
                                MAX_PER_PORT_RETRIES,
                                MAX_PER_PORT_RETRIES / enumeration_wait::TIMEOUT_ATTEMPTS,
                                c.portsc(p)
                            );
                        }
                    }
                }
                next_root_idx = idx + 1;
                attempted = true;
            }
            if !attempted && !connected_root.is_empty() {
                // All ports either bound or burned out; reset
                // cursor so a hot-plug rescan still happens.
                next_root_idx = 0;
            }

            // ── Phase 2: walk every bound hub's downstream ports ───
            SUPERVISOR_PHASE.store(6, core::sync::atomic::Ordering::Relaxed);
            // BFS ordering: HUBS append-only, so iterating linearly
            // visits a parent hub before any child it spawns this
            // cycle. Snapshot the (route, tier, root_port, hub_slot,
            // num_ports) tuples up front so the registry lock isn't
            // held across the per-port enumeration attempts.
            let walks: alloc::vec::Vec<(xhci::Route, u32, u8, u8, u8, u64)> = {
                let g = hubs.lock();
                g.iter()
                    .map(|h| {
                        (
                            h.route_string,
                            h.tier,
                            h.root_hub_port,
                            h.hub.slot_id,
                            h.hub.descriptor.num_ports,
                            h.bound_downstream,
                        )
                    })
                    .collect()
            };
            // Only hubs with a pending walk (just bound, a status-change
            // report, a port to retry) are walked: Linux `hub_event`
            // runs for a hub whose `event_bits` were set.
            let due = attach::hubs_to_walk(&hubs.lock());
            let mut walked_any = false;
            for (idx, (route, tier, root_port, hub_slot, num_ports, bound_mask)) in
                walks.iter().enumerate()
            {
                if !due.contains(hub_slot) {
                    continue;
                }
                walked_any = true;
                // Somebody wants something from a hub that sleeps.
                if let Some(dev) = usbdev::find(c.id(), *hub_slot) {
                    usb_power::autoresume(&dev).await;
                }
                if usb_power::is_suspended(c.id(), *hub_slot) {
                    // The check of the ports takes it apart.
                    continue;
                }
                // Snapshot the UsbHub copy out of the registry lock so
                // both connected_downstream_ports() and try_attach_via_hub
                // can run their now-async control transfers without
                // holding an IrqSafeSpinLock across the .await. The
                // slot check matters now that detach can REMOVE a
                // HUBS entry between the walks snapshot and here:
                // without it, a shifted index would hand us the
                // wrong hub for this (route, tier) pair.
                let hub_copy: Option<crate::hub::UsbHub> = {
                    let g = hubs.lock();
                    g.get(idx)
                        .filter(|h| h.hub.slot_id == *hub_slot)
                        .map(|h| h.hub)
                };
                let hub_copy = match hub_copy {
                    Some(h) => h,
                    None => continue,
                };
                let suspended = hubs
                    .lock()
                    .get(idx)
                    .filter(|h| h.hub.slot_id == *hub_slot)
                    .map_or(0, |h| h.suspended_downstream);
                let walk =
                    enumeration_wait::run(hub_copy.walk_downstream_ports(c, suspended), || {
                        pump_bound_devices(c);
                    })
                    .await;
                usb_port::note_hub_walk(c.id(), *hub_slot, &walk);
                let mut connected = walk.connected;
                usb_port::usable_hub_ports(c.id(), *hub_slot, &mut connected);
                // Downstream disconnect pass: bound ports that left
                // the connected set were unplugged. Detach each
                // (class unbind → Disable Slot → reclaim) and clear
                // its bound/suspended bits so a replug re-attaches.
                let mut cleared_bits: u64 = 0;
                {
                    let mut scan = *bound_mask;
                    while scan != 0 {
                        let dp = scan.trailing_zeros() as u8;
                        scan &= scan - 1;
                        let dpb = 1u64 << (dp as u32 & 63);
                        let child_route =
                            xhci::Topology::for_downstream(*route, *tier, dp).route_string;
                        let reconnected = walk.reconnected & dpb != 0;
                        // As for a root port.
                        let stays = connected.contains(&dp)
                            && walk.dropped & dpb == 0
                            && (!(slept || reconnected)
                                || walk.enabled & dpb != 0
                                    && device_stays(c, *root_port, child_route, reconnected).await);
                        if !stays {
                            if let Some(slot) = c.slot_for_route(*root_port, child_route) {
                                attach::detach_slot(c, slot).await;
                            }
                            usb_authorization::port_disconnected(c.id(), *root_port, child_route);
                            cleared_bits |= 1u64 << (dp as u32 & 63);
                        }
                    }
                }
                usb_authorization::hub_ports_seen(
                    c.id(),
                    (*root_port, *route, *tier),
                    *num_ports,
                    &connected,
                );
                if cleared_bits != 0 {
                    let mut g = hubs.lock();
                    if let Some(h) = g.get_mut(idx) {
                        h.bound_downstream &= !cleared_bits;
                        h.suspended_downstream &= !cleared_bits;
                    }
                }
                // A written `disable` on one of this hub's ports.
                usb_port::apply_hub_power(c, &hub_copy).await;
                let mut new_bound_bits: u64 = 0;
                // A port whose attempt failed with budget left keeps the
                // walk pending, so it is retried without a timer.
                let mut retry = false;
                hub_fail_count
                    .retain(|&(slot, port), _| slot != *hub_slot || connected.contains(&port));
                for &dp in &connected {
                    if (*num_ports != 0) && dp > *num_ports {
                        continue;
                    }
                    let dpb = 1u64 << (dp as u32 & 63);
                    if ((bound_mask & !cleared_bits) | new_bound_bits) & dpb != 0 {
                        continue;
                    }
                    if hub_fail_count.get(&(*hub_slot, dp)).copied().unwrap_or(0)
                        >= MAX_PER_PORT_RETRIES
                    {
                        continue;
                    }
                    let port_id = usb_port::HubId::Hub {
                        controller: c.id(),
                        slot: *hub_slot,
                    };
                    if !usb_port::may_attempt(port_id, dp) {
                        continue;
                    }
                    let timeouts_before = c.timeout_count();
                    let outcome = enumeration_wait::run(
                        attach::try_attach_via_hub(c, &hub_copy, *route, *tier, *root_port, dp),
                        || pump_bound_devices(c),
                    )
                    .await;
                    match outcome {
                        AttachOutcome::Keyboard
                        | AttachOutcome::Mouse
                        | AttachOutcome::Touchpad
                        | AttachOutcome::RmiElanTouchpad
                        | AttachOutcome::GenericHid
                        | AttachOutcome::ConsumerControl
                        | AttachOutcome::SerialAcm
                        | AttachOutcome::SerialVendor
                        | AttachOutcome::MassStorage
                        | AttachOutcome::AudioClass
                        | AttachOutcome::VideoClass
                        | AttachOutcome::NetworkClass
                        | AttachOutcome::Bluetooth
                        | AttachOutcome::WbdiFingerprint
                        | AttachOutcome::Fingerprint
                        | AttachOutcome::CcidReader
                        | AttachOutcome::RawHid
                        | AttachOutcome::Unbound
                        | AttachOutcome::UsbClassDriver
                        | AttachOutcome::WacomTablet
                        | AttachOutcome::Hub => {
                            new_bound_bits |= dpb;
                            hub_fail_count.remove(&(*hub_slot, dp));
                            usb_port::note_attempt(port_id, dp, true);
                        }
                        AttachOutcome::UnknownClass => {
                            usb_authorization::attach_failed((
                                c.id(),
                                *root_port,
                                xhci::Topology::for_downstream(*route, *tier, dp).route_string,
                            ));
                            usb_port::note_attempt(port_id, dp, false);
                            let fails = hub_fail_count.entry((*hub_slot, dp)).or_insert(0);
                            let before = *fails;
                            *fails = enumeration_wait::charge_failure(
                                before,
                                MAX_PER_PORT_RETRIES,
                                c.timeout_count() != timeouts_before,
                            );
                            retry |= *fails < MAX_PER_PORT_RETRIES;
                            if before < MAX_PER_PORT_RETRIES && *fails >= MAX_PER_PORT_RETRIES {
                                use core::fmt::Write as _;
                                let _ = writeln!(
                                    narf_console::Writer,
                                    "  usb-supervisor: xhci{} hub slot {} port {} gave up, retry budget {} spent (a timed-out attempt costs {})",
                                    c.id(),
                                    hub_slot,
                                    dp,
                                    MAX_PER_PORT_RETRIES,
                                    MAX_PER_PORT_RETRIES / enumeration_wait::TIMEOUT_ATTEMPTS
                                );
                            }
                        }
                    }
                }
                if new_bound_bits != 0 {
                    // Sets the bound bits AND stamps each newly
                    // bound port's activity tick — a port's idle
                    // window runs from bind, not from the boot
                    // epoch its tick initialised to (#840).
                    attach::mark_ports_bound(c.id(), *hub_slot, new_bound_bits);
                }
                attach::set_walk_pending(c.id(), *hub_slot, retry);
            }

            SUPERVISOR_PHASE.store(7, core::sync::atomic::Ordering::Relaxed);
            // Wake hub ports a live HID binding sits on before
            // the pumps poll them: a suspended port gates the
            // device's interrupt endpoint, so without this a hub
            // keyboard that idled into suspend would stay dead
            // even though it is bound and pumped every cycle
            // (#840). The wake opens a fresh idle window; see
            // `hid::resume_suspended_hub_ports`. The serial
            // classes get the same wake before their pumps: an
            // ACM console or USB-serial dongle behind an
            // autosuspended port is exactly as dead as the
            // keyboard was (#763).
            resume_bound_ports(c).await;
            // NIC wake-watch (#1256): unlike the unconditional
            // wake above, a suspended NIC port is resumed ONLY
            // on an observed remote-wakeup edge (the
            // C_PORT_SUSPEND change bit). Resuming every
            // suspended NIC port each cycle would defeat
            // autosuspend and WoL: the port must STAY
            // suspended while idle so the device can signal,
            // and TX demand wakes it through the send path
            // instead. Runs before the pumps so a woken
            // device's pump transfers on its next turn.
            // Bluetooth gets the same edge-triggered wake-watch
            // (#820): a parked BT controller resumes only when
            // it signals remote wakeup, or when host TX demand
            // resumes its port through the transport.
            // A suspended device's remote wakeup is a C_PORT_SUSPEND
            // change its hub reports on the status-change endpoint
            // (Linux `hub_irq` → `port_event` → `usb_remote_wakeup`), so
            // the watches read port status only after a hub walk.
            if walked_any {
                autosuspend::wake_from_hub_ports(c).await;
                wake_suspended_nic_ports(c).await;
                // Bluetooth family wake, DRIVER_3.
                in_input_family(bluetooth_hooks::wake_watch(c)).await;
            }
            pump_bound_devices(c);
            in_input_family(hid::sync_leds(c)).await;
            SUPERVISOR_PHASE.store(8, core::sync::atomic::Ordering::Relaxed);
            // Power management: suspend any downstream port whose
            // last activity is older than IDLE_SUSPEND_NS. Pumps
            // above touch `last_activity_tick` via mark_port_activity
            // on each completed transfer, suspended HID ports are
            // resumed just before the pumps (opening a fresh idle
            // window), and the MSC BOT path feeds activity on each
            // completed transaction (resuming its port first if
            // suspended), so an actively-used device never gets
            // suspended; an idle USB stick / hub does.
            // Whoever stops to use a device from here on ends the wait
            // below, which has a new deadline then.
            let _ = usb_power::take_put(c.id());
            attach::idle_suspend_pass(c).await;
            SUPERVISOR_PHASE.store(9, core::sync::atomic::Ordering::Relaxed);
            // Another root port is still to be tried: start the next
            // cycle now instead of parking between ports (Linux
            // `hub_event` handles every port with a change in one pass).
            // A connected port must not wait on a timer wake behind its
            // neighbour.
            let mut more = enumeration_wait::root_ports_to_attempt(
                &connected_root,
                claimed_root,
                &root_fail_count,
                MAX_PER_PORT_RETRIES,
                next_root_idx,
            );
            usb_port::retain_attemptable_root(c, &mut more);
            // Authorization added or removed ports: look at them now.
            if !more.is_empty() || auth_rerun {
                narf_scheduler::yield_now().await;
                continue;
            }
            // A hub port to retry: walk it again now, as root ports are.
            if attach::hub_walk_pending(c.id()) {
                narf_scheduler::yield_now().await;
                continue;
            }
            // Park until something happens, as Linux's `hub_wq` does: a
            // Port Status Change Event, a hub's status-change completion
            // (`hub_irq` → `kick_hub_wq`), a HID report (`hid_irq_in`: the
            // ISR queues the Transfer Event and kicks this controller's
            // supervisor, whose pumps deliver it at once and re-arm the
            // next TRB), a controller error, or an API caller's kick
            // (serial TX). A timer is armed only for a deadline of the
            // supervisor's own: the earliest idle-suspend window ending, a
            // re-sample of a source that cannot interrupt, a retry.
            let _ = irq_vector;
            let needs = supervisor_wait::Needs {
                idle_suspend_at_ns: attach::next_idle_suspend_ns(c.id()),
                poll_every_ms: if !c.has_event_interrupt() {
                    Some(supervisor_wait::NO_IRQ_POLL_MS)
                } else if attach::has_hub_without_status(c.id()) {
                    Some(supervisor_wait::POLL_INTERVAL_MS)
                } else {
                    None
                },
                retry_at_ns: [recovery_retry_at, c.compliance_check_at()]
                    .into_iter()
                    .flatten()
                    .min(),
            };
            let mut seen_kicks = cycle_kicks;
            drop(working);
            loop {
                let deadline = supervisor_wait::next_deadline(narf_time::monotonic_ns(), &needs);
                let woke = supervisor_wait::park(c, seen_kicks, deadline).await;
                let _working = c.begin_work().await;
                seen_kicks = c.supervisor_kicks();
                pump_bound_devices(c);
                in_input_family(hid::sync_leds(c)).await;
                // A hub's status-change transfer completed: walk its
                // ports now (Linux `hub_irq` → `kick_hub_wq`).
                if attach::hub_status_changed(c).await {
                    break;
                }
                // A root port changed, a deadline came, the system slept, or
                // the controller needs (or had) a reset: run a cycle. Any
                // other kick was work for the pumps, done above.
                if woke == supervisor_wait::Woke::Deadline
                    || c.port_status_events() != cycle_port_events
                    || c.needs_recovery()
                    || c.recovery_epoch() != last_epoch
                    || c.port_check_pending()
                {
                    break;
                }
                // A sysfs write left work for the supervisor: an
                // `authorized`, a port's `disable`, `early_stop` or
                // `usb3_lpm_permit`, a device's `usb2_hardware_lpm`. Or a
                // device has no user any more, and its idle time runs.
                if usb_power::take_put(c.id())
                    || usb_authorization::supervisor_work_pending(c.id())
                    || usb2_lpm::has_pending(c.id())
                    || usb_port::has_pending(c.id())
                    || attach::hub_walk_pending(c.id())
                {
                    break;
                }
            }
        }
    })
}
