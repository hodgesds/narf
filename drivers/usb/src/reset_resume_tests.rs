// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which devices go on after a sleep that took their state, and what is left
//! of them until they are set up again. No hardware is used.
use super::*;
use alloc::string::String;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A controller that no test machine has.
const CONTROLLER: u8 = 6;
const HUB: u8 = 2;
const DISK: u8 = 3;
const CAMERA: u8 = 4;

const DRIVEN: Policy = Policy {
    in_place: true,
    persist: true,
    quirks: 0,
};

/// `check_port_resume_type`, `finish_port_resume`: what happens to a device
/// after a sleep.
fn smoke_usb_persist_decision() -> TestResult {
    let other_driver = Policy {
        in_place: false,
        ..DRIVEN
    };
    let persist_off = Policy {
        persist: false,
        ..DRIVEN
    };
    let quirk = |quirks| Policy { quirks, ..DRIVEN };
    let cases = [
        (Port::On, Step::Stay, DRIVEN, Step::Stay, "a sound device"),
        (Port::Lost, Step::Stay, DRIVEN, Step::Reset, "a lost device"),
        (
            Port::Lost,
            Step::Stay,
            persist_off,
            Step::Detach,
            "persist is off",
        ),
        (
            Port::Lost,
            Step::Stay,
            other_driver,
            Step::Detach,
            "a driver that cannot go on",
        ),
        (
            Port::Lost,
            Step::Stay,
            quirk(flags::RESET),
            Step::Detach,
            "a device that must not be reset",
        ),
        (
            Port::On,
            Step::Stay,
            other_driver,
            Step::Stay,
            "a driver that need not go on after a reset",
        ),
        (
            Port::On,
            Step::Stay,
            quirk(flags::RESET_RESUME),
            Step::Reset,
            "a device that needs a reset after each sleep",
        ),
        (
            Port::On,
            Step::Stay,
            Policy {
                persist: false,
                ..quirk(flags::RESET_RESUME)
            },
            Step::Reset,
            "persist only counts for a device that lost its state",
        ),
        (
            Port::On,
            Step::Stay,
            quirk(flags::RESET_RESUME | flags::RESET),
            Step::Detach,
            "both quirks",
        ),
        (
            Port::Unknown,
            Step::Stay,
            quirk(flags::RESET_RESUME),
            Step::Stay,
            "a hub that gives no answer",
        ),
        (
            Port::On,
            Step::Reset,
            DRIVEN,
            Step::Reset,
            "a device behind a hub that is reset",
        ),
        (
            Port::On,
            Step::Reset,
            persist_off,
            Step::Detach,
            "persist is off behind a hub that is reset",
        ),
        (
            Port::On,
            Step::Detach,
            DRIVEN,
            Step::Detach,
            "a device behind a hub that goes",
        ),
    ];
    for (port, above, policy, want, what) in cases {
        if decide(port, above, policy) != want {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/reset-resume", smoke_usb_persist_decision);

/// `hub_port_init`: a reset may make a SuperSpeed device faster. Any other
/// change of the speed means another device.
fn smoke_usb_persist_device_may_come_back_faster() -> TestResult {
    use PortSpeed::{Full, High, Super, SuperPlus};
    let allowed = [(High, High), (SuperPlus, SuperPlus), (Super, SuperPlus)];
    let refused = [(SuperPlus, Super), (Full, High), (High, Super)];
    if !allowed.iter().all(|&(was, is)| may_change_speed(was, is))
        || refused.iter().any(|&(was, is)| may_change_speed(was, is))
    {
        return TestResult::Fail("the wrong change of the speed counts as the same device");
    }
    let disk = device(DISK, None, 0, 8);
    disk.set_link(Link {
        speed: SuperPlus,
        lanes: (2, 2),
    });
    if disk.speed() != SuperPlus || disk.link().lanes != (2, 2) {
        return TestResult::Fail("the device kept its old link");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/reset-resume",
    smoke_usb_persist_device_may_come_back_faster
);

/// A device whose only interface is of `class`.
fn device(slot: u8, parent_slot: Option<u8>, route: Route, class: u8) -> UsbDev {
    let config = alloc::vec![9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, class, 0, 0, 0];
    let mut dev = usbdev::__spec_for_test(usbdev::UsbDevSpec {
        controller: CONTROLLER,
        slot,
        busnum: 7,
        devnum: slot,
        root_port: 1,
        route,
        devpath: String::from("1"),
        speed: PortSpeed::High,
        descriptor: [0; 18],
        configs: alloc::vec![config],
        config: 1,
    });
    dev.parent_slot = parent_slot;
    dev
}

/// A hub on root port 1 with a disk on its port 1 and a camera on its port 2.
fn insert_tree() {
    HUBS.of(CONTROLLER).lock().push(attach::HubBinding {
        hub: UsbHub {
            slot_id: HUB,
            iface_num: 0,
            descriptor: hub::HubDescriptor {
                num_ports: 4,
                characteristics: 0,
                poweron_time_2ms: 0,
                device_removable: 0,
                controller_current: 0,
                wakeup_delay_ns: 0,
            },
            speed: PortSpeed::High,
            device_protocol: 1,
            interface_alt: 0,
            interface_protocol: 1,
            status: None,
        },
        route_string: 0,
        tier: 0,
        root_hub_port: 1,
        bound_downstream: 0b110,
        suspended_downstream: 0,
        last_activity_tick: [0; 64],
        walk_pending: false,
    });
    usbdev::__insert_dev_for_test(device(HUB, None, 0, 9));
    usbdev::__insert_dev_for_test(device(DISK, Some(HUB), 1, 8));
    msc::__insert_msc_on_for_test(CONTROLLER, DISK, 512);
    let camera = usbdev::__insert_dev_for_test(device(CAMERA, Some(HUB), 2, 14));
    // A driver that no camera is bound to.
    let _ = camera.claim(0, Owner::Driver("uvcvideo"));
}

/// Hubs and disks go on after a reset, and devices that have no driver. Their
/// records stay when those of the others go.
fn smoke_usb_persist_keeps_hubs_and_disks() -> TestResult {
    attach::detach_all_bindings(CONTROLLER);
    insert_tree();
    let verdict = kept_devices();
    attach::detach_all_bindings(CONTROLLER);
    let left = usbdev::all().iter().any(|d| d.controller == CONTROLLER)
        || msc::is_bound(CONTROLLER, DISK)
        || !HUBS.of(CONTROLLER).lock().is_empty();
    match verdict {
        Err(why) => TestResult::Fail(why),
        Ok(()) if left => TestResult::Fail("a reset without persist left a device"),
        Ok(()) => TestResult::Pass,
    }
}
kernel_test_in!(
    "drivers/usb/reset-resume",
    smoke_usb_persist_keeps_hubs_and_disks
);

fn kept_devices() -> Result<(), &'static str> {
    let find = |slot| usbdev::find(CONTROLLER, slot).ok_or("a device was not registered");
    let (hub, disk, camera) = (find(HUB)?, find(DISK)?, find(CAMERA)?);
    if !goes_on(&hub) || !goes_on(&disk) || goes_on(&camera) {
        return Err("the wrong drivers go on after a reset");
    }
    let unused = device(9, None, 0, 0xff);
    let _ = unused.claim(0, Owner::File(1));
    if !goes_on(&unused) {
        return Err("a device without a driver does not go on");
    }
    // RNDIS has the name of a driver that goes on, but it does not.
    let rndis = device(9, None, 0, 2);
    let _ = rndis.claim(0, Owner::Driver("cdc_ether"));
    if goes_on(&rndis) {
        return Err("a device with a driver that has no reset_resume goes on");
    }

    // A full-speed disk behind a high-speed hub gets the same place again.
    let place = Place::of(&disk).ok_or("the hub of a disk was not found")?;
    let topology = place.topology(PortSpeed::Full);
    let at = (topology.parent_hub_slot_id, topology.parent_hub_port);
    if topology.route_string != disk.route || at != (HUB, 1) {
        return Err("a disk would be addressed at another place");
    }

    attach::detach_bindings_except(CONTROLLER, &[HUB, DISK]);
    if !hub.attached() || !disk.attached() || camera.attached() {
        return Err("the wrong devices stayed registered");
    }
    if !is_hub(&hub) || !msc::is_bound(CONTROLLER, DISK) {
        return Err("a device that goes on lost its driver");
    }
    Ok(())
}

/// `descriptors_changed`: another disk on the port has other descriptors.
fn smoke_usb_persist_finds_a_replaced_disk() -> TestResult {
    let mut disk = device(DISK, None, 0, 8);
    let bos = |last| crate::bos::Bos {
        raw: alloc::vec![5, 15, 8, 0, 1, 3, 16, last],
        ..Default::default()
    };
    disk.bos = Some(bos(1));
    let configs = disk.configs.clone();
    if !usbdev::same_sets(&disk, Some(&bos(1)), &configs) {
        return TestResult::Fail("the same disk was taken for another one");
    }
    if usbdev::same_sets(&disk, Some(&bos(2)), &configs) || usbdev::same_sets(&disk, None, &configs)
    {
        return TestResult::Fail("a disk with another BOS descriptor passed for the same");
    }
    let mut other = configs.clone();
    other[0][8] = 100;
    if usbdev::same_sets(&disk, Some(&bos(1)), &other)
        || usbdev::same_sets(&disk, Some(&bos(1)), &[])
    {
        return TestResult::Fail("a disk with another configuration passed for the same");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/reset-resume",
    smoke_usb_persist_finds_a_replaced_disk
);

/// The disks of a controller wait only while its devices are set up.
fn smoke_usb_persist_holds_the_disks() -> TestResult {
    if is_running(CONTROLLER) {
        return TestResult::Fail("the disks wait for a resume that does not run");
    }
    let running = Running::start(CONTROLLER);
    let (here, there) = (is_running(CONTROLLER), is_running(CONTROLLER + 1));
    drop(running);
    if !here || there {
        return TestResult::Fail("the wrong controller's disks wait");
    }
    if is_running(CONTROLLER) {
        return TestResult::Fail("the disks still wait after the resume");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/reset-resume",
    smoke_usb_persist_holds_the_disks
);
