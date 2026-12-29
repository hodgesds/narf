// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! U1 and U2 against a model of the controller, the hub and the device. No
//! hardware is used, and no request waits.
use super::*;
use crate::usb_sysfs::{self, publish_device_at};
use crate::usbdev::UsbDevSpec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on_spin;

/// No controller has this number.
const CONTROLLER: u8 = 6;
const HUB: u8 = 1;
const SLOT: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Did {
    Root(u8, LowState, u8),
    MaxExit(u8, u16),
    Request(u8, Setup, Vec<u8>),
}

/// Remembers what it is told. Requests to the slot `refuses` fail.
struct Model {
    log: IrqSafeSpinLock<Vec<Did>>,
    refuses: Option<u8>,
}

impl Model {
    fn new(refuses: Option<u8>) -> Self {
        Self {
            log: IrqSafeSpinLock::new(Vec::new()),
            refuses,
        }
    }

    fn took(&self) -> Vec<Did> {
        core::mem::take(&mut *self.log.lock())
    }
}

impl Links for Model {
    async fn request(
        &self,
        (slot, _): (u8, u64),
        setup: Setup,
        data: &[u8],
        _limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        if self.refuses == Some(slot) {
            return Err(XhciError::CmdFailed(6));
        }
        self.log
            .lock()
            .push(Did::Request(slot, setup, data.to_vec()));
        Ok(data.len())
    }

    fn set_root_timeout(&self, port: u8, state: LowState, timeout: u8) -> bool {
        self.log.lock().push(Did::Root(port, state, timeout));
        true
    }

    async fn set_max_exit_latency(&self, slot: u8, us: u16) -> Result<(), XhciError> {
        self.log.lock().push(Did::MaxExit(slot, us));
        Ok(())
    }
}

/// A device with a bulk endpoint, and a periodic one with an interval of 1 ms
/// in alternate setting 1.
fn spec(slot: u8, route: u32, path: &str) -> UsbDevSpec {
    let mut config = alloc::vec![9, 2, 41, 0, 1, 1, 0, 0x80, 50];
    config.extend_from_slice(&[9, 4, 0, 0, 1, 0xff, 0, 0, 0]);
    config.extend_from_slice(&[7, 5, 0x81, 2, 0, 4, 0]);
    config.extend_from_slice(&[9, 4, 0, 1, 1, 0xff, 0, 0, 0]);
    config.extend_from_slice(&[7, 5, 0x82, 3, 0, 4, 4]);
    let mut descriptor = [0u8; 18];
    descriptor[..8].copy_from_slice(&[18, 1, 0, 3, 0, 0, 0, 9]);
    UsbDevSpec {
        controller: CONTROLLER,
        slot,
        busnum: 8,
        devnum: slot + 1,
        root_port: 5,
        route: route.into(),
        devpath: String::from(path),
        speed: PortSpeed::Super,
        descriptor,
        configs: alloc::vec![config],
        config: 1,
    }
}

/// A root hub and a device that need 10 us for U1 and 500 us for U2.
const EXIT_US: (u8, u16) = (10, 500);

fn on_root(host: LpmHost) -> Usb3Lpm {
    let above = Above {
        exit_us: EXIT_US,
        ..Above::default()
    };
    Usb3Lpm::new(host, EXIT_US, &above, 0)
}

fn start(links: &Model, dev: &UsbDev) {
    block_on_spin(set_up(links, dev, true));
}

/// `usb_set_lpm_parameters`, with the numbers that Linux gives.
fn smoke_usb3_lpm_latencies() -> TestResult {
    let root = on_root(LpmHost::Intel);
    let ns = |l: &Latency| (l.mel, l.pel, l.sel);
    if ns(&root.u1) != (12_580, 10_000, 10_000) || ns(&root.u2) != (502_580, 500_000, 500_000) {
        return TestResult::Fail("wrong latencies on a root port");
    }
    // A hub that decodes a header in 400 ns and delays by 200 ns.
    let hub = [12, 0x2a, 4, 0, 0, 50, 0, 4, 200, 0, 0, 0];
    let Some(hub) = hub::HubDescriptor::decode(&hub) else {
        return TestResult::Fail("the hub descriptor was not taken");
    };
    let above = Above {
        exit_us: EXIT_US,
        u1: root.u1,
        u2: root.u2,
        delay_ns: hub.wakeup_delay_ns,
    };
    let behind = Usb3Lpm::new(LpmHost::Intel, (4, 100), &above, 1);
    if ns(&behind.u1) != (23_460, 11_000, 13_350)
        || ns(&behind.u2) != (1_003_460, 991_000, 993_350)
        || (root.tier, behind.tier) != (2, 3)
    {
        return TestResult::Fail("wrong latencies behind a hub");
    }
    if behind.exit_latencies() != Some([14, 11, 0xe2, 3, 0xdf, 3]) {
        return TestResult::Fail("SET_SEL has other values");
    }
    let slow = Usb3Lpm::new(LpmHost::Intel, (255, 500), &above, 1);
    if slow.exit_latencies().is_some() {
        return TestResult::Fail("a latency that does not fit is cut off");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/usb3-lpm", smoke_usb3_lpm_latencies);

/// A device on a root port: on after the configuration, off and on again with
/// other timeouts around an alternate setting, off without a configuration.
fn smoke_usb3_lpm_follows_the_endpoints() -> TestResult {
    let links = Model::new(None);
    let mut dev = usbdev::__spec_for_test(spec(SLOT, 0, "5"));
    dev.usb3_lpm = Some(on_root(LpmHost::Intel));
    let Some(lpm) = &dev.usb3_lpm else {
        return TestResult::Fail("no link power management");
    };
    let to = (dev.slot, dev.generation);
    block_on_spin(send_latencies(&links, to, lpm));
    if links.took()
        != [Did::Request(
            SLOT,
            (0x00, 0x30, 0, 0),
            alloc::vec![10, 10, 0xf4, 1, 0xf4, 1],
        )]
    {
        return TestResult::Fail("the device does not learn the latencies");
    }
    let feature = |code, feature| Did::Request(SLOT, (0x00, code, feature, 0), Vec::new());
    let (u1, u2) = (LowState::U1, LowState::U2);
    start(&links, &dev);
    if links.took()
        != [
            Did::MaxExit(SLOT, 13),
            Did::Root(5, u1, 50),
            Did::MaxExit(SLOT, 503),
            Did::Root(5, u2, 40),
            feature(3, 48),
            feature(3, 49),
        ]
    {
        return TestResult::Fail("U1 and U2 do not start as in Linux");
    }
    let off = [
        Did::Root(5, u1, 0),
        Did::MaxExit(SLOT, 503),
        Did::Root(5, u2, 0),
        Did::MaxExit(SLOT, 0),
        feature(1, 48),
        feature(1, 49),
    ];
    let setup = (0x01, control::REQ_SET_INTERFACE, 1, 0);
    let What::Interface(0, 1) = What::of(setup).unwrap_or(What::Configuration(0)) else {
        return TestResult::Fail("SET_INTERFACE is not seen");
    };
    let change = request_change(
        &links,
        &dev,
        What::Interface(0, 1),
        setup,
        ControlLimit::Stages,
    );
    let sent = block_on_spin(change);
    let mut wanted = off.to_vec();
    wanted.push(Did::Request(SLOT, setup, Vec::new()));
    // The device alone begins U1 now. With 1 ms between two transfers it may.
    wanted.extend([
        Did::MaxExit(SLOT, 13),
        Did::Root(5, u1, 0xff),
        Did::MaxExit(SLOT, 503),
        Did::Root(5, u2, 40),
        feature(3, 48),
        feature(3, 49),
    ]);
    if sent.is_err() || links.took() != wanted {
        return TestResult::Fail("the settings do not follow an alternate setting");
    }
    let setup = (0x00, control::REQ_SET_CONFIGURATION, 0, 0);
    let change = request_change(
        &links,
        &dev,
        What::Configuration(0),
        setup,
        ControlLimit::Stages,
    );
    let _ = block_on_spin(change);
    let mut wanted = off.to_vec();
    wanted.push(Did::Request(SLOT, setup, Vec::new()));
    if links.took() != wanted || lpm.wanted() {
        return TestResult::Fail("U1 and U2 stay on without a configuration");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/usb3-lpm", smoke_usb3_lpm_follows_the_endpoints);

/// What keeps U1 and U2 off: the tier, the firmware, a device without the
/// state, and a port that refuses.
fn smoke_usb3_lpm_stays_off() -> TestResult {
    let links = Model::new(None);
    let try_with = |lpm: Usb3Lpm| {
        let mut dev = usbdev::__spec_for_test(spec(SLOT, 0, "5"));
        dev.usb3_lpm = Some(lpm);
        start(&links, &dev);
        let on = dev.usb3_lpm.as_ref().is_some_and(Usb3Lpm::is_on);
        on || links.took().iter().any(|did| matches!(did, Did::Root(..)))
    };
    let above = Above {
        exit_us: EXIT_US,
        ..Above::default()
    };
    if try_with(Usb3Lpm::new(LpmHost::Intel, EXIT_US, &above, 2))
        || try_with(Usb3Lpm::new(LpmHost::Zhaoxin, EXIT_US, &above, 1))
    {
        return TestResult::Fail("on for a device behind too many hubs");
    }
    if try_with(Usb3Lpm {
        barred: true,
        ..on_root(LpmHost::Intel)
    }) {
        return TestResult::Fail("on although the firmware forbids it");
    }
    if try_with(Usb3Lpm::new(LpmHost::Intel, (0, 500), &above, 0)) {
        return TestResult::Fail("on for a device without U1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/usb3-lpm", smoke_usb3_lpm_stays_off);

/// Behind a hub the timeouts go to the hub. If it refuses, the controller
/// counts with no latency.
fn smoke_usb3_lpm_behind_a_hub() -> TestResult {
    let hub = usbdev::__insert_for_test(spec(HUB, 0, "5"));
    let mut dev = usbdev::__spec_for_test(spec(SLOT, 3, "5.3"));
    dev.parent_slot = Some(HUB);
    let above = Above {
        exit_us: EXIT_US,
        ..Above::default()
    };
    dev.usb3_lpm = Some(Usb3Lpm::new(LpmHost::Plain, EXIT_US, &above, 1));
    let timeout = |feature, timeout: u16| {
        let setup = (0x23, 3, feature, timeout << 8 | 3);
        Did::Request(HUB, setup, Vec::new())
    };
    let r = (|| {
        let mut links = Model::new(Some(HUB));
        start(&links, &dev);
        let on = dev.usb3_lpm.as_ref().is_some_and(Usb3Lpm::is_on);
        if on || links.took().last() != Some(&Did::MaxExit(SLOT, 0)) {
            return Err("a refused timeout leaves a latency behind");
        }
        links.refuses = None;
        start(&links, &dev);
        // 10 us and 500 us to the hub, and 2.35 us for the packets.
        if links.took()
            != [
                Did::MaxExit(SLOT, 11),
                timeout(PORT_U1_TIMEOUT, 13),
                Did::MaxExit(SLOT, 501),
                timeout(PORT_U2_TIMEOUT, 2),
            ]
        {
            return Err("the hub gets other timeouts");
        }
        Ok(())
    })();
    usbdev::remove(CONTROLLER, HUB);
    drop(hub);
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/usb3-lpm", smoke_usb3_lpm_behind_a_hub);

/// `usb_port_shutdown`: U1 and U2 go off at the port and in the device, those far
/// from the root hub first, and nothing turns them on again.
fn smoke_usb3_lpm_goes_off_at_shutdown() -> TestResult {
    let links = Model::new(None);
    let mut near = usbdev::__spec_for_test(spec(SLOT, 0, "5"));
    near.usb3_lpm = Some(on_root(LpmHost::Intel));
    start(&links, &near);
    links.took();
    block_on_spin(turn_off(&links, &near));
    let feature = |feature| Did::Request(SLOT, (0x00, 1, feature, 0), Vec::new());
    if links.took()
        != [
            Did::Root(5, LowState::U1, 0),
            Did::MaxExit(SLOT, 503),
            Did::Root(5, LowState::U2, 0),
            Did::MaxExit(SLOT, 0),
            feature(48),
            feature(49),
        ]
    {
        return TestResult::Fail("U1 and U2 do not go off as in Linux");
    }
    block_on_spin(set_up(&links, &near, false));
    if !links.took().is_empty() {
        return TestResult::Fail("U1 and U2 came back");
    }
    let mut far = usbdev::__spec_for_test(spec(SLOT + 1, 3, "5.3"));
    far.usb3_lpm = Some(on_root(LpmHost::Intel));
    let mut suspended = usbdev::__spec_for_test(spec(SLOT + 2, 4, "5.4"));
    suspended.usb3_lpm = Some(on_root(LpmHost::Intel));
    let plain = usbdev::__spec_for_test(spec(SLOT + 3, 2, "5.2"));
    let all: Vec<_> = [near, far, suspended, plain]
        .into_iter()
        .map(Arc::new)
        .collect();
    let slots = |controller| -> Vec<u8> {
        usb_port::children_to_shut_down(all.clone(), controller, &[SLOT + 2])
            .iter()
            .map(|dev| dev.slot)
            .collect()
    };
    if slots(CONTROLLER) != [SLOT + 1, SLOT] || !slots(CONTROLLER + 1).is_empty() {
        return TestResult::Fail("other devices, or in another order");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/usb3-lpm", smoke_usb3_lpm_goes_off_at_shutdown);

fn smoke_usb3_lpm_files() -> TestResult {
    const PCI: &str = "devices/pci0000:c7/0000:c7:00.3";
    let mut dev = usbdev::__spec_for_test(spec(SLOT, 0, "5"));
    dev.usb3_lpm = Some(on_root(LpmHost::Intel));
    let dev = Arc::new(dev);
    publish_device_at(PCI, &dev);
    let r = (|| {
        let mut power = narf_filesystem::sysfs::sysfs_root();
        for part in alloc::format!("{PCI}/usb8/8-5/power").split('/') {
            power = power.get_child(part).ok_or("no power directory")?;
        }
        let show = |text: &str| {
            ["usb3_hardware_lpm_u1", "usb3_hardware_lpm_u2"]
                .iter()
                .all(|attr| power.attr_show(attr).as_deref() == Some(text))
        };
        if !show("disabled\n") {
            return Err("the files are missing, or say that it is on");
        }
        start(&Model::new(None), &dev);
        if !show("enabled\n") {
            return Err("the files do not say that it is on");
        }
        Ok(())
    })();
    usb_sysfs::unpublish_device(&dev);
    usb_sysfs::__reset_for_test();
    usb_power::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/usb3-lpm", smoke_usb3_lpm_files);
