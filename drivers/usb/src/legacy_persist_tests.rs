// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB persist on an EHCI whose registers and whose device are ordinary memory.
//! No hardware is used.

use core::future::Future;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on_spin;

use super::*;
use crate::device::USBDevice;
use crate::ehci::PortSc;
use crate::legacy::legacy_tests::{rig, rig_advance, rig_frames};
use crate::legacy::Kind;
use crate::usb_quirks::{self, flags};
use crate::usbdev::UsbDevSpec;
use crate::xhci::{EndpointKind, PortSpeed};

const SLOT: u8 = 5;
/// The interrupt endpoint 0x81.
const DCI: u8 = 3;

/// The device on the port, as it is behind the registers.
struct Fake {
    address: u8,
    configuration: u8,
    resets: u32,
    in_reset: bool,
    descriptor: [u8; 18],
    config: Vec<u8>,
}

impl Fake {
    fn answer(&mut self, setup: [u8; 8]) -> Vec<u8> {
        match (setup[0], setup[1], setup[3]) {
            (0x80, 6, 1) => return self.descriptor.to_vec(),
            (0x80, 6, 2) => return self.config.clone(),
            (0x00, 5, _) => self.address = setup[2],
            (0x00, 9, _) => self.configuration = setup[2],
            _ => {}
        }
        Vec::new()
    }

    /// What the port, the controller and the device do in the meantime.
    fn step(&mut self, c: &LegacyController) {
        let (register, port) = c.port_status(1);
        if port & PortSc::PORT_RESET != 0 {
            self.in_reset = true;
            (self.address, self.configuration) = (0, 0);
        } else if core::mem::take(&mut self.in_reset) {
            self.resets += 1;
            c.regs.write32(register, port | PortSc::PORT_ENABLED);
        }
        rig_frames(c, 4);
        let _ = rig_advance(c);

        let inner = c.inner.lock();
        let endpoint = inner
            .devices
            .get(&self.address)
            .and_then(|device| device.endpoints.get(&1));
        let Some(posted) = endpoint.and_then(|endpoint| endpoint.pending.as_ref()) else {
            return;
        };
        let tokens: Vec<u32> = posted
            .tds
            .iter()
            .map(|&td| inner.arena.slot_phys(td) + 8)
            .collect();
        let Some(&last) = tokens.last() else {
            return;
        };
        if inner.arena.read32(last) & 0x80 == 0 {
            // Done, and not collected yet.
            return;
        }
        let buf = posted.buf.as_mut_ptr();
        // SAFETY: the buffer of a control transfer starts with its setup
        // packet, and no hardware uses it.
        let setup = unsafe { buf.cast::<[u8; 8]>().read_unaligned() };
        let data = self.answer(setup);
        let len = data.len().min(posted.len);
        // SAFETY: the data stage has `posted.len` bytes from `data_off` on.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), buf.add(posted.data_off), len) };
        for &token in &tokens {
            inner.arena.write32(token, 0);
        }
        if let [_, stage, _] = tokens[..] {
            let left = (posted.len - len) as u32;
            inner.arena.write32(stage, left << 16);
        }
    }
}

struct Setup {
    controller: Arc<LegacyController>,
    generation: u64,
    bound: Devices,
    fake: Fake,
}

/// A device that was enumerated, on a port that lost its power.
fn set_up(controller: LegacyController, quirks: u32) -> Result<Setup, &'static str> {
    let cfg = alloc::vec![
        9, 2, 25, 0, 1, 1, 0, 0x80, 50, // Configuration 1
        9, 4, 0, 0, 1, 0xff, 0, 0, 0, // An interface of a vendor
        7, 5, 0x81, 3, 8, 0, 10,
    ];
    let mut descriptor = [0u8; 18];
    descriptor[..9].copy_from_slice(&[18, 1, 0, 2, 0xff, 0, 0, 64, 0x57]);
    descriptor[17] = 1;
    let generation = controller
        .alloc_device(SLOT, 1, None, PortSpeed::High, None)
        .ok_or("device not allocated")?;
    // A transfer from before the sleep.
    block_on_spin(controller.configure_endpoints(SLOT, generation, &config_endpoints(&cfg)))
        .map_err(|_| "endpoint not configured")?;
    controller
        .arm_interrupt_in(SLOT, generation, DCI, 8)
        .map_err(|_| "transfer not posted")?;
    let (register, _) = controller.port_status(1);
    let lost = PortSc::PORT_POWER | PortSc::CURRENT_CONNECT_STATUS;
    controller.regs.write32(register, lost);
    let controller = Arc::new(controller);

    let mut dev = usbdev::__spec_for_test(UsbDevSpec {
        controller: controller.id,
        slot: SLOT,
        busnum: 9,
        devnum: 2,
        root_port: 1,
        route: 0,
        devpath: alloc::string::String::from("1"),
        speed: PortSpeed::High,
        descriptor,
        configs: alloc::vec![cfg.clone()],
        config: 1,
    });
    dev.generation = generation;
    let dev = usbdev::__insert_dev_for_test(dev);
    usb_quirks::set((dev.controller, dev.slot, dev.generation), quirks);
    usb_power::track(&dev);
    let mut bound = Devices::new();
    bound.insert(
        SLOT,
        Bound {
            usb: USBDevice::new_legacy(controller.clone(), SLOT, 1, PortSpeed::High),
            root_port: 1,
            parent: None,
            hub_ports: None,
            children: BTreeMap::new(),
            hub_retry: BTreeMap::new(),
            descriptor,
            configs: alloc::vec![cfg.clone()],
            route: 0,
            rec: Some(dev),
        },
    );
    Ok(Setup {
        controller,
        generation,
        bound,
        fake: Fake {
            address: 0,
            configuration: 0,
            resets: 0,
            in_reset: false,
            descriptor,
            config: cfg,
        },
    })
}

impl Setup {
    /// The supervisor's step after the sleep. Whether the port is on then.
    fn resume(&mut self) -> bool {
        let (controller, fake) = (&self.controller, &mut self.fake);
        let mut work = Box::pin(run(controller, &self.bound));
        block_on_spin(core::future::poll_fn(|cx| {
            fake.step(controller);
            work.as_mut().poll(cx)
        }));
        self.controller.port_enabled(1)
    }
}

fn reset_registries() {
    usbdev::__reset_for_test();
    usb_power::__reset_for_test();
    usb_quirks::__reset_for_test();
}

/// Run `check` on such a device, whose quirks are `quirks`.
fn with_device(
    quirks: u32,
    check: impl FnOnce(&mut Setup) -> Result<(), &'static str>,
) -> TestResult {
    let Some((controller, _window)) = rig(Kind::Ehci) else {
        return TestResult::Skip("no DMA memory");
    };
    reset_registries();
    let result = set_up(controller, quirks).and_then(|mut setup| check(&mut setup));
    reset_registries();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// A device that lost its power keeps its address, its configuration and its
/// endpoints.
fn smoke_legacy_persist_sets_a_device_up_again() -> TestResult {
    with_device(0, |setup| {
        if !setup.resume() || setup.fake.resets == 0 {
            return Err("the port was not reset");
        }
        if (setup.fake.address, setup.fake.configuration) != (SLOT, 1) {
            return Err("the device lost its address or its configuration");
        }
        let c = &setup.controller;
        if c.endpoint_kind(SLOT, setup.generation, DCI) != Some(EndpointKind::InterruptIn) {
            return Err("the device lost its endpoint");
        }
        if c.pending_token(SLOT, setup.generation, DCI).is_some() {
            return Err("a transfer from before the sleep is still there");
        }
        if c.device_info(0).is_some() {
            return Err("device 0 is left over");
        }
        // A device that kept its state is left alone.
        let resets = setup.fake.resets;
        if !setup.resume() || setup.fake.resets != resets {
            return Err("a device that works was reset");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/usb/legacy-persist",
    smoke_legacy_persist_sets_a_device_up_again
);

/// Another device on the port does not take the place of the old one.
fn smoke_legacy_persist_knows_another_device() -> TestResult {
    with_device(0, |setup| {
        setup.fake.descriptor[10] = 1;
        if setup.resume() {
            return Err("another device goes on as the old one");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/usb/legacy-persist",
    smoke_legacy_persist_knows_another_device
);

/// Without `power/persist` the supervisor enumerates the device anew.
fn smoke_legacy_persist_can_be_off() -> TestResult {
    with_device(flags::RESET, |setup| {
        if setup.resume() || setup.fake.resets != 0 {
            return Err("a device without persist was reset");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/usb/legacy-persist",
    smoke_legacy_persist_can_be_off
);
