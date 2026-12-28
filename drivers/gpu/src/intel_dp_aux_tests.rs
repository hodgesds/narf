// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! i915 DP AUX channel smokes: the channel names and the ports that get
//! one, the eDP VDD steps, force and drop (`intel_pps_vdd_on_unlocked` with
//! its waits taken with the owner released, `intel_pps_vdd_off_sync_unlocked`),
//! AUX A's power request, and the
//! registration (adapters, `/dev/drm_dp_aux<N>`, the eDP connector's
//! `ddc`) over a fake owner and sink.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_i2c::msg_flags::I2C_M_RD;
use narf_drivers_i2c::xfer::errno::{EIO, ENXIO};
use narf_drivers_i2c::{registry, I2cMsg};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::drm_dp_helper::tests::FakeSink;
use crate::intel_gpu_aux::tests::MockMmio;
use crate::intel_gpu_xelpg_external::MtlPortDecl;

fn smoke_intel_dp_aux_names_and_ports() -> TestResult {
    use XeLpgPort::{Tc1, Tc2, Tc3, Tc4, A, B};
    let names: Vec<&str> = [A, B, Tc1, Tc2, Tc3, Tc4]
        .iter()
        .map(|p| aux_name(*p))
        .collect();
    if names
        != [
            "AUX A/DDI A/PHY A",
            "AUX B/DDI B/PHY B",
            "AUX USBC1/DDI TC1/PHY TC1",
            "AUX USBC2/DDI TC2/PHY TC2",
            "AUX USBC3/DDI TC3/PHY TC3",
            "AUX USBC4/DDI TC4/PHY TC4",
        ]
    {
        return TestResult::Fail("names follow aux_ch_name and intel_ddi_encoder_name");
    }
    let policy = Some(MtlPortPolicy::NO_VBT);
    if channel_ports(DisplayIp::Xelpdp, true, policy) != [A, B, Tc1, Tc2, Tc3, Tc4]
        || channel_ports(DisplayIp::Xe2Lpd, true, policy) != [A, B, Tc1, Tc2, Tc3, Tc4]
        || channel_ports(DisplayIp::WildcatLake, true, policy) != [A, Tc1, Tc2]
        || channel_ports(DisplayIp::NovaLakeS, false, policy) != [B, Tc1, Tc2]
    {
        return TestResult::Fail("the panel's DDI A, then the ports the display drives");
    }
    let no_b = Some(MtlPortPolicy {
        ddi_b: MtlPortDecl::NONE,
        ..MtlPortPolicy::NO_VBT
    });
    if channel_ports(DisplayIp::Xe3Lpd, true, no_b) != [A, Tc1, Tc2, Tc3, Tc4]
        || channel_ports(DisplayIp::Xelpdp, true, None) != [A]
    {
        return TestResult::Fail("a port the VBT does not declare DP gets no channel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_dp_aux",
    smoke_intel_dp_aux_names_and_ports
);

fn smoke_intel_dp_aux_edp_vdd() -> TestResult {
    const MS: u64 = 1_000_000;
    let delays = PanelDelays {
        t1_t3: 2100,
        t11_t12: 5000,
        ..PanelDelays::SPEC_DEFAULTS
    };
    let dark = || {
        let io = MockMmio::default();
        io.set_read(PP_STATUS, 0);
        io.set_read(PP_CONTROL, 0x60);
        io
    };
    let none = PpsTimes::default();
    let now = 10_000 * MS;
    // A powered panel, or one already forced, is ready: nothing written.
    let io = MockMmio::default();
    io.set_read(PP_STATUS, PP_ON | 0x8);
    io.set_read(PP_CONTROL, PANEL_POWER_ON);
    let mut poll = None;
    if vdd_step(&io, delays, now, none, &mut poll) != Ok(VddStep::Ready) {
        return TestResult::Fail("a powered panel needs no force");
    }
    let io = dark();
    io.set_read(PP_CONTROL, EDP_FORCE_VDD);
    if vdd_step(&io, delays, now, none, &mut poll) != Ok(VddStep::Ready)
        || !io.writes.borrow().is_empty()
    {
        return TestResult::Fail("a forced VDD is not forced again");
    }
    let io = MockMmio::default();
    io.set_read(PP_STATUS, u32::MAX);
    io.set_read(PP_CONTROL, u32::MAX);
    if vdd_step(&io, delays, now, none, &mut poll) != Err(EIO) {
        return TestResult::Fail("an unreadable sequencer is -EIO");
    }
    // wait_panel_power_cycle: the rest of the 500 ms since the drop.
    let io = dark();
    let off = PpsTimes {
        panel_power_off: now - 200 * MS,
        vdd_settle: 0,
    };
    if vdd_step(&io, delays, now, off, &mut poll) != Ok(VddStep::Wait(now + 300 * MS))
        || off.settled_at(delays) != now + 300 * MS
    {
        return TestResult::Fail("the power-cycle remainder is waited out, owner released");
    }
    if vdd_step(&io, delays, now + 300 * MS, off, &mut poll) != Ok(VddStep::Force) {
        return TestResult::Fail("an idle sequencer after the cycle is forced");
    }
    // The sequencer's own cycle: 10 ms polls, then the force after 5 s.
    let io = dark();
    io.set_read(PP_STATUS, PP_CYCLE_DELAY_ACTIVE);
    let mut poll = None;
    if vdd_step(&io, delays, now, none, &mut poll) != Ok(VddStep::Wait(now + 10 * MS))
        || poll != Some(now)
        || vdd_step(&io, delays, now + 4_990 * MS, none, &mut poll)
            != Ok(VddStep::Wait(now + 5_000 * MS))
        || vdd_step(&io, delays, now + 5_000 * MS, none, &mut poll) != Ok(VddStep::Force)
    {
        return TestResult::Fail("wait_panel_status polls 10 ms for at most 5 s");
    }
    // A force inside its power-up delay holds every step off.
    let settling = PpsTimes {
        panel_power_off: 0,
        vdd_settle: now + 210 * MS,
    };
    let io = dark();
    io.set_read(PP_CONTROL, EDP_FORCE_VDD);
    if vdd_step(&io, delays, now, settling, &mut poll) != Ok(VddStep::Wait(now + 210 * MS))
        || settling.settled_at(delays) != now + 210 * MS
    {
        return TestResult::Fail("the power-up delay is waited out, owner released");
    }
    // The force: EDP_FORCE_VDD on the control word, the power-up delay owed.
    let io = dark();
    if vdd_force(&io) != Ok(true) || io.writes_to(PP_CONTROL) != [0x60 | EDP_FORCE_VDD] {
        return TestResult::Fail("a dark panel gets EDP_FORCE_VDD");
    }
    let io = MockMmio::default();
    io.set_read(PP_CONTROL, u32::MAX);
    if vdd_force(&io) != Err(EIO) || !io.writes.borrow().is_empty() {
        return TestResult::Fail("an unreadable sequencer is -EIO, untouched");
    }
    // The drop.
    let io = MockMmio::default();
    io.set_read(PP_CONTROL, 0x60 | EDP_FORCE_VDD);
    if vdd_unforce(&io) != Some(true) || io.writes_to(PP_CONTROL) != [0x60] {
        return TestResult::Fail("the drop clears EDP_FORCE_VDD and starts the cycle delay");
    }
    let io = MockMmio::default();
    io.set_read(PP_CONTROL, PANEL_POWER_ON | EDP_FORCE_VDD);
    if vdd_unforce(&io) != Some(false) {
        return TestResult::Fail("a drop beside panel power starts no cycle delay");
    }
    let io = MockMmio::default();
    io.set_read(PP_CONTROL, 0x60);
    if vdd_unforce(&io).is_some() || !io.writes.borrow().is_empty() {
        return TestResult::Fail("no force, nothing to drop");
    }
    if pps_ms(2100) != 210 || pps_ms(6101) != 611 || none.settled_at(delays) != 0 {
        return TestResult::Fail("pps_units_to_msecs rounds 100 us units up");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/intel_dp_aux", smoke_intel_dp_aux_edp_vdd);

fn smoke_intel_dp_aux_power_request() -> TestResult {
    let reg = XeLpgPort::A.aux_ctl();
    let on = |io: &MockMmio| narf_scheduler::block_on_spin(aux_power_on(io, XeLpgPort::A));
    let io = MockMmio::default();
    io.set_read(reg, 0);
    if on(&io) != Ok(()) || io.writes_to(reg) != [XELPDP_AUX_CH_CTL_POWER_REQUEST] {
        return TestResult::Fail("a lowered request is raised");
    }
    let io = MockMmio::default();
    io.set_read(reg, XELPDP_AUX_CH_CTL_POWER_REQUEST);
    if on(&io) != Ok(()) || !io.writes.borrow().is_empty() {
        return TestResult::Fail("a raised request is left alone");
    }
    let io = MockMmio::default();
    io.set_read(reg, AUX_CTL_SEND_BUSY);
    if on(&io) != Err(narf_drivers_i2c::xfer::errno::EBUSY) || !io.writes.borrow().is_empty() {
        return TestResult::Fail("a foreign request in flight is never overwritten");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/intel_dp_aux", smoke_intel_dp_aux_power_request);

/// An owner over one fake sink; DDI B has no route.
#[derive(Debug)]
struct FakeOwner {
    sink: Arc<FakeSink>,
    opened: SharedRegistryLock<Vec<XeLpgPort>>,
}

#[async_trait]
impl AuxOwner for FakeOwner {
    async fn open(&self, port: XeLpgPort) -> Result<Box<dyn DpAuxTransfer + '_>, i32> {
        self.opened.lock().push(port);
        if port == XeLpgPort::B {
            return Err(ENXIO);
        }
        self.sink.lock().await
    }
}

fn smoke_intel_dp_aux_channels() -> TestResult {
    let card = 0xfeed_1000u64;
    let card_index = 0x7d1;
    let owner = Arc::new(FakeOwner {
        sink: FakeSink::new(0x100),
        opened: SharedRegistryLock::new(Vec::new()),
    });
    let ports = [XeLpgPort::A, XeLpgPort::B, XeLpgPort::Tc1];
    if install_with(card, card_index, &ports, owner.clone(), None, true) != 3 {
        return TestResult::Fail("one channel per port");
    }
    let r = (|| {
        let channels = crate::drm_dp_helper::channels_of(card);
        let names: Vec<String> = channels
            .iter()
            .map(|(a, _)| String::from(a.name()))
            .collect();
        if names
            != [
                "AUX A/DDI A/PHY A",
                "AUX B/DDI B/PHY B",
                "AUX USBC1/DDI TC1/PHY TC1",
            ]
        {
            return Err("channels carry i915's names");
        }
        let edp = crate::drm_i2c::connector_ddc(card_index, EDP_CONNECTOR)
            .ok_or("the eDP connector has a ddc adapter")?;
        if !Arc::ptr_eq(&edp, &channels[0].1)
            || registry::find("i915-aux-feed1000-tc1").is_none()
            || channels[2].1.bus().adapter_name() != "AUX USBC1/DDI TC1/PHY TC1"
        {
            return Err("the eDP connector's ddc is AUX A's adapter");
        }
        // An EDID read on TC1 goes through the owner for TC1.
        let bus = channels[2].1.bus();
        let mut offset = [0u8];
        let mut edid = [0u8; 8];
        let mut msgs = [
            I2cMsg {
                addr: 0x50,
                flags: 0,
                buf: &mut offset,
            },
            I2cMsg {
                addr: 0x50,
                flags: I2C_M_RD,
                buf: &mut edid,
            },
        ];
        if narf_scheduler::block_on_spin(bus.master_xfer(&mut msgs)) != Ok(2)
            || edid != [0, 1, 2, 3, 4, 5, 6, 7]
            || *owner.opened.lock() != vec![XeLpgPort::Tc1]
        {
            return Err("an EDID read is one conversation on its channel");
        }
        // A port without a route is -ENXIO.
        let bus = channels[1].1.bus();
        let mut byte = [0u8];
        let mut msgs = [I2cMsg {
            addr: 0x37,
            flags: I2C_M_RD,
            buf: &mut byte,
        }];
        let r = narf_scheduler::block_on_spin(bus.master_xfer(&mut msgs));
        if r.map_err(|e| bus.linux_errno(e)) != Err(ENXIO) {
            return Err("a port without a live route is -ENXIO");
        }
        // DPCD through /dev/drm_dp_aux<N> on AUX A.
        let dev = crate::drm_dp_aux_dev::devnode_of(&channels[0].0).ok_or("no aux device")?;
        let mut buf = [0u8; 4];
        if narf_scheduler::block_on_spin(crate::drm_dp_aux_dev::read(&dev, 0x10, &mut buf)) != Ok(4)
            || buf != [0x10, 0x11, 0x12, 0x13]
        {
            return Err("a DPCD read through the aux device");
        }
        Ok(())
    })();
    let gone = crate::drm_dp_helper::unregister_card(card);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if gone != 3
        || registry::find("i915-aux-feed1000-a").is_some()
        || crate::drm_i2c::connector_ddc(card_index, EDP_CONNECTOR).is_some()
    {
        return TestResult::Fail("the card's channels and ddc link go with it");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/intel_dp_aux", smoke_intel_dp_aux_channels);

/// A worker whose owner was refused (suspended) forgets the force it waited
/// for, never the one a transfer on another CPU took after the resume.
fn smoke_vdd_worker_keeps_a_newer_force() -> TestResult {
    if VDD.lock().is_some() {
        return TestResult::Skip("a real panel's VDD is forced");
    }
    *VDD.lock() = Some(Vdd {
        _power: crate::intel_gpu_dc_states::DcRef::none(crate::intel_gpu_dc_states::DcUser::Aux),
        off_at: 100,
    });
    vdd_forget_due(99);
    let kept = VDD.lock().is_some();
    vdd_forget_due(100);
    let left = VDD.lock().take();
    if !kept {
        return TestResult::Fail("a force that is not due belongs to a newer transfer");
    }
    if left.is_some() {
        return TestResult::Fail("a due force is forgotten with its power reference");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_dp_aux",
    smoke_vdd_worker_keeps_a_newer_force
);
