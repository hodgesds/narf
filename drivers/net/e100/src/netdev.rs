// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2006 Intel Corporation.
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/intel/e100.c
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/mii.c
// Modified 2026-12-22: rewritten in Rust over NARF's network interfaces.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The network interface over an [`E100`]: probe, the pumps, and what
//! `ethtool` asks for.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_bus::pci::cmd;
use narf_bus::{BusDevice, BusDeviceCap, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_drivers_net_core::{self as core_net, publish};
use narf_interrupts::dispatch::IrqStatus;
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::iface::{self, DeviceConfig, DeviceControl};
use narf_net::napi::{self, SoftirqEnd, SoftirqHandoff};
use narf_net::nic::{
    link_mode_for_speed, link_modes_from_ethtool, link_modes_to_ethtool, Diagnostic, LinkKsettings,
    LinkKsettingsSet, NicControl, PhysIdState, SettingsBounds, Statistic, WolInfo,
    ETHTOOL_LINK_MODE_AUTONEG, ETHTOOL_LINK_MODE_TP, LINK_100_FULL, LINK_100_HALF, LINK_10_FULL,
    LINK_10_HALF, PORT_TP,
};
use narf_net::{Frame, RX_RING_N, TX_RING_N};
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture, SystemSleepState};
use narf_time::Deadline;

use crate::chip::mii;
use crate::dev::{E100Error, Filter, COMMANDS, E100, RFDS, WATCHDOG_MS};
use crate::hw::{eeprom, Mac, DEVICES, VENDOR_INTEL};

/// `E100_NAPI_WEIGHT`.
const NAPI_WEIGHT: usize = 16;
/// `E100_EEPROM_MAGIC`.
const EEPROM_MAGIC: u32 = 0x1234;
/// `E100_PHY_REGS`.
const PHY_REGS: u8 = 0x1D;
const WAKE_MAGIC: u32 = 1 << 5;
/// `PCI_CLASS_NETWORK_ETHERNET`.
const ETHERNET: u32 = 0x0200;
const LINK_MODES: u32 = LINK_10_HALF | LINK_10_FULL | LINK_100_HALF | LINK_100_FULL;

const EINVAL: i32 = 22;
const EIO: i32 = 5;
const EBUSY: i32 = 16;
const EADDRNOTAVAIL: i32 = 99;
const EOPNOTSUPP: i32 = 95;

/// A bound device and its frame rings.
#[derive(Debug)]
pub struct Port {
    pub dev: TcbArc<E100>,
    /// A frame-ring consumer attached: received frames are copied to it.
    mirror: AtomicBool,
    rx_producer: IrqSafeSpinLock<Producer<Frame, RX_RING_N>>,
    rx_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

/// Every bound device. The index is the cookie of its interrupt and of the
/// stack's transmit function; entries are never removed.
static PORTS: IrqSafeSpinLock<Vec<TcbArc<Port>>> = IrqSafeSpinLock::new(Vec::new());

pub fn port(index: usize) -> Option<TcbArc<Port>> {
    PORTS.lock().get(index).cloned()
}

/// Every bound port, by probe order.
pub fn ports() -> Vec<TcbArc<Port>> {
    PORTS.lock().clone()
}

fn send(cookie: u64, frame: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    port(cookie as usize).ok_or(())?.dev.transmit(frame)
}

fn isr(cookie: u64) -> IrqStatus {
    match port(cookie as usize) {
        Some(p) if p.dev.interrupt() => IrqStatus::Handled,
        _ => IrqStatus::None,
    }
}

/// One step of the stack's busy-wait receive.
pub(crate) fn drain() -> bool {
    ports().iter().fold(false, |any, p| p.poll(1).0 != 0 || any)
}

impl Port {
    /// `e100_poll`: hand at most `budget` frames to the stack.
    fn poll(&self, budget: usize) -> (u32, bool) {
        self.dev.service_commands();
        self.dev.receive(budget, |frame| self.deliver(frame))
    }

    fn deliver(&self, frame: &mut [u8]) {
        // The copy comes first: the stack may rewrite the frame.
        if self.mirror.load(Ordering::Acquire) {
            if let Ok(buf) = narf_io::alloc_staging(frame.len(), DomainId::DRIVER_0) {
                let mut copy = Frame::new(buf, frame.len() as u32);
                copy.payload_mut().copy_from_slice(frame);
                let _ = self.rx_producer.lock().try_send(copy);
            }
        }
        iface::on_native_rx_timestamped(self.dev.ifname.get(), frame, None);
    }

    /// A poll for the pumps. Another task may run before the next one, so
    /// what this CPU coalesced goes up first.
    fn napi_poll(&self) -> (u32, bool) {
        let r = self.poll(NAPI_WEIGHT);
        if r.0 != 0 {
            narf_net::tcp_stack::gro_flush();
        }
        r
    }

    fn publish_link(&self) {
        publish::publish_link(self.dev.ifname.get(), self.dev.link_sample());
    }
}

/// Receive: woken by the interrupt, polls until the ring is empty, then lets
/// the device interrupt again. The deadline covers a lost interrupt; a
/// device without one is polled.
async fn rx_pump(port: TcbArc<Port>, handoff: Arc<SoftirqHandoff>) {
    let idle = narf_time::ns_to_cycles(1_000_000);
    loop {
        // Taken before the poll, so an interrupt in between is not lost.
        let irq = port
            .dev
            .vector()
            .map(|v| narf_interrupts::wait_for_irq_until(v, Deadline::after_ms(10)));
        let complete = || {
            port.dev.unmask();
            false
        };
        let poll = || port.napi_poll();
        let end = napi::softirq_run(poll, complete, &handoff, narf_time::monotonic_ns).await;
        if end == SoftirqEnd::Deferred {
            handoff.returned().await;
            continue;
        }
        match irq {
            Some(irq) => {
                let _ = irq.await;
            }
            None => narf_time::sleep_cycles(idle).await,
        }
    }
}

/// Carries on where the pump's run was cut short.
async fn rx_deferral(port: TcbArc<Port>, handoff: Arc<SoftirqHandoff>) {
    loop {
        handoff.taken().await;
        napi::deferral_run(|| port.napi_poll(), &handoff, narf_time::monotonic_ns).await;
    }
}

async fn tx_pump(port: TcbArc<Port>, mut frames: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = frames.recv().await {
        let _ = port.dev.transmit(frame.payload());
    }
}

/// `e100_watchdog`'s timer.
async fn service(port: TcbArc<Port>) {
    loop {
        if port.dev.service().is_some() {
            port.publish_link();
        }
        narf_time::sleep_until(Deadline::after_ms(WATCHDOG_MS)).await;
    }
}

fn spawn_tasks(port: &TcbArc<Port>, frames: Consumer<Frame, TX_RING_N>) {
    let cpu = port
        .dev
        .vector()
        .and_then(narf_interrupts::affinity::irq_effective_cpu)
        .map_or_else(napi::polled_pump_cpu, |c| c as u32);
    let handoff = Arc::new(SoftirqHandoff::new());
    if let Some(spec) = napi::rx_deferral_spec(cpu) {
        narf_scheduler::spawn_with_spec(rx_deferral(port.clone(), handoff.clone()), spec);
    }
    narf_scheduler::spawn_with_spec(rx_pump(port.clone(), handoff), napi::rx_pump_spec(cpu));
    narf_scheduler::spawn(tx_pump(port.clone(), frames));
    narf_scheduler::spawn(service(port.clone()));
    let weak: TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> = TcbArc::downgrade(port) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, WATCHDOG_MS * 1_000_000);
}

impl narf_net::watchdog::NetdevWatchdog for Port {
    fn tx_timed_out(&self, now: u64) -> bool {
        self.dev
            .transmit_stuck(now, narf_time::ns_to_cycles(WATCHDOG_MS * 1_000_000))
    }
    fn tx_timeout(&self) {
        self.dev.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        self.dev.recover();
        self.publish_link();
    }
}

impl narf_power::device_pm::DevicePmOps for Port {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.dev
            .suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.dev
            .resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

impl AsyncSystemPm for Port {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        self.prepare_suspend_target(SystemSleepState::S0Idle)
    }
    fn prepare_suspend_target(&self, target: SystemSleepState) -> SystemPmFuture<'_> {
        Box::pin(async move {
            self.dev.prepare_wake(target);
            Ok(())
        })
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            self.dev.close_wake();
            Ok(())
        })
    }
}

/// Arena-backed PM handle; the port stays driver-private.
struct PortPm(TcbArc<Port>);

impl narf_power::device_pm::DevicePmOps for PortPm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

impl AsyncSystemPm for PortPm {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        self.0.prepare_suspend()
    }
    fn prepare_suspend_target(&self, target: SystemSleepState) -> SystemPmFuture<'_> {
        self.0.prepare_suspend_target(target)
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        self.0.resume_from_suspend()
    }
}

// ── interfaces ────────────────────────────────────────────────────────

/// The port as the network registries hold it.
#[derive(Debug)]
struct Nic(TcbArc<Port>);

impl narf_net::Interface for Nic {
    fn name(&self) -> &str {
        self.0.dev.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.dev.station_address()
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.0.dev.link_sample().carrier
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        self.0.mirror.store(true, Ordering::Release);
        &self.0.rx_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.0.tx_ring
    }
}

impl core_net::HwNic for Nic {
    fn name(&self) -> &'static str {
        self.0.dev.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.dev.station_address()
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.0.dev.link_sample().carrier
    }
    fn model(&self) -> core_net::NicModel {
        core_net::NicModel::IntelE100
    }
    fn caps(&self) -> core_net::NicCaps {
        core_net::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        COMMANDS
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        narf_net::Interface::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        narf_net::Interface::tx_ring(self)
    }
}

impl DeviceControl for Port {
    fn configure(&self, config: &DeviceConfig) -> Result<(), i32> {
        if !(68..=1500).contains(&config.mtu) {
            return Err(EINVAL);
        }
        if config.mac[0] & 1 != 0 || config.mac == [0; 6] {
            return Err(EADDRNOTAVAIL);
        }
        let (unicast, multicast): (Vec<_>, Vec<_>) =
            config.addresses.iter().partition(|a| a.unicast);
        self.dev.set_filter(Filter {
            mac: config.mac,
            // The chip knows one station address.
            promiscuous: config.promiscuous || !unicast.is_empty(),
            all_multicast: config.all_multicast,
            multicast: multicast.iter().map(|a| a.addr).collect(),
        });
        Ok(())
    }
    fn nic(&self) -> Option<&dyn NicControl> {
        Some(self)
    }
}

fn errno(e: E100Error) -> i32 {
    match e {
        E100Error::Busy => EBUSY,
        _ => EIO,
    }
}

/// `ADVERTISE_*` bits as native link modes, and back.
const ADVERTISE_MODES: [(u16, u32); 4] = [
    (mii::ADVERTISE_10HALF, LINK_10_HALF),
    (mii::ADVERTISE_10FULL, LINK_10_FULL),
    (mii::ADVERTISE_100HALF, LINK_100_HALF),
    (mii::ADVERTISE_100FULL, LINK_100_FULL),
];

pub(crate) fn modes_of(advertise: u16) -> u32 {
    ADVERTISE_MODES
        .iter()
        .filter(|(bit, _)| advertise & bit != 0)
        .fold(0, |m, (_, mode)| m | mode)
}

pub(crate) fn advertise_of(modes: u32) -> u16 {
    ADVERTISE_MODES
        .iter()
        .filter(|(_, mode)| modes & mode != 0)
        .fold(0, |a, (bit, _)| a | bit)
}

impl NicControl for Port {
    fn channels_supported(&self) -> bool {
        false
    }
    fn rss_supported(&self) -> bool {
        false
    }
    fn fixed_rings(&self) -> Option<(u32, u32)> {
        Some((RFDS as u32, COMMANDS as u32))
    }
    fn supported_link_modes(&self) -> u32 {
        LINK_MODES
    }
    fn eee_supported_modes(&self) -> u32 {
        0
    }
    fn bounds(&self) -> SettingsBounds {
        SettingsBounds {
            link_modes: LINK_MODES,
            wake_modes: self.wake_modes(),
            other_channels: None,
            ..SettingsBounds::igc(1, false)
        }
    }

    /// `e100_get_ethtool_stats`.
    fn statistics(&self) -> Result<Vec<Statistic>, i32> {
        let t = self.dev.totals();
        let d = t.dump;
        let rows: [(&str, u64); 31] = [
            ("rx_packets", t.rx_packets),
            ("tx_packets", t.tx_packets),
            ("rx_bytes", t.rx_bytes),
            ("tx_bytes", t.tx_bytes),
            (
                "rx_errors",
                d.rx_crc + d.rx_alignment + d.rx_short + d.rx_cdt,
            ),
            ("tx_errors", d.tx_max_collisions + d.tx_lost_crs),
            ("rx_dropped", 0),
            ("tx_dropped", 0),
            ("multicast", 0),
            ("collisions", d.tx_total_collisions),
            ("rx_length_errors", d.rx_short + t.rx_over_length),
            ("rx_over_errors", d.rx_overrun),
            ("rx_crc_errors", d.rx_crc),
            ("rx_frame_errors", d.rx_alignment),
            ("rx_fifo_errors", d.rx_overrun),
            ("rx_missed_errors", d.rx_resource),
            ("tx_aborted_errors", d.tx_max_collisions),
            ("tx_carrier_errors", d.tx_lost_crs),
            ("tx_fifo_errors", d.tx_underruns),
            ("tx_heartbeat_errors", 0),
            ("tx_window_errors", d.tx_late_collisions),
            ("tx_deferred", d.tx_deferred),
            ("tx_single_collisions", d.tx_single_collisions),
            ("tx_multi_collisions", d.tx_multiple_collisions),
            ("tx_flow_control_pause", d.tx_pause),
            ("rx_flow_control_pause", d.rx_pause),
            ("rx_flow_control_unsupported", d.rx_fc_unsupported),
            ("tx_tco_packets", d.tx_tco),
            ("rx_tco_packets", d.rx_tco),
            ("rx_short_frame_errors", d.rx_short),
            ("rx_over_length_errors", t.rx_over_length),
        ];
        Ok(rows
            .iter()
            .map(|(name, value)| Statistic {
                name: String::from(*name),
                value: *value,
            })
            .collect())
    }

    /// `e100_get_regs`: the SCB, the PHY registers downwards, the dump.
    fn registers(&self) -> Result<Vec<u32>, i32> {
        let chip = &self.dev.chip;
        let dump = self.dev.register_dump();
        let mut out = alloc::vec![chip.scb_word()];
        out.extend((0..PHY_REGS).rev().map(|r| u32::from(chip.mdio_read(r))));
        out.extend(
            dump.chunks_exact(4)
                .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])),
        );
        Ok(out)
    }
    fn registers_version(&self) -> u32 {
        1 << 24 | u32::from(self.dev.revision)
    }
    fn registers_len(&self) -> Result<u32, i32> {
        Ok((1 + u32::from(PHY_REGS)) * 4 + crate::dev::DUMP_LEN as u32)
    }

    fn permanent_mac(&self) -> Result<[u8; 6], i32> {
        Ok(self.dev.permanent_mac)
    }

    fn nvm_info(&self) -> Result<(u32, u32), i32> {
        Ok((EEPROM_MAGIC, self.dev.eeprom().len() as u32 * 2))
    }
    fn nvm(&self, offset: u32, len: u32) -> Result<Vec<u8>, i32> {
        let bytes: Vec<u8> = self
            .dev
            .eeprom()
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let at = offset as usize;
        at.checked_add(len as usize)
            .and_then(|end| bytes.get(at..end))
            .map(<[u8]>::to_vec)
            .ok_or(EINVAL)
    }
    fn set_nvm(&self, magic: u32, offset: u32, data: &[u8]) -> Result<(), i32> {
        if magic != EEPROM_MAGIC {
            return Err(EINVAL);
        }
        self.dev.write_eeprom(offset as usize, data).map_err(|e| {
            if e == E100Error::Registers {
                EINVAL
            } else {
                errno(e)
            }
        })
    }

    /// `mii_ethtool_get_link_ksettings`.
    fn link_ksettings(&self) -> Result<LinkKsettings, i32> {
        let chip = &self.dev.chip;
        let bmsr = chip.mdio_read(mii::BMSR);
        let autoneg = chip.mdio_read(mii::BMCR) & mii::BMCR_ANENABLE != 0;
        let can = |bit: u16, mode: u32| if bmsr & bit != 0 { mode } else { 0 };
        let supported = can(0x0800, LINK_10_HALF)
            | can(mii::BMSR_10FULL, LINK_10_FULL)
            | can(0x2000, LINK_100_HALF)
            | can(0x4000, LINK_100_FULL);
        let fixed = 1u128 << ETHTOOL_LINK_MODE_TP;
        let with_autoneg = |on: bool| u128::from(on) << ETHTOOL_LINK_MODE_AUTONEG;
        let mut out = LinkKsettings {
            supported: link_modes_to_ethtool(supported)
                | fixed
                | with_autoneg(bmsr & mii::BMSR_ANEGCAPABLE != 0),
            advertising: fixed,
            lp_advertising: 0,
            port: PORT_TP,
            autoneg,
            speed_mbps: None,
            full_duplex: None,
            lanes: 0,
        };
        if autoneg {
            let advertised = modes_of(chip.mdio_read(mii::ADVERTISE));
            out.advertising |= link_modes_to_ethtool(advertised) | with_autoneg(true);
            if bmsr & mii::BMSR_ANEGCOMPLETE != 0 {
                let partner = chip.mdio_read(mii::LPA);
                out.lp_advertising =
                    link_modes_to_ethtool(modes_of(partner)) | with_autoneg(partner & 0x4000 != 0);
            }
        }
        if !autoneg || self.dev.link_sample().carrier {
            let (mbps, full) = self.dev.negotiated(bmsr);
            out.speed_mbps = Some(mbps);
            out.full_duplex = Some(full);
        }
        Ok(out)
    }

    /// The checks of `mii_ethtool_set_link_ksettings`.
    fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> Result<(), i32> {
        const PORT_MII: u8 = 2;
        let wanted = match ks.autoneg {
            1 => {
                let modes = link_modes_from_ethtool(ks.advertising) & LINK_MODES;
                if modes == 0 {
                    return Err(EINVAL);
                }
                Ok(advertise_of(modes))
            }
            0 => {
                if !matches!(ks.speed, 10 | 100) || ks.duplex > 1 {
                    return Err(EINVAL);
                }
                debug_assert!(link_mode_for_speed(ks.speed, ks.duplex == 1) != 0);
                Err((ks.speed, ks.duplex == 1))
            }
            _ => return Err(EINVAL),
        };
        if !matches!(ks.port, PORT_TP | PORT_MII) {
            return Err(EINVAL);
        }
        self.dev.set_link(wanted).map_err(errno)
    }

    /// `mii_nway_restart`.
    fn restart_link(&self) -> Result<(), i32> {
        let bmcr = self.dev.chip.mdio_read(mii::BMCR);
        if bmcr & mii::BMCR_ANENABLE == 0 {
            return Err(EINVAL);
        }
        self.dev
            .chip
            .mdio_write(mii::BMCR, bmcr | mii::BMCR_ANRESTART);
        Ok(())
    }

    fn wol(&self) -> Result<WolInfo, i32> {
        let on = self.dev.wol_magic.load(Ordering::Acquire);
        Ok(WolInfo {
            supported: self.wake_modes(),
            wolopts: if on { WAKE_MAGIC } else { 0 },
            sopass: [0; 6],
        })
    }
    fn set_wol(&self, wol: WolInfo) -> Result<(), i32> {
        if wol.wolopts & !self.wake_modes() != 0 {
            return Err(EOPNOTSUPP);
        }
        self.dev
            .wol_magic
            .store(wol.wolopts != 0, Ordering::Release);
        Ok(())
    }

    /// `e100_diag_test`.
    fn diagnostics(&self, offline: bool) -> Result<Vec<Diagnostic>, i32> {
        let link = self.dev.link_sample().carrier;
        let [own, mac, phy] = if offline {
            let r = self.dev.diagnose().map_err(errno);
            self.publish_link();
            r?
        } else {
            [true; 3]
        };
        let row = |name, passed| Diagnostic { name, passed };
        Ok(alloc::vec![
            row("Link test     (on/offline)", link),
            row(
                "Eeprom test   (on/offline)",
                eeprom::valid(&self.dev.eeprom())
            ),
            row("Self test        (offline)", own),
            row("Mac loopback     (offline)", mac),
            row("Phy loopback     (offline)", phy),
        ])
    }

    /// `e100_set_phys_id`: the core toggles twice a second.
    fn set_phys_id(&self, state: PhysIdState) -> Result<u32, i32> {
        let second = self.dev.chip.phy().is_82552();
        let leds = match state {
            PhysIdState::Active => return Ok(2),
            PhysIdState::On if second => 0x000F,
            PhysIdState::On if self.dev.mac < Mac::D101M => 0x07,
            PhysIdState::On => 0x05,
            PhysIdState::Off if second => 0x000A,
            PhysIdState::Off => 0x04,
            PhysIdState::Inactive => 0,
        };
        let register = if second { 0x19 } else { mii::LED_CONTROL };
        self.dev.chip.mdio_write(register, leds);
        Ok(0)
    }
}

impl Port {
    fn wake_modes(&self) -> u32 {
        if self.dev.mac >= Mac::D101_A4 {
            WAKE_MAGIC
        } else {
            0
        }
    }
}

// ── binding ───────────────────────────────────────────────────────────

/// Bring `device` up without giving it an interface (`e100_probe` and
/// `e100_open` as far as the hardware goes).
fn bind(
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
    ich: bool,
) -> Result<TcbArc<E100>, E100Error> {
    use narf_bus::pci;
    pci::set_command(cap, device, cmd::MEM_SPACE).map_err(|_| E100Error::Pci)?;
    let revision = pci::read_config32(cap, device, 0x08).map_err(|_| E100Error::Pci)? as u8;
    // SAFETY: the probe owns the function; BAR 0 holds its registers.
    let mmio = unsafe { narf_bus::map_bar(device, 0) }.map_err(|_| E100Error::Registers)?;
    let dev = E100::new(*device, *cap, mmio, revision, ich)?;
    dev.bring_up()?;
    Ok(dev)
}

/// `e100_probe`. A second probe of a bound function does nothing.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    if PORTS.lock().iter().any(|p| p.dev.addr == device.addr) {
        return Ok(());
    }
    let ich = DEVICES
        .iter()
        .find(|(id, _)| *id == device.id.device && device.id.class >> 8 == ETHERNET)
        .ok_or(ProbeError::NotForThisDriver)?
        .1;
    let dev = bind(&device, &cap, ich).map_err(|e| {
        // The chip is reset; keep a broken one off the bus as well.
        let _ = narf_bus::pci::clear_command(&cap, &device, cmd::BUS_MASTER);
        narf_console::write_str(&alloc::format!("  e100: probe failed: {e:?}\n"));
        match e {
            E100Error::NoMemory => ProbeError::NoMemory,
            _ => ProbeError::BadDevice,
        }
    })?;
    let (rx_producer, rx_consumer) = channel::<Frame, RX_RING_N>();
    let (tx_producer, tx_consumer) = channel::<Frame, TX_RING_N>();
    let port = TcbArc::new(Port {
        dev,
        mirror: AtomicBool::new(false),
        rx_producer: IrqSafeSpinLock::new(rx_producer),
        rx_ring: IrqSafeSpinLock::new(Some(rx_consumer)),
        tx_ring: IrqSafeSpinLock::new(Some(tx_producer)),
    });
    let index = {
        let mut ports = PORTS.lock();
        ports.push(port.clone());
        ports.len() - 1
    };
    let dev = &port.dev;
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: String::from("e100"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    let _ = dev.service();
    let name = publish::publish_netdev_with_context(
        dev.permanent_mac,
        index as u64,
        send,
        dev.link_sample(),
    );
    dev.ifname.set(name.clone());
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(at) => alloc::format!("{at:?}"),
        narf_bus::BusAddr::Mmio(_) => String::new(),
    };
    iface::set_driver_info(&name, "e100", None, bus_info);
    let _ = iface::set_device_control(&name, port.clone());
    let _ = iface::set_software_gro(&name, true);
    narf_power::device_pm::register_device_pm_ops(&name, TcbArc::new(PortPm(port.clone())));
    narf_power::system_pm::register_async_system_pm(&name, TcbArc::new(PortPm(port.clone())));
    iface::install_rx_drain(drain);
    if let Some(auth) = narf_net::trusted_net_authority().and_then(|a| a.derive().ok()) {
        let _ = narf_net::registry().register(&auth, Nic(port.clone()));
    }

    if dev.attach_irq(index as u64, isr) {
        dev.unmask();
    }
    spawn_tasks(&port, tx_consumer);
    Ok(())
}

fn shutdown(device: BusDevice, _: Cap<BusDeviceCap, Write>, state: narf_bus::SystemState) {
    if let Some(p) = ports().iter().find(|p| p.dev.addr == device.addr) {
        p.dev.shutdown(state == narf_bus::SystemState::PowerOff);
    }
}

pub fn register_pci_driver() {
    for (id, _) in DEVICES {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "e100",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: VENDOR_INTEL,
                device: *id,
            },
            probe,
        });
    }
    narf_bus::register_pci_shutdown("e100", shutdown);
}
