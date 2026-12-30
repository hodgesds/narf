// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/broadcom/. See LICENSES.md.

//! The network interface of the built-in driver over the chip of
//! [`crate::datapath`]: probe, interrupt, the pumps, the sleep callbacks and
//! Wake-on-LAN.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_interrupts::dispatch::IrqStatus;
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_net::iface::{self, LinkDuplex};
use narf_net::napi::{self, PollGate, SoftirqEnd, SoftirqHandoff};
use narf_net::{Frame, RX_RING_N, TX_RING_N};
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_power::pci_intx::Intx;
use narf_scheduler::{responsive_spin_until, sleep_pumps};
use narf_time::Deadline;

use crate::datapath::{self, Tg3, TX_SLOTS};
use crate::host::{Host, Uplink};
use crate::publish::{self, LinkSample};
use crate::wake::{WakeFunction, WakeOnLan, WolControl};

const EAGAIN: i32 = -11;
const ETH_HLEN: usize = 14;
/// A full ring drains at wire speed: wait this long for a slot.
const TX_PATIENCE_MS: u64 = 20;

/// A bound chip, its interface and its frame rings.
pub struct Port {
    pub nic: Arc<Tg3>,
    device: BusDevice,
    pub uplink: Arc<Uplink>,
    /// Keeps the receive pump off a chip that sleeps.
    gate: PollGate,
    /// The last sample that the interface has.
    link: IrqSafeSpinLock<LinkSample>,
    irq: IrqSafeSpinLock<Option<Intx>>,
    /// The vector of `irq`, or 0.
    vector: AtomicU8,
    rx_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

impl core::fmt::Debug for Port {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Port")
            .field("name", &self.uplink.ifname.get())
            .field("nic", &self.nic)
            .finish_non_exhaustive()
    }
}

/// Every bound port. The index is the cookie of its interrupt and of the
/// stack's transmit function; entries are never removed.
static PORTS: SharedRegistryLock<Vec<Arc<Port>>> = SharedRegistryLock::new(Vec::new());

fn port(index: usize) -> Option<Arc<Port>> {
    PORTS.lock().get(index).cloned()
}

fn port_of(device: &BusDevice) -> Option<Arc<Port>> {
    let ports = PORTS.lock();
    ports.iter().find(|p| p.device.addr == device.addr).cloned()
}

fn send(cookie: u64, frame: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    port(cookie as usize).ok_or(())?.transmit(frame)
}

/// `tg3_interrupt`: the receive pump does the work.
fn isr(cookie: u64) -> IrqStatus {
    match port(cookie as usize) {
        Some(port) if port.nic.claim_interrupt() => IrqStatus::Handled,
        _ => IrqStatus::None,
    }
}

/// One step of the stack's busy-wait receive.
fn drain() -> bool {
    let ports: Vec<_> = PORTS.lock().clone();
    ports.iter().fold(false, |any, p| p.poll().0 != 0 || any)
}

impl Port {
    pub fn new(
        nic: Arc<Tg3>,
        device: BusDevice,
        uplink: Arc<Uplink>,
        frames: Consumer<Frame, RX_RING_N>,
        out: Producer<Frame, TX_RING_N>,
    ) -> Self {
        Self {
            nic,
            device,
            uplink,
            gate: PollGate::new(),
            link: IrqSafeSpinLock::new(LinkSample::DOWN),
            irq: IrqSafeSpinLock::new(None),
            vector: AtomicU8::new(0),
            rx_ring: IrqSafeSpinLock::new(Some(frames)),
            tx_ring: IrqSafeSpinLock::new(Some(out)),
        }
    }

    pub fn transmit(&self, frame: &[u8]) -> Result<(), ()> {
        if frame.len() < ETH_HLEN || !self.nic.link_up() {
            return Err(());
        }
        let mut sent = Err(());
        responsive_spin_until(
            || match self.nic.transmit(frame) {
                Err(EAGAIN) => {
                    let _ = self.nic.reap_tx();
                    false
                }
                result => {
                    sent = result.map_err(|_| ());
                    true
                }
            },
            Deadline::after_ms(TX_PATIENCE_MS),
        );
        sent
    }

    /// `tg3_poll`: the frames that came, and whether there is more to do.
    pub fn poll(&self) -> (u32, bool) {
        let Some(_pass) = self.gate.enter() else {
            return (0, false);
        };
        let before = self.uplink.received();
        let more = self.nic.poll_budget();
        self.publish_link();
        (self.uplink.received().wrapping_sub(before), more)
    }

    /// A poll for the pumps. Another task may run before the next one, so
    /// what this CPU coalesced goes up first.
    fn napi_poll(&self) -> (u32, bool) {
        let done = self.poll();
        if done.0 != 0 {
            narf_net::tcp_stack::gro_flush();
        }
        done
    }

    /// `tg3_link_report`.
    fn publish_link(&self) {
        let sample = if self.nic.link_up() {
            let (speed, duplex) = self.nic.link_details();
            let duplex = if duplex == 2 {
                LinkDuplex::Full
            } else {
                LinkDuplex::Half
            };
            LinkSample::up(Some(speed), Some(duplex))
        } else {
            LinkSample::DOWN
        };
        let changed = {
            let mut last = self.link.lock();
            core::mem::replace(&mut *last, sample) != sample
        };
        if changed {
            publish::publish_link(self.uplink.ifname.get(), sample);
        }
    }

    fn vector(&self) -> Option<u8> {
        Some(self.vector.load(Ordering::Acquire)).filter(|v| *v != 0)
    }
}

/// Receive: woken by the interrupt, polls until there is nothing left, which
/// lets the chip interrupt again. The deadline covers `tg3_timer` and a lost
/// interrupt; a chip without a line is polled.
async fn rx_pump(port: Arc<Port>, handoff: Arc<SoftirqHandoff>) {
    loop {
        // Taken before the poll, so an interrupt in between is not lost.
        let irq = port
            .vector()
            .map(|v| narf_interrupts::wait_for_irq_until(v, Deadline::after_ms(10)));
        let poll = || port.napi_poll();
        let end = napi::softirq_run(poll, || false, &handoff, narf_time::monotonic_ns).await;
        if end == SoftirqEnd::Deferred {
            handoff.returned().await;
            continue;
        }
        match irq {
            Some(irq) => {
                let _ = irq.await;
            }
            None => narf_time::sleep_ms(1).await,
        }
    }
}

/// Carries on where the pump's run was cut short.
async fn rx_deferral(port: Arc<Port>, handoff: Arc<SoftirqHandoff>) {
    loop {
        handoff.taken().await;
        napi::deferral_run(|| port.napi_poll(), &handoff, narf_time::monotonic_ns).await;
    }
}

async fn tx_pump(port: Arc<Port>, mut frames: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = frames.recv().await {
        let _ = port.transmit(frame.payload());
    }
}

fn spawn_tasks(port: &Arc<Port>, frames: Consumer<Frame, TX_RING_N>) {
    let cpu = port
        .vector()
        .and_then(narf_interrupts::affinity::irq_effective_cpu)
        .map_or_else(napi::polled_pump_cpu, |c| c as u32);
    let handoff = Arc::new(SoftirqHandoff::new());
    if let Some(spec) = napi::rx_deferral_spec(cpu) {
        narf_scheduler::spawn_with_spec(rx_deferral(port.clone(), handoff.clone()), spec);
    }
    narf_scheduler::spawn_with_spec(rx_pump(port.clone(), handoff), napi::rx_pump_spec(cpu));
    narf_scheduler::spawn(tx_pump(port.clone(), frames));
}

/// `tg3_pm_ops`. The bus puts the function into D3 and arms its PME.
/// Arena-backed PM/WoL handle; the port stays in the plain-`Arc` registry.
struct PortPm(Arc<Port>);

impl core::fmt::Debug for PortPm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PortPm").finish_non_exhaustive()
    }
}

impl DevicePmOps for PortPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        DevicePmOps::resume(self.0.as_ref())
    }
}

impl WakeOnLan for PortPm {
    fn wol(&self) -> (u32, u32) {
        WakeOnLan::wol(self.0.as_ref())
    }
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        WakeOnLan::set_wol(self.0.as_ref(), wolopts)
    }
}

impl DevicePmOps for Port {
    fn suspend(&self) -> Result<(), DevicePmError> {
        let _stopped = self.gate.stop();
        let _nested = sleep_pumps::block_nested();
        self.nic.power_off();
        self.publish_link();
        Ok(())
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        if !self.nic.halted() {
            return Ok(());
        }
        let _stopped = self.gate.stop();
        let _nested = sleep_pumps::block_nested();
        let started = self.nic.power_on();
        self.publish_link();
        started.map_err(|_| DevicePmError::DriverError)
    }
}

impl WakeOnLan for Port {
    fn wol(&self) -> (u32, u32) {
        self.nic.wol_options()
    }

    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        self.nic.set_wol(wolopts).map_err(|error| -error)
    }
}

/// The port as the network registries hold it.
#[derive(Debug)]
struct Nic(Arc<Port>);

impl narf_net::Interface for Nic {
    fn name(&self) -> &str {
        self.0.uplink.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.nic.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.0.nic.link_up()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        self.0.uplink.attach_mirror();
        &self.0.rx_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.0.tx_ring
    }
}

impl crate::HwNic for Nic {
    fn name(&self) -> &'static str {
        self.0.uplink.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.nic.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.0.nic.link_up()
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::BroadcomTg3
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        TX_SLOTS
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        narf_net::Interface::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        narf_net::Interface::tx_ring(self)
    }
}

/// `tg3_init_one`. `-ENODEV` for a chip or a board that the datapath does not
/// run. A second probe of a bound function does nothing.
pub fn probe(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    model: &'static str,
) -> Result<(), i32> {
    if port_of(&device).is_some() {
        return Ok(());
    }
    let (rx_producer, rx_consumer) = channel::<Frame, RX_RING_N>();
    let (tx_producer, tx_consumer) = channel::<Frame, TX_RING_N>();
    let uplink = Uplink::new(rx_producer);
    let host = Host::new(device, cap, uplink.clone())?;
    let nic = datapath::bring_up(host, device.id.device)?;
    let port = Arc::new(Port::new(nic, device, uplink, rx_consumer, tx_producer));
    let index = {
        let mut ports = PORTS.lock();
        ports.push(port.clone());
        ports.len() - 1
    };
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: String::from(model),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    let name =
        publish::publish_netdev_with_context(port.nic.mac, index as u64, send, LinkSample::DOWN);
    port.uplink.ifname.set(name.clone());
    port.publish_link();
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(at) => alloc::format!("{at:?}"),
        narf_bus::BusAddr::Mmio(_) => String::new(),
    };
    iface::set_driver_info(&name, "tg3", None, bus_info);
    // The board's configuration says whether Wake-on-LAN starts on.
    let function = WakeFunction::new(cap, device);
    function.set(port.wol().1 != 0);
    let _ = iface::set_device_control(
        &name,
        TcbArc::new(WolControl::new(
            TcbArc::new(PortPm(port.clone())),
            Some(function),
        )),
    );
    narf_power::device_pm::register_device_pm_ops(&name, TcbArc::new(PortPm(port.clone())));
    iface::install_rx_drain(drain);
    if let Some(auth) = narf_net::trusted_net_authority().and_then(|a| a.derive().ok()) {
        let _ = narf_net::registry().register(&auth, Nic(port.clone()));
    }

    let action = narf_interrupts::IrqAction {
        name: "tg3",
        cookie: index as u64,
        handler: isr,
        domain: narf_lib::id::DomainId::DRIVER_0,
    };
    if let Some(line) = Intx::request(&cap, &device, action) {
        port.vector.store(line.vector(), Ordering::Release);
        *port.irq.lock() = Some(line);
        port.nic.use_line(true);
    }
    spawn_tasks(&port, tx_consumer);
    Ok(())
}

/// `tg3_shutdown`: the chip stands still before the platform resets.
pub fn shutdown(device: BusDevice, _: Cap<BusDeviceCap, Write>, _: narf_bus::SystemState) {
    if let Some(port) = port_of(&device) {
        let _stopped = port.gate.stop();
        port.nic.power_off();
    }
}
