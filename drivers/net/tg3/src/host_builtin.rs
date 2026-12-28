// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the chip code needs of the system, in the kernel. The registers are
//! behind [`Bus`], so that a test can put a model of the chip there.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_ipc::Producer;
use narf_lib::id::DomainId;
use narf_lib::sync::{IrqSafeSpinLock, IrqsEnabled, SpinLock, SpinLockGuard};
use narf_net::{Frame, RX_RING_N};

use crate::datapath::MIN_MMIO_LEN;
use crate::publish::IfName;
use crate::wake::WakeFunction;

pub use narf_io::DmaBuffer;
/// Taken by a transmit, whatever the state of the interrupts.
pub use narf_lib::sync::IrqSafeSpinLock as Lock;
pub use narf_time::Deadline;

const EIO: i32 = -5;
const ENOMEM: i32 = -12;
const ENODEV: i32 = -19;
const PCI_COMMAND: u16 = 0x04;

/// For the register state, which its holder keeps for as long as a reset
/// takes. No interrupt and no transmit takes it, so interrupts stay on.
pub struct HwLock<T>(SpinLock<T>);

impl<T> HwLock<T> {
    pub const fn new(value: T) -> Self {
        Self(SpinLock::new(value))
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T, IrqsEnabled> {
        self.0.lock(IrqsEnabled)
    }

    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T, IrqsEnabled>> {
        self.0.try_lock(IrqsEnabled)
    }
}

pub fn udelay(us: u64) {
    let deadline = Deadline::after_us(us);
    narf_scheduler::responsive_spin_until(|| deadline.expired(), deadline);
}

/// The PCI function, or the model of one.
pub trait Bus: Send + Sync {
    /// `off` is an aligned register below [`MIN_MMIO_LEN`].
    fn read32(&self, off: u64) -> u32;
    /// As for [`Bus::read32`].
    fn write32(&self, off: u64, value: u32);
    fn cfg_read(&self, offset: u16) -> Result<u32, i32>;
    fn cfg_write(&self, offset: u16, value: u32) -> Result<(), i32>;
    fn command(&self) -> Result<u16, i32>;
    fn set_command(&self, command: u16) -> Result<(), i32>;
    /// Coherent memory whose bus addresses fit in 32 bits.
    fn alloc_dma32(&self, len: usize) -> Result<DmaBuffer, i32>;
    /// `device_can_wakeup`.
    fn can_wake(&self) -> bool;
    /// `device_set_wakeup_enable`, then `device_may_wakeup`.
    fn set_wake(&self, enable: bool) -> bool;
}

/// The function that the probe was given, with its registers.
struct Function {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mmio: narf_bus::MmioRegion,
    dma: narf_io::DmaDevice,
    wake: WakeFunction,
}

impl Bus for Function {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: the probe owns the function, whose BAR0 `Host::new` checked
        // against `MIN_MMIO_LEN`.
        unsafe { self.mmio.read32(off) }
    }

    fn write32(&self, off: u64, value: u32) {
        // SAFETY: as for `read32`.
        unsafe { self.mmio.write32(off, value) }
    }

    fn cfg_read(&self, offset: u16) -> Result<u32, i32> {
        narf_bus::pci::read_config32(&self.cap, &self.device, offset).map_err(|_| EIO)
    }

    fn cfg_write(&self, offset: u16, value: u32) -> Result<(), i32> {
        narf_bus::pci::write_config32(&self.cap, &self.device, offset, value).map_err(|_| EIO)
    }

    fn command(&self) -> Result<u16, i32> {
        narf_bus::pci::read_command(&self.cap, &self.device).map_err(|_| EIO)
    }

    fn set_command(&self, command: u16) -> Result<(), i32> {
        narf_bus::pci::write_config16(&self.cap, &self.device, PCI_COMMAND, command)
            .map_err(|_| EIO)
    }

    fn alloc_dma32(&self, len: usize) -> Result<DmaBuffer, i32> {
        self.dma
            .alloc_coherent(len, DomainId::DRIVER_0)
            .map_err(|_| ENOMEM)
    }

    fn can_wake(&self) -> bool {
        self.wake.can_wake()
    }

    fn set_wake(&self, enable: bool) -> bool {
        self.wake.set(enable);
        self.wake.may_wake()
    }
}

/// Where the received frames go: the interface, and a frame-ring consumer that
/// asked for a copy.
pub struct Uplink {
    pub ifname: IfName,
    mirror: AtomicBool,
    producer: IrqSafeSpinLock<Producer<Frame, RX_RING_N>>,
    /// Frames so far, for the receive pump's budget.
    received: AtomicU32,
}

impl Uplink {
    pub fn new(producer: Producer<Frame, RX_RING_N>) -> Arc<Self> {
        Arc::new(Self {
            ifname: IfName::new(),
            mirror: AtomicBool::new(false),
            producer: IrqSafeSpinLock::new(producer),
            received: AtomicU32::new(0),
        })
    }

    /// A frame-ring consumer attached.
    pub fn attach_mirror(&self) {
        self.mirror.store(true, Ordering::Release);
    }

    pub fn received(&self) -> u32 {
        self.received.load(Ordering::Relaxed)
    }

    fn deliver(&self, frame: &mut [u8]) {
        self.received.fetch_add(1, Ordering::Relaxed);
        // The copy comes first: the stack may rewrite the frame.
        if self.mirror.load(Ordering::Acquire) {
            if let Ok(buffer) = narf_io::alloc_staging(frame.len(), DomainId::DRIVER_0) {
                let mut copy = Frame::new(buffer, frame.len() as u32);
                copy.payload_mut().copy_from_slice(frame);
                let _ = self.producer.lock().try_send(copy);
            }
        }
        crate::publish::deliver_rx_timestamped(self.ifname.get(), frame, None);
    }
}

pub struct Host {
    bus: Box<dyn Bus>,
    uplink: Arc<Uplink>,
}

impl Host {
    /// Take the function out of its probe state and map its registers.
    pub fn new(
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
        uplink: Arc<Uplink>,
    ) -> Result<Self, i32> {
        use narf_bus::pci::{self, cmd};
        pci::prepare_memory_probe(&cap, &device).map_err(|_| EIO)?;
        let dma = narf_bus::dma::configure_masked(&device, u64::from(u32::MAX)).map_err(|_| EIO)?;
        pci::set_command(&cap, &device, cmd::MEM_SPACE | cmd::BUS_MASTER).map_err(|_| EIO)?;
        // SAFETY: the probe owns the function; BAR 0 holds its registers.
        let mmio = unsafe { narf_bus::map_bar(&device, 0) }.map_err(|_| EIO)?;
        if mmio.len < MIN_MMIO_LEN {
            return Err(ENODEV);
        }
        let function = Function {
            device,
            cap,
            mmio,
            dma,
            wake: WakeFunction::new(cap, device),
        };
        Ok(Self::on(Box::new(function), uplink))
    }

    /// The chip behind `bus`.
    pub fn on(bus: Box<dyn Bus>, uplink: Arc<Uplink>) -> Self {
        Self { bus, uplink }
    }

    pub fn read32(&self, off: u64) -> u32 {
        self.bus.read32(off)
    }

    pub fn write32(&self, off: u64, value: u32) {
        self.bus.write32(off, value);
    }

    /// The kernel's own accesses always reach the bus.
    pub fn failed(&self) -> bool {
        false
    }

    pub fn cfg_read(&self, offset: u16) -> Result<u32, i32> {
        self.bus.cfg_read(offset)
    }

    pub fn cfg_write(&self, offset: u16, value: u32) -> Result<(), i32> {
        self.bus.cfg_write(offset, value)
    }

    /// Clear, then set PCI command bits; returns the resulting command word.
    pub fn pci_command(&self, clear: u16, set: u16) -> Result<u16, i32> {
        let old = self.bus.command()?;
        let new = (old & !clear) | set;
        if new == old {
            return Ok(old);
        }
        self.bus.set_command(new)?;
        self.bus.command()
    }

    pub fn alloc_dma32(&self, len: usize) -> Result<DmaBuffer, i32> {
        self.bus.alloc_dma32(len)
    }

    /// Hand a received frame to the stack.
    pub fn deliver(&self, frame: &mut [u8]) {
        self.uplink.deliver(frame);
    }

    /// The stack's transmit is synchronous: it counts nothing in flight, and
    /// the state of the chip keeps it out of a reset.
    pub fn tx_complete(&self, _packets: u32, _bytes: u64) -> Result<(), i32> {
        Ok(())
    }

    /// As [`Self::tx_complete`].
    pub fn tx_quiesce(&self) -> Result<(), i32> {
        Ok(())
    }

    /// As [`Self::tx_complete`].
    pub fn tx_reset(&self, _running: bool) -> Result<(), i32> {
        Ok(())
    }

    pub fn can_wake(&self) -> bool {
        self.bus.can_wake()
    }

    pub fn set_wake(&self, enable: bool) -> bool {
        self.bus.set_wake(enable)
    }
}
