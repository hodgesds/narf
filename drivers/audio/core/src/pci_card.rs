// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the older PCI sound cards have in common: registers behind a memory
//! or a port BAR, an interrupt pin, and one system sleep hook per card.

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::{BarKind, BusDevice, BusDeviceCap, MmioRegion, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_interrupts::SyncHandler;
use narf_lib::id::DomainId;
use narf_lib::sync::{shared_arc, SharedRegistryLock};
use narf_power::device_pm::DeviceSuspendError;
use narf_power::pci_intx::Intx;
use narf_power::system_pm::{
    register_async_system_pm, unregister_async_system_pm, AsyncSystemPm, SystemPmFuture,
};

/// Registers by their offset. A read outside the window gives all ones, as
/// one of an absent device does, and a write there is lost.
pub trait RegisterIo: Send + Sync + core::fmt::Debug {
    fn read8(&self, at: u16) -> u8;
    fn read16(&self, at: u16) -> u16;
    fn read32(&self, at: u16) -> u32;
    fn write8(&self, at: u16, value: u8);
    fn write16(&self, at: u16, value: u16);
    fn write32(&self, at: u16, value: u32);
}

/// A BAR of either kind (`pcim_iomap`).
#[derive(Copy, Clone, Debug)]
pub enum Window {
    Memory(MmioRegion),
    #[cfg(target_arch = "x86_64")]
    Ports {
        base: u16,
        len: u64,
    },
}

impl Window {
    /// BAR `index`, if firmware gave it an address and this machine can
    /// reach it: port ranges need an x86 CPU.
    ///
    /// # Safety
    /// The caller owns the function, and nothing else drives its registers.
    pub unsafe fn map(device: &BusDevice, index: u8) -> Option<Self> {
        // SAFETY: the caller owns the function.
        let bar = unsafe { narf_bus::read_bar(device, index) }.ok()?;
        if bar.phys.raw() == 0 || bar.size == 0 {
            return None;
        }
        if bar.kind != BarKind::Io {
            // SAFETY: as above.
            return unsafe { narf_bus::map_bar(device, index) }
                .ok()
                .map(Self::Memory);
        }
        #[cfg(target_arch = "x86_64")]
        {
            let base = u16::try_from(bar.phys.raw()).ok()?;
            Some(Self::Ports {
                base,
                len: bar.size.min(0x1_0000 - u64::from(base)),
            })
        }
        #[cfg(not(target_arch = "x86_64"))]
        None
    }

    pub fn is_memory(&self) -> bool {
        matches!(self, Self::Memory(_))
    }

    pub fn len(&self) -> u64 {
        match self {
            Self::Memory(region) => region.len,
            #[cfg(target_arch = "x86_64")]
            Self::Ports { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Where it is: a physical address, or the first port.
    pub fn address(&self) -> u64 {
        match self {
            Self::Memory(region) => region.phys.raw(),
            #[cfg(target_arch = "x86_64")]
            Self::Ports { base, .. } => u64::from(*base),
        }
    }

    fn holds(&self, at: u16, bytes: u16) -> bool {
        at % bytes == 0 && u64::from(at) + u64::from(bytes) <= self.len()
    }
}

macro_rules! access {
    ($read:ident, $write:ident, $ty:ty, $in:ident, $out:ident) => {
        fn $read(&self, at: u16) -> $ty {
            if !self.holds(at, <$ty>::BITS as u16 / 8) {
                return <$ty>::MAX;
            }
            match self {
                // SAFETY: the offset is aligned and within the mapped BAR,
                // whose function `map`'s caller owns.
                Self::Memory(region) => unsafe { region.$read(u64::from(at)) },
                #[cfg(target_arch = "x86_64")]
                // SAFETY: the port is within the function's own range.
                Self::Ports { base, .. } => unsafe { narf_arch::x86_64::io_port::$in(base + at) },
            }
        }
        fn $write(&self, at: u16, value: $ty) {
            if !self.holds(at, <$ty>::BITS as u16 / 8) {
                return;
            }
            match self {
                // SAFETY: as for the read.
                Self::Memory(region) => unsafe { region.$write(u64::from(at), value) },
                #[cfg(target_arch = "x86_64")]
                // SAFETY: as for the read.
                Self::Ports { base, .. } => unsafe {
                    narf_arch::x86_64::io_port::$out(base + at, value)
                },
            }
        }
    };
}

impl RegisterIo for Window {
    access!(read8, write8, u8, inb, outb);
    access!(read16, write16, u16, inw, outw);
    access!(read32, write32, u32, inl, outl);
}

/// A card with one PCI function, for [`Cards`].
pub trait PciCard: Send + Sync + 'static {
    /// Its index in the sound core.
    fn index(&self) -> u32;
    /// Save the state and go quiet. The sound core has paused the streams.
    fn suspend(&self);
    /// Bring the device back, paused streams included. False when it does
    /// not answer any more.
    fn resume(&self) -> bool;
    /// The driver is let go of: go quiet, and do not touch the hardware
    /// again, whatever a program with a stream or the mixer open does.
    fn disconnect(&self);
}

struct Sleeper<T>(Arc<T>);

impl<T: PciCard> AsyncSystemPm for Sleeper<T> {
    fn domain(&self) -> DomainId {
        narf_drivers_sound::domain::SOUND
    }

    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            narf_drivers_sound::suspend_hardware_card(self.0.index())
                .await
                .map_err(|_| DeviceSuspendError::Busy)?;
            self.0.suspend();
            Ok(())
        })
    }

    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            if self.0.resume() {
                Ok(())
            } else {
                Err(DeviceSuspendError::DriverError)
            }
        })
    }
}

/// A card's interrupt pin, and the chip that the handler works on.
#[derive(Debug)]
pub struct Line<C> {
    // Goes first: the handler is out before the chip can be.
    intx: Option<Intx>,
    _chip: Arc<C>,
}

impl<C> Line<C> {
    /// Install `handler`, whose argument [`Line::chip`] turns into the chip.
    /// Without a line, the sound core's timer moves the streams on.
    pub fn request(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
        name: &'static str,
        chip: &Arc<C>,
        handler: SyncHandler,
    ) -> Self {
        let chip = Arc::clone(chip);
        let cookie = Arc::as_ptr(&chip) as u64;
        Self {
            intx: Intx::request(cap, device, name, cookie, handler),
            _chip: chip,
        }
    }

    /// The interrupt's number, or -1 without one.
    pub fn number(&self) -> i32 {
        self.intx.as_ref().map_or(-1, |i| i32::from(i.vector()))
    }

    /// The chip, in the handler.
    ///
    /// # Safety
    /// `cookie` is what a handler of a `Line<C>` was called with, and the
    /// chip is not used after the handler returns.
    pub unsafe fn chip<'a>(cookie: u64) -> &'a C {
        // SAFETY: the line keeps the chip for as long as the handler is in.
        unsafe { &*(cookie as *const C) }
    }
}

struct Bound<T, C> {
    at: PcieAddr,
    card: Arc<T>,
    line: Line<C>,
}

/// The cards that a driver has bound.
pub struct Cards<T, C> {
    driver: &'static str,
    bound: SharedRegistryLock<Vec<Bound<T, C>>>,
}

impl<T, C> core::fmt::Debug for Cards<T, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cards")
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

impl<T: PciCard, C> Cards<T, C> {
    pub const fn new(driver: &'static str) -> Self {
        Self {
            driver,
            bound: SharedRegistryLock::new(Vec::new()),
        }
    }

    pub fn all(&self) -> Vec<Arc<T>> {
        self.bound.lock().iter().map(|b| b.card.clone()).collect()
    }

    pub fn has(&self, at: PcieAddr) -> bool {
        self.bound.lock().iter().any(|b| b.at == at)
    }

    /// Keep a card that the sound core has, and suspend it with the system.
    /// The hook runs with interrupts on, since codecs take up to a second to
    /// wake.
    pub fn add(&self, at: PcieAddr, card: Arc<T>, line: Line<C>) {
        register_async_system_pm(&self.sleeper(at), shared_arc(Sleeper(card.clone())));
        self.bound.lock().push(Bound { at, card, line });
    }

    /// Undo a probe. Programs may keep what they have open of the card, but
    /// nothing that they do gets through to it.
    pub fn remove(&self, at: PcieAddr) {
        let bound = {
            let mut all = self.bound.lock();
            let index = all.iter().position(|b| b.at == at);
            index.map(|i| all.swap_remove(i))
        };
        let Some(Bound { card, line, .. }) = bound else {
            return;
        };
        narf_drivers_sound::unregister_hardware_card(card.index());
        unregister_async_system_pm(&self.sleeper(at));
        // The driver's own state goes away in its own domain, though the bus
        // lets go of the card.
        narf_drivers_sound::domain::call(|| {
            card.disconnect();
            drop(line);
            drop(card);
        });
    }

    fn sleeper(&self, at: PcieAddr) -> alloc::string::String {
        format!("{}-{at:?}", self.driver)
    }
}

/// Try a driver out on a card of this machine: play, let go of the card, bind
/// it again, and play.
#[cfg(feature = "kernel-test")]
pub fn live_test<T, C>(
    cards: &Cards<T, C>,
    probe: fn(BusDevice, Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError>,
) -> Result<bool, &'static str>
where
    T: PciCard + narf_drivers_sound::hardware::PcmDevice,
{
    let bound = cards.bound.lock().first().map(|b| (b.at, b.card.clone()));
    let Some((at, old)) = bound else {
        return Ok(false);
    };
    let here = narf_bus::BusAddr::Pcie(at);
    let device = narf_bus::devices().into_iter().find(|d| d.addr == here);
    let device = device.ok_or("the bus does not know the card")?;
    let authority = narf_bus::bootstrap_registry_authority();
    play(&*old)?;
    let mut open = old.open(false, 0).map_err(|_| "open once more")?;
    cards.remove(at);
    if cards.has(at) {
        return Err("the card is still bound");
    }
    if open.configure(old.default_params(false)).is_ok() {
        return Err("a program still reaches the card");
    }
    let (_, cap) = narf_bus::claim_device_cap(&authority, here).map_err(|_| "claim")?;
    probe(device, cap).map_err(|_| "bind again")?;
    let new = cards.all().pop().ok_or("the new card is not bound")?;
    play(&*new)?;
    drop(open);
    play(&*new).map(|()| true)
}

/// Two laps of the default buffer.
#[cfg(feature = "kernel-test")]
fn play(card: &dyn narf_drivers_sound::hardware::PcmDevice) -> Result<(), &'static str> {
    let params = card.default_params(false);
    let mut pcm = card.open(false, 0).map_err(|_| "open")?;
    pcm.configure(params).map_err(|_| "configure")?;
    pcm.prepare().map_err(|_| "prepare")?;
    let silence = alloc::vec![params.format.silence(); params.buffer_bytes()];
    pcm.write(&silence).map_err(|_| "write")?;
    pcm.start().map_err(|_| "start")?;
    let goal = 2 * u64::from(params.period_size * params.periods);
    let mut done = false;
    let _ = narf_scheduler::responsive_spin_until(
        || {
            let _ = pcm.write(&silence);
            done = pcm.pointer() >= goal;
            done
        },
        narf_time::Deadline::after_ms(5000),
    );
    if done {
        Ok(())
    } else {
        Err("the card does not play")
    }
}
