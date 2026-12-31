// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the mailbox controllers have in common: their registers, their interrupts,
//! and who listens to a channel. The controllers are `arm_mhu` and `arm_mhuv2`. Who
//! uses one finds it by its phandle ([`crate::scmi::register_mailbox_doorbell`]).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_bus::{of_cpu, ProbeError};
use narf_firmware::scmi::ScmiError;
use narf_firmware_fdt as fdt;
use narf_interrupts::dispatch::IrqStatus;
use narf_interrupts::shared_intx::{SharedLine, Trigger};
use narf_lib::sync::IrqSafeSpinLock;

use crate::scmi::Received;

/// The registers of a controller.
pub trait Registers: Send + Sync + core::fmt::Debug {
    fn read(&self, offset: usize) -> u32;
    fn write(&self, offset: usize, value: u32);
}

#[derive(Debug)]
struct Mmio {
    va: u64,
}

impl Registers for Mmio {
    fn read(&self, offset: usize) -> u32 {
        // SAFETY: `map` mapped the registers for good, and the controllers name only
        // offsets in the size that they asked for.
        unsafe { narf_arch::mmio::read32(self.va + offset as u64) }
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: as in `read`.
        unsafe { narf_arch::mmio::write32(self.va + offset as u64, value) }
    }
}

/// `devm_of_iomap`: the registers of the node at `path`, at least `least` bytes.
pub(crate) fn map(blob: &[u8], path: &str, least: u64) -> Result<Arc<dyn Registers>, ProbeError> {
    let (base, len) = fdt::translate::node_reg(blob, path, 0).ok_or(ProbeError::BadDevice)?;
    if len < least {
        return Err(ProbeError::BadDevice);
    }
    // SAFETY: the node says that these are the registers of the controller, which the
    // match of its node gives to one driver. The claim reserves the window for
    // good (`devm_of_iomap`): the controller never unbinds.
    let region = unsafe { narf_bus::claim_mmio(base, len, path) }
        .map_err(|_| ProbeError::BadDevice)?
        .keep();
    Ok(Arc::new(Mmio { va: region.virt }))
}

/// The property `name` of the node at `path`.
pub(crate) fn property(blob: &[u8], path: &str, name: &str) -> Option<Vec<u8>> {
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let mut found = None;
    fdt::walk_nodes(blob, |node, props| {
        if found.is_none() && node.matches(&segments) {
            found = of_cpu::prop(props, name).map(Vec::from);
        }
    });
    found
}

/// The property `name` of the node at `path`, as cells.
pub(crate) fn cells(blob: &[u8], path: &str, name: &str) -> Option<Vec<u32>> {
    let value = property(blob, path, name)?;
    let words = value.chunks_exact(4);
    let cell = |word: &[u8]| u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
    Some(words.map(cell).collect())
}

/// The one value of the property `name`.
pub(crate) fn cell(blob: &[u8], path: &str, name: &str) -> Option<u32> {
    cells(blob, path, name)?.first().copied()
}

// ── Who listens ────────────────────────────────────────────────────

/// A channel of a controller: a register, and one of its bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Channel {
    pub window: usize,
    pub doorbell: u32,
}

impl Channel {
    pub(crate) const fn bit(self) -> u32 {
        1 << self.doorbell
    }
}

/// Who wants to know that a channel rang.
pub(crate) struct Listeners(IrqSafeSpinLock<Vec<(Channel, Received)>>);

impl core::fmt::Debug for Listeners {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let channels = self.0.lock();
        f.debug_list()
            .entries(channels.iter().map(|(channel, _)| channel))
            .finish()
    }
}

impl Listeners {
    pub(crate) const fn new() -> Self {
        Self(IrqSafeSpinLock::new(Vec::new()))
    }

    /// A channel has one listener.
    pub(crate) fn add(&self, channel: Channel, received: Received) -> Result<(), ScmiError> {
        let mut all = self.0.lock();
        if all.iter().any(|(taken, _)| *taken == channel) {
            return Err(ScmiError::Transport);
        }
        all.push((channel, received));
        Ok(())
    }

    pub(crate) fn remove(&self, channel: Channel) {
        let mut all = self.0.lock();
        let at = all.iter().position(|(other, _)| *other == channel);
        let gone = at.map(|at| all.swap_remove(at));
        drop(all);
        drop(gone);
    }

    /// The listener number `at`, to call it without the lock.
    pub(crate) fn get(&self, at: usize) -> Option<(Channel, Received)> {
        self.0.lock().get(at).cloned()
    }

    pub(crate) fn of(&self, channel: Channel) -> Option<Received> {
        let all = self.0.lock();
        let found = all.iter().find(|(other, _)| *other == channel);
        found.map(|(_, received)| received.clone())
    }
}

// ── Interrupts ─────────────────────────────────────────────────────

/// A controller with interrupts.
pub(crate) trait Interrupted: Send + Sync {
    /// The interrupt `index` of the node came. False if it was not from this
    /// controller.
    fn interrupt(&self, index: usize) -> bool;
}

/// The controllers, by their number.
static CONTROLLERS: IrqSafeSpinLock<Vec<(u64, Arc<dyn Interrupted>)>> =
    IrqSafeSpinLock::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(0);
/// Their interrupts, for good.
static LINES: IrqSafeSpinLock<Vec<SharedLine>> = IrqSafeSpinLock::new(Vec::new());

/// How many interrupts a node has at most, as a shift.
const INDEX_BITS: u32 = 8;

fn handle(cookie: u64) -> IrqStatus {
    let (number, index) = (cookie >> INDEX_BITS, cookie & ((1 << INDEX_BITS) - 1));
    let controller = {
        let all = CONTROLLERS.lock();
        let found = all.iter().find(|(of, _)| *of == number);
        found.map(|(_, controller)| controller.clone())
    };
    match controller.is_some_and(|controller| controller.interrupt(index as usize)) {
        true => IrqStatus::Handled,
        false => IrqStatus::None,
    }
}

/// Requests the interrupt of that index. False if that fails.
pub(crate) type RequestIrq = Box<dyn Fn(usize) -> bool + Send + Sync>;

/// `request_irq` for the interrupts of the node at `path`, once [`serve`] has got the
/// controller with the number that comes with it.
pub(crate) fn interrupts(blob: &[u8], path: &str, name: &'static str) -> (u64, RequestIrq) {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let of = |index| narf_interrupts::of_irq::resolve_gic_spi_by_path(blob, path, index);
    let mut lines = Vec::new();
    while let Some(line) = of(lines.len()) {
        lines.push(line);
        if lines.len() >> INDEX_BITS != 0 {
            break;
        }
    }
    let request = move |index: usize| {
        let Some(&(intid, level)) = lines.get(index) else {
            return false;
        };
        let trigger = Trigger {
            level,
            active_low: false,
        };
        // SAFETY: the GIC is up before the devices are probed, and the node's
        // interrupt resolves to this ID.
        let Ok(line) = (unsafe { SharedLine::get_spi(intid, trigger) }) else {
            return false;
        };
        let cookie = (number << INDEX_BITS) | index as u64;
        let requested = line
            .request_irq(narf_interrupts::IrqAction {
                name,
                cookie,
                handler: handle,
                domain: narf_lib::id::DomainId::FRAME,
            })
            .is_ok();
        if requested {
            LINES.lock().push(line);
        }
        requested
    };
    (number, Box::new(request))
}

/// The interrupts of the controller with the number `number` go to `controller`.
pub(crate) fn serve(number: u64, controller: Arc<dyn Interrupted>) {
    CONTROLLERS.lock().push((number, controller));
}

/// The controller did not get its interrupts, and goes.
pub(crate) fn retire(number: u64) {
    CONTROLLERS.lock().retain(|(other, _)| *other != number);
}

#[cfg(feature = "kernel-test")]
#[path = "mailbox_tests.rs"]
mod tests;
