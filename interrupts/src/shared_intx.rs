// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared legacy interrupt lines: Linux `request_irq(irq, handler,
//! IRQF_SHARED, ..)` on a level PCI INTx line (`kernel/irq/manage.c`
//! `__setup_irq`'s shared path, delivered by `handle_fasteoi_irq` without
//! `IRQF_ONESHOT`).
//!
//! A [`SharedLine`] is the interrupt descriptor of one IOAPIC GSI (x86_64)
//! or GIC SPI (aarch64): `pdev->irq` once `pci_alloc_irq_vectors` picked
//! INTx. Every function whose pin routes there holds one, and all of them
//! share the descriptor's dispatch vector. [`SharedLine::request_irq`] adds
//! an action — a hard-IRQ primary handler that checks its own device,
//! quiesces it and returns [`IrqStatus::Handled`], or returns
//! [`IrqStatus::None`] when the interrupt is not its device's — to the
//! vector's handler chain, and the first action starts the line up
//! (`irq_startup`: the route is unmasked). [`SharedLine::free_irq`] removes
//! it again, the last one shuts the line down (`irq_shutdown`: masked), and
//! the last descriptor reference frees the vector. Unhandled deliveries are
//! judged by the dispatcher's `note_interrupt`.
//!
//! The line is never masked by its handlers: a level line stays asserted
//! until every sharer's device dropped it, which each primary handler must
//! do before returning `Handled`. Sharing follows `__setup_irq`'s flags
//! check: every user must agree on the trigger and polarity ("Flags
//! mismatch", `-EBUSY`), and a line owned exclusively — an
//! [`crate::oneshot::Line`], or a live route this registry did not program
//! — refuses ([`Error::Busy`]).

use crate::dispatch::{self, IrqStatus, SyncHandler};
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

/// Why a shared line could not be had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No legacy interrupt controller on this architecture.
    Unsupported,
    /// The line is owned without `IRQF_SHARED` (a oneshot owner, or a
    /// route programmed outside this registry): `-EBUSY`.
    Busy,
    /// An existing user's trigger or polarity differs (`__setup_irq`:
    /// "Flags mismatch", `-EBUSY`).
    Mismatch,
    /// No dispatch vector is available.
    NoVector,
    /// The GSI is outside every MADT IOAPIC, or the INTID is not an SPI
    /// with a dispatch slot.
    Route,
    /// `free_irq` of an action that was never requested.
    NotRequested,
}

impl Error {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        match self {
            Error::Busy | Error::Mismatch => 16,
            Error::NoVector => 28,
            Error::Unsupported => 95,
            Error::Route | Error::NotRequested => 22,
        }
    }
}

/// How the line is wired (`IRQF_TRIGGER_*` from the firmware route).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub level: bool,
    pub active_low: bool,
}

#[derive(Debug)]
struct Desc {
    /// IOAPIC GSI or GIC SPI INTID.
    source: u32,
    vector: u8,
    trigger: Trigger,
    /// `true` for an exclusive (oneshot) owner.
    exclusive: bool,
    /// Live [`SharedLine`] references.
    users: u32,
    /// Requested actions (`desc->action` chain), by name and cookie.
    actions: Vec<(&'static str, u64)>,
}

static DESCS: IrqSafeSpinLock<Vec<Desc>> = IrqSafeSpinLock::new(Vec::new());

/// Mark `source` as exclusively owned (a [`crate::oneshot::Line`]); `Err`
/// when a shared user already holds it.
pub(crate) fn claim_exclusive(source: u32, vector: u8) -> Result<(), Error> {
    let mut d = DESCS.lock();
    if d.iter().any(|x| x.source == source) {
        return Err(Error::Busy);
    }
    d.push(Desc {
        source,
        vector,
        trigger: Trigger {
            level: true,
            active_low: true,
        },
        exclusive: true,
        users: 1,
        actions: Vec::new(),
    });
    Ok(())
}

/// Whether `source` is held without `IRQF_SHARED` (a
/// [`crate::oneshot::Line`]): no other driver may join its vector.
pub fn is_exclusive(source: u32) -> bool {
    DESCS
        .lock()
        .iter()
        .any(|x| x.source == source && x.exclusive)
}

/// The wired line delivered on `vector`, for [`crate::irq_desc`].
pub(crate) fn line_of_vector(vector: u8) -> Option<(u32, Trigger)> {
    DESCS
        .lock()
        .iter()
        .find(|x| x.vector == vector)
        .map(|x| (x.source, x.trigger))
}

/// Drop an exclusive claim.
pub(crate) fn release_exclusive(source: u32) {
    DESCS
        .lock()
        .retain(|x| !(x.source == source && x.exclusive));
}

#[cfg(target_arch = "x86_64")]
fn hw_mask(source: u32, masked: bool) {
    // SAFETY: the route was programmed by this registry from a validated
    // MADT GSI; only the mask bit changes.
    unsafe {
        narf_acpi::ioapic::set_gsi_masked(source, masked);
    }
}
#[cfg(target_arch = "aarch64")]
fn hw_mask(source: u32, masked: bool) {
    let _ = if masked {
        crate::aarch64::gic::mask_spi(source)
    } else {
        crate::aarch64::gic::unmask_spi(source)
    };
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn hw_mask(_: u32, _: bool) {}

/// A reference to a shared line's descriptor (`pdev->irq`).
#[derive(Debug)]
pub struct SharedLine {
    source: u32,
    vector: u8,
}

impl SharedLine {
    /// Join an existing descriptor for `source`, checking the flags.
    fn join(source: u32, trigger: Trigger) -> Option<Result<Self, Error>> {
        let mut d = DESCS.lock();
        let desc = d.iter_mut().find(|x| x.source == source)?;
        if desc.exclusive {
            return Some(Err(Error::Busy));
        }
        if desc.trigger != trigger {
            return Some(Err(Error::Mismatch));
        }
        desc.users += 1;
        Some(Ok(Self {
            source,
            vector: desc.vector,
        }))
    }

    fn publish(source: u32, vector: u8, trigger: Trigger) -> Self {
        DESCS.lock().push(Desc {
            source,
            vector,
            trigger,
            exclusive: false,
            users: 1,
            actions: Vec::new(),
        });
        Self { source, vector }
    }

    /// The descriptor of IOAPIC `gsi` with the firmware's `trigger`: the
    /// existing one when another function already holds it with the same
    /// flags, else a fresh vector with the GSI routed to it **masked** until
    /// the first [`Self::request_irq`].
    ///
    /// # Safety
    /// MADT/IOAPIC initialization precedes this call, and `gsi` is where
    /// the caller's device's interrupt pin routes.
    pub unsafe fn get_gsi(gsi: u32, trigger: Trigger) -> Result<Self, Error> {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_acpi::ioapic::{
                gsi_route, MASKED, POLARITY_HIGH, POLARITY_LOW, TRIGGER_EDGE, TRIGGER_LEVEL,
            };
            if let Some(r) = Self::join(gsi, trigger) {
                return r;
            }
            // SAFETY: caller-asserted live MADT/IOAPIC.
            let (_, _, low) = unsafe { gsi_route(gsi) }.ok_or(Error::Route)?;
            if low & MASKED == 0 {
                return Err(Error::Busy);
            }
            let vector = crate::vector::alloc().map_err(|_| Error::NoVector)?;
            let flags = if trigger.active_low {
                POLARITY_LOW
            } else {
                POLARITY_HIGH
            } | if trigger.level {
                TRIGGER_LEVEL
            } else {
                TRIGGER_EDGE
            };
            // SAFETY: a fresh vector; the route stays masked until an
            // action exists.
            if !unsafe { activate_gsi(gsi, vector, flags | MASKED) } {
                let _ = crate::vector::free(vector);
                return Err(Error::Route);
            }
            Ok(Self::publish(gsi, vector, trigger))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (gsi, trigger);
            Err(Error::Unsupported)
        }
    }

    /// The descriptor of GIC SPI `intid` (level or edge; the GIC has no
    /// active-low SPIs, so `trigger.active_low` must be false): its dispatch
    /// slot `intid & 0xff`, reserved by the first holder and left masked
    /// until the first [`Self::request_irq`].
    ///
    /// # Safety
    /// The GIC is initialized, and `intid` is where the caller's device's
    /// interrupt resolves.
    pub unsafe fn get_spi(intid: u32, trigger: Trigger) -> Result<Self, Error> {
        #[cfg(target_arch = "aarch64")]
        {
            use crate::aarch64::gic::{self, SpiTrigger, SPI_BASE};
            if intid < SPI_BASE || intid >= gic::spi_limit() || intid > 255 || trigger.active_low {
                return Err(Error::Route);
            }
            if let Some(r) = Self::join(intid, trigger) {
                return r;
            }
            let vector = gic::spi_vector(intid);
            crate::vector::reserve(vector).map_err(|_| Error::Busy)?;
            let t = if trigger.level {
                SpiTrigger::Level
            } else {
                SpiTrigger::Edge
            };
            if gic::configure_spi(intid, t).is_err() || gic::mask_spi(intid).is_err() {
                let _ = gic::mask_spi(intid);
                let _ = crate::vector::free(vector);
                return Err(Error::Route);
            }
            Ok(Self::publish(intid, vector, trigger))
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = (intid, trigger);
            Err(Error::Unsupported)
        }
    }

    /// The dispatch vector every sharer's interrupt arrives on.
    pub fn vector(&self) -> u8 {
        self.vector
    }

    /// The IOAPIC GSI or GIC SPI INTID.
    pub fn source(&self) -> u32 {
        self.source
    }

    /// Requested actions on the line, all sharers together.
    pub fn actions(&self) -> usize {
        DESCS
            .lock()
            .iter()
            .find(|x| x.source == self.source)
            .map_or(0, |d| d.actions.len())
    }

    /// `request_irq(irq, handler, IRQF_SHARED, name, dev_id)`: `handler`
    /// runs in hard-IRQ context with `cookie` on every delivery and must
    /// quiesce its device before returning `Handled`, or return `None`
    /// when the device did not interrupt. The first action unmasks the line
    /// (`irq_startup`).
    pub fn request_irq(
        &self,
        name: &'static str,
        cookie: u64,
        handler: SyncHandler,
    ) -> Result<(), Error> {
        let first = {
            let mut d = DESCS.lock();
            let desc = d
                .iter_mut()
                .find(|x| x.source == self.source)
                .ok_or(Error::Route)?;
            desc.actions.push((name, cookie));
            desc.actions.len() == 1
        };
        dispatch::install_handler_named(self.vector, name, cookie, handler);
        if first {
            hw_mask(self.source, false);
        }
        Ok(())
    }

    /// `request_irq(..., IRQF_SHARED | IRQF_NO_AUTOEN, ...)`: install
    /// the action but leave the line masked at the controller. For a
    /// device whose interrupt source this driver cannot yet quiesce
    /// (its mask register / datapath is a later slice): the vector and
    /// handler are bound, so enabling later is [`Self::enable`], but a
    /// level source nobody can clear cannot storm the CPU meanwhile.
    pub fn request_irq_no_autoen(
        &self,
        name: &'static str,
        cookie: u64,
        handler: SyncHandler,
    ) -> Result<(), Error> {
        let mut d = DESCS.lock();
        let desc = d
            .iter_mut()
            .find(|x| x.source == self.source)
            .ok_or(Error::Route)?;
        desc.actions.push((name, cookie));
        drop(d);
        dispatch::install_handler_named(self.vector, name, cookie, handler);
        Ok(())
    }

    /// `enable_irq(irq)` for a line bound with
    /// [`Self::request_irq_no_autoen`]: unmask at the controller.
    /// The caller must have armed the device-side source masking /
    /// handler quiesce first, exactly as Linux requires.
    pub fn enable(&self) {
        hw_mask(self.source, false);
    }

    /// `disable_irq(irq)`: mask at the controller, actions stay.
    pub fn disable(&self) {
        hw_mask(self.source, true);
    }

    /// `free_irq(irq, dev_id)`: remove the action and wait for a running
    /// handler (`synchronize_irq`); the last action masks the line
    /// (`irq_shutdown`).
    pub fn free_irq(&self, name: &'static str, cookie: u64) -> Result<(), Error> {
        let last = {
            let mut d = DESCS.lock();
            let desc = d
                .iter_mut()
                .find(|x| x.source == self.source)
                .ok_or(Error::NotRequested)?;
            let before = desc.actions.len();
            desc.actions.retain(|&(n, c)| !(n == name && c == cookie));
            if desc.actions.len() == before {
                return Err(Error::NotRequested);
            }
            desc.actions.is_empty()
        };
        if last {
            hw_mask(self.source, true);
        }
        dispatch::remove_handler(self.vector, name, cookie);
        dispatch::synchronize_irq(self.vector);
        Ok(())
    }
}

impl Drop for SharedLine {
    /// The last reference masks the line, drops any action left behind and
    /// frees the vector (`irq_free_descs`).
    fn drop(&mut self) {
        let leftover = {
            let mut d = DESCS.lock();
            let Some(i) = d
                .iter()
                .position(|x| x.source == self.source && !x.exclusive)
            else {
                return;
            };
            d[i].users -= 1;
            if d[i].users != 0 {
                return;
            }
            d.swap_remove(i).actions
        };
        hw_mask(self.source, true);
        for (name, cookie) in leftover {
            dispatch::remove_handler(self.vector, name, cookie);
        }
        dispatch::synchronize_irq(self.vector);
        #[cfg(target_arch = "x86_64")]
        // SAFETY: this registry programmed the route; leave it masked and
        // pointing nowhere live.
        unsafe {
            narf_acpi::ioapic::route_gsi_to_vector(
                self.source,
                self.vector,
                0,
                narf_acpi::ioapic::MASKED,
            );
        }
        let _ = crate::vector::free(self.vector);
    }
}

#[path = "shared_intx_tests.rs"]
mod tests;

/// The IO-APIC chip's `irq_set_affinity` (Linux `ioapic_set_affinity` →
/// the vector domain → `ioapic_configure_entry`): rewrite the redirection
/// entry of GSI `cookie` for `cpu`, keeping its vector, polarity, trigger
/// and mask; masked across the rewrite (`irq_move_masked_irq`). Under
/// interrupt remapping the entry's remapping entry is rewritten too.
#[cfg(target_arch = "x86_64")]
fn ioapic_retarget(cookie: u64, vector: u8, cpu: usize) -> bool {
    use narf_acpi::ioapic::{
        gsi_route, route_gsi_to_vector, set_gsi_masked, MASKED, POLARITY_LOW, TRIGGER_LEVEL,
    };
    let gsi = cookie as u32;
    // SAFETY: the GSI was activated through the live IOAPIC; the vector's
    // descriptor lock serializes movers.
    unsafe {
        let Some((_, _, low)) = gsi_route(gsi) else {
            return false;
        };
        let flags = low & (POLARITY_LOW | TRIGGER_LEVEL);
        if !route_gsi_to_vector(gsi, vector, crate::msi_target_apic_id(cpu), flags | MASKED) {
            return false;
        }
        if low & MASKED == 0 {
            set_gsi_masked(gsi, false);
        }
    }
    true
}

/// `request_irq` → `irq_startup` for an IOAPIC line: `vector`'s descriptor
/// is set up in the interrupt core (no NUMA node, the default affinity),
/// the core chooses the CPU and GSI `gsi`'s redirection entry is written
/// for it with `flags` (`POLARITY_* | TRIGGER_* | MASKED`), its
/// `irq_set_affinity` registered. `false` when the entry cannot be written.
///
/// # Safety
/// MADT/IOAPIC initialization precedes this call; `vector` is a fresh
/// vector the caller owns, and `gsi` is its device's pin.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn activate_gsi(gsi: u32, vector: u8, flags: u32) -> bool {
    use crate::affinity::{self, AffinityError, Retarget};
    if affinity::irq_domain_alloc_desc(vector, None, None).is_err() {
        return false;
    }
    affinity::irq_startup(vector, &mut |cpu, _masked| {
        // SAFETY: the caller's contract.
        let ok = unsafe {
            narf_acpi::ioapic::route_gsi_to_vector(
                gsi,
                vector,
                crate::msi_target_apic_id(cpu),
                flags,
            )
        };
        if !ok {
            return Err(AffinityError::Chip);
        }
        Ok(Some(Retarget {
            kind: "IO-APIC",
            retarget: ioapic_retarget,
            cookie: u64::from(gsi),
        }))
    })
    .is_ok()
}
