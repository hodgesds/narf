// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SPI bus trait + AMD FCH and Intel LPSS controller drivers.
//!
//! Layers:
//! - `client` — SPI devices (`struct spi_device`) created from the
//!   Devicetree children and ACPI `SpiSerialBus` devices behind each
//!   registered controller, and the drivers that bind them.
//! - `SpiBus` trait + `SpiMode` + `SpiError` — the subsystem contract
//!   that controller drivers implement and client drivers consume.
//! - `amd_fch` — AMD FCH SPI (PCI 1022:1682 / ACPI AMDI0061/62/63).
//!   Register map from Linux `drivers/spi/spi-amd.c` (GPL-2.0-or-later).
//! - `intel_lpss` — Intel LPSS SSP SPI controllers (Skylake 8086:9DA4,
//!   Tiger Lake 8086:A0A4, Alder Lake 8086:7AA4, etc.). Register map
//!   from Linux `drivers/spi/spi-pxa2xx.c` and `spi-intel-pci.c`.
//!
//! ## Clock polarity / phase (SpiMode)
//!
//! SPI mode is the (CPOL, CPHA) pair, conventionally numbered 0-3:
//!
//! ```text
//! Mode 0  CPOL=0 CPHA=0 — idle-low,  sample on rising  edge
//! Mode 1  CPOL=0 CPHA=1 — idle-low,  sample on falling edge
//! Mode 2  CPOL=1 CPHA=0 — idle-high, sample on falling edge
//! Mode 3  CPOL=1 CPHA=1 — idle-high, sample on rising  edge
//! ```
//!
//! The bit positions used here (CPOL at bit 1, CPHA at bit 0) match the
//! `SPI_MODE_*` constants in Linux's `<linux/spi/spi.h>` and the AMD FCH
//! `SPI_CNTRL0` MODE field encoding.
//!
//! ## Linux source citations
//!
//! AMD FCH register map:
//!   - `drivers/spi/spi-amd.c` — AMD_SPI_CTRL0_REG, AMD_SPI_ALT_CS_REG,
//!     AMD_SPI_FIFO_BASE, AMD_SPI_TX_COUNT_REG, AMD_SPI_RX_COUNT_REG,
//!     AMD_SPI_STATUS_REG, AMD_SPI_ENA_REG, AMD_SPI_SPEED_REG.
//!     Source: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/spi/spi-amd.c
//!   - `drivers/spi/spi-amd-pci.c` — PCI LPC bridge device ID 1022:1682,
//!     BAR offset arithmetic for HID2 MMIO base.
//!
//! Intel LPSS SPI register map:
//!   - `drivers/spi/spi-intel-pci.c` — PCI device table (9DA4, A0A4, 7AA4,
//!     51A4, etc.), MMIO at BAR0.
//!     Source: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/spi/spi-intel-pci.c
//!   - `drivers/spi/spi-pxa2xx.c` — SSP SSCR0/SSCR1/SSDR/SSSR register map,
//!     LPSS private register offsets (CS control, clock gate).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod amd_fch;
pub mod bcm2835;
pub mod bcm2835aux;
pub mod cadence;
/// SPI devices from firmware and the drivers that bind them.
pub mod client;
pub mod intel_lpss;
/// Intel PCH SPI *flash* controller — the BIOS-flash hardware
/// sequencer at `00:1f.5`, distinct from the LPSS SSP masters above.
/// Read-only; see the module docs for why.
pub mod intel_spi_flash;
pub mod pl022;
pub mod spidev;
pub mod spidev_dev;
/// `/sys/bus/spi/devices`.
mod sysfs;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

// ── SpiMode ────────────────────────────────────────────────────────
//
// The (CPOL, CPHA) encoding below places CPOL at bit 1 and CPHA at
// bit 0, matching the Linux SPI_MODE_* constants defined in
// <linux/spi/spi.h>:
//
//   SPI_CPHA  = BIT(0)
//   SPI_CPOL  = BIT(1)
//   SPI_MODE_0 = 0              CPOL=0, CPHA=0
//   SPI_MODE_1 = SPI_CPHA       CPOL=0, CPHA=1
//   SPI_MODE_2 = SPI_CPOL       CPOL=1, CPHA=0
//   SPI_MODE_3 = SPI_CPOL|SPI_CPHA  CPOL=1, CPHA=1
//
// The AMD FCH SPI_CNTRL0 MODE field uses the same two-bit encoding
// (bits [21:20] on V1 / V2), so `SpiMode as u8` can be written
// directly after shifting into position.

/// SPI clock polarity / phase mode (CPOL, CPHA).
///
/// Bit 1 = CPOL, bit 0 = CPHA — matches Linux's `SPI_MODE_*` constants
/// (`SPI_CPHA = BIT(0)`, `SPI_CPOL = BIT(1)`, `<linux/spi/spi.h>`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SpiMode {
    /// CPOL=0, CPHA=0 — idle-low SCK, sample on rising edge.
    Mode0 = 0b00,
    /// CPOL=0, CPHA=1 — idle-low SCK, sample on falling edge.
    Mode1 = 0b01,
    /// CPOL=1, CPHA=0 — idle-high SCK, sample on falling edge.
    Mode2 = 0b10,
    /// CPOL=1, CPHA=1 — idle-high SCK, sample on rising edge.
    Mode3 = 0b11,
}

impl SpiMode {
    /// Extract the clock polarity bit (CPOL). 0 = SCK idles low,
    /// 1 = SCK idles high.
    #[inline]
    pub fn cpol(self) -> bool {
        (self as u8) & 0b10 != 0
    }

    /// Extract the clock phase bit (CPHA). 0 = sample on first
    /// (leading) SCK edge, 1 = sample on second (trailing) edge.
    #[inline]
    pub fn cpha(self) -> bool {
        (self as u8) & 0b01 != 0
    }
}

// ── SpiError ───────────────────────────────────────────────────────

/// Error surface for SPI operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpiError {
    /// Transfer didn't complete within the poll budget (BUSY bit
    /// never cleared, or FIFO didn't drain).
    Timeout,
    /// Hardware register read returned an impossible value —
    /// MMIO mapping likely wrong.
    BadHardware,
    /// Requested frequency is outside the controller's supported
    /// range.
    FrequencyOutOfRange,
    /// Chip-select index is out of range for this controller.
    InvalidCs,
    /// Transfer buffer length exceeded the FIFO depth after chunking
    /// — caller must reduce transfer size or enable DMA mode.
    BufferTooLarge,
    /// The system sleeps, and the controller with it. Linux returns
    /// `-ESHUTDOWN`.
    Suspended,
    /// Generic hardware-reported error. The inner `u32` carries a
    /// controller-specific status register value for diagnostics.
    HwError(u32),
}

// ── SpiBus trait ───────────────────────────────────────────────────

/// Electrical data-pad topology required by a device lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiWiring {
    SeparateData,
    /// The host releases its output before the first receive clock.
    SharedData,
}

/// Configuration installed atomically while claiming an exclusive device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpiDeviceConfig {
    pub mode: SpiMode,
    pub freq_hz: u32,
    pub cs: u8,
    pub wiring: SpiWiring,
    /// Minimum CS-high settling interval before returning or reusing the pad.
    pub post_cs_delay_ns: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiClaimError {
    Unsupported,
    Busy,
    Bus(SpiError),
}

/// Exclusive, non-cloneable device session. The producer retains the original
/// controller/pad owner and excludes all legacy and other-session accesses.
/// This wire contract carries no radio/firmware-selection or confirmed-stop
/// authority. A producer must independently enforce current native authority.
pub trait SpiDevice: Send + core::fmt::Debug {
    /// One CS-low transaction: write the exact bytes, then clock/read the exact
    /// receive length, with no CS edge or interleaving between phases. For
    /// shared-data wiring the host must release the data pad before read clocks.
    /// No hidden opcode, byte swapping, chunk CS edges or status bytes are allowed.
    /// The producer releases CS and observes the configured settling time on
    /// success AND failure. If electrical retirement cannot be proven, it retains
    /// the original owner in quarantine; dropping a session is not a stop receipt.
    fn transaction(&mut self, write: &[u8], read: &mut [u8]) -> Result<(), SpiError>;
}

/// SPI bus controller interface.
///
/// Implementors own the controller's MMIO and serialise concurrent
/// callers via their own internal lock. The trait is object-safe so
/// it can be stored as `Arc<dyn SpiBus>` in the registry.
pub trait SpiBus: Send + Sync + core::fmt::Debug {
    /// Atomically configure and exclusively claim a complete-transaction port.
    /// Legacy transfer/set_cs implementations do not imply this stronger
    /// contract. Unsupported hosts must refuse without touching hardware.
    fn claim_device(&self, _config: SpiDeviceConfig) -> Result<Box<dyn SpiDevice>, SpiClaimError> {
        Err(SpiClaimError::Unsupported)
    }

    /// Full-duplex or half-duplex transfer.
    ///
    /// Clocks out `tx` bytes (or zero-bytes if `tx` is shorter than
    /// `rx`) while simultaneously clocking in bytes into `rx`. The
    /// shorter of the two slices determines the transfer byte count;
    /// callers pass equal-length slices for full-duplex or a
    /// zero-length `rx` for TX-only (or zero-length `tx` for RX-only).
    fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError>;

    /// Mutating full-duplex transfer. `tx` is transmitted; the
    /// received bytes overwrite `tx`. Both slices must be the same
    /// length. Equivalent to Linux's `spi_write_then_read` with
    /// same-buffer in/out.
    fn transfer_full_duplex(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), SpiError>;

    /// Set the SPI clock polarity / phase mode. Takes effect on the
    /// next transfer.
    fn set_mode(&self, mode: SpiMode) -> Result<(), SpiError>;

    /// Set the SCK frequency in Hz. The controller picks the closest
    /// frequency it can generate that is ≤ `hz`. Returns
    /// `FrequencyOutOfRange` if `hz` is below the controller's minimum
    /// or above its maximum.
    fn set_freq(&self, hz: u32) -> Result<(), SpiError>;

    /// Assert chip-select `cs`. The controller deasserts the current
    /// CS before asserting the new one. Returns `InvalidCs` if `cs`
    /// is out of range.
    fn set_cs(&self, cs: u8) -> Result<(), SpiError>;

    /// Identifier for the registry — typically the ACPI path or PCI
    /// BDF string of the controller. Unique within a single boot.
    fn name(&self) -> &str;

    /// The controller's Devicetree node path (`ctlr->dev.of_node`), whose
    /// children are the devices on this bus.
    fn of_node(&self) -> Option<String> {
        None
    }

    /// The controller's ACPI companion, which `SpiSerialBus` resources
    /// name.
    fn acpi_companion(&self) -> Option<String> {
        None
    }

    /// `ctlr->num_chipselect`.
    fn num_chipselect(&self) -> u8 {
        1
    }

    /// `ctlr->mode_bits`: the [`spidev::mode`] bits a device may ask for.
    fn mode_bits(&self) -> u32 {
        spidev::mode::CPHA | spidev::mode::CPOL
    }

    /// `ctlr->max_speed_hz`; 0 when the controller states no limit.
    fn max_speed_hz(&self) -> u32 {
        0
    }

    /// `ctlr->fw_translate_cs`: the chip select an ACPI `DeviceSelection`
    /// means on this controller.
    fn translate_acpi_cs(&self, device_selection: u16) -> Option<u8> {
        u8::try_from(device_selection).ok()
    }

    /// Whether [`Self::write_then_read`] keeps chip select low from its
    /// first byte to its last and releases it afterwards. A device session
    /// ([`client::SpiClient::claim`]) needs that.
    fn supports_messages(&self) -> bool {
        false
    }

    /// The most bytes, both phases together, one
    /// [`Self::write_then_read`] moves (`spi_max_message_size`).
    fn max_message_size(&self) -> usize {
        usize::MAX
    }

    /// One chip-select-low sequence on the selected device: `write`, then
    /// `read.len()` bytes clocked in. The default suits a controller whose
    /// [`Self::transfer`] is one such full-duplex sequence.
    fn write_then_read(&self, write: &[u8], read: &mut [u8]) -> Result<(), SpiError> {
        if read.is_empty() {
            return self.transfer(write, &mut []);
        }
        let mut rx = alloc::vec![0u8; write.len() + read.len()];
        self.transfer(write, &mut rx)?;
        read.copy_from_slice(&rx[write.len()..]);
        Ok(())
    }
}

// ── Process-global registry ────────────────────────────────────────

/// Thread-safe registry of all registered SPI buses.
pub mod registry {
    use super::SpiBus;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use narf_lib::sync::IrqSafeSpinLock;

    pub static REGISTERED_COUNT: AtomicU32 = AtomicU32::new(0);

    /// Serialises the devices of one bus (`ctlr->bus_lock_mutex`): held
    /// from selecting a device to the end of its transfer. A spin lock
    /// that leaves interrupts as they are, because a slow transfer takes
    /// milliseconds, but turns preemption off: a task spinning in a system call
    /// would keep a preempted holder off its CPU for good. Never take it
    /// from an interrupt handler.
    #[derive(Debug, Default)]
    pub struct BusLock(AtomicBool);

    /// Holds a [`BusLock`].
    #[derive(Debug)]
    pub struct BusGuard<'a> {
        lock: &'a BusLock,
        _on_cpu: narf_scheduler::PreemptGuard,
    }

    impl BusLock {
        /// The bus, unless somebody holds it.
        pub fn try_lock(&self) -> Option<BusGuard<'_>> {
            let on_cpu = narf_scheduler::preempt_disable();
            self.0
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .ok()?;
            Some(BusGuard {
                lock: self,
                _on_cpu: on_cpu,
            })
        }

        pub fn lock(&self) -> BusGuard<'_> {
            let on_cpu = narf_scheduler::preempt_disable();
            let mut spins: u32 = 0;
            while self
                .0
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
                spins = spins.wrapping_add(1);
                // A caller with interrupts masked cannot take a TLB
                // shootdown; drain it here, as `IrqSafeSpinLock` does.
                if spins & 0xff == 0 {
                    narf_lib::sync::service_masked_spin();
                }
            }
            BusGuard {
                lock: self,
                _on_cpu: on_cpu,
            }
        }
    }

    impl Drop for BusGuard<'_> {
        fn drop(&mut self) {
            self.lock.0.store(false, Ordering::Release);
        }
    }

    #[derive(Debug)]
    struct Entry {
        bus: Arc<dyn SpiBus>,
        lock: Arc<BusLock>,
    }

    static REGISTRY: IrqSafeSpinLock<Vec<Entry>> = IrqSafeSpinLock::new(Vec::new());

    /// Register `bus` if no bus with the same `name()` is present, and
    /// create the devices the firmware describes behind it
    /// ([`crate::client::register_devices`]). Returns the existing Arc
    /// when a duplicate is found, otherwise the newly-inserted one. May
    /// run AML and device probes: call it with no spinlock held.
    pub fn register_unique(bus: Arc<dyn SpiBus>) -> Arc<dyn SpiBus> {
        {
            let mut guard = REGISTRY.lock();
            if let Some(existing) = guard.iter().find(|e| e.bus.name() == bus.name()) {
                return existing.bus.clone();
            }
            guard.push(Entry {
                bus: bus.clone(),
                lock: Arc::new(BusLock::default()),
            });
            REGISTERED_COUNT.fetch_add(1, Ordering::Release);
        }
        crate::client::register_devices(&bus);
        bus
    }

    /// Find a bus by name. O(n) — the list is short (≤8 buses on any
    /// real platform) so linear scan is fine.
    pub fn find(name: &str) -> Option<Arc<dyn SpiBus>> {
        REGISTRY
            .lock()
            .iter()
            .find(|e| e.bus.name() == name)
            .map(|e| e.bus.clone())
    }

    /// The number (`ctlr->bus_num`, the registration index) and the lock
    /// of the bus registered as `name`.
    pub fn entry(name: &str) -> Option<(usize, Arc<BusLock>)> {
        REGISTRY
            .lock()
            .iter()
            .enumerate()
            .find(|(_, e)| e.bus.name() == name)
            .map(|(nr, e)| (nr, e.lock.clone()))
    }

    /// Snapshot of all registered buses.
    pub fn list() -> Vec<Arc<dyn SpiBus>> {
        REGISTRY.lock().iter().map(|e| e.bus.clone()).collect()
    }

    /// Count of registered buses.
    pub fn count() -> u32 {
        REGISTERED_COUNT.load(Ordering::Acquire)
    }

    /// Test-only: drain the registry so smokes start from a clean
    /// slate without leaking state into the next test.
    #[doc(hidden)]
    pub fn __reset_for_test() {
        let mut guard = REGISTRY.lock();
        guard.clear();
        REGISTERED_COUNT.store(0, Ordering::Release);
    }
}

// ── Initcall registration ──────────────────────────────────────────

/// Discover, instantiate, and register every supported SPI controller.
/// Called once during `Stage::Device`. Both AMD FCH and Intel LPSS
/// probes run as separate initcalls so a failure in one doesn't gate
/// the other.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "amd-fch-spi", || {
        let n = amd_fch::probe_all();
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Device, "intel-lpss-spi", || {
        let n = intel_lpss::probe_all();
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Subsys, "intel-spi-flash", || {
        intel_spi_flash::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "cadence-spi", || {
        let n = cadence::probe_all();
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // BCM2835 SPI (#3572): claim the compatible at Subsys; the
    // Device walk binds enabled DT nodes.
    narf_init::register(Stage::Subsys, "bcm2835-spi-dt", || {
        bcm2835::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "bcm2835-spi", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // BCM2835 AUX SPI1/SPI2 (#3565): same claim-then-walk shape;
    // the probe defers until an aux-clock provider resolves.
    narf_init::register(Stage::Subsys, "bcm2835-aux-spi-dt", || {
        bcm2835aux::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "bcm2835-aux-spi", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Device, "spidev-devfs", || {
        spidev_dev::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "pl022-spi", || {
        let n = pl022::probe_all();
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}

/// Snapshot of every registered SPI bus.
pub fn registered_buses() -> Vec<Arc<dyn SpiBus>> {
    registry::list()
}

/// Lock-free count of registered buses.
pub fn registered_bus_count() -> u32 {
    registry::REGISTERED_COUNT.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests;
