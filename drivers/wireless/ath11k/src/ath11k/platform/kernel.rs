// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Built-in platform: the kernel's own crates, re-exported unchanged.

pub use narf_console::Writer as Console;
pub use narf_lib::mutex::{Mutex, MutexGuard};
pub use narf_lib::sync::IrqSafeSpinLock;

/// Synchronous hardware delay that keeps the kernel's sleep pumps (console,
/// framebuffer, cursor) ticking.
pub fn delay_ms(ms: u32) {
    let deadline = narf_time::Deadline::after_ms(ms as u64);
    narf_scheduler::responsive_spin_until(
        || deadline.expired(),
        narf_time::Deadline::after_ms(ms as u64 + 1),
    );
}

/// The CPU running the caller, for spreading TX rings.
pub fn current_cpu() -> u32 {
    narf_lib::percpu::current_cpu() as u32
}

/// Spawn a driver task on the kernel executor.
pub fn spawn<F: core::future::Future<Output = ()> + Send + 'static>(future: F) {
    let _ = narf_scheduler::spawn(future);
}

/// Framebuffer status-panel counters (`wifi: <stage>`).
pub mod diag {
    pub use narf_memory::diag::{
        latch_wifi_error, note_wifi_crash, note_wifi_recovered, set_wifi_stage, WifiStage,
    };
}

/// Monotonic clock, deadlines and sleeps.
pub mod time {
    pub use narf_time::{Deadline, Instant, SleepUntil};

    /// Nanoseconds on the monotonic clock.
    pub fn monotonic_ns() -> u64 {
        narf_time::wall::monotonic_ns()
    }
}

/// Coherent DMA memory.
pub mod dma {
    pub use narf_io::DmaBuffer;
    use narf_io::{DmaDevice, IoError};
    pub use narf_lib::id::DomainId;
    use narf_lib::sync::IrqSafeSpinLock;

    // ath11k's built-in PCI frontend owns one radio. Bind its actual
    // requester once; a CPU driver-domain label never identifies a radio.
    static DEVICE: IrqSafeSpinLock<Option<(narf_bus::BusAddr, DmaDevice)>> =
        IrqSafeSpinLock::new(None);

    pub fn configure(device: &narf_bus::BusDevice) -> Result<(), IoError> {
        // A second, distinct radio is still refused: this frontend owns
        // one. The same function is always re-configured, never served
        // from the cache: `pci_remove` blocks the device and releases
        // its default IOMMU domain, so after a rescan/reprobe the cached
        // `DmaDevice` would map into the detached old domain while the
        // function is attached to a fresh one (every ring/refill would
        // fault).
        if let Some((address, _)) = DEVICE.lock().as_ref() {
            if *address != device.addr {
                return Err(IoError::DomainMismatch);
            }
        }
        let configured = narf_bus::dma::configure(device).and_then(|mut dma| {
            dma.dma_set_mask_and_coherent(super::super::super::mhi::ATH11K_PCI_COHERENT_DMA_MASK)?;
            Ok(dma)
        });
        let dma = match configured {
            Ok(dma) => dma,
            Err(error) => {
                // Do not keep serving the stale requester after a failed
                // re-configure (e.g. the function is still DMA-blocked).
                let mut current = DEVICE.lock();
                if current
                    .as_ref()
                    .is_some_and(|(address, _)| *address == device.addr)
                {
                    *current = None;
                }
                return Err(error);
            }
        };
        let mut current = DEVICE.lock();
        match current.as_ref() {
            Some((address, _)) if *address != device.addr => Err(IoError::DomainMismatch),
            // Same function: replace unconditionally with the fresh
            // context (current default domain, mask and coherence).
            _ => {
                *current = Some((device.addr, dma));
                Ok(())
            }
        }
    }

    fn device() -> Option<DmaDevice> {
        DEVICE.lock().as_ref().map(|(_, dma)| dma.clone())
    }

    pub fn alloc_coherent(len: usize, domain: DomainId) -> Result<DmaBuffer, IoError> {
        alloc_coherent_masked(len, domain, u64::MAX)
    }

    pub fn alloc_coherent_masked(
        len: usize,
        domain: DomainId,
        mask: u64,
    ) -> Result<DmaBuffer, IoError> {
        match device() {
            Some(dma) => {
                narf_io::alloc_coherent_for(&dma, len, domain, mask.min(dma.coherent_dma_mask()))
            }
            None => narf_io::DmaDevice::coherent().alloc_coherent_masked(len, domain, mask),
        }
    }

    pub fn alloc_coherent_masked_unzeroed(
        len: usize,
        domain: DomainId,
        mask: u64,
    ) -> Result<DmaBuffer, IoError> {
        match device() {
            Some(dma) => narf_io::alloc_coherent_for_unzeroed(
                &dma,
                len,
                domain,
                mask.min(dma.coherent_dma_mask()),
            ),
            None => {
                narf_io::DmaDevice::coherent().alloc_coherent_masked_unzeroed(len, domain, mask)
            }
        }
    }
}

/// Interrupt handlers (hard-IRQ context, built in).
pub mod irq {
    pub use narf_interrupts::{install_handler_named_domain, remove_handler, IrqStatus};
}

/// Firmware lookup through the trusted loader authority.
pub mod firmware {
    use alloc::vec::Vec;

    /// Why a firmware file could not be had.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FwError {
        /// No such file (yet: probe can run before the rootfs scan).
        NotFound,
        NoMemory,
        /// Unsigned where a signer is required, or failed validation.
        Invalid,
        /// No trusted loader authority exists yet.
        NoAuthority,
        /// The authority was revoked.
        Revoked,
    }

    /// `request_firmware` against the kernel firmware registry.
    #[derive(Debug)]
    pub struct Loader {
        auth: narf_capabilities::Cap<narf_firmware::FirmwareRegistry, narf_capabilities::Read>,
    }

    impl Loader {
        pub fn new() -> Result<Self, FwError> {
            let root = narf_firmware::trusted_loader_authority().ok_or(FwError::NoAuthority)?;
            let auth = root.derive().map_err(|_| FwError::Revoked)?;
            Ok(Self { auth })
        }

        /// A loader over a given authority (tests stage a bootstrap
        /// registry instead of the trusted loader's).
        #[cfg(feature = "kernel-test")]
        pub fn from_cap(
            auth: narf_capabilities::Cap<narf_firmware::FirmwareRegistry, narf_capabilities::Read>,
        ) -> Self {
            Self { auth }
        }

        /// The whole file, at most `max` bytes; `signed` requires a verified
        /// signer (board, regulatory and calibration data).
        pub fn load(&self, name: &str, max: usize, signed: bool) -> Result<Vec<u8>, FwError> {
            crate::firmware_asset::load(&self.auth, name, max, signed)
                .map(|asset| asset.bytes)
                .map_err(|error| match error {
                    narf_firmware::FirmwareError::NotFound => FwError::NotFound,
                    narf_firmware::FirmwareError::OutOfMemory => FwError::NoMemory,
                    _ => FwError::Invalid,
                })
        }
    }
}
