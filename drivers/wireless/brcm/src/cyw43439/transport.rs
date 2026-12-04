// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

//! CYW43439 transport-abstraction trait.
//!
//! The chip exposes the same logical address space behind two
//! physically-different host interfaces: gSPI (datasheet §4.2) and
//! 4-bit SDIO (datasheet §3.1 + §6.5). Both expose the same
//! `(function, address) → bytes` model from the driver's
//! perspective. This trait is the seam between those host adapters
//! and the upper-half (firmware loader, IOCTL codec) of the driver.
//!
//! Adapters live outside this crate — for SDIO, the future
//! `narf-bus` SDIO host controller; for gSPI, the platform's SPI
//! controller wrapped by the boot path.
//!
//! Original trait references: soypat/cyw43439 and Embassy cyw43.
//! The live SDIO adapter now also follows Linux brcmfmac/bcmsdh.c.

use core::fmt;

/// Logical access function on the chip. The numeric encoding
/// matches both the SDIO function index (datasheet §3.1) and the
/// gSPI function field (datasheet §4.2 Table 5), so the same
/// enum drives both transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Function {
    /// F0 (SDIO CCCR) / gSPI bus-control window.
    Bus = 0,
    /// F1 backplane access window.
    Backplane = 1,
    /// F2 WLAN bulk-data path.
    Wlan = 2,
    /// F3 BT data path (combo parts).
    Bt = 3,
}

impl Function {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Immutable host protocol established by the transport implementation.
/// Unknown adapters cannot authorize either loader register namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderMode {
    Unknown,
    Sdio,
    Gspi,
}

/// Errors a transport adapter may report up to the driver. Adapters
/// translate their hardware-specific errors into these variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// Transport reported a CRC failure / bad framing on the wire.
    BadFraming,
    /// Complete packet was not submitted; global hardware flow control is active.
    Busy,
    /// Fixed original publication scope refused before native COMMAND.
    Denied,
    /// The chip reported an `OVERFLOW` / `UNDERFLOW` status bit.
    ChipFlowError,
    /// Caller asked for an access wider than the transport supports.
    LengthOverflow,
    /// Caller asked for an address outside the function's window.
    AddressOverflow,
    /// Adapter timed out waiting for the chip's response.
    Timeout,
    /// Transport is not currently usable (powered-off / not init'd).
    NotReady,
    /// Adapter-specific failure code, opaque to the driver.
    Other(u32),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Busy => f.write_str("transport busy"),
            TransportError::Denied => f.write_str("original native publication denied"),
            TransportError::BadFraming => f.write_str("bad framing"),
            TransportError::ChipFlowError => f.write_str("chip flow error"),
            TransportError::LengthOverflow => f.write_str("length overflow"),
            TransportError::AddressOverflow => f.write_str("address overflow"),
            TransportError::Timeout => f.write_str("transport timeout"),
            TransportError::NotReady => f.write_str("transport not ready"),
            TransportError::Other(_) => f.write_str("transport error"),
        }
    }
}

/// Synchronous transport surface — the minimal access layer the
/// firmware loader needs. Adapters that are inherently async wrap
/// this in their own executor.
///
/// Mutable ownership serializes individual accesses. A caller must also
/// serialize the entire backplane window-select/access transaction.
pub trait Transport {
    /// Actual protocol owned by this adapter, fixed for its lifetime and
    /// observed without hardware access. A caller's requested loader mode
    /// cannot replace this producer fact.
    fn loader_mode(&self) -> LoaderMode {
        LoaderMode::Unknown
    }

    /// One-shot gSPI bootstrap after actual platform reset. SDIO and unknown
    /// adapters refuse; an endian register read alone is not bus initialization.
    fn initialize_gspi(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }

    /// After firmware/HT and the discovered core host mask: set the gSPI F2
    /// watermark and observe real STATUS readiness. No SDIO CCCR accesses.
    fn finish_gspi_boot(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }

    /// Read a single 32-bit register through `function:address`.
    /// Address auto-increments unless the adapter explicitly fixes
    /// it (FIFO mode); for register reads the auto-increment policy
    /// is irrelevant because `length == 4`.
    fn read32(&mut self, function: Function, address: u32) -> Result<u32, TransportError>;

    /// Write a single 32-bit register at `function:address`.
    fn write32(
        &mut self,
        function: Function,
        address: u32,
        value: u32,
    ) -> Result<(), TransportError>;

    /// Read `buf.len()` bytes from `function:address` (auto-
    /// increment). The split into transport-sized bursts (gSPI
    /// F1 max 64 bytes, SDIO max 511 blocks of 64 bytes) is the
    /// adapter's responsibility.
    fn read_burst(
        &mut self,
        function: Function,
        address: u32,
        buf: &mut [u8],
    ) -> Result<(), TransportError>;

    /// Write `buf` at `function:address` (auto-increment).
    fn write_burst(
        &mut self,
        function: Function,
        address: u32,
        buf: &[u8],
    ) -> Result<(), TransportError>;
}

/// Packet FIFO operations required after firmware boot. These are separate
/// from incrementing register/RAM bursts: Linux brcmfmac uses fixed-address
/// `sdio_readsb` for F2 RX and incrementing writes for TX. A host adapter must implement actual
/// FIFO transactions and readiness detection before attaching a runtime.
pub trait PacketTransport: Transport + Send {
    /// A real AP producer's original fixed scope must reach every native
    /// COMMAND write after waits. Unknown adapters cannot fake this by
    /// checking a bool before their ordinary transmit operation.
    fn transmit_ap_packet(
        &mut self,
        _packet: &[u8],
        _original: &crate::brcmfmac::ap_scope::Capture,
    ) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }
    /// Same fixed Program boundary for serialized AP IOCTLs. A control
    /// request is neither a DATA grant nor source-only stop authorization.
    fn transmit_ap_control(
        &mut self,
        _packet: &[u8],
        _original: &crate::brcmfmac::ap_scope::Capture,
    ) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }
    /// Actual consumed native RX/control prefix, not a cached poll count.
    /// Unknown transports cannot provide a firmware-SME AP Idle receipt.
    fn completed_prefix(&mut self) -> Result<bool, TransportError> {
        Err(TransportError::NotReady)
    }
    /// Sealed native host/card plus original signed firmware selection.
    /// A raw receipt carries no live Runtime or AP/peer/key/port grant.
    fn ap_source(&self) -> Option<crate::brcmfmac::ap_source::Source> {
        None
    }
    /// Copy one complete SDPCM packet, including its 12-byte bus header.
    /// Zero means no packet is currently available. The adapter consumes
    /// physical bus padding but may include it in the returned byte count.
    fn receive_packet(&mut self, buffer: &mut [u8]) -> Result<usize, TransportError>;

    /// Synchronously copy one complete packet to F2. On return the adapter
    /// no longer borrows `packet`; it must not retain a pointer into it.
    fn transmit_packet(&mut self, packet: &[u8]) -> Result<(), TransportError>;

    /// Confirm the complete original transport generation stopped. The
    /// default has no proof. Success must include native MCU/MAC/card and
    /// original host/IRQ retirement, not just absence of borrowed PIO bytes.
    /// No reset/resume or physical board-power receipt follows.
    fn confirmed_stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }

    /// Linux `sdio.c::brcmf_sdio_bus_reset` prelude for a generation whose
    /// confirmed stop failed: unregister the card interrupt, remove the bus
    /// best-effort and power the host side off (the first half of
    /// `mmc_hw_reset`). Success is the host's own read-back receipt; only a
    /// reset authority may follow it. Transports without one refuse.
    fn stop_dead(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }

    /// Card-interrupt wake raised by the host's oneshot line (Linux
    /// `brcmf_sdiod_intr_register`); `None` keeps the polled service.
    fn interrupt(&self) -> Option<alloc::sync::Arc<crate::brcmfmac::irq::Signal>> {
        None
    }

    /// Every pending F1/F2 source has been serviced: re-enable delivery.
    fn interrupt_serviced(&mut self) {}

    /// A service pass found no work (`brcmf_sdio_bus_watchdog` idle path).
    fn idle(&mut self) {}

    /// System suspend of the bus with the dongle kept powered (Linux
    /// `brcmf_ops_sdio_suspend` keep-power branch). `wake`: WoWL is armed
    /// (`sdiodev->wowl_enabled`) and the bus must let the dongle wake the
    /// host. Buses that cannot keep the dongle powered refuse.
    fn suspend(&mut self, _wake: bool) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }

    /// Paired resume (`brcmf_ops_sdio_resume`). An error is terminal.
    fn resume(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }

    /// Linux `bus_if->wowl_supported` (`sdio.c::brcmf_sdio_probe_attach`).
    fn wowl_supported(&mut self) -> bool {
        false
    }
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_function_round_trip() -> TestResult {
        for (f, n) in [
            (Function::Bus, 0u8),
            (Function::Backplane, 1),
            (Function::Wlan, 2),
            (Function::Bt, 3),
        ] {
            if f.as_u8() != n {
                return TestResult::Fail("function enum mis-encoded");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/cyw43439/transport",
        smoke_function_round_trip
    );
}
