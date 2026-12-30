// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD FCH I2C controller — Synopsys DesignWare core, AMDI001x HID.
//!
//! Clean-room implementation. Public, non-GPL sources only:
//! - Synopsys "DW_apb_i2c Databook" product page (the databook itself
//!   is licensed; the register map is reproduced from the publicly
//!   available datasheet erratum + AMD PPR below).
//!   <https://www.synopsys.com/dw/ipdir.php?ds=dwc_i2c>
//! - AMD Family 17h Models 30h-3Fh PPR (Renoir / Picasso); the FCH
//!   I2C section confirms 133 MHz input clock and the four AMDI001x
//!   ACPI HIDs used for discovery.
//!   <https://www.amd.com/system/files/TechDocs/55922-A1_PUB.zip>
//! - I2C bus specification UM10204 rev 7.0 (NXP, public) for SCL
//!   timing constraints in HCNT / LCNT derivation.
//!   <https://www.nxp.com/docs/en/user-guide/UM10204.pdf>
//! - SMBus 3.2 specification (SBS-IF, public) for stop / arbitration
//!   semantics this driver mirrors.
//!   <http://smbus.org/specs/SMBus_3_2_20220112.pdf>
//!
//! What this driver does today:
//! - Discovers controllers via AML `_HID` (`AMDI0010 / AMDI0019 /
//!   AMDI0510 / AMD0010`) and `_CRS` (Memory32Fixed for MMIO,
//!   ExtendedIrq for the GSI).
//! - Maps the MMIO window directly via `MmioRegion { phys, len, kind:
//!   Mmio32 { prefetchable: false } }` — these are platform devices,
//!   not PCI BARs, so there's no `read_bar` round-trip; the physical
//!   base from `_CRS` is mapped with `ioremap(Device)` before probing;
//!   register access never depends on a low identity mapping.
//! - Allocates an IDT vector, installs a wake-the-task handler, and
//!   routes the GSI through the IOAPIC honouring ACPI flags.
//! - Programs the standard DW init sequence (disable, set timing
//!   constants for 100 kHz / 400 kHz, master 7-bit, restart enable,
//!   enable) on `start`. When any device on the bus declares a
//!   `ConnectionSpeed` in its `_CRS` `I2cSerialBus` descriptor,
//!   the counts are instead derived from the composed bus speed
//!   (#772, `crate::dw_speed`); with no declaration the fixed
//!   constants below remain, byte-for-byte.
//! - `transfer()` issues a sequence of I2cOp::Write / I2cOp::Read
//!   ops as one atomic bus transaction, terminating with STOP. Async
//!   wait-for-IRQ on TX_EMPTY / RX_FULL / TX_ABRT.
//!
//! Not yet:
//! - DMA mode (the FCH's I2C designware variant has DMA registers,
//!   but PIO is enough for keyboard/touchpad rates and matches what
//!   Linux's `i2c-designware-platdrv` defaults to).
//! - SMBus block / process-call protocols.
//! - 10-bit addressing (no PNP0C50 device this driver targets uses
//!   it; will go in when the first 10-bit child shows up).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_aml::resource::ResourceItem;
use narf_lib::mutex::Mutex as AsyncMutex;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_memory::PhysAddr;
use narf_power::runtime_pm::{RuntimePmDevice, SchedulerEnv};

use crate::amdpsp::{Arbitration, NotShared};
use crate::dw::{DwRegs, MmioDwRegs};
use crate::dw_pm::{self, AdapterSleep, DwPm, DwSleep, Power, Sharer};
use crate::{I2cBus, I2cError, I2cOp};

// ── ACPI HIDs we recognise ─────────────────────────────────────────
//
// NOT AMDI0005: that's the AMD Power Engine Plugin (PEP) at
//   \_SB.PEP, used for S0ix / modern standby — NOT an I2C
//   controller. Reverted from the match list in commit 3641727
//   after Renoir DSDT dump confirmed it.
// AMDI0010: Zen / Zen+ / early Zen2 (Stoney through Picasso).
// AMDI0019: Zen2 (Renoir / Lucienne) — the Zen2 laptop bring-up
//           target this driver was written against.
// AMDI0510: Some Zen3 SKUs (Cezanne).
// AMD0010: the same controller under the legacy non-prefixed ID some
//           firmware revisions use.
//
// Only the `dw_i2c_acpi_match` AMD ids (i2c-designware-platdrv.c).
// AMDI0011 is the MP2 I2C controller (i2c-amd-mp2-plat.c), and AMD0020 /
// AMDI0020 are DesignWare UARTs (8250_dw.c), so none of them is listed.
const AMD_FCH_HIDS: &[&str] = &["AMDI0010", "AMDI0019", "AMDI0510", "AMD0010"];

/// The one with `ARBITRATION_SEMAPHORE` in `dw_i2c_acpi_match`.
const PSP_SHARED_HID: &str = "AMDI0019";

// ── DW I2C register offsets ────────────────────────────────────────
const IC_CON: u64 = 0x00;
const IC_TAR: u64 = 0x04;
const IC_DATA_CMD: u64 = 0x10;
const IC_SS_SCL_HCNT: u64 = 0x14;
const IC_SS_SCL_LCNT: u64 = 0x18;
const IC_FS_SCL_HCNT: u64 = 0x1c;
const IC_FS_SCL_LCNT: u64 = 0x20;
const IC_INTR_MASK: u64 = 0x30;
const IC_RAW_INTR_STAT: u64 = 0x34;
const IC_RX_TL: u64 = 0x38;
const IC_TX_TL: u64 = 0x3c;
const IC_CLR_INTR: u64 = 0x40;
const IC_CLR_TX_ABRT: u64 = 0x54;
const IC_ENABLE: u64 = 0x6c;
const IC_STATUS: u64 = 0x70;
const IC_RXFLR: u64 = 0x78;
const IC_TX_ABRT_SOURCE: u64 = 0x80;
const IC_ENABLE_STATUS: u64 = 0x9c;
const IC_COMP_TYPE: u64 = 0xfc;

// ── IC_CON bits ────────────────────────────────────────────────────
const IC_CON_MASTER_MODE: u32 = 1 << 0;
const IC_CON_SPEED_FAST: u32 = 0b10 << 1; // 400 kHz
const IC_CON_IC_SLAVE_DISABLE: u32 = 1 << 6;
const IC_CON_RESTART_EN: u32 = 1 << 5;

// ── IC_DATA_CMD bits ───────────────────────────────────────────────
const DATA_CMD_READ: u32 = 1 << 8;
const DATA_CMD_STOP: u32 = 1 << 9;

// ── IC_RAW_INTR_STAT bits ──────────────────────────────────────────
const INTR_TX_ABRT: u32 = 1 << 6;

// ── IC_STATUS bits ─────────────────────────────────────────────────
const STATUS_ACTIVITY: u32 = 1 << 0;
const STATUS_TFNF: u32 = 1 << 1; // TX FIFO not full
const STATUS_TFE: u32 = 1 << 2; // TX FIFO empty
const STATUS_RFNE: u32 = 1 << 3; // RX FIFO not empty

// ── IC_COMP_TYPE expected value ────────────────────────────────────
//
// DesignWare components encode "DW_apb_i2c" as 0x44570140 in
// COMP_TYPE. AMD's FCH variant returns the same constant; if we
// read 0 the MMIO mapping is wrong and we bail rather than
// programming garbage.
const DW_COMP_TYPE_MAGIC: u32 = 0x4457_0140;

// ── DW_apb_i2c clock + timing constants ────────────────────────────
//
// DW core clocked at 133 MHz on Zen2 FCH (per AMD's PPR §13). The
// SS / FS HCNT / LCNT values below give nominal 100 kHz / 400 kHz
// SCL with a hold time inside the I2C v2.1 spec's worst case.
//
// Linux's i2c-designware uses the same constants when no ACPI
// `SSCN` / `FMCN` package overrides them; we take the same default.
const SS_HCNT: u32 = 0x01b0;
const SS_LCNT: u32 = 0x01fb;
const FS_HCNT: u32 = 0x002f;
const FS_LCNT: u32 = 0x006a;

/// DW core input clock on the FCH, in kHz: 133 MHz per the AMD
/// PPR cited in the module header. Only used to derive SCL
/// counts when a bus speed is declared via `_CRS` (#772); the
/// fixed constants above remain the no-declaration default.
const FCH_IC_CLK_KHZ: u32 = 133_000;

// ── Bus mutex timeout ──────────────────────────────────────────────
//
// Per-byte budget: a single 9-bit I2C frame at 100 kHz is ~90 µs;
// a typical HID descriptor read is ~30 bytes, so 10 ms covers the
// slowest realistic transfer with a wide margin. Beyond that the
// device is wedged and we'd rather raise Timeout than spin forever.
const TRANSFER_TIMEOUT_POLLS: u32 = 100_000;

/// One AMD FCH I2C controller. The MMIO region + IRQ vector are
/// owned by this struct for the lifetime of the registry entry; the
/// internal mutex serialises concurrent `transfer()` callers.
///
/// Generic over the register backend `R` (the `DwRegs` seam in
/// `crate::dw`): production uses `MmioDwRegs`; fixtures plug the
/// behavioural DW model so the transfer state machine can run
/// end-to-end without silicon (#1029).
pub struct AmdFchI2c<R = MmioDwRegs> {
    name: String,
    mmio_base: PhysAddr,
    mmio_len: u64,
    regs: R,
    /// `Some(v)` means an IDT vector + handler is installed and the
    /// transfer state machine awaits on `wait_for_irq(v)`. `None`
    /// means we couldn't allocate a vector or route the GSI; the
    /// state machine falls back to `yield_now()` polling.
    irq_vector: Option<u8>,
    /// Bus-wide async mutex — only one transfer in flight at a
    /// time. **Must be a `narf_lib::mutex::Mutex`, not an
    /// `IrqSafeSpinLock`**: `transfer()` awaits inside the
    /// critical section (`wait_until(...).await` for FIFO drain
    /// and STOP completion), and IrqSafeSpinLock disables IRQs
    /// while held — would deadlock the executor's timer/IRQ
    /// wakes during the await. See AGENTS.md "Sync → async
    /// bridge primitives" for the rule.
    bus: Arc<AsyncMutex<()>>,
    /// The PSP shares the bus (`AMDI0019`).
    arbitration: Option<Arc<Arbitration>>,
    /// Set true after `start()` programs the controller. Defends
    /// against transfers that race a not-yet-started bus.
    enabled: AtomicBool,
    /// Whether the system sleeps, which ends every transfer.
    sleep: AdapterSleep,
    /// The runtime power management, once the probe has set it up.
    runtime: OnceLock<TcbArc<RuntimePmDevice>>,
    /// Cached last target address so we skip the IC_TAR write when
    /// back-to-back transfers go to the same device — the DW core
    /// requires the controller to be disabled to update IC_TAR, so
    /// avoiding the write is meaningful for short HID reads.
    last_target: AtomicU8,
    /// Composed `_CRS` bus speed for this controller's bus
    /// (#772), set by probe via [`crate::dw_speed::bus_speed_hz`]
    /// before `enable()`. `None` = nothing on the bus declares a
    /// speed; `enable()` then programs the fixed default
    /// constants, exactly as before #772.
    bus_speed_hz: Option<u32>,
    /// The adapter's parent below `/sys/devices` (`adap->dev.parent`),
    /// set by probe from [`crate::adapter_parent::designware_parent`].
    parent: Option<String>,
}

impl<R> core::fmt::Debug for AmdFchI2c<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AmdFchI2c")
            .field("name", &self.name)
            .field("mmio_base", &self.mmio_base)
            .field("mmio_len", &self.mmio_len)
            .field("irq_vector", &self.irq_vector)
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .finish()
    }
}

impl AmdFchI2c<MmioDwRegs> {
    /// Construct a controller against an already-mapped MMIO region
    /// + IRQ vector. Used both by `probe_all` (real discovery) and by
    ///   the smoke tests (synthetic backing buffer instead of MMIO).
    pub fn new(name: String, regs: narf_bus::MmioRegion, irq_vector: Option<u8>) -> Self {
        Self::with_regs(
            name,
            regs.phys,
            regs.len,
            irq_vector,
            MmioDwRegs::new(&regs),
        )
    }
}

impl<R: DwRegs> AmdFchI2c<R> {
    /// Construct a controller over a caller-supplied register
    /// backend. This is the fixture seam (#1029): production goes
    /// through [`AmdFchI2c::new`], which builds the `MmioDwRegs`
    /// backend; smokes pass the behavioural DW model instead.
    /// `mmio_base` is retained for diagnostics + bounds assertions;
    /// all register traffic goes through `regs`.
    pub fn with_regs(
        name: String,
        mmio_base: PhysAddr,
        mmio_len: u64,
        irq_vector: Option<u8>,
        regs: R,
    ) -> Self {
        Self {
            name,
            mmio_base,
            mmio_len,
            regs,
            irq_vector,
            bus: Arc::new(AsyncMutex::new(())),
            arbitration: None,
            enabled: AtomicBool::new(false),
            sleep: AdapterSleep::new(),
            runtime: OnceLock::new(),
            last_target: AtomicU8::new(0xff), // 0xff = sentinel "no cached target"
            bus_speed_hz: None,
            parent: None,
        }
    }

    /// Record the composed `_CRS` bus speed for this controller's
    /// bus (#772). Probe calls this before `enable()`; `None`
    /// (the default) keeps the fixed-constant programming.
    pub fn set_bus_speed_hz(&mut self, speed_hz: Option<u32>) {
        self.bus_speed_hz = speed_hz;
    }

    /// The bus speed recorded by [`Self::set_bus_speed_hz`], for
    /// probe logging.
    pub fn bus_speed_hz(&self) -> Option<u32> {
        self.bus_speed_hz
    }

    /// Record the adapter's parent device, a path below `/sys/devices`
    /// (`adap->dev.parent = dev->dev` in `i2c_dw_probe`). Probe calls
    /// this before registering the adapter.
    pub fn set_sysfs_parent(&mut self, parent: Option<String>) {
        self.parent = parent;
    }

    /// Share the bus through what `make` builds for its mutex.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn share_for_test(
        &mut self,
        make: impl FnOnce(&Arc<AsyncMutex<()>>) -> Arc<Arbitration>,
    ) -> Arc<Arbitration> {
        let arbitration = make(&self.bus);
        self.arbitration = Some(arbitration.clone());
        arbitration
    }

    #[inline]
    unsafe fn read32(&self, off: u64) -> u32 {
        debug_assert!(off + 4 <= self.mmio_len);
        // SAFETY: caller holds bus lock or this is a single-thread
        // probe path; offset bounds-checked above, and the backend
        // upholds the DwRegs contract for the window.
        unsafe { self.regs.read32(off) }
    }

    #[inline]
    unsafe fn write32(&self, off: u64, val: u32) {
        debug_assert!(off + 4 <= self.mmio_len);
        // SAFETY: same.
        unsafe { self.regs.write32(off, val) }
    }

    /// Read IC_COMP_TYPE and confirm we're talking to a DW I2C IP.
    /// Catches the "MMIO mapped but pointing at the wrong device"
    /// failure mode early — far cheaper to abort here than to chase
    /// a SCL stall later.
    pub fn probe_component_type(&self) -> Result<(), I2cError> {
        // SAFETY: probe-time, exclusive access to the MMIO window
        // (no transfers in flight before start()).
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let ct = unsafe { self.read32(IC_COMP_TYPE) };
        if ct == DW_COMP_TYPE_MAGIC {
            Ok(())
        } else {
            Err(I2cError::BadHardware)
        }
    }

    /// Program the controller as a 7-bit master with restart
    /// enabled. Must be called once before the first `transfer`.
    /// Idempotent — repeated calls reprogram the same values.
    ///
    /// Timing: when probe recorded a composed `_CRS` bus speed
    /// ([`Self::set_bus_speed_hz`], #772), the SCL counts are
    /// derived from it at the FCH input clock via
    /// [`crate::dw_speed::timings_for`] and `IC_CON.SPEED` selects
    /// the composed mode; otherwise the fixed 400 kHz constants
    /// are programmed, byte-for-byte the pre-#772 behaviour.
    pub fn enable(&self) -> Result<(), I2cError> {
        let (speed_bits, ss_hcnt, ss_lcnt, fs_hcnt, fs_lcnt) = match self.bus_speed_hz {
            Some(hz) => {
                let t = crate::dw_speed::timings_for(FCH_IC_CLK_KHZ, hz);
                (
                    t.mode.ic_con_speed_bits(),
                    t.ss_hcnt,
                    t.ss_lcnt,
                    t.fs_hcnt,
                    t.fs_lcnt,
                )
            }
            None => (IC_CON_SPEED_FAST, SS_HCNT, SS_LCNT, FS_HCNT, FS_LCNT),
        };
        // Disable first — IC_CON / IC_TAR / IC_*CNT are write-locked
        // while ENABLE=1.
        // SAFETY: bus mutex held externally during start; here the
        // probe sequence runs serially before any transfer.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.write32(IC_ENABLE, 0);
            // Wait for ENABLE_STATUS bit 0 to clear so the disable
            // takes effect before we touch the locked regs.
            for _ in 0..1000 {
                if self.read32(IC_ENABLE_STATUS) & 1 == 0 {
                    break;
                }
            }
            self.write32(
                IC_CON,
                IC_CON_MASTER_MODE | speed_bits | IC_CON_IC_SLAVE_DISABLE | IC_CON_RESTART_EN,
            );
            self.write32(IC_SS_SCL_HCNT, ss_hcnt);
            self.write32(IC_SS_SCL_LCNT, ss_lcnt);
            self.write32(IC_FS_SCL_HCNT, fs_hcnt);
            self.write32(IC_FS_SCL_LCNT, fs_lcnt);
            self.write32(IC_RX_TL, 0); // wake on first byte
            self.write32(IC_TX_TL, 0); // wake when FIFO drains
            self.write32(IC_INTR_MASK, 0); // mask all — driver polls/clears
                                           // Clear any pending interrupts left by firmware probes.
            let _ = self.read32(IC_CLR_INTR);
            self.write32(IC_ENABLE, 1);
        }
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    /// Disable the controller. Quiesce path.
    pub fn disable(&self) {
        // SAFETY: caller responsible for serialising vs. transfers.
        unsafe {
            self.write32(IC_ENABLE, 0);
        }
        self.enabled.store(false, Ordering::Release);
    }

    /// Set the target address. Must be called with the controller
    /// disabled (IC_TAR is write-locked while ENABLE=1). DW datasheet
    /// §3.10.5.
    fn program_target(&self, addr: u8) {
        // SAFETY: caller holds the bus mutex.
        unsafe {
            self.write32(IC_ENABLE, 0);
            for _ in 0..1000 {
                if self.read32(IC_ENABLE_STATUS) & 1 == 0 {
                    break;
                }
            }
            self.write32(IC_TAR, (addr as u32) & 0x7f);
            self.write32(IC_ENABLE, 1);
        }
        self.last_target.store(addr, Ordering::Release);
    }

    /// Drain TX_ABRT_SOURCE into an Abort error and clear it. The DW
    /// controller stops further transfers until TX_ABRT is cleared.
    fn check_abort(&self) -> Result<(), I2cError> {
        // SAFETY: bus mutex held.
        let raw = unsafe { self.read32(IC_RAW_INTR_STAT) };
        if raw & INTR_TX_ABRT != 0 {
            // SAFETY: same.
            let src = unsafe { self.read32(IC_TX_ABRT_SOURCE) };
            // Clear by reading IC_CLR_TX_ABRT.
            // SAFETY: same.
            let _ = unsafe { self.read32(IC_CLR_TX_ABRT) };
            // Bit 0..6 of TX_ABRT_SOURCE is "7-bit address noack" /
            // "10bit addr1 noack" / "10bit addr2 noack" / "txdata
            // noack" / "gcall noack" / "gcall read" / "high speed
            // ack" — bits 0/3 are NACK conditions; surface them
            // distinctly so client drivers can probe-without-error.
            if src & 0b1001 != 0 {
                Err(I2cError::Nack)
            } else if src & (1 << 12) != 0 {
                Err(I2cError::ArbLost)
            } else {
                Err(I2cError::Abort(src))
            }
        } else {
            Ok(())
        }
    }
}

impl<R: DwRegs> DwSleep for AmdFchI2c<R> {
    fn bus(&self) -> &AsyncMutex<()> {
        &self.bus
    }
    fn sleep(&self) -> &AdapterSleep {
        &self.sleep
    }
    fn runtime(&self) -> &OnceLock<TcbArc<RuntimePmDevice>> {
        &self.runtime
    }
    fn sharer(&self) -> Option<Sharer<'_>> {
        self.arbitration.as_deref().map(Sharer::Psp)
    }
    fn stop(&self) {
        dw_pm::disable(&self.regs);
    }
    fn start(&self) -> Result<(), I2cError> {
        self.last_target.store(0xff, Ordering::Release);
        dw_pm::wait_powered(|| self.probe_component_type())?;
        self.enable()
    }
}

#[async_trait]
impl<R: DwRegs> I2cBus for AmdFchI2c<R> {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(I2cError::BadHardware);
        }
        self.sleep.check(&self.name)?;
        let _active = dw_pm::active(self).await?;
        // Take the bus async-mutex. The guard lives across the
        // .await calls below (FIFO-drain wait_until, STOP wait);
        // narf_lib::mutex::Mutex is the right primitive because
        // it doesn't disable IRQs and so the executor can deliver
        // wakes while we're parked. An IrqSafeSpinLock here would
        // deadlock the executor's timer/IRQ delivery during await.
        let _bus_guard = self.bus.lock().await;
        self.sleep.check(&self.name)?;
        if let Some(arbitration) = &self.arbitration {
            arbitration.take_for_a_while().await;
        }

        // Reprogram IC_TAR only if the target changed since last
        // transfer — IC_TAR writes require disable/enable, which is
        // ~µs and observable under fast HID polling.
        if self.last_target.load(Ordering::Acquire) != addr {
            self.program_target(addr);
        }

        let total_ops = ops.len();
        for (i, op) in ops.iter_mut().enumerate() {
            let is_last = i + 1 == total_ops;
            match op {
                I2cOp::Write(data) => {
                    let len = data.len();
                    for (j, &byte) in data.iter().enumerate() {
                        let last_byte = j + 1 == len;
                        let mut cmd = byte as u32;
                        if is_last && last_byte {
                            cmd |= DATA_CMD_STOP;
                        }
                        // Wait for FIFO space, with abort + timeout
                        // surveillance. Drops the bus_guard inline?
                        // No — we keep it. The DW controller drains
                        // its TX FIFO autonomously; the loop body
                        // doesn't need to release the spinlock to
                        // make progress.
                        wait_until(
                            || {
                                self.check_abort()?;
                                // SAFETY: bus mutex held.
                                Ok(unsafe { self.read32(IC_STATUS) } & STATUS_TFNF != 0)
                            },
                            TRANSFER_TIMEOUT_POLLS,
                        )
                        .await?;
                        // SAFETY: bus mutex held.
                        unsafe {
                            self.write32(IC_DATA_CMD, cmd);
                        }
                    }
                }
                I2cOp::Read(buf) => {
                    let len = buf.len();
                    // Issue read commands first, then drain RX. The
                    // DW core's RX FIFO is 16-deep on the AMD FCH;
                    // for typical HID descriptor reads (30 bytes)
                    // that means we issue in two chunks.
                    let mut issued = 0usize;
                    let mut received = 0usize;
                    while received < len {
                        // Issue as many reads as TX_FIFO will hold,
                        // then drain RX before issuing more.
                        while issued < len {
                            // SAFETY: bus mutex held.
                            let tfnf = unsafe { self.read32(IC_STATUS) } & STATUS_TFNF != 0;
                            if !tfnf {
                                break;
                            }
                            let last_byte = issued + 1 == len;
                            let mut cmd = DATA_CMD_READ;
                            if is_last && last_byte {
                                cmd |= DATA_CMD_STOP;
                            }
                            // SAFETY: bus mutex held.
                            unsafe {
                                self.write32(IC_DATA_CMD, cmd);
                            }
                            issued += 1;
                        }
                        // Wait for at least one byte in RX FIFO.
                        wait_until(
                            || {
                                self.check_abort()?;
                                // SAFETY: bus mutex held.
                                Ok(unsafe { self.read32(IC_STATUS) } & STATUS_RFNE != 0)
                            },
                            TRANSFER_TIMEOUT_POLLS,
                        )
                        .await?;
                        // SAFETY: bus mutex held.
                        let avail = unsafe { self.read32(IC_RXFLR) } as usize;
                        let take = avail.min(len - received);
                        for _ in 0..take {
                            // SAFETY: bus mutex held.
                            buf[received] = unsafe { self.read32(IC_DATA_CMD) } as u8;
                            received += 1;
                        }
                    }
                }
            }
        }

        // Wait for STOP to actually go on the wire.
        wait_until(
            || {
                self.check_abort()?;
                // SAFETY: bus mutex held.
                let st = unsafe { self.read32(IC_STATUS) };
                Ok(st & STATUS_ACTIVITY == 0 && st & STATUS_TFE != 0)
            },
            TRANSFER_TIMEOUT_POLLS,
        )
        .await?;

        // Final abort check — covers a NACK that landed on the very
        // last byte after STOP cleared ACTIVITY.
        self.check_abort()?;
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// The controller's ACPI node, which the probe uses as the registry
    /// key: `i2c_dw_probe` sets it as the adapter's node (`device_set_node`).
    fn acpi_companion(&self) -> Option<String> {
        Some(self.name.clone())
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    /// `i2c_dw_probe_master` leaves `adap->name` empty, so
    /// `i2c_dw_probe` names it "Synopsys DesignWare I2C adapter"; the
    /// registry key stays the ACPI path.
    fn adapter_name(&self) -> &str {
        "Synopsys DesignWare I2C adapter"
    }
}

/// Polling helper — yields to the scheduler between iterations so
/// we don't starve other tasks while waiting for the FIFO. Returns
/// `Err(Timeout)` when the budget is exhausted.
async fn wait_until<F>(mut cond: F, max_polls: u32) -> Result<(), I2cError>
where
    F: FnMut() -> Result<bool, I2cError>,
{
    for _ in 0..max_polls {
        if cond()? {
            return Ok(());
        }
        narf_scheduler::yield_now().await;
    }
    Err(I2cError::Timeout)
}

// ── Discovery ──────────────────────────────────────────────────────

/// One controller's _CRS-decoded resources.
#[derive(Debug, Clone)]
struct CtrlResources {
    mmio_base: u64,
    mmio_len: u64,
    /// GSI of the controller's interrupt line. None when _CRS didn't
    /// surface an ExtendedIrq descriptor — driver runs in polled mode.
    gsi: Option<u32>,
    irq_flags: u8,
}

/// Decode `_CRS` for a controller node into the resources we need.
/// Returns None if no MMIO descriptor is present (the controller
/// can't be driven without one).
fn decode_ctrl_crs(path: &str) -> Option<CtrlResources> {
    use core::fmt::Write;
    let items = match narf_aml::prt_crs::evaluate_crs_for(path) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  amd-fch-i2c: {} _CRS eval failed: {:?}",
                path,
                e
            );
            return None;
        }
    };
    let n_items = items.len();
    let mut mmio: Option<(u64, u64)> = None;
    let mut gsi: Option<u32> = None;
    let mut irq_flags: u8 = 0;
    for item in items {
        match item {
            ResourceItem::Memory32Fixed { base, length, .. } => {
                if mmio.is_none() {
                    mmio = Some((base as u64, length as u64));
                }
            }
            ResourceItem::Memory32 { min, length, .. } => {
                if mmio.is_none() {
                    mmio = Some((min as u64, length as u64));
                }
            }
            ResourceItem::AddressSpace32 {
                kind: 0,
                min,
                length,
                ..
            } => {
                // kind 0 = memory range
                if mmio.is_none() {
                    mmio = Some((min as u64, length as u64));
                }
            }
            ResourceItem::AddressSpace64 {
                kind: 0,
                min,
                length,
                ..
            } => {
                if mmio.is_none() {
                    mmio = Some((min, length));
                }
            }
            ResourceItem::ExtendedIrq { flags, gsis } => {
                if let Some(&g) = gsis.first() {
                    gsi = Some(g);
                    irq_flags = flags;
                }
            }
            _ => {}
        }
    }
    let (mmio_base, mmio_len) = match mmio {
        Some(m) => m,
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  amd-fch-i2c: {} _CRS had {} item(s) but no memory range — \
                 cannot map BAR",
                path,
                n_items
            );
            return None;
        }
    };
    Some(CtrlResources {
        mmio_base,
        mmio_len,
        gsi,
        irq_flags,
    })
}

/// Walk every AMDI001x device in the AML namespace, decode its _CRS,
/// instantiate + register a driver per controller. Returns the count
/// of controllers successfully registered (zero is the normal answer
/// on non-AMD hardware and is not an error).
pub fn probe_all() -> usize {
    use core::fmt::Write;
    let mut count = 0usize;
    let mut total_found = 0usize;
    for &hid in AMD_FCH_HIDS {
        for node in narf_aml::find_all_devices_by_hid(hid) {
            total_found += 1;
            let _ = writeln!(
                narf_console::Writer,
                "  amd-fch-i2c: probing {} (HID={})",
                node.path,
                hid
            );
            if probe_one(hid, &node.path).is_some() {
                count += 1;
            }
        }
    }
    let waiting = DEFERRED.0.lock().clone();
    for path in &waiting {
        let _ = writeln!(
            narf_console::Writer,
            "  amd-fch-i2c: {path} waits for the PSP that shares its bus"
        );
    }
    if total_found > 0 && count == 0 && waiting.is_empty() {
        let _ = writeln!(
            narf_console::Writer,
            "  amd-fch-i2c: {} AMDI device(s) found in DSDT but none brought up — \
             check _CRS decode (no memory range?) or probe failure above",
            total_found
        );
    }
    count
}

/// The controllers whose probe waits for another device (`-EPROBE_DEFER`), by
/// their ACPI path.
struct Deferred(IrqSafeSpinLock<Vec<String>>);

static DEFERRED: Deferred = Deferred(IrqSafeSpinLock::new(Vec::new()));

impl Deferred {
    fn add(&self, path: &str) {
        self.0.lock().push(path.to_string());
    }

    /// `deferred_probe_work_func`: offer each one again. A probe that still has to
    /// wait adds its controller again. Returns how many bound.
    fn retry(&self, probe: impl Fn(&str) -> bool) -> usize {
        let waiting = core::mem::take(&mut *self.0.lock());
        waiting.iter().filter(|path| probe(path)).count()
    }
}

/// Probe the controllers that wait again: another device got its driver
/// (`driver_deferred_probe_trigger`).
pub(crate) fn probe_deferred() -> usize {
    let bound = DEFERRED.retry(|path| probe_one(PSP_SHARED_HID, path).is_some());
    if bound > 0 {
        narf_aml::oregion::set_gsb_dispatcher(crate::gsb::dispatch);
    }
    bound
}

fn probe_one(hid: &str, path: &str) -> Option<()> {
    use core::fmt::Write;

    // Select only this driver-owned ACPI device. Copy its own scalar Name
    // assignments before _CRS, then admit only present/enabled hardware.
    if let Err(error) = narf_aml::prepare_device_names(path) {
        let _ = writeln!(
            narf_console::Writer,
            "  platform: {path} Name preparation failed: {error:?}"
        );
        return None;
    }
    match narf_aml::device_status(path) {
        Ok(status) if status & 3 == 3 => {}
        Ok(_) => return None,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  platform: {path} _STA failed: {error:?}"
            );
            return None;
        }
    }
    let res = decode_ctrl_crs(path)?;
    // The low identity map is gone before Device initcalls. Map the
    // complete firmware-owned controller window as device memory first.
    if res.mmio_base % 4 != 0 || res.mmio_len < IC_COMP_TYPE + 4 {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c: {path} invalid MMIO range {:#x}+{:#x}",
            res.mmio_base,
            res.mmio_len
        );
        return None;
    }
    // i2c_dw_probe_lock_support, before anything that a second probe would do
    // again.
    let bus = Arc::new(AsyncMutex::new(()));
    let arbitration = if hid == PSP_SHARED_HID {
        match crate::amdpsp::probe(path, &bus) {
            Ok(arbitration) => Some(arbitration),
            Err(NotShared::NoPsp) => {
                DEFERRED.add(path);
                return None;
            }
            Err(NotShared::Taken) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  amd-fch-i2c: {path}: the PSP shares another bus already"
                );
                return None;
            }
        }
    } else {
        None
    };
    // SAFETY: this serial platform probe owns the controller's CRS window;
    // the mapping covers every driver register and remains cache-owned.
    let claim = match unsafe { narf_bus::claim_mmio(res.mmio_base, res.mmio_len, path) } {
        Ok(claim) => claim,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c: {path} MMIO mapping failed: {error:?}"
            );
            return None;
        }
    };
    let mapping = claim.region();

    // The ACPI PM domain powers the device on before the probe.
    let power = Power::acpi(path);
    power.up();

    // Try to allocate + route an IRQ vector. Failure is non-fatal —
    // the driver falls back to polling.
    let irq_vec = res.gsi.and_then(|gsi| try_route_irq(gsi, res.irq_flags));

    let mut driver = AmdFchI2c::with_regs(
        path.to_string(),
        mapping.phys,
        mapping.len,
        irq_vec,
        MmioDwRegs::new(&mapping),
    );
    // #772: compose the bus speed from the _CRS ConnectionSpeed
    // of every device attached to this controller (slowest wins,
    // Linux i2c_acpi_find_bus_speed semantics). None = nothing
    // declares a speed; enable() keeps its fixed defaults.
    driver.set_bus_speed_hz(crate::dw_speed::bus_speed_hz(path));
    let bus_speed = driver.bus_speed_hz();

    driver.bus = bus;
    driver.arbitration = arbitration;
    let up = narf_scheduler::block_on_spin(dw_pm::with_lock(&driver, || {
        driver.probe_component_type().map_err(|e| ("probe", e))?;
        driver.enable().map_err(|e| ("enable", e))
    }))
    .unwrap_or_else(|e| Err(("bus", e)));
    if let Err((step, e)) = up {
        let _ = writeln!(
            narf_console::Writer,
            "  amd-fch-i2c: {} {} failed ({:?}) at {:#x}",
            path,
            step,
            e,
            res.mmio_base
        );
        return None;
    }

    // i2c_dw_probe: `adap->dev.parent = dev->dev`, the controller's
    // platform device.
    driver.set_sysfs_parent(crate::adapter_parent::designware_parent(hid, path));
    claim.keep();
    let driver = Arc::new(driver);
    let rpm = dw_pm::enable_runtime(path, &driver, &power, TcbArc::new(SchedulerEnv));
    dw_pm::publish_runtime(driver.parent.as_deref(), &rpm);
    let registered = crate::registry::register_unique(driver.clone());
    let pm = TcbArc::new(DwPm {
        controller: driver,
        power,
        smart_suspend: true,
        direct_complete: false,
        noirq: false,
    });
    narf_power::device_pm::register_device_pm_ops(path, pm.clone());
    DwPm::register_async(&pm, path);
    let _ = rpm.put();
    let _ = writeln!(
        narf_console::Writer,
        "  amd-fch-i2c: {} mmio={:#x}+{:#x} irq=GSI{}->v{} bus-speed={}",
        path,
        res.mmio_base,
        res.mmio_len,
        res.gsi
            .map(|g| format!("{}", g))
            .unwrap_or_else(|| "?".into()),
        irq_vec
            .map(|v| format!("{}", v))
            .unwrap_or_else(|| "polled".into()),
        bus_speed
            .map(|hz| format!("{}Hz (_CRS)", hz))
            .unwrap_or_else(|| "default".to_string()),
    );
    let _ = registered; // returned for the unique-merge case; we don't need it here
    Some(())
}

#[cfg(target_arch = "x86_64")]
fn try_route_irq(gsi: u32, acpi_flags: u8) -> Option<u8> {
    let v = narf_interrupts::vector::alloc().ok()?;
    // ExtendedIrq flags: bit1 is edge(1)/level(0), bit2 active-low.
    // These are not the small IRQ descriptor's bit positions.
    let pol = if acpi_flags & (1 << 2) != 0 {
        narf_acpi::ioapic::POLARITY_LOW
    } else {
        narf_acpi::ioapic::POLARITY_HIGH
    };
    let trig = if acpi_flags & (1 << 1) == 0 {
        narf_acpi::ioapic::TRIGGER_LEVEL
    } else {
        narf_acpi::ioapic::TRIGGER_EDGE
    };
    // Synchronous handler: bump the dispatch fire-count + wake any
    // task awaiting on this vector. Wired by `install` below.
    let action = narf_interrupts::IrqAction {
        name: "amd-fch-i2c",
        cookie: 0,
        handler: noop_irq,
        domain: narf_lib::id::DomainId::DRIVER_3,
    };
    action.install(v);
    // SAFETY: vector + handler installed before unmask.
    if unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, v, 0, pol | trig) } {
        Some(v)
    } else {
        action.remove(v);
        let _ = narf_interrupts::vector::free(v);
        None
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn try_route_irq(_gsi: u32, _acpi_flags: u8) -> Option<u8> {
    None
}

/// IDT vector handler. The dispatch layer already bumps fire_count +
/// wakes the registered waker before invoking this; the body is a
/// no-op because the transfer state machine reads IC_RAW_INTR_STAT
/// directly to decide its next FIFO move.
#[cfg(target_arch = "x86_64")]
fn noop_irq(_cookie: u64) -> narf_interrupts::IrqStatus {
    narf_interrupts::IrqStatus::Handled
}

/// Test-only: list the HIDs we recognise. Used by smokes that want
/// to assert the AMDI0019 (Zen2 bring-up target) stays in the list.
#[doc(hidden)]
pub fn recognised_hids() -> &'static [&'static str] {
    AMD_FCH_HIDS
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A controller whose probe has to wait is offered again until it binds.
    fn smoke_deferred_controller_is_probed_again() -> TestResult {
        let deferred = Deferred(IrqSafeSpinLock::new(Vec::new()));
        deferred.add("I2CA");
        deferred.add("I2CB");
        let first = deferred.retry(|path| {
            let binds = path == "I2CA";
            if !binds {
                deferred.add(path);
            }
            binds
        });
        if first != 1 || *deferred.0.lock() != ["I2CB"] {
            return TestResult::Fail("a controller that still waits was forgotten");
        }
        if deferred.retry(|_| true) != 1 || deferred.retry(|_| true) != 0 {
            return TestResult::Fail("a controller that bound was offered again");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-i2c", smoke_deferred_controller_is_probed_again);
}
