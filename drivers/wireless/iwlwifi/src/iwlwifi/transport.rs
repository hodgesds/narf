// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! iwlwifi PCIe transport — BAR0 MMIO programming for gen2
//! direct-DMA section loads and gen3 IML / context-info-v2 boot.
//!
//! The retained AX200/AX201 API77 boot owner uses `context_v1`,
//! `gen2_prepare`, and `runtime`; it does not call the older FH
//! section-loader helpers below. Those helpers remain unactivated.
//!
//! The older loader descriptions are:
//!
//! - **gen2** (AX200/AX201): driver iterates each section in the
//!   firmware's INIT image then RUNTIME image, programs the FH
//!   service channel to DMA `(host_phys, len, dest)` into
//!   device-internal SRAM, and waits for the FH IRQ. After all
//!   sections land, host signals "done" via the GIO register +
//!   clears `CSR_RESET.NEVO_RESET` to release the embedded CPU.
//!
//! - **gen3** (AX210/AX211/BE200): driver builds three DMA-
//!   coherent regions (context-info, prph-scratch, prph-info),
//!   stages the IML bootstrap blob, points the device at them
//!   via `CSR_CTXT_INFO_ADDR` + `CSR_IML_DATA_ADDR`, and sets
//!   `CSR_AUTO_FUNC_BOOT_ENA` in `CSR_CTXT_INFO_BOOT_CTRL`. The
//!   device's ROM boots IML; IML pulls sections from the
//!   context-info-described host memory.
//!
//! ## Scope
//!
//! - `IwlMmio` trait abstracting BAR0 read/write so the loader is
//!   testable against a mock.
//! - `apm_init`: power-up + clock-ready handshake.
//! - PRPH indirect access via `HBUS_TARG_PRPH_*`.
//! - gen2 section loader (`load_section_gen2`,
//!   `load_image_gen2`).
//! - gen3 context-info-v2 structures (`CtxtInfoV2`,
//!   `PrphScratch`).
//! - gen3 boot kick (`boot_gen3`).
//! - ALIVE-wait scaffold (`wait_alive` polls the IRQ-driven
//!   notification via an `AliveSink` shim).
//!
//! ## Caveats — no hardware to test against
//!
//! Every offset + bit + structure layout here is sourced from
//! the Linux iwlwifi tree (kernel 6.10+). The code compiles
//! and exercises clean against the mock MMIO in
//! `mod tests`. Real-HW iteration on the actual section-load
//! timing, CPU1/CPU2 separator behaviour, paging block handling,
//! and the precise sequencing of `CSR_RESET` releases is
//! deferred until someone is at a laptop with one of these
//! chips. The structural code lands so that follow-on work is
//! a delta on top, not a rewrite.

#![allow(dead_code)]

extern crate alloc;

#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, Ordering};

use super::regs::{self, csr_gp_cntrl, csr_int, csr_reset};
use super::{FwSection, ParsedUcode, CPU1_CPU2_SEPARATOR, PAGING_SEPARATOR};
use narf_bus;

// ── MMIO trait ─────────────────────────────────────────────────────

/// 32-bit MMIO surface. Plugged in by the PCIe-attach glue so
/// the loader code is testable against a mock without real HW.
/// Same shape as `amdgpu_psp::PspMmio` and `amdgpu_smu::SmuMmio`.
pub trait IwlMmio {
    fn authorized(&self) -> bool {
        true
    }
    fn read(&mut self, offset: u32) -> u32;
    fn write(&mut self, offset: u32, value: u32);
    /// Write one byte of a 32-bit CSR word (read-modify-write).
    /// The live BAR mapping only admits aligned dwords, and Linux's
    /// byte-wide CSR writes (e.g. `CSR_INT_PERIODIC_REG`, the second
    /// byte of `CSR_INT_COALESCING`) have no dword equivalent; the
    /// other bytes of the word are preserved. A `u32::MAX` read is
    /// the device-gone sentinel — the word is left untouched.
    fn write8(&mut self, offset: u32, value: u8) {
        let word = offset & !3;
        let shift = (offset & 3) * 8;
        let old = self.read(word);
        if old == u32::MAX {
            return;
        }
        self.write(word, (old & !(0xff << shift)) | (u32::from(value) << shift));
    }
}

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// `MAC_CLOCK_READY` never asserted after `MAC_INIT`. Device
    /// likely in a worse-than-reset state (powered off / PCIe
    /// link down / RFKILL latch).
    ApmTimeout,
    /// FH service-channel DMA didn't complete (no FH_RX_TX
    /// interrupt) within the section budget.
    SectionLoadTimeout,
    /// IML kick didn't pull the device into ALIVE within the
    /// 2-second window.
    AliveTimeout,
    /// gen3 only — the firmware blob didn't contain an IML
    /// section.
    NoIml,
    /// Generic catch-all for an MMIO read that returned the
    /// "device fell off the bus" sentinel (0xFFFFFFFF on every
    /// register).
    DeviceGone,
}

// ── PRPH indirect access ───────────────────────────────────────────

/// Read a PRPH register via the HBUS target-address indirection.
pub fn prph_read<M: IwlMmio>(mmio: &mut M, addr: u32) -> u32 {
    mmio.write(regs::HBUS_TARG_PRPH_RADDR, (addr & 0x000f_ffff) | (3 << 24));
    // Linux inserts a small delay loop here ("PRPH read must be
    // staged"); we mirror with a 1-tick compiler_fence pair so a
    // future MMIO ordering audit can find the site.
    compiler_fence(Ordering::SeqCst);
    mmio.read(regs::HBUS_TARG_PRPH_RDAT)
}

/// Write a PRPH register via the HBUS target-address indirection.
pub fn prph_write<M: IwlMmio>(mmio: &mut M, addr: u32, value: u32) {
    mmio.write(regs::HBUS_TARG_PRPH_WADDR, (addr & 0x000f_ffff) | (3 << 24));
    compiler_fence(Ordering::SeqCst);
    mmio.write(regs::HBUS_TARG_PRPH_WDAT, value);
}

/// AX210+ uses a 24-bit peripheral address. Bits 24..25 encode the
/// transfer width minus one: omitting 3<<24 issues a byte access and
/// silently drops the PNVM doorbell bit at bit 20.
pub fn prph_write_ax210<M: IwlMmio>(mmio: &mut M, addr: u32, value: u32) {
    mmio.write(regs::HBUS_TARG_PRPH_WADDR, (addr & 0x00ff_ffff) | (3 << 24));
    compiler_fence(Ordering::SeqCst);
    mmio.write(regs::HBUS_TARG_PRPH_WDAT, value);
}

// ── Interrupt coalescing ──────────────────────────────────────────

/// Program the host interrupt-coalescing timer to Linux's default
/// (`IWL_HOST_INT_TIMEOUT_DEF`, 0x40 = 2048 usec). Mirrors
/// `iwl_pcie_gen2_rx_init` (`pcie/rx.c:1190-1193`): the write happens
/// at RX init, before the RX queue is published, so the device
/// batches interrupts from the first completion.
///
/// Linux writes the timeout with a byte access
/// (`iwl_trans_pcie_write8`); NARF's MMIO surface is dword-only,
/// so this reads the register first and replaces only the low byte,
/// preserving the upper bytes (including `OPER_MODE`, bit 31) and
/// whatever reset default the device came up with. Returns the
/// pre-write register value so the reset default is observable to
/// the caller instead of assumed.
pub fn program_int_coalescing<M: IwlMmio>(mmio: &mut M) -> u32 {
    let current = mmio.read(regs::CSR_INT_COALESCING);
    mmio.write(
        regs::CSR_INT_COALESCING,
        (current & !0xff) | u32::from(regs::csr_int_coalescing::TIMEOUT_DEF),
    );
    current
}

// ── APM init — common prologue ─────────────────────────────────────

/// Bring the device out of low-power, request the MAC clock, and
/// poll for ready. Mirrors `iwl_pcie_apm_init` in
/// `pcie/gen1_2/trans.c`. Called once per probe before either
/// section-load path.
///
/// Returns `Err(ApmTimeout)` if `MAC_CLOCK_READY` doesn't assert
/// within the polling budget (Linux's deadline = 100 ms; we use
/// 25,000 iterations of a single MMIO read ≈ 25 ms on real silicon
/// at ~1 µs per read, with explicit `responsive_spin_until` left
/// for the wired-in production path).
pub fn apm_init<M: IwlMmio>(mmio: &mut M) -> Result<(), TransportError> {
    // Step 1: ask for the MAC clock.
    let cur = mmio.read(regs::CSR_GP_CNTRL);
    mmio.write(regs::CSR_GP_CNTRL, cur | csr_gp_cntrl::MAC_INIT);

    // Step 2: poll for MAC_CLOCK_READY.
    for _ in 0..25_000u32 {
        let v = mmio.read(regs::CSR_GP_CNTRL);
        if v == 0xFFFF_FFFF {
            return Err(TransportError::DeviceGone);
        }
        if v & csr_gp_cntrl::MAC_CLOCK_READY != 0 {
            // Step 3: unmask the essential interrupts. Driver
            // writes `CSR_INI_SET_MASK` so HW_ERR / SW_ERR /
            // RF_KILL / CT_KILL / ALIVE etc. fire.
            mmio.write(regs::CSR_INT_MASK, regs::CSR_INI_SET_MASK);
            // Step 4: program the platform-fixed config bits.
            mmio.write(
                regs::CSR_HW_IF_CONFIG_REG,
                regs::csr_hw_if_config::NIC_READY,
            );
            return Ok(());
        }
    }
    Err(TransportError::ApmTimeout)
}

// ── gen2 — direct-DMA section loader ───────────────────────────────

/// One section to load. Caller has copied the SEC_INIT/SEC_RT
/// payload into a DMA-coherent host region at `host_phys` (length
/// in `bytes`) and tells us the device-internal SRAM destination.
#[derive(Copy, Clone, Debug)]
pub struct PreparedSection {
    /// Destination address in device SRAM. Comes from the section
    /// TLV's `dest_offset` field.
    pub dest_offset: u32,
    /// Host phys (after `dma_alloc_coherent` upstream).
    pub host_phys: u64,
    /// Section size in bytes.
    pub bytes: u32,
}

/// DMA one section through the FH service channel. Mirrors
/// `iwl_pcie_load_firmware_chunk_fh`.
///
/// Sequence per `pcie/gen1_2/trans.c::load_firmware_chunk_fh`:
///   1. Pause the channel (write 0 to TX_CONFIG_REG).
///   2. Toggle LMPM_CHICK when dest falls in extended SRAM.
///   3. Program destination address (SRAM_ADDR_REG).
///   4. Program host phys lo (TFDIB_CTRL0_REG).
///   5. Program host phys hi nibble + byte count
///      (TFDIB_CTRL1_REG, see `fh_tfdib_ctrl1` packing).
///   6. Validate / kick (TX_BUF_STS_REG bit 0).
///
/// Polling for completion happens in the IRQ-fed transport
/// orchestrator. The naked function here just stages the DMA
/// and trusts the FH_TX bit in `CSR_FH_INT_STATUS` will fire.
pub fn load_section_gen2<M: IwlMmio>(mmio: &mut M, sec: PreparedSection) {
    // Step 1: pause.
    mmio.write(regs::FH_TCSR_CHNL_TX_CONFIG_REG_SRVC, 0);

    // Step 2: chick gate for extended SRAM dests.
    if regs::dest_needs_chick(sec.dest_offset) {
        let chick = prph_read(mmio, regs::PRPH_LMPM_CHICK);
        prph_write(
            mmio,
            regs::PRPH_LMPM_CHICK,
            chick | regs::PRPH_LMPM_CHICK_EXT_ADDR_LSB,
        );
    }

    // Step 3: destination address.
    mmio.write(regs::FH_SRVC_CHNL_SRAM_ADDR_REG_SRVC, sec.dest_offset);
    // Steps 4-5: host phys + size.
    let phys_lo = sec.host_phys as u32;
    let phys_hi_nibble = ((sec.host_phys >> 32) & 0xF) as u32;
    mmio.write(regs::FH_TFDIB_CTRL0_REG_SRVC, phys_lo);
    mmio.write(
        regs::FH_TFDIB_CTRL1_REG_SRVC,
        regs::fh_tfdib_ctrl1(phys_hi_nibble, sec.bytes),
    );
    // Step 6: validate/kick. Bit 0 of TX_BUF_STS_REG validates
    // the descriptor; bit 1 kicks the DMA. Linux's macro writes
    // both at once.
    mmio.write(regs::FH_TCSR_CHNL_TX_BUF_STS_REG_SRVC, 0x3);
}

/// Walk an entire image (INIT or RUNTIME) and dispatch each
/// section. Honours the CPU1/CPU2 separator: sections after the
/// separator go to CPU2's bank (Linux's transport routes via a
/// second iteration; the separator just changes the `cpu_id`
/// tag we'd track if we cared, but the section dest_offset
/// already identifies the bank for our purposes).
///
/// Note: `prepared` is the host's already-DMA-coherent staging
/// — caller decides how each TLV section's payload maps to
/// `(host_phys, bytes)`. For NARF this means upstream needs to
/// allocate coherent buffers and `core::ptr::copy_nonoverlapping`
/// each section's payload in before calling here.
pub fn load_image_gen2<M: IwlMmio>(
    mmio: &mut M,
    prepared: &[PreparedSection],
) -> Result<(), TransportError> {
    for sec in prepared {
        load_section_gen2(mmio, *sec);
        // Polling for completion is deferred to the IRQ handler
        // in the real path. The mock-driven loader-test just
        // stages the writes.
    }
    Ok(())
}

/// Signal "host done" to a gen2 device after all sections land.
/// Linux writes 0xFFFFFFFF to `PRPH_UREG_UCODE_LOAD_STATUS` (or
/// to `FH_UCODE_LOAD_STATUS` on pre-gen2 hardware). For 22000-
/// family chips it's the PRPH form.
pub fn signal_load_done_gen2<M: IwlMmio>(mmio: &mut M) {
    prph_write(
        mmio,
        regs::PRPH_UREG_UCODE_LOAD_STATUS,
        regs::FH_UCODE_LOAD_STATUS_GEN2,
    );
}

/// Release the embedded CPU after a gen2 load. The CPU starts
/// executing from its boot vector immediately.
pub fn release_cpu_gen2<M: IwlMmio>(mmio: &mut M) {
    // Clear the NEVO_RESET bit. Read-modify-write because the
    // other CSR_RESET bits (FORCE_NMI, SW_RESET) are sticky and
    // we must not clobber them.
    let cur = mmio.read(regs::CSR_RESET);
    mmio.write(regs::CSR_RESET, cur & !csr_reset::NEVO_RESET);
}

// ── gen3 — context-info-v2 / IML boot ──────────────────────────────

/// Top-level context-info-v2 control block. Mirrors
/// `iwl_context_info_v2` in `pcie/ctxt-info-v2.c`. Lives in host
/// RAM, the device's ROM reads it after we set
/// `CSR_AUTO_FUNC_BOOT_ENA`.
///
/// Field offsets are load-bearing — IML's parser reads by byte
/// offset (it's a frozen ABI for each silicon generation).
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, Default)]
pub struct CtxtInfoV2 {
    /// Version of the layout. ROM checks this before walking.
    pub version: u16,
    /// MSI configuration size (in bytes).
    pub msix_n_entries: u16,
    /// Pointer to the `prph_scratch` block (host phys, 64-bit LE).
    pub prph_scratch_addr: u64,
    /// Size of the prph_scratch block.
    pub prph_scratch_size: u32,
    /// Pointer to the `prph_info` block.
    pub prph_info_addr: u64,
    /// Reserved padding to keep the next field 64-byte aligned.
    pub _pad0: u32,
    /// Pointer to the IML blob in host RAM.
    pub iml_addr: u64,
    pub iml_size: u32,
    pub _pad1: u32,
    /// Pointer to the section table (host phys); IML walks this
    /// for the runtime sections.
    pub section_table_addr: u64,
    pub section_table_count: u32,
    pub _pad2: u32,
}

/// PRPH-scratch block — RX queue config + driver capability
/// bitmap. Real layout is larger (~256 bytes); we keep just the
/// fields the bring-up writes.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug)]
pub struct PrphScratch {
    /// Driver capability bitmap (which Linux calls "ctrl_cfg").
    pub ctrl_cfg: u32,
    /// RB (receive-buffer) ring base.
    pub rb_base_addr: u64,
    /// RB ring slot count (power of 2).
    pub rb_count: u32,
    /// RB slot size in bytes (4 KB / 8 KB / 12 KB).
    pub rb_size: u32,
    /// Reserved tail.
    pub _reserved: [u32; 56],
}

impl Default for PrphScratch {
    fn default() -> Self {
        Self {
            ctrl_cfg: 0,
            rb_base_addr: 0,
            rb_count: 0,
            rb_size: 0,
            _reserved: [0; 56],
        }
    }
}

/// PRPH-info block — TR / CR tail dummies. The device writes
/// command-response state here.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug)]
pub struct PrphInfo {
    pub tr_cr_tail_dummy: [u32; 64],
}

impl Default for PrphInfo {
    fn default() -> Self {
        Self {
            tr_cr_tail_dummy: [0; 64],
        }
    }
}

/// One entry in the runtime section table. IML walks the table
/// to know where each runtime image section lives in host RAM.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct SectionTableEntry {
    pub dest_offset: u32,
    pub byte_count: u32,
    pub host_phys: u64,
}

/// Host-side staged gen3 boot state. Constructed by the caller
/// (which allocates the DMA-coherent regions + the IML blob copy)
/// and handed to `boot_gen3` to actually kick the device.
#[derive(Debug)]
pub struct Gen3BootRegions {
    /// `CtxtInfoV2` host phys.
    pub ctxt_info_phys: u64,
    /// IML blob host phys + size.
    pub iml_phys: u64,
    pub iml_size: u32,
}

/// Publish the gen3 self-load context and enable automatic function boot.
/// The caller must separately release the CPU; the live runtime uses
/// [`start_gen3`] to perform both steps in the required order.
///
/// Pre-condition: `regions.ctxt_info_phys` points at a populated
/// `CtxtInfoV2` in DMA-coherent host RAM, with
/// `iml_addr` / `iml_size` / `prph_scratch_addr` /
/// `prph_info_addr` / `section_table_addr` already filled in.
pub fn boot_gen3<M: IwlMmio>(mmio: &mut M, regions: &Gen3BootRegions) {
    let ctxt = regions.ctxt_info_phys;
    let iml = regions.iml_phys;

    // CSR_CTXT_INFO_ADDR is 64-bit; layout is "lo at offset 0x118,
    // hi at offset 0x11c".
    mmio.write(regs::CSR_CTXT_INFO_ADDR, ctxt as u32);
    mmio.write(regs::CSR_CTXT_INFO_ADDR + 4, (ctxt >> 32) as u32);

    mmio.write(regs::CSR_IML_DATA_ADDR, iml as u32);
    mmio.write(regs::CSR_IML_DATA_ADDR + 4, (iml >> 32) as u32);

    mmio.write(regs::CSR_IML_SIZE_ADDR, regions.iml_size);

    let cur = mmio.read(regs::CSR_CTXT_INFO_BOOT_CTRL);
    mmio.write(
        regs::CSR_CTXT_INFO_BOOT_CTRL,
        cur | regs::CSR_AUTO_FUNC_BOOT_ENA,
    );
}

/// Publish the self-load addresses, then release the embedded firmware CPU.
/// Mirrors `iwl_trans_pcie_gen2_start_fw` after `ctxt_info_v2_kick`:
/// AX210 uses UMAC `UREG_CPU_INIT_RUN`; Bz/Sc instead initialize the
/// function scratch marker and set `GP_CNTRL.ROM_START`. Enabling
/// automatic boot alone leaves the CPU held and never produces ALIVE.
///
/// The caller must make the context/IML DMA visible and enable DMA/IRQs
/// before this sequence, retaining all allocations until hardware stops.
pub fn start_gen3<M: IwlMmio>(
    mmio: &mut M,
    regions: &Gen3BootRegions,
    format: super::rx_rfh::CompletionFormat,
) {
    if format == super::rx_rfh::CompletionFormat::Qu {
        return;
    }
    boot_gen3(mmio, regions);
    match format {
        super::rx_rfh::CompletionFormat::Qu => unreachable!(),
        super::rx_rfh::CompletionFormat::Ax210 => {
            prph_write_ax210(mmio, regs::UREG_CPU_INIT_RUN + regs::UMAC_PRPH_OFFSET, 1);
        }
        super::rx_rfh::CompletionFormat::Bz => {
            mmio.write(regs::CSR_FUNC_SCRATCH, regs::CSR_FUNC_SCRATCH_INIT_VALUE);
            let control = mmio.read(regs::CSR_GP_CNTRL);
            mmio.write(regs::CSR_GP_CNTRL, control | csr_gp_cntrl::ROM_START);
        }
    }
}

/// Extract the IML blob from a parsed firmware. Returns the
/// payload bytes of the section whose `dest_offset` matches the
/// IML magic — Linux's loader pulls IML out of the section
/// stream by scanning for the section flagged `iml`.
///
/// For modern AX2xx / BE2xx blobs the IML section's dest_offset
/// is `0xAA000000` (high bit set, used as a sentinel since real
/// device-memory destinations never go that high). If absent the
/// gen3 path can't bring up the device.
pub const IML_SECTION_SENTINEL: u32 = 0xAA00_0000;

pub fn extract_iml<'a>(parsed: &'a ParsedUcode<'_>) -> Option<&'a [u8]> {
    // IML is one of the runtime sections, flagged with the IML
    // sentinel as its dest_offset. Walk SEC_RT looking for it.
    for sec in &parsed.rt_sections {
        if sec.dest_offset == IML_SECTION_SENTINEL {
            return Some(sec.payload);
        }
    }
    None
}

// ── ALIVE handshake ────────────────────────────────────────────────

/// Receive sink for the ALIVE notification. The driver's IRQ
/// handler decodes the device's command response stream and
/// pushes the ALIVE notification body here.
///
/// Made a trait so the production path can plumb it through the
/// async-task pipe while tests use a mock that pre-stages the
/// notification.
pub trait AliveSink {
    /// Block (caller's choice of mechanism) until the ALIVE
    /// notification arrives or `deadline_ms` elapses. Returns
    /// the 4-byte status field (`IWL_ALIVE_STATUS_OK = 0xCAFE`
    /// on success).
    fn wait(&mut self, deadline_ms: u64) -> Option<u32>;
}

/// Polling implementation of `AliveSink`. Used during Stage 3
/// bring-up before IRQs and the RX path are fully integrated.
#[allow(missing_debug_implementations)] // TODO(narf): no Debug impl yet
pub struct PollingAliveSink {
    mmio: super::IwlMmioImpl,
}

impl PollingAliveSink {
    pub fn new(
        region: narf_bus::MmioRegion,
        cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    ) -> Self {
        Self {
            mmio: super::IwlMmioImpl::new(region, cap),
        }
    }
}

impl AliveSink for PollingAliveSink {
    fn wait(&mut self, deadline_ms: u64) -> Option<u32> {
        // The diagnostic sink cannot manufacture an ALIVE after authority
        // revocation or an unverified status. Actual Gen2 boot needs context-v1
        // and a DMA notification path; this legacy observer remains gated.
        let mut result = None;
        narf_scheduler::responsive_spin_until(
            || {
                let interrupt = self.mmio.read(regs::CSR_INT);
                if interrupt == u32::MAX {
                    return true;
                }
                if interrupt & csr_int::ALIVE == 0 {
                    return false;
                }
                self.mmio.write(regs::CSR_INT, csr_int::ALIVE);
                let status = self.mmio.read(regs::CSR_UCODE_DRV_GP2);
                if status == regs::IWL_ALIVE_STATUS_OK {
                    result = Some(status);
                }
                true
            },
            narf_time::Deadline::after_ms(deadline_ms),
        );
        result
    }
}

/// Top-level handshake: poll the sink for the ALIVE
/// notification, classify the status. Used by both gen2 and
/// gen3 paths — for gen2 it follows `release_cpu_gen2`, for
/// gen3 it follows `boot_gen3`.
pub fn wait_alive<S: AliveSink>(sink: &mut S) -> Result<(), TransportError> {
    match sink.wait(regs::IWL_ALIVE_TIMEOUT_MS) {
        Some(status) if status == regs::IWL_ALIVE_STATUS_OK => Ok(()),
        Some(_) => Err(TransportError::AliveTimeout), // status != OK
        None => Err(TransportError::AliveTimeout),
    }
}

// ── Image staging — TLV walker → PreparedSection list ─────────────
//
// Glue between the parsed firmware and the DMA-coherent staging
// the caller has set up. Caller supplies a closure that, given a
// payload byte-slice, returns the host phys it's been copied to;
// this lets the same parse-and-stage routine drive either the
// production path (real `dma_alloc_coherent`) or the test path
// (host-owned scratch buffer with fake phys addresses).

/// Build the gen2 prepared-section list from a parsed firmware.
/// Skips separators — they're not real sections, just markers.
/// `dma_phys_of(payload)` returns the host phys where the caller
/// has placed `payload`'s bytes (must be DMA-coherent, 16-byte
/// aligned per the FH ABI).
pub fn stage_sections_gen2<'a, F>(
    sections: &[FwSection<'a>],
    mut dma_phys_of: F,
) -> Vec<PreparedSection>
where
    F: FnMut(&[u8]) -> u64,
{
    sections
        .iter()
        .filter(|s| s.dest_offset != CPU1_CPU2_SEPARATOR && s.dest_offset != PAGING_SEPARATOR)
        .map(|s| PreparedSection {
            dest_offset: s.dest_offset,
            host_phys: dma_phys_of(s.payload),
            bytes: s.payload.len() as u32,
        })
        .collect()
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Mock MMIO that stages reads and records writes.
    struct MockMmio {
        reads: VecDeque<(u32, u32)>,
        writes: Vec<(u32, u32)>,
    }

    impl MockMmio {
        fn new() -> Self {
            Self {
                reads: VecDeque::new(),
                writes: Vec::new(),
            }
        }
        fn stage_read(&mut self, off: u32, val: u32) {
            self.reads.push_back((off, val));
        }
        fn count_writes_to(&self, off: u32) -> usize {
            self.writes.iter().filter(|(o, _)| *o == off).count()
        }
        fn last_write_to(&self, off: u32) -> Option<u32> {
            self.writes
                .iter()
                .rev()
                .find(|(o, _)| *o == off)
                .map(|(_, v)| *v)
        }
    }

    impl IwlMmio for MockMmio {
        fn read(&mut self, off: u32) -> u32 {
            for i in 0..self.reads.len() {
                if self.reads[i].0 == off {
                    return self.reads.remove(i).map(|(_, v)| v).unwrap_or(0);
                }
            }
            0
        }
        fn write(&mut self, off: u32, value: u32) {
            self.writes.push((off, value));
        }
    }

    fn smoke_iwlwifi_apm_init_clock_ready_succeeds() -> TestResult {
        let mut m = MockMmio::new();
        // First GP_CNTRL read = 0 (no MAC_INIT yet). After we write
        // MAC_INIT, the next read returns MAC_CLOCK_READY.
        m.stage_read(regs::CSR_GP_CNTRL, 0);
        m.stage_read(regs::CSR_GP_CNTRL, csr_gp_cntrl::MAC_CLOCK_READY);
        match apm_init(&mut m) {
            Ok(()) => {}
            Err(_) => return TestResult::Fail("apm_init should succeed"),
        }
        // Confirm the canonical writes happened.
        if m.last_write_to(regs::CSR_INT_MASK) != Some(regs::CSR_INI_SET_MASK) {
            return TestResult::Fail("CSR_INT_MASK not written");
        }
        if m.last_write_to(regs::CSR_HW_IF_CONFIG_REG) != Some(regs::csr_hw_if_config::NIC_READY) {
            return TestResult::Fail("CSR_HW_IF_CONFIG_REG not written");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_apm_init_clock_never_ready_times_out() -> TestResult {
        // Stage 25_000 reads that never set MAC_CLOCK_READY.
        let mut m = MockMmio {
            reads: (0..30_000)
                .map(|_| (regs::CSR_GP_CNTRL, csr_gp_cntrl::MAC_INIT)) // bit set, ready never
                .collect(),
            writes: Vec::new(),
        };
        match apm_init(&mut m) {
            Err(TransportError::ApmTimeout) => TestResult::Pass,
            _ => TestResult::Fail("expected ApmTimeout"),
        }
    }

    fn smoke_iwlwifi_apm_init_detects_device_gone() -> TestResult {
        let mut m = MockMmio::new();
        m.stage_read(regs::CSR_GP_CNTRL, 0);
        m.stage_read(regs::CSR_GP_CNTRL, 0xFFFF_FFFF);
        match apm_init(&mut m) {
            Err(TransportError::DeviceGone) => TestResult::Pass,
            _ => TestResult::Fail("expected DeviceGone"),
        }
    }

    fn smoke_iwlwifi_load_section_gen2_writes_expected_offsets() -> TestResult {
        let mut m = MockMmio::new();
        // Non-extended-SRAM destination → no chick toggle.
        let sec = PreparedSection {
            dest_offset: 0x0040_1000,
            host_phys: 0x1_0000_5000,
            bytes: 1024,
        };
        load_section_gen2(&mut m, sec);
        // Required writes (in order):
        //   1. TX_CONFIG_REG = 0 (pause)
        //   2. SRAM_ADDR_REG = dest
        //   3. TFDIB_CTRL0_REG = phys lo
        //   4. TFDIB_CTRL1_REG = packed phys hi + bytes
        //   5. TX_BUF_STS_REG = 0x3 (kick)
        if m.last_write_to(regs::FH_TCSR_CHNL_TX_CONFIG_REG_SRVC) != Some(0) {
            return TestResult::Fail("TX_CONFIG_REG pause missing");
        }
        if m.last_write_to(regs::FH_SRVC_CHNL_SRAM_ADDR_REG_SRVC) != Some(0x0040_1000) {
            return TestResult::Fail("SRAM_ADDR_REG dest wrong");
        }
        if m.last_write_to(regs::FH_TFDIB_CTRL0_REG_SRVC) != Some(0x0000_5000) {
            return TestResult::Fail("TFDIB_CTRL0 phys lo wrong");
        }
        if m.last_write_to(regs::FH_TFDIB_CTRL1_REG_SRVC) != Some(regs::fh_tfdib_ctrl1(0x1, 1024)) {
            return TestResult::Fail("TFDIB_CTRL1 packing wrong");
        }
        if m.last_write_to(regs::FH_TCSR_CHNL_TX_BUF_STS_REG_SRVC) != Some(0x3) {
            return TestResult::Fail("TX_BUF_STS_REG kick missing");
        }
        // No chick toggling for a non-extended-SRAM destination.
        if m.count_writes_to(regs::HBUS_TARG_PRPH_WADDR) > 0 {
            return TestResult::Fail("unexpected PRPH chick poke");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_load_section_gen2_toggles_chick_for_ext_sram() -> TestResult {
        let mut m = MockMmio::new();
        let sec = PreparedSection {
            dest_offset: 0x0004_5000, // inside ext-SRAM
            host_phys: 0,
            bytes: 64,
        };
        // Stage a fake current LMPM_CHICK = 0 so the read returns 0.
        m.stage_read(regs::HBUS_TARG_PRPH_RDAT, 0);
        load_section_gen2(&mut m, sec);
        // Should have written WADDR + WDAT with the chick OR'd in.
        if m.count_writes_to(regs::HBUS_TARG_PRPH_WADDR) < 1 {
            return TestResult::Fail("no PRPH chick write happened");
        }
        if m.last_write_to(regs::HBUS_TARG_PRPH_WDAT) != Some(regs::PRPH_LMPM_CHICK_EXT_ADDR_LSB) {
            return TestResult::Fail("PRPH chick value wrong");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_boot_gen3_programs_csrs() -> TestResult {
        let mut m = MockMmio::new();
        // Stage a "CSR_CTXT_INFO_BOOT_CTRL = 0" read so the RMW
        // sees a clean slate.
        m.stage_read(regs::CSR_CTXT_INFO_BOOT_CTRL, 0);
        let regions = Gen3BootRegions {
            ctxt_info_phys: 0x00C0_FFEE_DEAD_BEEF_u64 & 0xFFFF_FFFF_FFFF,
            iml_phys: 0x1234_5678_9ABCu64,
            iml_size: 0x4000,
        };
        boot_gen3(&mut m, &regions);
        // CTXT_INFO addr lo + hi.
        if m.last_write_to(regs::CSR_CTXT_INFO_ADDR) != Some(regions.ctxt_info_phys as u32) {
            return TestResult::Fail("CSR_CTXT_INFO_ADDR lo wrong");
        }
        if m.last_write_to(regs::CSR_CTXT_INFO_ADDR + 4)
            != Some((regions.ctxt_info_phys >> 32) as u32)
        {
            return TestResult::Fail("CSR_CTXT_INFO_ADDR hi wrong");
        }
        // IML addr lo + hi + size.
        if m.last_write_to(regs::CSR_IML_DATA_ADDR) != Some(regions.iml_phys as u32) {
            return TestResult::Fail("CSR_IML_DATA_ADDR lo wrong");
        }
        if m.last_write_to(regs::CSR_IML_DATA_ADDR + 4) != Some((regions.iml_phys >> 32) as u32) {
            return TestResult::Fail("CSR_IML_DATA_ADDR hi wrong");
        }
        if m.last_write_to(regs::CSR_IML_SIZE_ADDR) != Some(regions.iml_size) {
            return TestResult::Fail("CSR_IML_SIZE_ADDR wrong");
        }
        // Boot kick.
        if m.last_write_to(regs::CSR_CTXT_INFO_BOOT_CTRL) != Some(regs::CSR_AUTO_FUNC_BOOT_ENA) {
            return TestResult::Fail("CSR_CTXT_INFO_BOOT_CTRL kick missing");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_bz_sc_boot_releases_rom_after_context() -> TestResult {
        let mut m = MockMmio::new();
        let regions = Gen3BootRegions {
            ctxt_info_phys: 0x1234_5678_9000,
            iml_phys: 0xabcd_ef01_2000,
            iml_size: 0x4000,
        };
        // Preserve PCI ownership and the MAC clock/access handshakes.
        m.stage_read(regs::CSR_CTXT_INFO_BOOT_CTRL, 1 << 22);
        m.stage_read(regs::CSR_GP_CNTRL, (1 << 6) | (1 << 20) | (1 << 21));
        start_gen3(&mut m, &regions, super::super::rx_rfh::CompletionFormat::Bz);
        if m.writes.as_slice()
            != [
                (0x118, 0x5678_9000),
                (0x11c, 0x1234),
                (0x120, 0xef01_2000),
                (0x124, 0xabcd),
                (0x128, 0x4000),
                (0, (1 << 22) | (1 << 1)),
                (0x2c, 0x0101_0101),
                (0x24, (1 << 6) | (1 << 7) | (1 << 20) | (1 << 21)),
            ]
            || !m.reads.is_empty()
        {
            return TestResult::Fail("Bz/Sc must publish context and scratch before ROM_START");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_ax210_boot_releases_umac_after_context() -> TestResult {
        let mut m = MockMmio::new();
        let regions = Gen3BootRegions {
            ctxt_info_phys: 0x1234_5678_9000,
            iml_phys: 0xabcd_ef01_2000,
            iml_size: 0x4000,
        };
        m.stage_read(regs::CSR_CTXT_INFO_BOOT_CTRL, 1 << 22);
        start_gen3(
            &mut m,
            &regions,
            super::super::rx_rfh::CompletionFormat::Ax210,
        );
        if m.writes.as_slice()
            != [
                (0x118, 0x5678_9000),
                (0x11c, 0x1234),
                (0x120, 0xef01_2000),
                (0x124, 0xabcd),
                (0x128, 0x4000),
                (0, (1 << 22) | (1 << 1)),
                // UMAC offset + 32-bit PRPH access width encoding.
                (0x444, 0x03d0_5c44),
                (0x44c, 1),
            ]
        {
            return TestResult::Fail("AX210 must release UMAC CPU after context publication");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_signal_load_done_writes_prph() -> TestResult {
        let mut m = MockMmio::new();
        signal_load_done_gen2(&mut m);
        if m.last_write_to(regs::HBUS_TARG_PRPH_WADDR) != Some(0x0300_5c40) {
            return TestResult::Fail("PRPH WADDR wrong");
        }
        if m.last_write_to(regs::HBUS_TARG_PRPH_WDAT) != Some(regs::FH_UCODE_LOAD_STATUS_GEN2) {
            return TestResult::Fail("PRPH WDAT wrong");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_release_cpu_clears_nevo_reset() -> TestResult {
        let mut m = MockMmio::new();
        // Stage CSR_RESET = 0x81 (NEVO_RESET + SW_RESET). After
        // release_cpu_gen2 we expect 0x80 (SW_RESET preserved,
        // NEVO_RESET cleared).
        m.stage_read(regs::CSR_RESET, 0x81);
        release_cpu_gen2(&mut m);
        if m.last_write_to(regs::CSR_RESET) != Some(0x80) {
            return TestResult::Fail("NEVO_RESET not cleared / SW_RESET clobbered");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_wait_alive_ok() -> TestResult {
        struct MockSink {
            status: Option<u32>,
        }
        impl AliveSink for MockSink {
            fn wait(&mut self, _deadline_ms: u64) -> Option<u32> {
                self.status
            }
        }
        let mut sink = MockSink {
            status: Some(regs::IWL_ALIVE_STATUS_OK),
        };
        match wait_alive(&mut sink) {
            Ok(()) => TestResult::Pass,
            _ => TestResult::Fail("wait_alive should succeed on OK status"),
        }
    }

    fn smoke_iwlwifi_wait_alive_bad_status() -> TestResult {
        struct MockSink {
            status: Option<u32>,
        }
        impl AliveSink for MockSink {
            fn wait(&mut self, _deadline_ms: u64) -> Option<u32> {
                self.status
            }
        }
        let mut sink = MockSink {
            status: Some(0xDEAD),
        };
        match wait_alive(&mut sink) {
            Err(TransportError::AliveTimeout) => TestResult::Pass,
            _ => TestResult::Fail("wait_alive should treat non-OK as timeout"),
        }
    }

    fn smoke_iwlwifi_stage_sections_skips_separators() -> TestResult {
        let p1 = [0u8; 16];
        let p2 = [0u8; 32];
        let sections = [
            FwSection {
                dest_offset: 0x40_1000,
                payload: &p1,
            },
            FwSection {
                dest_offset: CPU1_CPU2_SEPARATOR,
                payload: &[],
            },
            FwSection {
                dest_offset: 0x40_2000,
                payload: &p2,
            },
        ];
        let staged = stage_sections_gen2(&sections, |p| p.as_ptr() as u64);
        if staged.len() != 2 {
            return TestResult::Fail("separator was not skipped");
        }
        if staged[0].dest_offset != 0x40_1000 || staged[0].bytes != 16 {
            return TestResult::Fail("staged[0] wrong");
        }
        if staged[1].dest_offset != 0x40_2000 || staged[1].bytes != 32 {
            return TestResult::Fail("staged[1] wrong");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_int_coalescing_programs_linux_default() -> TestResult {
        // Reset default 0 (no coalescing): the low byte becomes the
        // Linux default and the write reports the observed default.
        let mut m = MockMmio::new();
        m.stage_read(regs::CSR_INT_COALESCING, 0);
        if program_int_coalescing(&mut m) != 0 {
            return TestResult::Fail("coalescing did not report reset default 0");
        }
        if m.count_writes_to(regs::CSR_INT_COALESCING) != 1
            || m.last_write_to(regs::CSR_INT_COALESCING)
                != Some(u32::from(regs::csr_int_coalescing::TIMEOUT_DEF))
        {
            return TestResult::Fail("coalescing default 0x40 not written from reset 0");
        }
        // Reset default with OPER_MODE (bit 31) set: the byte-sized
        // Linux write must not clear the upper bytes.
        let mut m = MockMmio::new();
        m.stage_read(
            regs::CSR_INT_COALESCING,
            regs::csr_int_coalescing::OPER_MODE,
        );
        if program_int_coalescing(&mut m) != regs::csr_int_coalescing::OPER_MODE {
            return TestResult::Fail("coalescing did not report OPER_MODE reset default");
        }
        if m.last_write_to(regs::CSR_INT_COALESCING)
            != Some(
                regs::csr_int_coalescing::OPER_MODE
                    | u32::from(regs::csr_int_coalescing::TIMEOUT_DEF),
            )
        {
            return TestResult::Fail("coalescing write clobbered upper register bytes");
        }
        // Stale non-default timeout: replaced, not ORed in.
        let mut m = MockMmio::new();
        m.stage_read(regs::CSR_INT_COALESCING, 0x0000_00ff);
        program_int_coalescing(&mut m);
        if m.last_write_to(regs::CSR_INT_COALESCING)
            != Some(u32::from(regs::csr_int_coalescing::TIMEOUT_DEF))
        {
            return TestResult::Fail("coalescing did not replace stale timeout byte");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_mmio_write8_preserves_other_bytes() -> TestResult {
        let mut m = MockMmio::new();
        // CSR_INT_PERIODIC_REG is the second byte of
        // CSR_INT_COALESCING: a byte write must leave bytes 0, 2, 3
        // of the dword alone.
        m.stage_read(regs::CSR_INT_COALESCING, 0xAABB_CCDD);
        m.write8(regs::CSR_INT_PERIODIC_REG, regs::CSR_INT_PERIODIC_ENA);
        if m.last_write_to(regs::CSR_INT_COALESCING) != Some(0xAABB_FFDD) {
            return TestResult::Fail("write8 clobbered neighbouring bytes");
        }
        m.stage_read(regs::CSR_INT_COALESCING, 0xAABB_FFDD);
        m.write8(regs::CSR_INT_PERIODIC_REG, regs::CSR_INT_PERIODIC_DIS);
        if m.last_write_to(regs::CSR_INT_COALESCING) != Some(0xAABB_00DD) {
            return TestResult::Fail("write8 disable did not clear the byte");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_mmio_write8_skips_device_gone() -> TestResult {
        let mut m = MockMmio::new();
        m.stage_read(regs::CSR_INT_COALESCING, u32::MAX);
        m.write8(regs::CSR_INT_PERIODIC_REG, regs::CSR_INT_PERIODIC_ENA);
        if m.count_writes_to(regs::CSR_INT_COALESCING) != 0 {
            return TestResult::Fail("write8 wrote through the device-gone sentinel");
        }
        TestResult::Pass
    }

    fn smoke_iwlwifi_ini_mask_enables_rx_periodic() -> TestResult {
        // Linux CSR_INI_SET_MASK (iwl-csr.h:208-221) includes
        // CSR_INT_BIT_RX_PERIODIC; without it the periodic cause can
        // never assert and the one-shot net is dead.
        if regs::CSR_INI_SET_MASK & regs::csr_int::RX_PERIODIC == 0 {
            return TestResult::Fail("CSR_INI_SET_MASK omits RX_PERIODIC");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_apm_init_clock_ready_succeeds
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_apm_init_clock_never_ready_times_out
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_apm_init_detects_device_gone
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_load_section_gen2_writes_expected_offsets
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_load_section_gen2_toggles_chick_for_ext_sram
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_boot_gen3_programs_csrs
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_mmio_write8_preserves_other_bytes
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_mmio_write8_skips_device_gone
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_ini_mask_enables_rx_periodic
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_bz_sc_boot_releases_rom_after_context
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_ax210_boot_releases_umac_after_context
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_signal_load_done_writes_prph
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_release_cpu_clears_nevo_reset
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_wait_alive_ok
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_wait_alive_bad_status
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_stage_sections_skips_separators
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/transport",
        smoke_iwlwifi_int_coalescing_programs_linux_default
    );
}
