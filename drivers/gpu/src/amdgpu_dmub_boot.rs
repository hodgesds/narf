// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DCN 2.1 / 3.1.4 direct-load lifecycle, following Linux
//! dmub_dcn20.c/dmub_dcn31.c/dmub_srv.c.
//!
//! This is the explicitly selected direct-load method, not a PSP fallback.
//! The caller supplies a pool of known-free VRAM and a validated VBIOS image.
//! No unowned BAR space is guessed to be free. Platform boot wiring and the
//! PSP load method are separate from this lifecycle.
use super::{
    amdgpu::AmdGpu,
    amdgpu_dmub::{self, Channel, Dmub, Regs},
    amdgpu_dmub_firmware::{Layout, Placement, Prepared, Window, RING_SIZE},
    amdgpu_usbc::{claim_loader, LoaderOwnership},
    amdgpu_vram::{Pool, Reservation},
};
use alloc::vec::Vec;
use core::{
    future::Future,
    sync::atomic::{fence, Ordering},
    task::Poll,
};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

/// Generation-independent DMCUB field values (`dcn_2_1_0_sh_mask.h` and
/// `dcn_3_1_4_sh_mask.h` agree on all of these). The register offsets
/// live in [`Regs`].
/// `regDMU_CLK_CNTL` — same offset (0xcb) on 3.1.4 and 3.5. Linux's
/// `dmub_dcn35_reset_release` disables the three LONO clock gates here;
/// the 3.1.4 / 3.2 releases never touch the register, so the write is
/// gated on DCN 3.5 in `configure()`. Bit positions are
/// `dcn_3_5_0_sh_mask.h`: DISPCLK 29, SOCCLK 30, DMCUBCLK 31.
const DMU_CLK_CNTL: u32 = 0xcb;
const LONO_GATE_DISABLE: u32 = (1 << 29) | (1 << 30) | (1 << 31);
/// `regDMCUB_REGION6_OFFSET` / `_OFFSET_HIGH` / `_TOP_ADDRESS` — the
/// shared-state window Linux's `dmub_dcn35_setup_windows` programs.
/// Same offsets on 3.1.4 (the register exists there too), but only a
/// 3.5 image declares shared state, so `configure()` programs the
/// window only when the layout's SharedState region is non-empty.
/// TOP holds the size minus one with the ENABLE bit, like REGION5's.
const REGION6_OFFSET: u32 = 0x19a;
const REGION6_OFFSET_HIGH: u32 = 0x19b;
const REGION6_TOP: u32 = 0x1a3;
const ENABLE: u32 = 1 << 16;
/// `dmub_fw_boot_status.bits.restore_required` in the status register.
const RESTORE_REQUIRED: u32 = 1 << 3;
const SOFT_RESET: u32 = 1 << 17;
const HUB_RESET_BIT: u32 = 1 << 8;
const STOP: u32 = (1 << 28) | (2 << 16);
const WINDOW_ENABLE: u32 = 1 << 31;
const ADDRESS_MASK: u32 = 0x1fff_ffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Busy,
    Allocation,
    Revoked,
    StopTimeout,
    UploadFailed,
    /// DCN bank-relative DWORD register, with the exact stable-field failure.
    ConfigurationFailed {
        register: u32,
        mask: u32,
        expected: u32,
        observed: u32,
    },
    BootTimeout,
    Transport(amdgpu_dmub::Error),
    Memory(crate::amdgpu_vram_boot::Error),
    Firmware(amdgpu_dmub::FirmwareError),
    Psp(crate::amdgpu_psp_ring::Error),
    PhoenixBoot(crate::amdgpu_phoenix_boot::Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Clone, Copy, Debug)]
pub struct BootOptions {
    pub dpia: bool,
    /// Preserve firmware's existing panel sequencing during initial bring-up.
    pub skip_panel_power_sequence: bool,
    pub psp_version: u32,
}
impl Default for BootOptions {
    fn default() -> Self {
        Self {
            dpia: true,
            skip_panel_power_sequence: true,
            psp_version: 0,
        }
    }
}
impl BootOptions {
    fn bits(self) -> u32 {
        // Disable unsupported Z10/BW-allocation policy; no interrupt-driven HPD
        // or power optimization is advertised by this polling-only path.
        (1 << 6)
            | (1 << 27)
            | if self.dpia { (1 << 7) | (1 << 9) } else { 0 }
            | if self.skip_panel_power_sequence {
                1 << 5
            } else {
                0
            }
    }
}

struct IoOp<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for IoOp<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
trait Io {
    fn read(&mut self, reg: u32) -> u32;
    fn write(&mut self, reg: u32, value: u32);
    fn upload(&mut self, offset: usize, bytes: &[u8]) -> bool;
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    base: u64,
    vram: MmioRegion,
}
impl Io for Mmio {
    fn read(&mut self, reg: u32) -> u32 {
        // SAFETY: constructor bounds the entire DMCUB register bank.
        unsafe { self.regs.read32(self.base + reg as u64 * 4) }
    }
    fn write(&mut self, reg: u32, value: u32) {
        // SAFETY: constructor bounds the bank and the loader owns DMCUB.
        unsafe { self.regs.write32(self.base + reg as u64 * 4, value) };
    }
    fn upload(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end as u64 > self.vram.len)
            || offset % 4 != 0
            || bytes.len() % 4 != 0
        {
            return false;
        }
        for (i, word) in bytes.chunks_exact(4).enumerate() {
            // SAFETY: bounds checked above; reservation is exclusively owned.
            unsafe {
                self.vram.write32(
                    (offset + i * 4) as u64,
                    u32::from_le_bytes(word.try_into().unwrap()),
                )
            };
        }
        fence(Ordering::SeqCst);
        // Read the whole uploaded range to flush posted WC writes before
        // releasing reset, as Linux's dmub_srv_flush_buffer_mem does.
        for (i, word) in bytes.chunks_exact(4).enumerate() {
            // SAFETY: same owned and bounded reservation, DMCUB is stopped.
            if unsafe { self.vram.read32((offset + i * 4) as u64) }
                != u32::from_le_bytes(word.try_into().unwrap())
            {
                return false;
            }
        }
        fence(Ordering::SeqCst);
        true
    }
}
fn update(io: &mut impl Io, reg: u32, mask: u32, bits: u32) {
    let old = io.read(reg);
    io.write(reg, (old & !mask) | bits);
}
fn verify_configuration(
    io: &mut impl Io,
    register: u32,
    mask: u32,
    expected: u32,
) -> Result<(), Error> {
    let observed = io.read(register);
    if observed == u32::MAX || observed & mask != expected & mask {
        return Err(Error::ConfigurationFailed {
            register,
            mask,
            expected,
            observed,
        });
    }
    Ok(())
}
fn write_configuration(
    io: &mut impl Io,
    register: u32,
    value: u32,
    mask: u32,
) -> Result<(), Error> {
    io.write(register, value);
    verify_configuration(io, register, mask, value)
}
/// Program the complete descriptor in Linux order, with TOP last, before
/// verifying any field. A partially programmed window is never an attachment.
fn write_window_fields(io: &mut impl Io, fields: &[(u32, u32, u32)]) -> Result<(), Error> {
    for &(register, value, _) in fields {
        io.write(register, value);
    }
    for &(register, value, mask) in fields {
        verify_configuration(io, register, mask, value)?;
    }
    Ok(())
}
fn reset_confirmed(regs: Regs, io: &mut impl Io) -> bool {
    let cntl = io.read(regs.cntl);
    let hub = io.read(regs.hub_reset);
    if cntl == u32::MAX || hub == u32::MAX || cntl & ENABLE != 0 || hub & HUB_RESET_BIT == 0 {
        return false;
    }
    match regs.cntl2 {
        // DCN 3.1.4: reset is requested through CNTL2 bit 0.
        Some(cntl2) => {
            let reset = io.read(cntl2);
            reset != u32::MAX && reset & 1 == 1
        }
        // DCN 2.0/2.1 has no CNTL2: reset is CNTL's own SOFT_RESET bit 17.
        None => cntl & SOFT_RESET != 0,
    }
}
fn force_reset(regs: Regs, io: &mut impl Io) -> bool {
    if io.read(regs.cntl) == u32::MAX || io.read(regs.hub_reset) == u32::MAX {
        return false;
    }
    if let Some(cntl2) = regs.cntl2 {
        if io.read(cntl2) == u32::MAX {
            return false;
        }
        update(io, cntl2, 1, 1);
    }
    update(io, regs.hub_reset, HUB_RESET_BIT, HUB_RESET_BIT);
    // DCN 3.1.4 clears ENABLE here (reset rides CNTL2); DCN 2.0/2.1
    // asserts SOFT_RESET in the same write.
    match regs.cntl2 {
        Some(_) => update(io, regs.cntl, ENABLE, 0),
        None => update(io, regs.cntl, ENABLE | SOFT_RESET, SOFT_RESET),
    }
    fence(Ordering::SeqCst);
    reset_confirmed(regs, io)
}

/// # Safety
/// Caller holds live PCI authority and owns reset on this idle Raphael GPU.
/// `base` must be the bounded DCN3.1.5 register bank.
pub(super) unsafe fn reset_foreign_stack(gpu: &AmdGpu, base: u64) -> bool {
    force_reset(
        Regs::DCN314,
        &mut Mmio {
            regs: gpu.regs,
            base,
            vram: gpu.fb_bar,
        },
    )
}

fn verify_tmr_windows(
    regs: Regs,
    io: &mut impl Io,
    tmr: &core::ops::Range<u64>,
) -> Result<(), Error> {
    let mut previous = None::<core::ops::Range<u64>>;
    for index in 0..2 {
        let base = io.read(regs.cw_base + index);
        let top = io.read(regs.cw_top + index);
        let low = io.read(regs.cw_offset + index * 2);
        let high = io.read(regs.cw_offset_high + index * 2);
        let window = amdgpu_dmub::cache_window(base, top, low, high);
        if (base & ADDRESS_MASK) != index << 24
            || window.as_ref().is_none_or(|w| {
                w.start < tmr.start
                    || w.end > tmr.end
                    || previous
                        .as_ref()
                        .is_some_and(|p| p.start < w.end && w.start < p.end)
            })
        {
            use core::fmt::Write as _;
            let _ = writeln!(narf_console::Writer,
                "amdgpu: PSP replacement CW{index} rejected, base={base:#x} top={top:#x} offset={high:#x}:{low:08x} MC TMR={tmr:#x?}");
            return Err(Error::Invalid);
        }
        previous = window;
    }
    Ok(())
}
fn clear_mailboxes(regs: Regs, io: &mut impl Io, secure: bool) {
    for reg in [
        regs.inbox1_wptr,
        regs.inbox1_rptr,
        regs.outbox0_wptr,
        regs.outbox0_rptr,
        regs.outbox1_wptr,
        regs.outbox1_rptr,
        regs.status,
        regs.gpint,
    ] {
        io.write(reg, 0);
    }
    // Disable stale cache windows, including CW2/CW7 that this image won't use.
    // PSP owns the secure instruction and stack windows. Never clear those
    // on the PSP path, including between load completion and reset release.
    let first = if secure { regs.cw_top + 2 } else { regs.cw_top };
    for reg in first..=regs.cw_top + regs.cw_count - 1 {
        io.write(reg, 0);
    }
    io.write(regs.region5_top, 0);
    // DCN 2.0/2.1: the uncached-mailbox window, stale from a previous
    // boot in either mailbox mode.
    if let Some(region4_top) = regs.region4_top {
        io.write(region4_top, 0);
    }
}
/// A DMCUB with its firmware running: enabled and not in reset. DCN 3.1.4
/// carries reset in CNTL2 bit 0; DCN 2.0/2.1 in CNTL's own SOFT_RESET bit.
fn dmcub_active(regs: Regs, io: &mut impl Io) -> bool {
    let cntl = io.read(regs.cntl);
    if cntl & ENABLE == 0 {
        return false;
    }
    match regs.cntl2 {
        Some(cntl2) => io.read(cntl2) & 1 == 0,
        None => cntl & SOFT_RESET == 0,
    }
}
async fn tick() {
    narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    allocation: Reservation,
    layout: Layout,
    placement: Placement,
    fb_base: u64,
    fb_offset: u64,
    staging: Vec<u8>,
    state: State,
    secure: bool,
    /// Fresh Raphael PSP TMR, in the MC address space of secure CW0/CW1.
    secure_tmr: Option<core::ops::Range<u64>>,
    /// This generation's DMCUB register map (`Regs::DCN314` or
    /// `Regs::DCN21`).
    regs: Regs,
    /// Whether the firmware's mailbox is the cached CW4 one (`Prepared`
    /// decided this from the firmware version).
    cached_inbox: bool,
    /// Version-resolved `MMHUBBUB_SOFT_RESET` register: 0x342 on
    /// DCN 3.1.4 / 3.2, 0x341 on DCN 3.5.
    hub_reset: u32,
    /// DCN 3.5.0: `configure()` additionally disables the LONO clock
    /// gates (Linux's `dmub_dcn35_reset_release` does; the 3.1.4 / 3.2
    /// releases never touch `DMU_CLK_CNTL`).
    dcn35: bool,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(IoOp(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    async fn quiesce(&mut self, cleanup: bool) -> Result<(), Error> {
        // Teardown retains authority over previously owned hardware even after
        // revocation; it may only stop access, never publish new work.
        let regs = self.regs;
        let active = if cleanup {
            dmcub_active(regs, &mut self.io)
        } else {
            self.access(|io| dmcub_active(regs, io))?
        };
        if active {
            if cleanup {
                self.io.write(regs.gpint, STOP);
            } else {
                self.access(|io| io.write(regs.gpint, STOP))?;
            }
            let deadline = narf_time::Deadline::after_ms(100);
            let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
            loop {
                let finished = |io: &mut I| {
                    io.read(regs.gpint) == 2 << 16
                        && io.read(regs.stop_reply) == 0xdeaddead
                        && io.read(regs.cntl) & (1 << 20) != 0
                };
                if (if cleanup {
                    finished(&mut self.io)
                } else {
                    self.access(finished)?
                }) || poll_cap.tripped()
                    || deadline.expired()
                {
                    break;
                }
                tick().await;
            }
        }
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        loop {
            let reset = if cleanup {
                force_reset(regs, &mut self.io)
            } else {
                self.access(|io| force_reset(regs, io))?
            };
            if reset {
                if cleanup {
                    clear_mailboxes(regs, &mut self.io, self.secure);
                } else {
                    let secure = self.secure;
                    self.access(|io| clear_mailboxes(regs, io, secure))?;
                }
                return Ok(());
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::StopTimeout);
            }
            tick().await;
        }
    }
    async fn boot(&mut self, options: BootOptions) -> Result<(), Error> {
        if !matches!(self.state, State::Prepared | State::Stopped) {
            return Err(Error::Busy);
        }
        // A dropped future leaves Starting, never a reusable allocation.
        self.state = State::Starting;
        self.allocation.publish();
        let result = self.boot_inner(options).await;
        self.state = if result.is_ok() {
            State::Running
        } else {
            State::Failed
        };
        if let Err(error) = result {
            self.diagnose_failure(error);
        }
        result
    }
    /// Failure-only diagnostics: no console output or extra reads on success.
    fn diagnose_failure(&mut self, error: Error) {
        use core::fmt::Write;
        let regs = self.regs;
        let secure = self.secure;
        let _ = self.access(|io| {
            let _ = writeln!(narf_console::Writer, "amdgpu: DMCUB boot failed: {error:?}; PSP method={secure}");
            for register in [regs.cntl, regs.cntl2.unwrap_or(regs.cntl), regs.hub_reset,
                regs.sec_cntl, regs.status, regs.options, regs.inbox1_base,
                regs.inbox1_size, regs.outbox1_base, regs.outbox1_size] {
                let value = io.read(register);
                let _ = writeln!(narf_console::Writer, "amdgpu: DMCUB reg {register:#x}={value:#010x}");
            }
            for index in 0..regs.cw_count {
                let base = io.read(regs.cw_base + index);
                let top = io.read(regs.cw_top + index);
                let lo = io.read(regs.cw_offset + index * 2);
                let hi = io.read(regs.cw_offset_high + index * 2);
                let _ = writeln!(narf_console::Writer, "amdgpu: DMCUB CW{index} base={base:#010x} top={top:#010x} offset={hi:#010x}:{lo:#010x}");
            }
        });
    }
    async fn boot_inner(&mut self, options: BootOptions) -> Result<(), Error> {
        self.quiesce(false).await?;
        if let Some(tmr) = self.secure_tmr.clone() {
            let regs = self.regs;
            self.access(|io| verify_tmr_windows(regs, io, &tmr))??;
        }
        for (index, bytes) in self.staging.chunks(4096).enumerate() {
            let io = &mut self.io;
            if !self
                .authority
                .invoke(IoOp(|| io.upload(index * 4096, bytes)))
                .map_err(|_| Error::Revoked)?
            {
                return Err(Error::UploadFailed);
            }
            // Bound every executor poll's copy work, keeping console/IRQ tasks responsive.
            narf_scheduler::yield_now().await;
        }
        let placement = self.placement;
        let layout = self.layout;
        let fb_base = self.fb_base;
        let fb_offset = self.fb_offset;
        let secure = self.secure;
        let regs = self.regs;
        let cached_inbox = self.cached_inbox;
        let hub_reset = self.hub_reset;
        let dcn35 = self.dcn35;
        self.access(|io| {
            configure(
                &regs,
                cached_inbox,
                io,
                layout,
                placement,
                fb_base,
                fb_offset,
                options,
                secure,
                hub_reset,
                dcn35,
            )
        })??;
        self.wait_for_auto_load().await
    }
    /// `dmub_srv_wait_for_auto_load`: the DAL firmware and its mailbox ready
    /// (SCRATCH0's `dal_fw` and `mailbox_rdy`) on a running, unreset DMCUB,
    /// within 100 ms (`dm_dmub_hw_resume`'s 100000 us).
    async fn wait_for_auto_load(&mut self) -> Result<(), Error> {
        let regs = self.regs;
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        loop {
            if self.access(|io| {
                let status = io.read(regs.status);
                status != u32::MAX
                    && status & 3 == 3
                    && io.read(regs.cntl) & ENABLE != 0
                    && regs.cntl2.is_none_or(|cntl2| io.read(cntl2) & 1 == 0)
            })? {
                return Ok(());
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::BootTimeout);
            }
            tick().await;
        }
    }
    /// `dmub_dcn31_is_hw_init`: DMCUB enabled with the DAL firmware's boot
    /// bit (`dal_fw`, SCRATCH0 bit 0) set.
    fn is_hw_init(&mut self) -> Result<bool, Error> {
        let regs = self.regs;
        self.access(|io| {
            let status = io.read(regs.status);
            status != u32::MAX && status & 1 != 0 && io.read(regs.cntl) & ENABLE != 0
        })
    }
    fn restore_required(&mut self) -> Result<bool, Error> {
        let status = self.regs.status;
        match self.access(|io| io.read(status))? {
            u32::MAX => Err(Error::BootTimeout),
            status => Ok(status & RESTORE_REQUIRED != 0),
        }
    }
    async fn stop(&mut self) -> Result<(), Error> {
        if matches!(self.state, State::Prepared | State::Stopped) {
            self.state = State::Stopped;
            return Ok(());
        }
        self.state = State::Stopping;
        let result = self.quiesce(true).await;
        if result.is_ok() {
            // SAFETY: reset, hub reset and disabled DMCUB read back before reuse.
            unsafe {
                self.allocation.stopped();
            }
            self.state = State::Stopped;
        } else {
            self.state = State::Failed;
        }
        result
    }
    fn stop_on_drop(&mut self) -> bool {
        if matches!(self.state, State::Prepared | State::Stopped) {
            return true;
        }
        if !force_reset(self.regs, &mut self.io) {
            return false;
        }
        clear_mailboxes(self.regs, &mut self.io, self.secure);
        // SAFETY: synchronous forced reset verified all stop bits. No await in Drop.
        unsafe {
            self.allocation.stopped();
        }
        self.state = State::Stopped;
        true
    }
}

// Version-dependent DMCUB reset quirks (`hub_reset`, `dcn35`) thread
// through as extra parameters; the allow matches the established
// precedent for wide private helpers in this crate.
#[allow(clippy::too_many_arguments)]
fn configure(
    regs: &Regs,
    cached_inbox: bool,
    io: &mut impl Io,
    layout: Layout,
    place: Placement,
    fb_base: u64,
    fb_offset: u64,
    options: BootOptions,
    secure: bool,
    hub_reset: u32,
    dcn35: bool,
) -> Result<(), Error> {
    // CW0/1 use translated MC addresses; CW3..6 use GPU addresses directly.
    let translate = |w| {
        place
            .address(w)
            .checked_sub(fb_base)
            .and_then(|n| n.checked_add(fb_offset))
            .filter(|n| *n < 1 << 48)
            .ok_or(Error::Invalid)
    };
    let inst = translate(Window::Instructions)?;
    let stack = translate(Window::Stack)?;
    // Linux dmub_srv_hw_init skips backdoor_load after a PSP load.
    // PSP owns CW0/1 and may hide their host readback. Loader::boot only
    // reaches this path after this retained PSP session accepted the image;
    // resume requires a previously running owner with that session intact.
    // Do not infer PSP load failure from protected register visibility.
    if !secure {
        update(io, regs.sec_cntl, 1 << 16, 1 << 16);
        for (window, address) in [(Window::Instructions, inst), (Window::Stack, stack)] {
            write_window(regs, io, window, address, layout.region(window).size, true)?;
        }
        update(io, regs.sec_cntl, (1 << 16) | 0x3f00, 0x2000);
    }
    for window in [Window::Vbios, Window::Mailbox, Window::Trace, Window::State] {
        // The mailbox window is REGION4, not CW4, on the uncached path.
        if window == Window::Mailbox && !cached_inbox {
            continue;
        }
        write_window(
            regs,
            io,
            window,
            place.address(window),
            layout.region(window).size,
            false,
        )?;
    }
    if !cached_inbox {
        // `dmub_dcn20_setup_windows`: the mailbox memory's GPU address in
        // REGION4's OFFSET, TOP = size - 1 with ENABLE. The firmware reads
        // the inbox at GPU 0x80000000 through this window.
        let mailbox = place.address(Window::Mailbox);
        let size = layout.region(Window::Mailbox).size;
        io.write(
            regs.region4_offset.ok_or(Error::Unsupported)?,
            mailbox as u32,
        );
        io.write(
            regs.region4_offset_high.ok_or(Error::Unsupported)?,
            (mailbox >> 32) as u32,
        );
        io.write(
            regs.region4_top.ok_or(Error::Unsupported)?,
            WINDOW_ENABLE | (size - 1),
        );
    }
    // DCN 3.5 only, when the image declares shared state: program the
    // REGION6 window Linux's `dmub_dcn35_setup_windows` programs (GPU
    // address directly, like CW3..6; TOP is size - 1 with ENABLE, like
    // REGION5 below). Images without shared state keep a zero-size
    // region, which stays unprogrammed — as on 3.1.4/3.2.
    let shared = layout.region(Window::SharedState);
    if shared.size > 0 {
        write_region6(io, place.address(Window::SharedState), shared.size)?;
    }
    let trace = place.address(Window::Trace);
    write_window_fields(
        io,
        &[
            (regs.region5_offset, trace as u32, 0xffff_ff00),
            (regs.region5_offset_high, (trace >> 32) as u32, 0xffff),
            (
                regs.region5_top,
                WINDOW_ENABLE | (layout.region(Window::Trace).size - 1),
                WINDOW_ENABLE | ADDRESS_MASK,
            ),
        ],
    )?;
    write_configuration(io, regs.outbox0_base, 0xa000_0010, u32::MAX)?;
    write_configuration(
        io,
        regs.outbox0_size,
        layout.region(Window::Trace).size - 16,
        u32::MAX,
    )?;
    // The inbox/outbox rings: the cached CW4 window base 0x64000000, or
    // the uncached REGION4 base 0x80000000.
    let mailbox_base = if cached_inbox {
        0x6400_0000
    } else {
        0x8000_0000
    };
    for (base, address) in [
        (regs.inbox1_base, mailbox_base),
        (regs.outbox1_base, mailbox_base + RING_SIZE),
    ] {
        write_configuration(io, base, address, u32::MAX)?;
        write_configuration(io, base + 1, RING_SIZE, u32::MAX)?;
    }
    write_configuration(io, regs.options, options.bits(), u32::MAX)?;
    if !secure {
        verify_configuration(io, regs.sec_cntl, (1 << 16) | 0x3f00, 0x2000)?;
    }
    update(io, hub_reset, HUB_RESET_BIT, 0);
    io.write(regs.psp_version, options.psp_version & 0x0011_00ff);
    // DCN 3.5 only: Linux's `dmub_dcn35_reset_release` disables the LONO
    // clock gates in DMU_CLK_CNTL; the 3.1.4/3.2 releases never touch the
    // register, so other versions keep the old behavior.
    if dcn35 {
        update(io, DMU_CLK_CNTL, LONO_GATE_DISABLE, LONO_GATE_DISABLE);
    }
    update(io, regs.cntl, ENABLE | (1 << 19), ENABLE | (1 << 19));
    fence(Ordering::SeqCst);
    if let Some(cntl2) = regs.cntl2 {
        update(io, cntl2, 1, 0);
    } else {
        // dmub_dcn20_reset_release (also DCN2.1): reset is in CNTL.
        update(io, regs.cntl, SOFT_RESET, 0);
    }
    Ok(())
}
fn write_window(
    regs: &Regs,
    io: &mut impl Io,
    window: Window,
    address: u64,
    size: u32,
    inclusive: bool,
) -> Result<(), Error> {
    if address & 0xff != 0 || address >= 1 << 48 || size == 0 {
        return Err(Error::Invalid);
    }
    let index = window as u32;
    let base = 0x6000_0000 + (index << 24);
    write_window_fields(
        io,
        &[
            (regs.cw_offset + index * 2, address as u32, 0xffff_ff00),
            (
                regs.cw_offset_high + index * 2,
                (address >> 32) as u32,
                0xffff,
            ),
            (regs.cw_base + index, base, ADDRESS_MASK),
            (
                regs.cw_top + index,
                WINDOW_ENABLE | ((base + size - u32::from(inclusive)) & ADDRESS_MASK),
                WINDOW_ENABLE | ADDRESS_MASK,
            ),
        ],
    )?;
    Ok(())
}

/// Program the REGION6 shared-state window, following Linux
/// `dmub_dcn35_setup_windows`: offset (lo/hi) plus TOP as size - 1 with
/// the ENABLE bit — the same shape as REGION5's programming above, and
/// the same read-back verification as `write_window`. Only called with
/// a non-empty region; `size` is the aligned region size, so `size - 1`
/// cannot underflow.
fn write_region6(io: &mut impl Io, address: u64, size: u32) -> Result<(), Error> {
    if address & 0xff != 0 || address >= 1 << 48 || size == 0 {
        return Err(Error::Invalid);
    }
    write_window_fields(
        io,
        &[
            (REGION6_OFFSET, address as u32, 0xffff_ff00),
            (REGION6_OFFSET_HIGH, (address >> 32) as u32, 0xffff),
            (
                REGION6_TOP,
                WINDOW_ENABLE | ((size - 1) & ADDRESS_MASK),
                WINDOW_ENABLE | ADDRESS_MASK,
            ),
        ],
    )?;
    Ok(())
}

/// Capability-bound proof that inherited Phoenix DMCUB windows are no longer
/// reachable. Dropping an unfinished handoff keeps mailbox ownership blocked.
#[derive(Debug)]
pub(crate) struct RetiredDmub {
    map: MmioRegion,
    base: u64,
    authority: Cap<BusDeviceCap, Write>,
    ownership: Option<LoaderOwnership>,
}
static INHERITED_RETIRED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
pub(crate) fn inherited_retired() -> bool {
    INHERITED_RETIRED.load(Ordering::Acquire)
}
impl RetiredDmub {
    fn access<T>(&self, f: impl FnOnce(&mut Mmio) -> T) -> Result<T, Error> {
        let mut io = Mmio {
            regs: self.map,
            base: self.base,
            vram: self.map,
        };
        self.authority
            .invoke(IoOp(|| f(&mut io)))
            .map_err(|_| Error::Revoked)
    }
    fn verify(&self, gpu: &AmdGpu) -> Result<(), Error> {
        if self.map.virt != gpu.regs.virt
            || self.map.phys != gpu.regs.phys
            || self.map.len != gpu.regs.len
        {
            return Err(Error::Invalid);
        }
        if !self.access(|io| reset_confirmed(Regs::DCN314, io))? {
            return Err(Error::StopTimeout);
        }
        Ok(())
    }
    pub(crate) fn clear_stale_windows(&self, gpu: &AmdGpu) -> Result<(), Error> {
        self.verify(gpu)?;
        self.access(clear_retired_phoenix_windows)?
    }
}
fn clear_retired_phoenix_windows(io: &mut impl Io) -> Result<(), Error> {
    if !reset_confirmed(Regs::DCN314, io) {
        return Err(Error::StopTimeout);
    }
    for reg in (0x19e..=0x1a4).chain(0x1af..=0x1b4) {
        write_configuration(io, reg, 0, u32::MAX)?;
    }
    clear_mailboxes(Regs::DCN314, io, true);
    Ok(())
}
impl Drop for RetiredDmub {
    fn drop(&mut self) {
        if let Some(owner) = self.ownership.take() {
            core::mem::forget(owner);
        }
    }
}
/// # Safety
/// Exclusive ownership of this Phoenix GPU, its power state and permanent BAR.
/// All replacement firmware must have passed preflight before this call.
pub(crate) async unsafe fn retire_inherited_phoenix(
    gpu: &AmdGpu,
    authority: Cap<BusDeviceCap, Write>,
) -> Result<RetiredDmub, Error> {
    let block = amdgpu_dmub::dmub_ip(gpu).map_err(|_| Error::Unsupported)?;
    if (block.major, block.minor, block.revision) != (3, 1, 4) {
        return Err(Error::Unsupported);
    }
    let base = crate::amdgpu_psp_ring::bank(
        gpu,
        crate::amdgpu_discovery::HW_ID_DCN,
        &[(3, 1, 4)],
        2,
        Regs::DCN314.bound,
    )
    .map_err(|_| Error::Invalid)?;
    let retired = RetiredDmub {
        map: gpu.regs,
        base,
        authority,
        ownership: Some(claim_loader().ok_or(Error::Busy)?),
    };
    // From the first mutation onward firmware attach is no longer valid,
    // including timeout, capability revocation and future cancellation.
    INHERITED_RETIRED.store(true, Ordering::Release);
    let regs = Regs::DCN314;
    let enabled = retired.access(|io| io.read(regs.cntl))?;
    if enabled == u32::MAX {
        return Err(Error::Unsupported);
    }
    if enabled & ENABLE != 0 {
        retired.access(|io| io.write(regs.gpint, STOP))?;
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        loop {
            if retired.access(|io| {
                io.read(regs.gpint) == 2 << 16
                    && io.read(regs.stop_reply) == 0xdeaddead
                    && io.read(regs.cntl) & (1 << 20) != 0
            })? || poll_cap.tripped()
                || deadline.expired()
            {
                break;
            }
            narf_scheduler::yield_now().await;
        }
    }
    let deadline = narf_time::Deadline::after_ms(100);
    let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
    loop {
        if retired.access(|io| force_reset(regs, io))? {
            retired.verify(gpu)?;
            return Ok(retired);
        }
        if poll_cap.tripped() || deadline.expired() {
            return Err(Error::StopTimeout);
        }
        narf_scheduler::yield_now().await;
    }
}

/// Owns DMCUB, its reservation, and mailbox until a verified stop. System
/// suspend is refused for this object's lifetime; replay is not implemented.
#[derive(Debug)]
pub struct Loader {
    engine: Engine<Mmio>,
    fb: MmioRegion,
    transport: Option<Dmub>,
    ownership: Option<LoaderOwnership>,
    psp: Option<crate::amdgpu_psp_ring::Psp>,
    signed_instructions: Vec<u8>,
    toc: Vec<u8>,
    /// The ASD container for the PSP 12.0 load method; empty on the
    /// TOC method. A non-empty ASD is the PSP 12.0 dispatch signal in
    /// `boot`.
    asd: Vec<u8>,
    /// The container of the PSP's trusted applications, if there is one.
    applications: Vec<u8>,
    dpias: u8,
    /// Raphael's graphics set, loaded through the PSP in place of DMCUB alone.
    graphics: Option<crate::amdgpu_gfx_navi22::Firmware>,
    graphics_phoenix: Option<crate::amdgpu_phoenix_firmware::Firmware>,
    /// The graphics set was accepted and the RLC autoload completed.
    graphics_booted: bool,
    phoenix_boot: Option<alloc::boxed::Box<crate::amdgpu_phoenix_boot::EarlyBoot>>,
}
impl Loader {
    /// Provision firmware storage using VBIOS reservations, current DMUB
    /// windows, the boot framebuffer and explicit existing GPU allocations.
    /// Construction only reads registers and stages ordinary RAM; `boot` is
    /// still the explicit point that replaces firmware.
    ///
    /// # Safety
    /// The contracts of `new` and `amdgpu_vram_boot::Plan::into_pool` apply.
    /// In particular, every non-firmware allocation (including other scanouts,
    /// cursors, PSP/GART storage and other pools) must appear in `other_clients`
    /// as GPU addresses. `boot_framebuffer` uses PCI/bus-physical addresses.
    /// The caller owns the unprotected VRAM for this loader's entire lifetime.
    pub unsafe fn from_boot_memory(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        firmware: &amdgpu_dmub::Firmware,
        boot_framebuffer: core::ops::Range<u64>,
        other_clients: &[core::ops::Range<u64>],
    ) -> Result<Self, Error> {
        let prepared = firmware.prepare_from_gpu(gpu).map_err(Error::Firmware)?;
        // SAFETY: inherited readable mappings, matching cap and stable ownership.
        let plan = unsafe {
            crate::amdgpu_vram_boot::Plan::read(gpu, &authority, boot_framebuffer, other_clients)
        }
        .map_err(Error::Memory)?;
        // SAFETY: caller supplies the complete inventory and owns the remainder.
        let pool = unsafe { plan.into_display_pool(&authority) }.map_err(Error::Memory)?;
        // SAFETY: this pool owns the free ranges; the retained VBIOS and device
        // lifetime/direct-load requirements are inherited from the caller.
        unsafe { Self::new(gpu, authority, &pool, &prepared) }
    }
    /// # Safety
    /// `authority` must control this GPU. The caller must retain its mappings
    /// and exclusive device ownership (including resets/hot-unplug) for this
    /// loader's lifetime. `pool` must be known-free VRAM on this same GPU;
    /// `prepared` must contain the authenticated DMCUB image for this GPU's
    /// DCN version and this GPU's validated VBIOS. Select this only on a
    /// platform supporting direct load.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        prepared: &Prepared<'_>,
    ) -> Result<Self, Error> {
        // SAFETY: ownership and permanent mappings are forwarded.
        unsafe { Self::new_owned(gpu, authority, pool, prepared, None) }
    }
    unsafe fn new_owned(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        prepared: &Prepared<'_>,
        mut retired: Option<&mut RetiredDmub>,
    ) -> Result<Self, Error> {
        // Keep the retirement guard alive on all constructor errors.
        let normal_owner = if retired.is_none() {
            Some(claim_loader().ok_or(Error::Busy)?)
        } else {
            None
        };
        let ip = amdgpu_dmub::dmub_ip(gpu).map_err(|_| Error::Unsupported)?;
        if ip.num_bases < 3 {
            return Err(Error::Unsupported);
        }
        let regs = amdgpu_dmub::Regs::for_version((ip.major, ip.minor, ip.revision))
            .ok_or(Error::Unsupported)?;
        // Resolve reset from the same table as force_reset: DCN2.1 is
        // 0x343, DCN3.1.4/3.2 is 0x342, and DCN3.5 is 0x341.
        let dcn35 = (ip.major, ip.minor, ip.revision) == (3, 5, 0);
        let hub_reset = regs.hub_reset;
        let base = ip.base_addrs[2] as u64 * 4;
        if base
            .checked_add(regs.bound as u64 * 4)
            .is_none_or(|end| end > gpu.regs.len)
        {
            return Err(Error::Invalid);
        }
        let mut io = Mmio {
            regs: gpu.regs,
            base,
            vram: pool.mapping(),
        };
        let (base_field, offset_field, supported) = authority
            .invoke(IoOp(|| {
                (
                    io.read(regs.fb_base),
                    io.read(regs.fb_offset),
                    io.read(regs.supported),
                )
            }))
            .map_err(|_| Error::Revoked)?;
        if [base_field, offset_field, supported].contains(&u32::MAX) || supported & ENABLE == 0 {
            return Err(Error::Unsupported);
        }
        // MEMSIZE is the size authority, as in amdgpu_gmc_vram_location.
        // DCN supplies only the MC base/physical offset, never FB_TOP.
        let fb_base = u64::from(base_field & 0xff_ffff) << 24;
        let fb_offset = u64::from(offset_field & 0xff_ffff) << 24;
        let fb_end = fb_base
            .checked_add(gpu.vram.size)
            .filter(|end| *end <= 1 << 48)
            .ok_or(Error::Invalid)?;
        let offset = pool.address().checked_sub(fb_base).ok_or(Error::Invalid)?;
        let map = pool.mapping();
        if fb_base >= fb_end
            || pool
                .address()
                .checked_add(map.len)
                .is_none_or(|end| end > fb_end)
            || offset
                .checked_add(map.len)
                .is_none_or(|end| end > gpu.fb_bar.len)
            || gpu.fb_bar.virt.checked_add(offset) != Some(map.virt)
            || gpu.fb_bar.phys.raw().checked_add(offset) != Some(map.phys.raw())
        {
            return Err(Error::Invalid);
        }
        let layout = prepared.layout();
        let allocation = pool
            .reserve(layout.size() as u64)
            .map_err(|_| Error::Allocation)?;
        let placement = layout
            .place(allocation.address(), fb_base..fb_end)
            .map_err(|_| Error::Invalid)?;
        // Validate translated end addresses before issuing any reset or upload.
        if allocation
            .address()
            .checked_sub(fb_base)
            .and_then(|n| n.checked_add(fb_offset))
            .and_then(|n| n.checked_add(layout.size() as u64))
            .is_none_or(|end| end > 1 << 48)
        {
            return Err(Error::Invalid);
        }
        let mut staging = Vec::new();
        staging
            .try_reserve_exact(layout.size() as usize)
            .map_err(|_| Error::Allocation)?;
        staging.resize(layout.size() as usize, 0);
        prepared.stage(&mut staging).map_err(|_| Error::Invalid)?;
        io.vram = allocation.mapping();
        Ok(Self {
            engine: Engine {
                io,
                authority,
                allocation,
                layout,
                placement,
                fb_base,
                fb_offset,
                staging,
                state: State::Prepared,
                secure: false,
                secure_tmr: None,
                regs,
                cached_inbox: prepared.cached_inbox(),
                hub_reset,
                dcn35,
            },
            fb: gpu.fb_bar,
            transport: None,
            ownership: retired
                .as_mut()
                .and_then(|r| r.ownership.take())
                .or(normal_owner),
            psp: None,
            dpias: amdgpu_dmub::dpia_count(ip),
            graphics: None,
            graphics_phoenix: None,
            graphics_booted: false,
            phoenix_boot: None,
            signed_instructions: Vec::new(),
            toc: Vec::new(),
            asd: Vec::new(),
            applications: Vec::new(),
        })
    }
    /// Construct the PSP load method. Both firmware containers must have been
    /// authenticated by the registry. No fallback to direct load is performed.
    ///
    /// # Safety
    /// The device/mapping/pool ownership requirements of `new` apply, together
    /// with exclusive PSP, HDP and power-management ownership from `Psp::new`.
    /// Existing engines must not depend on a driver-managed TMR being replaced.
    pub unsafe fn new_psp(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: &amdgpu_dmub::Firmware,
        toc: &[u8],
    ) -> Result<Self, Error> {
        // SAFETY: inherited ownership contract.
        unsafe { Self::new_psp_owned(gpu, authority, pool, firmware, toc, None) }
    }
    /// # Safety
    /// Same as new_psp; retirement must belong to this exact device.
    pub(crate) unsafe fn new_psp_retired(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: &amdgpu_dmub::Firmware,
        toc: &[u8],
        mut retired: RetiredDmub,
    ) -> Result<Self, Error> {
        retired.verify(gpu)?;
        // SAFETY: verified retirement transfers the existing exclusive claim.
        unsafe { Self::new_psp_owned(gpu, authority, pool, firmware, toc, Some(&mut retired)) }
    }
    unsafe fn new_psp_owned(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: &amdgpu_dmub::Firmware,
        toc: &[u8],
        retired: Option<&mut RetiredDmub>,
    ) -> Result<Self, Error> {
        let prepared = firmware.prepare_from_gpu(gpu).map_err(Error::Firmware)?;
        crate::amdgpu_psp_ring::toc_payload(toc).map_err(Error::Psp)?;
        // SAFETY: caller owns both engines and the shared pool; construction
        // performs no resets/uploads. Loader's claim excludes other owners.
        let mut loader = unsafe { Self::new_owned(gpu, authority, pool, &prepared, retired) }?;
        let image = firmware.image().map_err(Error::Firmware)?;
        loader
            .signed_instructions
            .try_reserve_exact(image.signed_instructions().len())
            .map_err(|_| Error::Allocation)?;
        loader
            .signed_instructions
            .extend_from_slice(image.signed_instructions());
        loader
            .toc
            .try_reserve_exact(toc.len())
            .map_err(|_| Error::Allocation)?;
        loader.toc.extend_from_slice(toc);
        // SAFETY: inherited permanent pool, exact physical GPU and exclusive PSP.
        loader.psp = Some(
            unsafe { crate::amdgpu_psp_ring::Psp::new(gpu, authority, pool) }
                .map_err(Error::Psp)?,
        );
        loader.engine.secure = true;
        Ok(loader)
    }
    /// Construct the PSP 12.0 load method for Renoir/Cezanne. The ASD
    /// container must have been authenticated by the registry, as the TOC
    /// must for `new_psp`. No fallback to direct load is performed.
    ///
    /// # Safety
    /// The device/mapping/pool ownership requirements of `new` apply, together
    /// with exclusive PSP, HDP and power-management ownership from
    /// `Psp::new_psp12`. Existing engines must not depend on a
    /// driver-managed TMR being replaced.
    pub unsafe fn new_psp12(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        firmware: &amdgpu_dmub::Firmware,
        asd: &[u8],
    ) -> Result<Self, Error> {
        let prepared = firmware.prepare_from_gpu(gpu).map_err(Error::Firmware)?;
        crate::amdgpu_psp_ring::asd_payload(asd).map_err(Error::Psp)?;
        // SAFETY: caller owns both engines and the shared pool; construction
        // performs no resets/uploads. Loader's claim excludes other owners.
        let mut loader = unsafe { Self::new(gpu, authority, pool, &prepared) }?;
        let image = firmware.image().map_err(Error::Firmware)?;
        loader
            .signed_instructions
            .try_reserve_exact(image.signed_instructions().len())
            .map_err(|_| Error::Allocation)?;
        loader
            .signed_instructions
            .extend_from_slice(image.signed_instructions());
        loader
            .asd
            .try_reserve_exact(asd.len())
            .map_err(|_| Error::Allocation)?;
        loader.asd.extend_from_slice(asd);
        // SAFETY: inherited permanent pool, exact physical GPU and exclusive PSP.
        loader.psp = Some(
            unsafe { crate::amdgpu_psp_ring::Psp::new_psp12(gpu, authority, pool) }
                .map_err(Error::Psp)?,
        );
        loader.engine.secure = true;
        Ok(loader)
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    /// Load Raphael's whole graphics set through this loader's PSP session at
    /// `boot`, in place of DMCUB alone, as Linux's `psp_load_non_psp_fw` does
    /// for every non-PSP firmware (SDMA, CE, PFP, ME, MEC, MEC2, RLC with its
    /// autoload, VCN, DMCUB). The set's DMCUB payload must be the signed
    /// instructions this loader prepared, so the DMUB boot that follows runs
    /// exactly what the display path validated.
    pub fn set_graphics(
        &mut self,
        graphics: crate::amdgpu_gfx_navi22::Firmware,
    ) -> Result<(), Error> {
        use crate::amdgpu_gfx_firmware::Source;
        if self.psp.is_none()
            || self.engine.state != State::Prepared
            || self.graphics.is_some()
            || self.graphics_phoenix.is_some()
        {
            return Err(Error::Busy);
        }
        if graphics.profile() != &crate::amdgpu_rdna2::RAPHAEL {
            return Err(Error::Unsupported);
        }
        let images = graphics.images().map_err(|_| Error::Invalid)?;
        let dmcub = Source::ORDER
            .iter()
            .position(|s| *s == Source::Dmcub)
            .and_then(|i| images[i])
            .and_then(|image| image.payloads().next())
            .ok_or(Error::Invalid)?;
        if dmcub.bytes() != self.signed_instructions.as_slice() {
            return Err(Error::Invalid);
        }
        self.graphics = Some(graphics);
        Ok(())
    }
    /// Prepare Phoenix's graphics replacement in this exact PSP session.
    /// Its DMCUB instructions must match the display loader's signed copy.
    pub fn set_graphics_phoenix(
        &mut self,
        graphics: crate::amdgpu_phoenix_firmware::Firmware,
    ) -> Result<(), Error> {
        if self.engine.state != State::Prepared
            || self.graphics.is_some()
            || self.graphics_phoenix.is_some()
        {
            return Err(Error::Busy);
        }
        if !self
            .psp
            .as_ref()
            .is_some_and(crate::amdgpu_psp_ring::Psp::is_phoenix)
        {
            return Err(Error::Unsupported);
        }
        graphics.validate().map_err(|_| Error::Invalid)?;
        let image = graphics
            .image(crate::amdgpu_phoenix_firmware::Source::Dmcub)
            .map_err(|_| Error::Invalid)?;
        let payload = image.payloads().next().ok_or(Error::Invalid)?;
        if payload.bytes() != self.signed_instructions.as_slice() {
            return Err(Error::Invalid);
        }
        self.graphics_phoenix = Some(graphics);
        Ok(())
    }
    /// # Safety
    /// Whole-device ownership, permanent GPU mappings and the same pool as
    /// this loader. These owners stay retained through every firmware failure.
    pub(crate) unsafe fn prepare_phoenix_hardware(
        &mut self,
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<(), Error> {
        if self.engine.state != State::Prepared
            || self.phoenix_boot.is_some()
            || self.graphics_phoenix.is_none()
        {
            return Err(Error::Busy);
        }
        // SAFETY: forwarded exact-device, exclusive ownership contract.
        let boot = unsafe { crate::amdgpu_phoenix_boot::EarlyBoot::new(gpu, authority, pool) }
            .map_err(Error::PhoenixBoot)?;
        self.phoenix_boot = Some(alloc::boxed::Box::new(boot));
        Ok(())
    }
    pub(crate) fn take_phoenix_hardware(
        &mut self,
    ) -> Option<crate::amdgpu_phoenix_boot::EarlyHardware> {
        if !self.graphics_booted {
            return None;
        }
        self.phoenix_boot.as_mut()?.take()
    }
    /// `AMDGPU_INFO_FW_VERSION`'s view of the graphics set this loader holds:
    /// its CP, RLC, SDMA, VCN and DMCUB headers, and the TOC its PSP session
    /// took. SOS is the BIOS's, which Linux reports as 0.
    pub(crate) fn graphics_versions(&self) -> Option<crate::amdgpu_info_navi22::Firmware> {
        use crate::amdgpu_gfx_firmware::Source;
        let set = self.graphics.as_ref()?;
        let g = |source| set.source_bytes(source);
        crate::amdgpu_info_navi22::Firmware::parse(&crate::amdgpu_info_navi22::Files {
            me: g(Source::Me)?,
            pfp: g(Source::Pfp)?,
            ce: g(Source::Ce)?,
            mec: g(Source::Mec)?,
            mec2: g(Source::Mec2),
            rlc: g(Source::Rlc)?,
            sdma: g(Source::Sdma)?,
            sos: None,
            toc: (!self.toc.is_empty()).then_some(self.toc.as_slice()),
            vcn: g(Source::Vcn)?,
            dmcub: g(Source::Dmcub)?,
        })
        .ok()
    }
    pub(crate) fn phoenix_versions(&self) -> Option<(crate::amdgpu_info_navi22::Firmware, u32)> {
        if !self.graphics_booted {
            return None;
        }
        let (mut fw, imu) = self.graphics_phoenix.as_ref()?.versions().ok()?;
        // PSP TOC uses the common version (+16) and feature (+32).
        if self.toc.len() >= 36 {
            fw.toc = crate::amdgpu_info_navi22::Version {
                ver: u32::from_le_bytes(self.toc[16..20].try_into().ok()?),
                feature: u32::from_le_bytes(self.toc[32..36].try_into().ok()?),
            };
        }
        Some((fw, imu))
    }
    /// Run the trusted applications of `container` after the next `boot`. Without
    /// them only the panel's alternate scrambler reset may stay locked.
    pub(crate) fn set_applications(&mut self, container: Vec<u8>) -> Result<(), Error> {
        let phoenix = self
            .psp
            .as_ref()
            .is_some_and(crate::amdgpu_psp_ring::Psp::is_phoenix);
        if !phoenix {
            return Err(Error::Unsupported);
        }
        self.applications = container;
        Ok(())
    }
    /// `edp_set_panel_assr` for the link encoder `backend`.
    pub(crate) async fn unlock_assr(&mut self, backend: u8) -> bool {
        let Some(psp) = self.psp.as_mut().filter(|_| !self.applications.is_empty()) else {
            return false;
        };
        match psp.unlock_assr(backend).await {
            Ok(unlocked) => unlocked,
            Err(error) => {
                psp_phase("assr", error);
                false
            }
        }
    }
    /// The PSP session that loaded VCN, for its later power transitions (DPG
    /// register lists after an idle gate). Only after a graphics boot.
    pub(crate) fn media_psp(&mut self) -> Option<&mut crate::amdgpu_psp_ring::Psp> {
        if !self.graphics_booted {
            return None;
        }
        self.psp.as_mut()
    }
    /// Whether `boot` loaded the graphics set and the RLC autoload completed.
    pub fn graphics_booted(&self) -> bool {
        self.graphics_booted
    }
    /// Instruction PCs from the sched and KIQ images this PSP loaded.
    /// A prepared/failed set cannot authorize MES startup.
    pub(crate) fn mes_start_addrs(&self) -> Option<[u64; 2]> {
        if !self.graphics_booted {
            return None;
        }
        self.graphics_phoenix.as_ref()?.mes_start_addrs().ok()
    }
    /// After a graphics boot, what VCN's start needs from the PSP session
    /// that loaded it: the session itself (for the DPG register lists it
    /// writes into VCN's SRAM), the VCN TMR addresses it recorded, and the
    /// VCN container's size, which sizes VCPU cache window 0.
    pub(crate) fn media(
        &mut self,
    ) -> Option<(
        &mut crate::amdgpu_psp_ring::Psp,
        crate::amdgpu_psp_ring::MediaFirmware,
        usize,
    )> {
        if !self.graphics_booted {
            return None;
        }
        let size = self.graphics.as_ref()?.vcn_size()?;
        let firmware = self.psp.as_ref()?.media_firmware();
        Some((self.psp.as_mut()?, firmware, size))
    }
    pub async fn boot(&mut self, options: BootOptions) -> Result<(), Error> {
        if self.psp.is_some() {
            if !matches!(self.engine.state, State::Prepared | State::Stopped) {
                return Err(Error::Busy);
            }
            // A dropped PSP future must not allow a second boot attempt.
            self.engine.state = State::Starting;
            self.engine.quiesce(false).await?;
            let psp = self.psp.as_mut().unwrap();
            if self.graphics_phoenix.is_some() {
                let early = self.phoenix_boot.as_mut().ok_or(Error::Invalid)?;
                early
                    .before_psp(psp.fb_location())
                    .await
                    .inspect_err(|error| {
                        crate::amdgpu_phoenix_boot::boot_phase("common/mmhub/ih", Err(*error))
                    })
                    .map_err(Error::PhoenixBoot)?;
            }
            psp.start()
                .await
                .inspect_err(|error| psp_phase("ring-start", *error))
                .map_err(Error::Psp)?;
            if self.asd.is_empty() {
                psp.setup_tmr(&self.toc)
                    .await
                    .inspect_err(|error| psp_phase("toc/tmr", *error))
                    .map_err(Error::Psp)?;
                if let Some(graphics) = self.graphics_phoenix.as_ref() {
                    psp.load_gfx_phoenix(graphics)
                        .await
                        .inspect_err(|error| psp_phase("firmware-load", *error))
                        .map_err(Error::Psp)?;
                    // Linux phase 2: SMU hw_init, then display hw_init.
                    self.phoenix_boot
                        .as_mut()
                        .ok_or(Error::Invalid)?
                        .after_psp()
                        .await
                        .inspect_err(|error| {
                            crate::amdgpu_phoenix_boot::boot_phase("smu", Err(*error))
                        })
                        .map_err(Error::PhoenixBoot)?;
                } else {
                    match self.graphics.as_ref() {
                        Some(graphics) => {
                            psp.load_gfx_rdna2(graphics).await.map_err(Error::Psp)?;
                            psp.wait_gfx_boot_rdna2().await.map_err(Error::Psp)?;
                            self.graphics_booted = true;
                        }
                        None => psp
                            .load_dmub(&self.signed_instructions)
                            .await
                            .map_err(Error::Psp)?,
                    }
                }
            } else {
                // PSP 12.0 order (`psp_hw_start`): TOC-less TMR, then the
                // DMUB load, then the ASD load.
                psp.setup_tmr_psp12().await.map_err(Error::Psp)?;
                psp.load_dmub(&self.signed_instructions)
                    .await
                    .map_err(Error::Psp)?;
                psp.load_asd(&self.asd).await.map_err(Error::Psp)?;
            }
            self.engine.secure_tmr = psp.raphael_dmub_tmr().map_err(Error::Psp)?;
            self.engine.state = State::Stopped;
        }
        self.engine.boot(options).await?;
        self.attach_transport()?;
        if self.graphics_phoenix.is_some() {
            // amdgpu_device_ip_hw_init_phase2: SMU -> display -> GFX.
            // gfx_v11_0_hw_init waits for RLC here, before GFXHUB enable.
            self.psp
                .as_mut()
                .ok_or(Error::Invalid)?
                .wait_gfx_boot_phoenix()
                .await
                .inspect_err(|error| psp_phase("rlc-autoload", *error))
                .map_err(Error::Psp)?;
            self.graphics_booted = true;
        }
        if let Some(psp) = self.psp.as_mut().filter(|_| !self.applications.is_empty()) {
            // Last, so that a failure costs nothing else.
            if let Err(error) = psp.load_applications(&self.applications).await {
                psp_phase("applications", error);
            }
        }
        Ok(())
    }
    /// `dm_dmub_hw_resume` for an s0ix resume. The PSP kept the TMR, so DMCUB
    /// alone is checked. Still initialized, it is given its auto-load wait.
    /// Otherwise it is booted again from the TMR, as `dm_dmub_hw_init`
    /// boots it: the data windows re-staged from system memory, no PSP load.
    /// Its transport is then attached again.
    pub async fn resume_dmub(&mut self, options: BootOptions) -> Result<(), Error> {
        if self.engine.state != State::Running {
            return Err(Error::Busy);
        }
        if self.engine.is_hw_init()? {
            return self.engine.wait_for_auto_load().await;
        }
        self.transport = None;
        // The hardware lost DMCUB; its owner state follows.
        self.engine.state = State::Stopped;
        self.engine.boot(options).await?;
        self.attach_transport()
    }
    fn attach_transport(&mut self) -> Result<(), Error> {
        let io = &self.engine.io;
        let regs = self.engine.regs;
        let cached_inbox = self.engine.cached_inbox;
        let mailbox = amdgpu_dmub::OwnedMailbox {
            fb_base: self.engine.fb_base,
            range: self.engine.placement.inbox()
                ..self.engine.placement.inbox()
                    + u64::from(self.engine.layout.region(Window::Mailbox).size),
        };
        let transport = self
            .engine
            .authority
            .invoke(IoOp(|| {
                // SAFETY: this loader owns the verified running DMCUB and all mappings.
                unsafe {
                    Dmub::attach_owned_regions(
                        io.regs,
                        self.fb,
                        io.base,
                        self.dpias,
                        regs,
                        cached_inbox,
                        mailbox,
                    )
                }
            }))
            .map_err(|_| Error::Revoked)
            .and_then(|result| result.map_err(Error::Transport));
        match transport {
            Ok(transport) => {
                self.transport = Some(transport);
                Ok(())
            }
            Err(error) => {
                self.engine.state = State::Failed;
                self.engine.diagnose_failure(error);
                Err(error)
            }
        }
    }
    pub async fn stop(&mut self) -> Result<(), Error> {
        // Releasing the TMR needs every engine running from it reset. After a
        // graphics boot the RLC and CP do, and nothing here resets them, so
        // the loader stays up (and a suspend is refused) rather than pull the
        // TMR from under them.
        if self.graphics_booted
            || self.graphics_phoenix.is_some()
                && self.psp.as_ref().is_some_and(|psp| {
                    psp.gfx_load_state() != crate::amdgpu_psp_ring::GfxLoadState::Absent
                })
        {
            // A partial/cancelled upload may already have started RLC, even
            // if its completion proof never arrived. Keep that TMR owned.
            return Err(Error::Busy);
        }
        self.transport = None;
        self.engine.stop().await?;
        if let Some(psp) = self.psp.as_mut() {
            // SAFETY: verified DMCUB reset precedes release of its secure TMR.
            unsafe { psp.stop().await }.map_err(Error::Psp)?;
        }
        Ok(())
    }
    /// `psp_suspend` ahead of a mode 2 reset: DMUB stopped, then the TMR
    /// released and the PSP ring stopped while the RLC and CP may still run from
    /// the TMR, as Linux's suspend before the reset does. A later `boot` loads
    /// the graphics set again. It sets the TMR up in the same memory if
    /// [`Self::confirm_reset`] said that the reset was done.
    ///
    /// # Safety
    /// The caller resets every engine running from the TMR (mode 2) before
    /// anything else runs, and boots this loader again before the display or
    /// graphics are used.
    pub(crate) async unsafe fn stop_for_reset(&mut self) -> Result<(), Error> {
        if let Some(early) = self.phoenix_boot.as_mut() {
            // SAFETY: this method requires the caller's all-engine reset next.
            unsafe { early.allow_reset() }.map_err(Error::PhoenixBoot)?;
        }
        self.graphics_booted = false;
        self.transport = None;
        self.engine.stop().await?;
        if let Some(psp) = self.psp.as_mut() {
            // SAFETY: DMCUB is reset above; the caller resets the rest.
            unsafe { psp.stop_for_reset().await }.map_err(Error::Psp)?;
        }
        Ok(())
    }
    /// The reset that [`Self::stop_for_reset`] prepared is done.
    pub(crate) fn confirm_reset(&mut self) {
        if let Some(psp) = self.psp.as_mut() {
            psp.confirm_reset();
        }
    }
    pub async fn enable_notifications(&mut self) -> Result<(), Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(&self.engine.authority, dmub.enable_notifications()).await
    }
    pub(crate) async fn command(&mut self, command: [u8; 64]) -> Result<[u8; 64], Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(&self.engine.authority, dmub.command(command)).await
    }
    /// [`amdgpu_dmub::Dmub::command_within`] through the booted transport.
    pub(crate) async fn command_within(
        &mut self,
        command: [u8; 64],
        ms: u64,
    ) -> Result<[u8; 64], Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(&self.engine.authority, dmub.command_within(command, ms)).await
    }
    /// `dmub_srv_get_fw_boot_status().restore_required`: DMCUB saved the DCN
    /// registers before the SoC powered DCN off, and waits to be told to
    /// restore them (`dcn31_z10_restore`).
    pub(crate) fn restore_required(&mut self) -> Result<bool, Error> {
        self.engine.restore_required()
    }
    pub(crate) async fn discover_sinks(&mut self) -> Result<Vec<crate::amdgpu_usbc::Sink>, Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(&self.engine.authority, crate::amdgpu_usbc::scan(dmub)).await
    }
    pub async fn hpd(&mut self, instance: u8, channel: Channel) -> Result<bool, Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(&self.engine.authority, dmub.hpd(instance, channel)).await
    }
    pub async fn typec_phy(&mut self, phy: u8) -> Result<(bool, bool, bool), Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(&self.engine.authority, dmub.typec_phy(phy)).await
    }
    pub async fn aux(
        &mut self,
        channel: Channel,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<(), Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(
            &self.engine.authority,
            dmub.aux(channel, instance, action, address, data),
        )
        .await
    }
    /// [`amdgpu_dmub::Dmub::aux_transfer`] through the booted transport.
    pub(crate) async fn aux_transfer(
        &mut self,
        channel: Channel,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<amdgpu_dmub::AuxReply, Error> {
        let dmub = self.transport.as_mut().ok_or(Error::Busy)?;
        authorized(
            &self.engine.authority,
            dmub.aux_transfer(channel, instance, action, address, data),
        )
        .await
    }
}
async fn authorized<T>(
    cap: &Cap<BusDeviceCap, Write>,
    future: impl Future<Output = Result<T, amdgpu_dmub::Error>>,
) -> Result<T, Error> {
    let mut future = core::pin::pin!(future);
    core::future::poll_fn(|cx| match cap.invoke(IoOp(|| future.as_mut().poll(cx))) {
        Ok(Poll::Ready(value)) => Poll::Ready(value.map_err(Error::Transport)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(_) => Poll::Ready(Err(Error::Revoked)),
    })
    .await
}
impl Drop for Loader {
    fn drop(&mut self) {
        self.transport = None;
        let stopped = self.engine.stop_on_drop();
        let psp_stopped = self.psp.as_ref().is_none_or(|psp| {
            matches!(
                psp.state(),
                crate::amdgpu_psp_ring::State::Prepared | crate::amdgpu_psp_ring::State::Stopped
            )
        });
        if !stopped || !psp_stopped {
            // Keep global mailbox/PM ownership blocked along with quarantined
            // VRAM. A new client must not race a possibly still-running DMUB.
            if let Some(owner) = self.ownership.take() {
                core::mem::forget(owner);
            }
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dmub_boot_tests.rs"]
mod tests;

fn psp_phase(phase: &str, error: crate::amdgpu_psp_ring::Error) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "amdgpu: PSP phase {phase}: {error:?}");
}
