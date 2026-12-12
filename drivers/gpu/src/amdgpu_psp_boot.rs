// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Discrete RDNA2/PSP11, Navi31/PSP13 and Navi48/PSP14 secure-OS bootstrap.
//! Protocol follows Linux `psp_v11_0.c`, `psp_v13_0.c` and `psp_v14_0.c`:
//! C2PMSG35 command/status, C2PMSG36 GPU address in MiB, C2PMSG81 SOS
//! heartbeat, all at MP0 base index **0** (not Phoenix PSP13's index 1;
//! Navi31's MP0 13.0.0 is index 0, `soc21.c`).
//! This requires initialized VRAM; it does not perform memory training,
//! create a GPCOM ring, allocate a TMR, or load graphics/SMC firmware.
use crate::{
    amdgpu::{AmdGpu, AMD_VENDOR},
    amdgpu_discovery as discovery,
    amdgpu_psp_firmware::{self as firmware, Component, Image, STAGING_SIZE},
    amdgpu_vram::{Pool, Reservation},
};
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Read, Write};

// linux-ctx: hdr=mp seg=0
// linux: mmMP0_SMN_C2PMSG_35
const STATUS: u32 = 0x63;
// linux: mmMP0_SMN_C2PMSG_36
const ADDRESS: u32 = 0x64;
// linux: mmMP0_SMN_C2PMSG_81
const SOS: u32 = 0x91;
// linux-ctx: reset
const DONE: u32 = 1 << 31; // linux: GFX_FLAG_RESPONSE

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Allocation,
    Revoked,
    Busy,
    Timeout,
    DeviceGone,
    Rejected(u32),
    Image(firmware::Error),
    Registry(narf_firmware::FirmwareError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Loading,
    Ready,
    Failed,
}

/// Immutable container copied inside live registry/blob capability invocations.
#[derive(Debug)]
pub struct Firmware {
    bytes: Vec<u8>,
    target: Target,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Rdna2(&'static crate::amdgpu_rdna2::Profile),
    /// Navi31 (GC 11.0.0, MP0 13.0.0). The kicker variant is
    /// deliberately absent: the `amdgpu_is_kicker_fw` rule for a
    /// Navi31 board is grounded (`amdgpu_psp13`: (0x744B, rev 0x00)),
    /// but no board is wired to the kicker set here until the
    /// PSP-boot owner adds a `Psp13_0_0Kicker` target selected by
    /// `is_kicker(did, revision)`.
    Psp13_0_0,
    /// Navi33 (GC 11.0.2, MP0 13.0.7): same `psp_v13_0` SOS+TA arm,
    /// `psp_13_0_7_sos.bin`; no kicker variant exists.
    Psp13_0_7,
    /// Navi32 (GC 11.0.3, MP0 13.0.10): same arm,
    /// `psp_13_0_10_sos.bin`; no kicker variant exists.
    Psp13_0_10,
    Psp14_0_2,
    Psp14_0_3,
    /// MP0 14.0.3 on a kicker board (`amdgpu_is_kicker_fw`: AI PRO R9700
    /// revision 0xC8), which loads `psp_14_0_3_sos_kicker.bin`.
    Psp14_0_3Kicker,
}
impl Target {
    fn name(self) -> &'static str {
        match self {
            Self::Rdna2(chip) => chip.firmware.sos,
            Self::Psp13_0_0 => firmware::PSP13_0_0_SOS,
            Self::Psp13_0_7 => firmware::PSP13_0_7_SOS,
            Self::Psp13_0_10 => firmware::PSP13_0_10_SOS,
            Self::Psp14_0_2 => firmware::PSP14_0_2_SOS,
            Self::Psp14_0_3 => firmware::PSP14_0_3_SOS,
            Self::Psp14_0_3Kicker => firmware::PSP14_0_3_SOS_KICKER,
        }
    }
    fn parse(self, bytes: &[u8]) -> Result<Image<'_>, Error> {
        match self {
            Self::Rdna2(_) => Image::parse(bytes),
            Self::Psp13_0_0 | Self::Psp13_0_7 | Self::Psp13_0_10 => Image::parse_psp13(bytes),
            Self::Psp14_0_2 | Self::Psp14_0_3 | Self::Psp14_0_3Kicker => Image::parse_psp14(bytes),
        }
        .map_err(Error::Image)
    }
}
struct OpenFirmware(Target);
impl CapOp<narf_firmware::FirmwareRegistry, Read> for OpenFirmware {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self::Output, CapError> {
        let blob = match narf_firmware::open(self.0.name(), cap) {
            Ok(blob) => blob,
            Err(error) => return Ok(Err(Error::Registry(error))),
        };
        blob.invoke(CopyFirmware(self.0))
    }
}
struct CopyFirmware(Target);
impl CapOp<narf_firmware::FirmwareBlob, Read> for CopyFirmware {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareBlob, Read>,
    ) -> Result<Self::Output, CapError> {
        Ok((|| {
            let view = narf_firmware::view_of(cap).map_err(Error::Registry)?;
            self.0.parse(view.bytes)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(view.bytes.len())
                .map_err(|_| Error::Allocation)?;
            bytes.extend_from_slice(view.bytes);
            Ok(bytes)
        })())
    }
}
fn profile(gpu: &AmdGpu) -> Result<(Target, u64), Error> {
    if gpu.chip.vid != AMD_VENDOR {
        return Err(Error::Unsupported);
    }
    let mut gc = gpu
        .ip_blocks
        .iter()
        .filter(|ip| ip.hw_id == discovery::HW_ID_GC && ip.instance == 0);
    let ip = gc.next().ok_or(Error::Unsupported)?;
    if gc.next().is_some() {
        return Err(Error::Unsupported);
    }
    let rdna2 = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did);
    let version = (ip.major, ip.minor, ip.revision);
    let rdna2_psp;
    let rdna3_mp0;
    let versions: &[(u8, u8, u8)] = if let Some(chip) = rdna2 {
        if version != chip.gc_version {
            return Err(Error::Unsupported);
        }
        rdna2_psp = [chip.psp_version];
        &rdna2_psp
    } else if let Some(chip) = crate::amdgpu_rdna3::Rdna3Chip::of(gpu) {
        // Exact die pairing (amdgpu_rdna3): GC 11.0.0/MP0 13.0.0,
        // 11.0.3/13.0.10, 11.0.2/13.0.7. A mismatched GC/MP0 pair is
        // refused below, never admitted to a sibling die's target.
        if version != chip.gc_version() {
            return Err(Error::Unsupported);
        }
        rdna3_mp0 = [chip.ip_versions().mp];
        &rdna3_mp0
    } else if crate::amdgpu_rdna4::Rdna4Chip::from_gc(version).is_some()
        && crate::amdgpu_rdna4::Rdna4Chip::of(gpu).is_some()
    {
        // psp_v14_0 serves MP0 14.0.2 and 14.0.3 alike, on either die.
        crate::amdgpu_rdna4::MP_VERSIONS
    } else {
        return Err(Error::Unsupported);
    };
    // bank rejects duplicate MP0 instances and checks the entire mailbox span.
    let base = crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_MP0, versions, 0, SOS).map_err(
        |error| match error {
            crate::amdgpu_psp_ring::Error::Invalid => Error::Invalid,
            _ => Error::Unsupported,
        },
    )?;
    let mp0 =
        discovery::find_ip(&gpu.ip_blocks, discovery::HW_ID_MP0, 0).ok_or(Error::Unsupported)?;
    let target = match (rdna2, mp0.major, mp0.minor, mp0.revision) {
        (Some(chip), 11, 0, _) => Target::Rdna2(chip),
        (None, 13, 0, 0)
            if crate::amdgpu_rdna3::Rdna3Chip::of(gpu)
                == Some(crate::amdgpu_rdna3::Rdna3Chip::Navi31) =>
        {
            Target::Psp13_0_0
        }
        (None, 13, 0, 7)
            if crate::amdgpu_rdna3::Rdna3Chip::of(gpu)
                == Some(crate::amdgpu_rdna3::Rdna3Chip::Navi33) =>
        {
            Target::Psp13_0_7
        }
        (None, 13, 0, 10)
            if crate::amdgpu_rdna3::Rdna3Chip::of(gpu)
                == Some(crate::amdgpu_rdna3::Rdna3Chip::Navi32) =>
        {
            Target::Psp13_0_10
        }
        (None, 14, 0, 2) => Target::Psp14_0_2,
        (None, 14, 0, 3) if crate::amdgpu_rdna4::is_kicker(gpu.chip.did, gpu.chip.revision) => {
            Target::Psp14_0_3Kicker
        }
        (None, 14, 0, 3) => Target::Psp14_0_3,
        _ => return Err(Error::Unsupported),
    };
    Ok((target, base))
}
#[cfg(feature = "kernel-test")]
fn mp0_bank(gpu: &AmdGpu) -> Result<u64, Error> {
    profile(gpu).map(|(_, base)| base)
}
impl Firmware {
    pub(crate) fn rdna2_profile(&self) -> Option<&'static crate::amdgpu_rdna2::Profile> {
        match self.target {
            Target::Rdna2(profile) => Some(profile),
            _ => None,
        }
    }
    pub(crate) fn is_psp14(&self, revision: u8) -> bool {
        matches!(
            (self.target, revision),
            (Target::Psp14_0_2, 2) | (Target::Psp14_0_3 | Target::Psp14_0_3Kicker, 3)
        )
    }
    pub(crate) fn is_psp13(&self) -> bool {
        matches!(
            self.target,
            Target::Psp13_0_0 | Target::Psp13_0_7 | Target::Psp13_0_10
        )
    }
    /// MP0 revision of a PSP13 target (0/7/10), for the firmware-set
    /// selector (`Psp13FirmwareSet::for_mp_revision`).
    pub(crate) fn psp13_revision(&self) -> Option<u8> {
        match self.target {
            Target::Psp13_0_0 => Some(0),
            Target::Psp13_0_7 => Some(7),
            Target::Psp13_0_10 => Some(10),
            _ => None,
        }
    }
    pub(crate) fn is_navi22(&self) -> bool {
        self.target == Target::Rdna2(&crate::amdgpu_rdna2::NAVI22)
    }
    pub fn open(
        gpu: &AmdGpu,
        authority: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        let (target, _) = profile(gpu)?;
        Ok(Self {
            target,
            bytes: authority
                .invoke(OpenFirmware(target))
                .map_err(|_| Error::Revoked)??,
        })
    }
    /// The validated container, for header version words.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn image(&self) -> Result<Image<'_>, Error> {
        self.target.parse(&self.bytes)
    }
}

struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
trait Io {
    fn read(&mut self, reg: u32) -> u32;
    fn write(&mut self, reg: u32, value: u32);
    fn write_mem(&mut self, offset: usize, value: u32);
    fn finish_upload(&mut self);
    /// Monotonic milliseconds: the clock every wait here is bounded on, so a
    /// model PSP's poll count, not host scheduling, decides its timeouts.
    fn now_ms(&mut self) -> u64;
    /// Models whose clock is a poll counter can pace waits with
    /// cooperative yields instead of real sleeps, so a designed timeout
    /// takes its model poll count rather than that many real
    /// milliseconds. Real MMIO always sleeps.
    #[cfg(feature = "kernel-test")]
    fn yield_pace(&self) -> bool {
        false
    }
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    base: u64,
    memory: MmioRegion,
}
impl Io for Mmio {
    fn read(&mut self, reg: u32) -> u32 {
        // SAFETY: constructor bounds the exact PSP11/PSP14 MP0 window.
        unsafe { self.regs.read32(self.base + u64::from(reg) * 4) }
    }
    fn write(&mut self, reg: u32, value: u32) {
        // SAFETY: same bounded window; owner excludes all other PSP clients.
        unsafe { self.regs.write32(self.base + u64::from(reg) * 4, value) };
    }
    fn write_mem(&mut self, offset: usize, value: u32) {
        // SAFETY: staging writes are aligned and strictly within the reservation.
        unsafe { self.memory.write32(offset as u64, value) };
    }
    fn finish_upload(&mut self) {
        fence(Ordering::SeqCst);
        // Drain posted BAR0 writes before ringing the BAR5 mailbox. Linux's
        // psp_copy_fw likewise copies to the VRAM staging BO before the command.
        // SAFETY: last dword of the permanently owned, fully written mapping.
        unsafe { self.memory.read32(STAGING_SIZE as u64 - 4) };
        fence(Ordering::SeqCst);
    }
    fn now_ms(&mut self) -> u64 {
        narf_time::wall::monotonic_ns() / 1_000_000
    }
}
#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    memory: Reservation,
    state: State,
    /// psp_v11_0_wait_for_bootloader waits for `(C2PMSG_35 & 0x8000FFFF) ==
    /// 0x80000000` (20 rounds of usec_timeout): nonzero low bits mean "keep
    /// waiting", not a rejection. PSP14 keeps the strict DONE-then-status rule.
    psp11: bool,
}
/// psp_v11_0_wait_for_bootloader: 20 × psp_wait_for, each usec_timeout
/// (100 000) iterations of RREG32 + udelay(1). The udelays alone are 2 s; the
/// uncached MMIO read per iteration (1-2 us over PCIe) makes Linux's real
/// bound 4-6 s, so wait the upper end.
// linux: n/a (bound derived from psp_v11_0_wait_for_bootloader loops)
pub(crate) const PSP11_BOOTLOADER_TIMEOUT_MS: u64 = 6000;
async fn delay(ms: u64) {
    narf_time::SleepUntil::new(narf_time::Deadline::after_ms(ms).as_instant()).await;
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    fn expired(&mut self, began: u64, ms: u64) -> bool {
        self.io.now_ms().saturating_sub(began) >= ms
    }
    /// One pacing tick of a poll loop. Counter-clocked models pace by
    /// cooperative yield (see [`Io::yield_pace`]); hardware sleeps 1 ms.
    async fn pace(&mut self) {
        #[cfg(feature = "kernel-test")]
        if self.io.yield_pace() {
            narf_scheduler::yield_now().await;
            return;
        }
        delay(1).await;
    }
    fn heartbeat(&mut self) -> Result<u32, Error> {
        match self.access(|io| io.read(SOS))? {
            u32::MAX => Err(Error::DeviceGone),
            value => Ok(value),
        }
    }
    async fn response(&mut self) -> Result<(), Error> {
        let timeout = if self.psp11 {
            PSP11_BOOTLOADER_TIMEOUT_MS
        } else {
            1000
        };
        let began = self.io.now_ms();
        loop {
            let value = self.access(|io| io.read(STATUS))?;
            if value == u32::MAX {
                return Err(Error::DeviceGone);
            }
            if value & DONE != 0 {
                // linux-lit: 0xffff=GFX_CMD_STATUS_MASK
                if value & 0xffff == 0 {
                    return Ok(());
                }
                // A persistent status at the deadline is still reported as
                // the bootloader's rejection code for diagnostics.
                if !self.psp11 || self.expired(began, timeout) {
                    // linux-lit: 0xffff=GFX_CMD_STATUS_MASK
                    return Err(Error::Rejected(value & 0xffff));
                }
            } else if self.expired(began, timeout) {
                return Err(Error::Timeout);
            }
            self.pace().await;
        }
    }
    async fn alive(&mut self) -> Result<(), Error> {
        // A nonzero but frozen register is insufficient proof that SOS boots.
        let initial = self.heartbeat()?;
        let began = self.io.now_ms();
        loop {
            let value = self.heartbeat()?;
            if value != 0 && value != initial {
                return Ok(());
            }
            if self.expired(began, 1000) {
                return Err(Error::Timeout);
            }
            self.pace().await;
        }
    }
    async fn upload(&mut self, bytes: &[u8]) -> Result<(), Error> {
        for start in (0..STAGING_SIZE).step_by(4096) {
            self.access(|io| {
                for offset in (start..start + 4096).step_by(4) {
                    let mut word = [0u8; 4];
                    if offset < bytes.len() {
                        let count = (bytes.len() - offset).min(4);
                        word[..count].copy_from_slice(&bytes[offset..offset + count]);
                    }
                    io.write_mem(offset, u32::from_le_bytes(word));
                }
            })?;
            narf_scheduler::yield_now().await;
        }
        self.access(|io| io.finish_upload())
    }
    async fn load_inner(&mut self, image: &Image<'_>) -> Result<(), Error> {
        if self.heartbeat()? != 0 {
            // BIOS/previous driver already started SOS. Verify liveness without
            // touching the bootloader or overwriting its firmware.
            return self.alive().await;
        }
        for (kind, bytes) in image.components() {
            self.response().await?;
            self.upload(bytes).await?;
            let address = (self.memory.address() >> 20) as u32;
            // Publication precedes both mailbox writes. Cancellation/revocation
            // can never return memory whose device ownership is uncertain.
            self.memory.publish();
            self.access(|io| {
                io.write(ADDRESS, address);
                io.write(STATUS, kind.command());
            })?;
            if kind == Component::SecureOs {
                delay(20).await;
                self.alive().await?;
            } else {
                self.response().await?;
            }
            // SAFETY: successful bootloader completion (or running SOS) proves
            // the copy has been consumed; PSP no longer reads this staging BO.
            unsafe { self.memory.stopped() };
        }
        Ok(())
    }
    async fn load(&mut self, image: &Image<'_>) -> Result<(), Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.state = State::Loading;
        let result = self.load_inner(image).await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        result
    }
}

#[derive(Debug)]
pub struct Bootloader {
    engine: Engine<Mmio>,
    target: Target,
}
impl Bootloader {
    /// Reserve a 1 MiB staging BO at a 1 MiB-aligned **GPU** address. No hardware
    /// writes occur until `load`; the BAR's host physical address is never sent.
    ///
    /// # Safety
    /// Caller exclusively owns this physical GPU (not an SR-IOV VF), its PSP,
    /// reset/power controls and permanent mappings. VRAM must already be trained
    /// and accessible, with the pool's GPU address mapping valid for this GPU.
    /// The pool excludes firmware, scanout, discovery, training and TMR ranges.
    /// No memory training/reset or other PSP client may run during this object's
    /// lifetime. Retain quarantined memory after failure/cancellation until an
    /// independently verified device reset; dropping this object does not reset.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let (target, base) = profile(gpu)?;
        let map = pool.mapping();
        let offset = map
            .phys
            .raw()
            .checked_sub(gpu.fb_bar.phys.raw())
            .ok_or(Error::Invalid)?;
        if gpu.fb_bar.virt.checked_add(offset) != Some(map.virt)
            || offset
                .checked_add(map.len)
                .is_none_or(|end| end > gpu.fb_bar.len.min(gpu.vram.visible_size))
        {
            return Err(Error::Invalid);
        }
        let memory = pool
            .reserve_aligned(STAGING_SIZE as u64, STAGING_SIZE as u64)
            .map_err(|_| Error::Allocation)?;
        Ok(Self {
            target,
            engine: Engine {
                io: Mmio {
                    regs: gpu.regs,
                    base,
                    memory: memory.mapping(),
                },
                authority,
                memory,
                state: State::Prepared,
                psp11: matches!(target, Target::Rdna2(_)),
            },
        })
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    /// Boot authenticated container components, or verify an already running SOS.
    /// A dropped future leaves Loading and cannot be retried through this object.
    /// Success proves SOS liveness only; it does not set `AmdGpu::fw_loaded`.
    pub async fn load(&mut self, firmware: &Firmware) -> Result<(), Error> {
        if firmware.target != self.target {
            return Err(Error::Unsupported);
        }
        self.engine.load(&firmware.image()?).await
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_psp_boot_tests.rs"]
pub(crate) mod tests;
