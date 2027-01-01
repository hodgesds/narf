// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Phoenix PSP13, discrete RDNA2 PSP11, RDNA3 PSP13.0.0/7/10 and Navi48 PSP14
//! GPCOM rings. Wire layouts and sequencing follow Linux psp_gfx_if.h,
//! psp_v{11_0,13_0,13_0_4,14_0}.c, amdgpu_psp.c, nbio_v2_3.c, gfxhub_v2_1.c
//! and hdp_v5_0.c.
//! All addresses on the ring are GPU addresses, not host physical addresses.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as discovery,
    amdgpu_psp::gfx_cmd_id,
    amdgpu_vram::{Pool, Reservation},
};
use core::sync::atomic::{fence, Ordering};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

// linux-ctx: hdr=mp seg=0
// linux: mmMP0_SMN_C2PMSG_64
const CTRL: u32 = 0x80;
// linux: mmMP0_SMN_C2PMSG_67
const WPTR: u32 = 0x83;
// linux: mmMP0_SMN_C2PMSG_69
const RING_LO: u32 = 0x85;
// linux: mmMP0_SMN_C2PMSG_70
const RING_HI: u32 = 0x86;
// linux: mmMP0_SMN_C2PMSG_71
const RING_SIZE: u32 = 0x87;
// linux: mmMP0_SMN_C2PMSG_81
const SOS: u32 = 0x91;
// linux-ctx: reset
// linux: GFX_FLAG_RESPONSE
const RESPONSE: u32 = 1 << 31;
/// psp_v{11_0,13_0,13_0_4,14_0}_ring_create write `ring_type << 16` with
/// `PSP_RING_TYPE__KM` (2, formerly GPCOM), i.e. GFX_CTRL_CMD_ID_INIT_GPCOM_RING.
/// `1 << 16` would be INIT_RBI_RING, the user-mode ring.
const CREATE: u32 = crate::amdgpu_psp::gfx_ctrl_cmd_id::INIT_GPCOM_RING;
/// GFX_CTRL_CMD_ID_DESTROY_RINGS (psp_v*_ring_stop).
const DESTROY: u32 = crate::amdgpu_psp::gfx_ctrl_cmd_id::DESTROY_RINGS;
// linux: n/a (NARF buffer layout: cmd buffer after the 0x1000-byte KM ring)
const COMMAND: u64 = 4096;
// linux: n/a (NARF buffer layout: fence after the PSP_CMD_BUFFER_SIZE cmd buffer)
const FENCE: u64 = 8192;
// linux: n/a (NARF buffer layout: ring + cmd + fence)
const BUFFER_SIZE: u64 = 12288;
/// What the display topology application shares with this driver, behind the
/// ring's own buffers on a PSP that runs it.
const SHARED: u64 = BUFFER_SIZE;
// linux: PSP_DTM_SHARED_MEM_SIZE
const SHARED_SIZE: u64 = 0x4000;
// linux: n/a (MMIO_REG_HOLE_OFFSET = 0x80000 - PAGE_SIZE in nbio_v2_3.c, 4 KiB pages)
const HDP_HOLE: u64 = 0x7f000;
// linux: n/a (NARF bound)
const MAX_IMAGE: usize = 16 * 1024 * 1024;
// linux: n/a (PSP_TMR_SIZE(adev) = 0x400000 for non-Aldebaran, amdgpu_psp.h)
const DEFAULT_TMR_SIZE: u64 = 4 * 1024 * 1024;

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
    Upload,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Starting,
    Ready,
    Pending,
    Failed,
    Stopped,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reply {
    status: u32,
    address: u64,
    tmr_size: u32,
}

/// Linux leaves the size/version and RBI-only header fields zero for GPCOM.
// linux-lit: 256=sizeof(struct psp_gfx_cmd_resp) / 4
fn command(id: u32, args: &[u32]) -> [u32; 256] {
    // linux-lit: 256=sizeof(struct psp_gfx_cmd_resp) / 4
    let mut words = [0; 256];
    // linux-lit: 2=offsetof(struct psp_gfx_cmd_resp, cmd_id) / 4
    words[2] = id;
    // linux-lit: 7=offsetof(struct psp_gfx_cmd_resp, cmd) / 4
    words[7..7 + args.len()].copy_from_slice(args);
    words
}
fn load_command(id: u32, address: u64, size: u32, kind: u32) -> [u32; 256] {
    command(id, &[address as u32, (address >> 32) as u32, size, kind])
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
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
    fn read_mem(&mut self, offset: u64) -> u32;
    fn write_mem(&mut self, offset: u64, value: u32);
    fn write_payload(&mut self, map: MmioRegion, offset: u64, value: u32) {
        // SAFETY: Session::stage supplies an exclusive, permanently mapped
        // reservation and bounds every aligned write to its page-rounded size.
        unsafe { map.write32(offset, value) };
    }
    fn setup_hdp(&mut self) -> bool;
    fn flush(&mut self);
    fn invalidate(&mut self);
    fn gfx_boot_status(&mut self) -> Result<GfxBootStatus, Error>;
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    mp0: u64,
    nbio: u64,
    invalidate_reg: Option<u64>,
    memory: MmioRegion,
    gfx_status_regs: Option<(u64, u64)>,
}
impl Io for Mmio {
    fn read(&mut self, reg: u32) -> u32 {
        // SAFETY: constructor bounds this MP0 register bank and retains mappings.
        unsafe { self.regs.read32(self.mp0 + reg as u64 * 4) }
    }
    fn write(&mut self, reg: u32, value: u32) {
        // SAFETY: same bounds; caller owns the sole PSP ring.
        unsafe { self.regs.write32(self.mp0 + reg as u64 * 4, value) };
    }
    fn read_mem(&mut self, offset: u64) -> u32 {
        // SAFETY: all offsets are internal constants, below BUFFER_SIZE, or
        // below SHARED + SHARED_SIZE once `load_applications` checked the size.
        unsafe { self.memory.read32(offset) }
    }
    fn write_mem(&mut self, offset: u64, value: u32) {
        // SAFETY: same permanently owned ring allocation.
        unsafe { self.memory.write32(offset, value) };
    }
    fn setup_hdp(&mut self) -> bool {
        // SAFETY: exact supported NBIO bank and the 4 KiB remap hole are bounded.
        unsafe {
            // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
            self.regs.write32(self.nbio + 0x12d * 4, HDP_HOLE as u32);
            // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
            self.regs.read32(self.nbio + 0x12d * 4) == HDP_HOLE as u32
        }
    }
    fn flush(&mut self) {
        fence(Ordering::SeqCst);
        // SAFETY: remap was verified before publishing any device memory.
        // Linux posts this write by reading MEMSIZE, not the remapped register.
        unsafe {
            self.regs.write32(HDP_HOLE, 0);
            // linux-lit: 0xc3=mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
            self.regs.read32(self.nbio + 0xc3 * 4);
        }
        fence(Ordering::SeqCst);
    }
    fn invalidate(&mut self) {
        if let Some(reg) = self.invalidate_reg {
            // SAFETY: bounded HDP5.0/5.2.0 register. HDP5.2.1 has no such step.
            unsafe {
                self.regs.write32(reg, 1);
                self.regs.read32(reg);
            }
        }
        fence(Ordering::SeqCst);
    }
    fn gfx_boot_status(&mut self) -> Result<GfxBootStatus, Error> {
        let (cp, rlc) = self.gfx_status_regs.ok_or(Error::Unsupported)?;
        // SAFETY: Layout resolved/bounded the exact GC10/GC11/GC12 register banks. These
        // are read-only status samples, with reset/PM excluded by the owner.
        Ok(unsafe {
            GfxBootStatus {
                cp_stat: self.regs.read32(cp),
                rlc_bootload: self.regs.read32(rlc),
            }
        })
    }
}
#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    memory: Reservation,
    state: State,
    sequence: u32,
    /// Linux psp_cmd_submit_buf only warns on a nonzero response status on
    /// bare metal ("Some version of PSP FW doesn't write 0 to that field").
    /// Navi22 and Phoenix follow it for bring-up commands; DESTROY_TMR stays strict
    /// because a refused teardown must not recycle trusted memory.
    lenient: bool,
}
/// psp_cmd_submit_buf: `psp_timeout` (20000) polls of usleep_range(60, 100),
/// i.e. up to ~2 s before the fence is declared lost.
// linux: n/a (NARF bound for psp_cmd_submit_buf's psp_timeout polls)
const FENCE_TIMEOUT_MS: u64 = 2000;
const GFX_CMD_ID_DESTROY_TMR: u32 = 7; // linux: GFX_CMD_ID_DESTROY_TMR
const GFX_CMD_ID_FB_FW_RESERV_ADDR: u32 = 0x50; // linux: GFX_CMD_ID_FB_FW_RESERV_ADDR
const GFX_CMD_ID_FB_FW_RESERV_EXT_ADDR: u32 = 0x51; // linux: GFX_CMD_ID_FB_FW_RESERV_EXT_ADDR
/// The command of the display topology application that unlocks the alternate
/// scrambler reset (ASSR) on a link encoder.
const ASSR_ENABLE: u32 = 3; // linux: TA_DTM_COMMAND__TOPOLOGY_ASSR_ENABLE
const PSP_ERR_UNKNOWN_COMMAND: u32 = 0x100; // linux: PSP_ERR_UNKNOWN_COMMAND

/// What `psp_update_fw_reservation` asks TTM to pin: the PSP firmware
/// region at the top of VRAM (`AMDGPU_RESV_FW`, replacing the VBIOS-sized
/// one) and its extension (`AMDGPU_RESV_FW_EXTEND`), as VRAM offsets with
/// sizes rounded up to 1 MiB. A zero-size extension reserves nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwReservation {
    pub fw: core::ops::Range<u64>,
    pub ext: core::ops::Range<u64>,
}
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
    /// Failure-only snapshot: no serial output or extra MMIO in wait loops.
    /// Command memory is read only after publication, never before ring init.
    fn timeout_snapshot(&mut self, phase: &str, words: Option<&[u32; 256]>) {
        let state = self.state;
        let sequence = self.sequence;
        let address = self.memory.address();
        let snapshot = self.access(|io| {
            let regs = [CTRL, SOS, WPTR, RING_LO, RING_HI, RING_SIZE].map(|r| io.read(r));
            let memory = words.map(|_| {
                io.invalidate();
                [io.read_mem(FENCE), io.read_mem(COMMAND + 864)]
            });
            (regs, memory)
        });
        use core::fmt::Write as _;
        let command = words.map(|w| (w[2], w[10], w[9]));
        let _ = writeln!(narf_console::Writer,
            "amdgpu: PSP timeout phase={phase} state={state:?} ring={address:#x} sequence={sequence} cmd/type/bytes={command:x?} ctrl/sos/wptr/lo/hi/size,fence/status={snapshot:x?}");
    }
    async fn response(&mut self, cleanup: bool, phase: &str) -> Result<(), Error> {
        let deadline = narf_time::Deadline::after_ms(500);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            let value = if cleanup {
                self.io.read(CTRL)
            } else {
                self.access(|io| io.read(CTRL))?
            };
            if value == u32::MAX {
                return Err(Error::DeviceGone);
            }
            // psp_v13_0_4_ring_{create,stop}: poll the complete response
            // mask, not only bit 31 followed by an early status rejection.
            if value & 0x8000ffff == RESPONSE {
                return Ok(());
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    self.timeout_snapshot(phase, None);
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                self.timeout_snapshot(phase, None);
                return Err(Error::Timeout);
            }
            delay(1).await;
        }
    }
    async fn start(&mut self) -> Result<(), Error> {
        if !matches!(self.state, State::Prepared | State::Stopped) {
            return Err(Error::Busy);
        }
        self.state = State::Starting; // first await/cancellation must prevent replay
        let alive = self.access(|io| io.read(SOS))?;
        if alive == 0 || alive == u32::MAX {
            return Err(Error::DeviceGone);
        }
        if let Err(error) = self.response(false, "ready").await {
            self.state = State::Failed;
            return Err(error);
        }
        let address = self.memory.address();
        let preparation = self.access(|io| {
            if !io.setup_hdp() {
                return Err(Error::Invalid);
            }
            for offset in (0..BUFFER_SIZE).step_by(4) {
                io.write_mem(offset, 0);
            }
            io.flush();
            Ok(())
        });
        if let Err(error) = preparation.and_then(|result| result) {
            self.state = State::Failed;
            return Err(error);
        }
        self.memory.publish();
        self.access(|io| {
            io.write(RING_LO, address as u32);
            io.write(RING_HI, (address >> 32) as u32);
            // linux: n/a (literal ring->ring_size = 0x1000 in amdgpu_psp.c:psp_ring_init)
            io.write(RING_SIZE, 4096);
            io.write(CTRL, CREATE);
        })?;
        // PSP11/13/14 require this delay, even for a fast response.
        delay(20).await;
        let result = self.response(false, "ring-create").await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        result
    }
    async fn submit(&mut self, words: &[u32; 256]) -> Result<Reply, Error> {
        let (status, reply, _) = self.submit_raw(words).await?;
        if status != 0 {
            if !self.lenient || words[2] == GFX_CMD_ID_DESTROY_TMR {
                return Err(Error::Rejected(status));
            }
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: psp gfx command {:#x} response status {status:#x}",
                words[2]
            );
        }
        Ok(reply)
    }
    /// psp_cmd_submit_buf's fence wait, returning `resp.status`, the fixed
    /// response words and the first three `resp.uresp` words without
    /// judging the status: a timeout is the only failure after submission.
    async fn submit_raw(&mut self, words: &[u32; 256]) -> Result<(u32, Reply, [u32; 3]), Error> {
        if self.state != State::Ready {
            return Err(Error::Busy);
        }
        let wptr = self.access(|io| io.read(WPTR))?;
        // linux-lit: 16=sizeof(struct psp_gfx_rb_frame) / 4
        if wptr >= 1024 || wptr % 16 != 0 {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: psp invalid ring wptr {wptr:#x} before command {:#x}",
                words[2]
            );
            return Err(Error::Invalid);
        }
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let seq = self.sequence;
        let address = self.memory.address();
        self.state = State::Pending;
        self.access(|io| {
            io.write_mem(FENCE, 0);
            for (i, value) in words.iter().enumerate() {
                io.write_mem(COMMAND + i as u64 * 4, *value);
            }
            // linux-lit: 16=sizeof(struct psp_gfx_rb_frame) / 4
            let mut frame = [0u32; 16];
            // linux-lit: 0=offsetof(struct psp_gfx_rb_frame, cmd_buf_addr_lo) / 4
            frame[0] = (address + COMMAND) as u32;
            // linux-lit: 1=offsetof(struct psp_gfx_rb_frame, cmd_buf_addr_hi) / 4
            frame[1] = ((address + COMMAND) >> 32) as u32;
            // linux-lit: 3=offsetof(struct psp_gfx_rb_frame, fence_addr_lo) / 4
            frame[3] = (address + FENCE) as u32;
            // linux-lit: 4=offsetof(struct psp_gfx_rb_frame, fence_addr_hi) / 4
            frame[4] = ((address + FENCE) >> 32) as u32;
            frame[5] = seq; // linux-lit: 5=offsetof(struct psp_gfx_rb_frame, fence_value) / 4
            for (i, value) in frame.iter().enumerate() {
                io.write_mem(wptr as u64 * 4 + i as u64 * 4, *value);
            }
            io.flush();
            io.write(WPTR, (wptr + 16) % 1024); // linux-lit: 16=sizeof(struct psp_gfx_rb_frame) / 4
        })?;
        let deadline = narf_time::Deadline::after_ms(FENCE_TIMEOUT_MS);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            let done = self.access(|io| {
                io.invalidate();
                io.read_mem(FENCE) == seq
            })?;
            if done {
                break;
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    self.timeout_snapshot("command-fence", Some(words));
                    self.state = State::Failed;
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                self.timeout_snapshot("command-fence", Some(words));
                self.state = State::Failed;
                return Err(Error::Timeout);
            }
            delay(1).await;
        }
        let (status, reply, uresp) = self.access(|io| {
            io.invalidate();
            // linux-lit: 864=offsetof(struct psp_gfx_cmd_resp, resp.status)
            let status = io.read_mem(COMMAND + 864);
            (
                status,
                Reply {
                    status,
                    // linux-lit: 872=offsetof(struct psp_gfx_cmd_resp, resp.fw_addr_lo)
                    address: io.read_mem(COMMAND + 872) as u64
                        // linux-lit: 876=offsetof(struct psp_gfx_cmd_resp, resp.fw_addr_hi)
                        | (io.read_mem(COMMAND + 876) as u64) << 32,
                    // linux-lit: 880=offsetof(struct psp_gfx_cmd_resp, resp.tmr_size)
                    tmr_size: io.read_mem(COMMAND + 880),
                },
                // linux-lit: 928=offsetof(struct psp_gfx_cmd_resp, resp.uresp)
                [0, 4, 8].map(|at| io.read_mem(COMMAND + 928 + at)),
            )
        })?;
        self.state = State::Ready;
        Ok((status, reply, uresp))
    }
    /// psp_update_fw_reservation for MP0 14.0.`mp0_revision`; see
    /// [`Psp::update_fw_reservation_navi48`].
    async fn update_fw_reservation(
        &mut self,
        mp0_revision: u8,
        sos_version: u32,
        vram_size: u64,
    ) -> Result<Option<FwReservation>, Error> {
        let minimum = match mp0_revision {
            2 => 0x3b0e0d,
            3 => 0x3a0e14,
            _ => return Ok(None),
        };
        if sos_version < minimum {
            return Ok(None);
        }
        let (address, size) = self
            .fw_reservation_info(GFX_CMD_ID_FB_FW_RESERV_ADDR)
            .await?;
        let (ext_address, ext_size) = self
            .fw_reservation_info(GFX_CMD_ID_FB_FW_RESERV_EXT_ADDR)
            .await?;
        if vram_size.checked_sub(size as u64) != Some(address) {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: reserve fw region is not valid! ({address:#x}+{size:#x})"
            );
            return Ok(None);
        }
        // roundup(reserv_size, SZ_1M), each.
        let mib = |size: u32| (size as u64).div_ceil(1 << 20) << 20;
        let end = |start: u64, size: u32| start.checked_add(mib(size)).ok_or(Error::Invalid);
        Ok(Some(FwReservation {
            fw: address..end(address, size)?,
            ext: ext_address..end(ext_address, ext_size)?,
        }))
    }
    /// psp_get_fw_reservation_info: `(address, size)` from
    /// `resp.uresp.fw_reserve_info`, or `(0, 0)` when SOS answers
    /// `PSP_ERR_UNKNOWN_COMMAND`. Any other nonzero status is only warned
    /// about by psp_cmd_submit_buf, and the response is used as returned.
    async fn fw_reservation_info(&mut self, id: u32) -> Result<(u64, u32), Error> {
        let (status, _, [hi, lo, size]) = self.submit_raw(&command(id, &[])).await?;
        if status == PSP_ERR_UNKNOWN_COMMAND {
            return Ok((0, 0));
        }
        if status != 0 {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: psp gfx command {id:#x} response status {status:#x}"
            );
        }
        Ok(((hi as u64) << 32 | lo as u64, size))
    }
    async fn stop(&mut self) -> Result<(), Error> {
        if matches!(self.state, State::Prepared | State::Stopped) {
            self.state = State::Stopped;
            return Ok(());
        }
        self.state = State::Failed;
        // Teardown may remove existing DMA authority after cap revocation.
        self.io.write(CTRL, DESTROY);
        delay(20).await;
        self.response(true, "ring-destroy").await?;
        // SAFETY: PSP acknowledged ring destruction, so it cannot access buffers.
        unsafe {
            self.memory.stopped();
        }
        self.state = State::Stopped;
        Ok(())
    }
}

/// Owns a single PSP ring and any TMR installed through it. Dropping
/// without verified shutdown quarantines published memory, including payloads.
#[derive(Debug)]
pub struct Psp {
    session: Session<Mmio>,
    kind: Kind,
    navi48_target: Option<crate::amdgpu_navi48_firmware::Target>,
}
/// PSP-reported locations inside this session's retained trusted memory.
/// These are GPU addresses, not CPU mappings; consumers must keep TMR alive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MediaFirmware {
    /// VCN instance 0 image (`UCODE_ID_VCN`).
    pub vcn: Option<u64>,
    pub dmcub: Option<u64>,
    /// VCN instance 1 image (`UCODE_ID_VCN1`), absent when harvested.
    pub vcn1: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Phoenix,
    /// PSP 13.0.5: Linux's generic `psp_v13_0` rather than `psp_v13_0_4`, but
    /// the same ring create/stop/destroy and write-pointer registers, whose
    /// `bootloader` wait it skips (`wait_for_bootloader_steady_state` waits
    /// only on 13.0.6/12/14/15). Every MP0 C2PMSG register sits at the same
    /// offset on `_BASE_IDX` 0 instead of 1 (`mp_13_0_5_offset.h`).
    Raphael,
    /// PSP 12.0 (Renoir MP0 11.0.3, Cezanne/Green Sardine MP0 12.0.1):
    /// Linux's `psp_v12_0`, which loads ASD + TA only — no TOC, no SOS
    /// upload (`psp_v12_0_init_microcode` calls `psp_init_asd_microcode`
    /// and `psp_init_ta_microcode`; the TOC mechanism is PSP v13+ only).
    /// The ring protocol is version-identical to Phoenix/Raphael: the
    /// MP0 C2PMSG registers sit at the same offsets on `_BASE_IDX` 0
    /// (`mp_12_0_0_offset.h`).
    Psp12,
    /// PSP 13.0.1/13.0.3: Linux's generic `psp_v13_0`, as Raphael's 13.0.5 —
    /// the same ring create/stop/destroy and write-pointer registers, and
    /// every MP0 C2PMSG register on `_BASE_IDX` 0. The 13.0.0/13.0.2/13.0.5
    /// headers all give `_BASE_IDX` 0 (no 13.0.1 header is in the ref tree);
    /// Phoenix's 13.0.4 is the exception, with its own `psp_v13_0_4` driver
    /// and `_BASE_IDX` 1. SOS and PMFW are BIOS-resident, as on Raphael.
    Rembrandt,
    Navi22,
    Rdna2(&'static crate::amdgpu_rdna2::Profile),
    /// PSP 13.0.0 (Navi31, GC 11.0.0): Linux's generic `psp_v13_0`, like
    /// Raphael's 13.0.5 and unlike Phoenix's 13.0.4 — same ring
    /// create/stop/destroy and write-pointer registers, MP0 C2PMSG on
    /// `_BASE_IDX` 0 (`psp_v13_0.c` uses `SOC15_REG_OFFSET(MP0, 0, ...)`
    /// throughout; `soc21.c:477,1023` reads C2PMSG_81 the same way).
    /// `psp_v13_0_init_microcode` takes the SOS branch for 13.0.0
    /// (`psp_init_sos_microcode` + `psp_init_ta_microcode`), so there is
    /// no standalone TOC: the TMR's TOC comes from the SOS container's
    /// embedded TOC, as on Navi22 — `setup_tmr` (Phoenix's standalone
    /// TOC) stays refused for this kind.
    ///
    /// Per-die parameters use the corrected pairing (Navi31 GC 11.0.0,
    /// Navi32 GC 11.0.3, Navi33 GC 11.0.2): each kind's layout gates
    /// the GC/MP0 banks on exactly its die's versions, so no die is
    /// silently driven as a sibling.
    Navi31,
    /// PSP 13.0.10 (Navi32, GC 11.0.3): generic `psp_v13_0`, MP0
    /// C2PMSG on `_BASE_IDX` 0 (`mp_13_0_0_offset.h` is the only
    /// MP 13.0.x header Linux ships for these dies; `soc21.c` and
    /// `smu_v13_0_7_ppt.c` include it for 13.0.7/13.0.10 too).
    /// NOT PMFW-centralized (`psp_check_pmfw_centralized_cstate_
    /// management` lists 13.0.0/2/7, not 13.0.10): SETUP_TMR runs
    /// before the SMC load, unlike Navi31/33.
    Navi32,
    /// PSP 13.0.7 (Navi33, GC 11.0.2): generic `psp_v13_0`, MP0
    /// `_BASE_IDX` 0 as above, PMFW-centralized like Navi31.
    Navi33,
    Navi48(u8),
}
impl Kind {
    fn rdna2_profile(self) -> Option<&'static crate::amdgpu_rdna2::Profile> {
        match self {
            Self::Navi22 => Some(&crate::amdgpu_rdna2::NAVI22),
            Self::Rdna2(profile) => Some(profile),
            _ => None,
        }
    }
    /// The RDNA2 graphics set this ring may load: a discrete profile, or
    /// Raphael's. Unlike [`Self::rdna2_profile`] this is not the discrete
    /// test, so it gates only the graphics upload and the RLC boot wait.
    fn graphics_profile(self) -> Option<&'static crate::amdgpu_rdna2::Profile> {
        match self {
            Self::Raphael => Some(&crate::amdgpu_rdna2::RAPHAEL),
            Self::Rembrandt => Some(&crate::amdgpu_rdna2::REMBRANDT),
            _ => self.rdna2_profile(),
        }
    }
    /// The RDNA3 discrete die this ring may load graphics firmware for.
    fn rdna3_chip(self) -> Option<crate::amdgpu_rdna3::Rdna3Chip> {
        match self {
            Self::Navi31 => Some(crate::amdgpu_rdna3::Rdna3Chip::Navi31),
            Self::Navi32 => Some(crate::amdgpu_rdna3::Rdna3Chip::Navi32),
            Self::Navi33 => Some(crate::amdgpu_rdna3::Rdna3Chip::Navi33),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SmcState {
    Absent,
    Pending,
    Loaded,
    Failed,
}
/// Progress from PSP acknowledgement through GC's autoload status check.
/// BootComplete is not proof of functioning queues, SDMA or acceleration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GfxLoadState {
    Absent,
    Loading,
    Accepted,
    Checking,
    BootComplete,
    Failed,
}
/// Last paired GC status sample; useful even when boot times out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfxBootStatus {
    pub cp_stat: u32,
    pub rlc_bootload: u32,
}
/// The region of the TMR released ahead of a reset. It only becomes the next
/// TMR, as Linux keeps `tmr_bo`.
#[derive(Debug)]
struct KeptTmr {
    memory: Reservation,
    /// The reset is done, so no engine runs from `memory` any more. Before
    /// that the PSP must not load firmware there.
    idle: bool,
}
/// The PSP's sessions with the trusted applications it runs.
#[derive(Clone, Copy, Debug, Default)]
struct Applications {
    asd: Option<u32>,
    dtm: Option<u32>,
}
#[derive(Debug)]
struct Session<I: Io> {
    engine: Engine<I>,
    pool: Pool,
    payload: Option<Reservation>,
    tmr: Option<Reservation>,
    kept_tmr: Option<KeptTmr>,
    tmr_ready: bool,
    smc_state: SmcState,
    /// An APU's PMFW is BIOS-resident (`smu_v13_0_5_ppt.c` loads no
    /// microcode): no SMC upload is possible, and none is awaited.
    /// `psp_v12_0` has no SMC load either (`psp_v12_0.c` loads ASD +
    /// TA only).
    smc_resident: bool,
    gfx_state: GfxLoadState,
    gfx_status: Option<GfxBootStatus>,
    media_firmware: MediaFirmware,
    dmub_image: Option<core::ops::Range<u64>>,
    /// Common-header version of the GC12 VCN container whose payload was
    /// accepted with the complete image set, never a second registry lookup.
    gfx12_vcn_version: Option<u32>,
    fb_base: u64,
    fb_offset: u64,
    secure_dmub: Option<crate::amdgpu_vram_boot::SecureDmub>,
    applications: Applications,
}

/// Disjoint authenticated-memory bounds; never widen them across an intervening
/// allocation. Inherited windows remain excluded for the whole pool lifetime.
pub(crate) struct DmubMemory {
    pub(crate) tmr: core::ops::Range<u64>,
    pub(crate) inherited: Option<crate::amdgpu_vram_boot::SecureDmub>,
    /// Authenticated PSP image and the matching pool that already excludes it.
    pub(crate) reported: Option<(core::ops::Range<u64>, Pool)>,
}
impl From<core::ops::Range<u64>> for DmubMemory {
    fn from(tmr: core::ops::Range<u64>) -> Self {
        Self {
            tmr,
            inherited: None,
            reported: None,
        }
    }
}
impl DmubMemory {
    /// PSP owns CW0/CW1 and can hide their MMIO readback. Linux's PSP path
    /// never requires those registers to be readable. Require this session's
    /// authenticated full image and retain its reservation instead; do not
    /// invent secure-window bounds from a zero register or an entry point.
    pub(crate) fn authorize_opaque(&self) -> bool {
        let Some((image, pool)) = &self.reported else {
            return false;
        };
        if image.start >= image.end {
            return false;
        }
        if self.contains(0, image) {
            return true;
        }
        let Some(pool_end) = pool.address().checked_add(pool.size()) else {
            return false;
        };
        image.start >= pool.address()
            && image.end <= pool_end
            && pool
                .claim(image.start - pool.address()..image.end - pool.address())
                .is_ok()
    }
    pub(crate) fn contains(&self, index: usize, range: &core::ops::Range<u64>) -> bool {
        range.start < range.end
            && ((range.start >= self.tmr.start && range.end <= self.tmr.end)
                || self
                    .inherited
                    .as_ref()
                    .is_some_and(|windows| windows.contains(index, range)))
    }
    /// PSP can program fresh CW0/1 after the pre-allocation inventory. Accept
    /// them only when CW0 contains the whole authenticated image and each new
    /// full window can be excluded from this GPU's pool without a live overlap.
    pub(crate) fn authorize(&self, windows: &[core::ops::Range<u64>; 2]) -> bool {
        if windows.iter().any(|range| range.start >= range.end)
            || (windows[0].start < windows[1].end && windows[1].start < windows[0].end)
        {
            return false;
        }
        if windows
            .iter()
            .enumerate()
            .all(|(index, range)| self.contains(index, range))
        {
            return true;
        }
        let Some((image, pool)) = &self.reported else {
            return false;
        };
        if image.start >= image.end || image.start < windows[0].start || image.end > windows[0].end
        {
            return false;
        }
        let Some(pool_end) = pool.address().checked_add(pool.size()) else {
            return false;
        };
        if windows.iter().enumerate().any(|(index, range)| {
            !self.contains(index, range)
                && (range.start >= range.end
                    || range.start < pool.address()
                    || range.end > pool_end)
        }) {
            return false;
        }
        for (index, range) in windows.iter().enumerate() {
            if !self.contains(index, range)
                && pool
                    .claim(range.start - pool.address()..range.end - pool.address())
                    .is_err()
            {
                return false;
            }
        }
        true
    }
}

/// Absolute BAR5 byte addresses, resolved before any MMIO or allocation.
#[derive(Debug)]
pub(crate) struct Layout {
    pub(crate) mp0: u64,
    pub(crate) nbio: u64,
    pub(crate) invalidate_reg: Option<u64>,
    fb_base: u64,
    #[allow(dead_code)] // Legacy layout metadata; never a sizing/readback input.
    fb_top: u64,
    fb_offset: u64,
    gfx_status_regs: Option<(u64, u64)>,
}
impl Layout {
    pub(crate) fn validate_pool(
        &self,
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<(u64, u64), Error> {
        let (base, offset) = authority
            .invoke(Op(|| {
                // SAFETY: constructor bounds the selected DCN/GMC register bank.
                unsafe {
                    (
                        gpu.regs.read32(self.fb_base),
                        gpu.regs.read32(self.fb_offset),
                    )
                }
            }))
            .map_err(|_| Error::Revoked)?;
        if [base, offset].contains(&u32::MAX) {
            return Err(Error::DeviceGone);
        }
        // linux-lit: 0xffffff=GCMC_VM_FB_LOCATION_BASE__FB_BASE_MASK
        let fb_base = (base as u64 & 0xffffff) << 24;
        // amdgpu_gmc_vram_location: vram_end = vram_start + mc_vram_size - 1
        // (RCC_CONFIG_MEMSIZE). FB_LOCATION_TOP is inherited 16 MiB-granular
        // state and is not consulted, even for device-removal detection.
        let fb_end = fb_base.checked_add(gpu.vram.size).ok_or(Error::Invalid)?;
        // linux-lit: 0xffffff=GCMC_VM_FB_OFFSET__FB_OFFSET_MASK
        let fb_offset = (offset as u64 & 0xffffff) << 24;
        let pool_offset = pool.address().checked_sub(fb_base).ok_or(Error::Invalid)?;
        let mapping = pool.mapping();
        if fb_base >= fb_end
            || pool
                .address()
                .checked_add(mapping.len)
                .is_none_or(|end| end > fb_end)
            || pool_offset
                .checked_add(mapping.len)
                .is_none_or(|end| end > gpu.fb_bar.len.min(gpu.vram.visible_size))
            || gpu.fb_bar.virt.checked_add(pool_offset) != Some(mapping.virt)
            || gpu.fb_bar.phys.raw().checked_add(pool_offset) != Some(mapping.phys.raw())
        {
            return Err(Error::Invalid);
        }
        Ok((fb_base, fb_offset))
    }

    fn resolve(gpu: &AmdGpu, kind: Kind) -> Result<Self, Error> {
        if gpu.regs.len < HDP_HOLE + 4096 {
            return Err(Error::Invalid);
        }
        if let Kind::Navi48(revision) = kind {
            if crate::amdgpu_rdna4::Rdna4Chip::of(gpu).is_none() || !matches!(revision, 2 | 3) {
                return Err(Error::Unsupported);
            }
            let mp0 = bank(gpu, discovery::HW_ID_MP0, &[(14, 0, revision)], 0, SOS)?;
            let nbio = bank(
                gpu,
                discovery::HW_ID_NBIF,
                &[(7, 7, 0), (7, 7, 1), (6, 3, 1)],
                2,
                0x12d,
            )?;
            // HDP6 uses amdgpu_hdp_generic_flush, with no invalidate callback.
            // In particular HDP5's 0xd1 must never be written on this profile.
            bank(
                gpu,
                discovery::HW_ID_HDP,
                &[(6, 0, 0), (6, 0, 1), (6, 1, 0), (6, 1, 1), (6, 4, 0)],
                0,
                0,
            )?;
            let gc = bank(
                gpu,
                discovery::HW_ID_GC,
                crate::amdgpu_rdna4::GC_VERSIONS,
                0,
                0x1615,
            )?;
            let rlc = bank(
                gpu,
                discovery::HW_ID_GC,
                crate::amdgpu_rdna4::GC_VERSIONS,
                1,
                0x4e7c,
            )?;
            return Ok(Self {
                mp0,
                nbio,
                invalidate_reg: None,
                fb_base: gc + 0x1614 * 4,
                fb_top: gc + 0x1615 * 4,
                fb_offset: gc + 0x15a7 * 4,
                gfx_status_regs: Some((gc + 0xf40 * 4, rlc + 0x4e7c * 4)),
            });
        }
        let (mp0, nbio, fb_base, fb_top, fb_offset) = match kind {
            Kind::Navi48(_) => unreachable!(),
            Kind::Phoenix => {
                let mp0 = bank(gpu, discovery::HW_ID_MP0, &[(13, 0, 4)], 1, SOS)?;
                let nbio = bank(
                    gpu,
                    discovery::HW_ID_NBIF,
                    &[(4, 3, 0), (4, 3, 1), (7, 7, 0), (7, 7, 1)],
                    2,
                    0x12d,
                )?;
                let dcn = bank(gpu, discovery::HW_ID_DCN, &[(3, 1, 4)], 2, 0x477)?;
                (mp0, nbio, dcn + 0x475 * 4, dcn + 0x476 * 4, dcn + 0x477 * 4)
            }
            Kind::Raphael => {
                // linux-lit: 0=regMP0_SMN_C2PMSG_81_BASE_IDX (mp_13_0_5_offset.h)
                let mp0 = bank(gpu, discovery::HW_ID_MP0, &[(13, 0, 5)], 0, SOS)?;
                // REMAP_HDP_MEM_FLUSH_CNTL 0x12d and RCC_CONFIG_MEMSIZE 0xc3 on
                // _BASE_IDX 2 in both nbio_7_2_0 and nbio_7_7_0. Discovery gives
                // nbio_v7_2 (which reads nbio_7_2_0_offset.h) NBIO 7.2.0, 7.2.1,
                // 7.3.0, 7.5.0 and 7.5.1.
                let nbio = bank(
                    gpu,
                    discovery::HW_ID_NBIF,
                    &[
                        (7, 2, 0),
                        (7, 2, 1),
                        (7, 3, 0),
                        (7, 5, 0),
                        (7, 5, 1),
                        (7, 7, 0),
                        (7, 7, 1),
                    ],
                    2,
                    0x12d,
                )?;
                // regDCN_VM_FB_LOCATION_BASE/TOP and regDCN_VM_FB_OFFSET are
                // 0x475..0x477 in dcn_3_1_5_offset.h too.
                let dcn = bank(gpu, discovery::HW_ID_DCN, &[(3, 1, 5)], 2, 0x477)?;
                (mp0, nbio, dcn + 0x475 * 4, dcn + 0x476 * 4, dcn + 0x477 * 4)
            }
            Kind::Psp12 => {
                // PSP 12.0 (Renoir MP0 11.0.3, Cezanne/Green Sardine MP0
                // 12.0.1): `amdgpu_discovery_set_psp_ip_blocks` routes
                // both to `psp_v12_0_ip_block`, and the MP0 C2PMSG
                // registers sit on `_BASE_IDX` 0
                // (`mp_12_0_0_offset.h`). DCN is 2.1 on both dies
                // (`dc_resource.c` maps RENOIR and GREEN_SARDINE to
                // `DCN_VERSION_2_1`); its FB location registers are
                // 0x493..0x495 (`dcn_2_1_0_offset.h`, BASE_IDX 2).
                // linux-lit: 0=mmMP0_SMN_C2PMSG_81_BASE_IDX
                let mp0 = bank(gpu, discovery::HW_ID_MP0, &[(11, 0, 3), (12, 0, 1)], 0, SOS)?;
                let nbio = nbio_bank_ungated(gpu)?;
                let dcn = bank(gpu, discovery::HW_ID_DCN, &[(2, 1, 0)], 2, 0x495)?;
                // linux-lit: 0x493=mmDCN_VM_FB_LOCATION_BASE
                // linux-lit: 0x494=mmDCN_VM_FB_LOCATION_TOP
                // linux-lit: 0x495=mmDCN_VM_FB_OFFSET
                (mp0, nbio, dcn + 0x493 * 4, dcn + 0x494 * 4, dcn + 0x495 * 4)
            }
            Kind::Rembrandt => {
                // MP0 C2PMSG on `_BASE_IDX` 0, as the generic `psp_v13_0`
                // path (see `Kind::Rembrandt`).
                let mp0 = bank(gpu, discovery::HW_ID_MP0, &[(13, 0, 1), (13, 0, 3)], 0, SOS)?;
                // NBIO 7.2/7.7 index pair, as Raphael's: REMAP_HDP_MEM_FLUSH_CNTL
                // 0x12d and RCC_CONFIG_MEMSIZE 0xc3 on _BASE_IDX 2.
                let nbio = bank(
                    gpu,
                    discovery::HW_ID_NBIF,
                    &[
                        (7, 2, 0),
                        (7, 2, 1),
                        (7, 3, 0),
                        (7, 5, 0),
                        (7, 5, 1),
                        (7, 7, 0),
                        (7, 7, 1),
                    ],
                    2,
                    0x12d,
                )?;
                // regDCN_VM_FB_LOCATION_BASE/TOP and regDCN_VM_FB_OFFSET are
                // 0x475..0x477 in dcn_3_1_2_offset.h too.
                let dcn = bank(gpu, discovery::HW_ID_DCN, &[(3, 1, 2)], 2, 0x477)?;
                (mp0, nbio, dcn + 0x475 * 4, dcn + 0x476 * 4, dcn + 0x477 * 4)
            }
            Kind::Navi31 | Kind::Navi32 | Kind::Navi33 => {
                // MP0 13.0.0/7/10 on `_BASE_IDX` 0 (`psp_v13_0.c`,
                // `soc21.c`); GC on index 0, exact die pairing gated
                // per kind. The NBIO bank is resolved without a
                // version gate (see `nbio_bank_ungated`); the HDP
                // bank and invalidate rule come from the shared tail
                // below, as for Phoenix. FB location registers:
                // GC 11.0.0 and 11.0.2 share `gc_11_0_0_offset.h`
                // (Linux ships no gc_11_0_2 header; `gfxhub_v3_0.c`
                // includes the 11.0.0 one and `gfxhub_v3_0_3.c` the
                // 11.0.3 one, whose FB base/top sit 0x10 higher).
                let (chip, fb_base_reg, fb_top_reg): (_, u32, u32) = match kind {
                    Kind::Navi31 => (crate::amdgpu_rdna3::Rdna3Chip::Navi31, 0x1678, 0x1679),
                    Kind::Navi32 => (crate::amdgpu_rdna3::Rdna3Chip::Navi32, 0x1688, 0x1689),
                    _ => (crate::amdgpu_rdna3::Rdna3Chip::Navi33, 0x1678, 0x1679),
                };
                if crate::amdgpu_rdna3::Rdna3Chip::of(gpu) != Some(chip) {
                    return Err(Error::Unsupported);
                }
                let mp0 = bank(gpu, discovery::HW_ID_MP0, &[chip.ip_versions().mp], 0, SOS)?;
                let nbio = nbio_bank_ungated(gpu)?;
                let gc = bank(
                    gpu,
                    discovery::HW_ID_GC,
                    &[chip.gc_version()],
                    0,
                    fb_top_reg,
                )?;
                (
                    mp0,
                    nbio,
                    gc + u64::from(fb_base_reg) * 4,
                    gc + u64::from(fb_top_reg) * 4,
                    // linux-lit: 0x15a7=regGCMC_VM_FB_OFFSET
                    gc + 0x15a7 * 4,
                )
            }
            Kind::Navi22 | Kind::Rdna2(_) => {
                let profile = kind.rdna2_profile().ok_or(Error::Unsupported)?;
                if crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did) != Some(profile)
                    || (kind == Kind::Navi22 && gpu.chip.did != crate::amdgpu::NAVI22)
                {
                    return Err(Error::Unsupported);
                }
                // linux-lit: 0=mmMP0_SMN_C2PMSG_81_BASE_IDX
                let mp0 = bank(gpu, discovery::HW_ID_MP0, &[profile.psp_version], 0, SOS)?;
                // RDNA2 cold-boot SMC uses MP1 with the same per-ASIC version as MP0.
                // linux-lit: 0=mmMP1_SMN_C2PMSG_90_BASE_IDX; 0x29a=mmMP1_SMN_C2PMSG_90
                bank(gpu, discovery::HW_ID_MP1, &[profile.psp_version], 0, 0x29a)?;
                bank(gpu, discovery::HW_ID_SDMA0, &[profile.sdma_version], 0, 0)?;
                // Linux nv.c uses nbio_v2_3 for these revisions; MEMSIZE and
                // REMAP_HDP_MEM_FLUSH_CNTL are at index 2, 0xc3 and 0x12d.
                let nbio = bank(
                    gpu,
                    discovery::HW_ID_NBIF,
                    &[
                        (2, 3, 0),
                        (2, 3, 1),
                        (2, 3, 2),
                        (3, 3, 0),
                        (3, 3, 1),
                        (3, 3, 2),
                        (3, 3, 3),
                    ],
                    2,     // linux-lit: 2=mmREMAP_HDP_MEM_FLUSH_CNTL_BASE_IDX
                    0x12d, // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
                )?;
                // Linux gfxhub_v2_1 selects gc_10_3_0 for every discrete RDNA2
                // part. These FB offsets differ from gc_10_1_0's despite the
                // identical register names; the compiled table is checked.
                let r = crate::amdgpu_rdna2::PSP_GC_REGISTERS;
                let gc = bank(
                    gpu,
                    discovery::HW_ID_GC,
                    &[profile.gc_version],
                    r.gc_base_index,
                    r.fb_top,
                )?;
                (
                    mp0,
                    nbio,
                    gc + u64::from(r.fb_base) * 4,
                    gc + u64::from(r.fb_top) * 4,
                    gc + u64::from(r.fb_offset) * 4,
                )
            }
        };
        let hdp = bank(
            gpu,
            discovery::HW_ID_HDP,
            &[
                (5, 0, 0),
                (5, 0, 1),
                (5, 0, 2),
                (5, 0, 3),
                (5, 0, 4),
                (5, 2, 0),
                (5, 2, 1),
            ],
            0,    // linux-lit: 0=mmHDP_READ_CACHE_INVALIDATE_BASE_IDX
            0xd1, // linux-lit: 0xd1=mmHDP_READ_CACHE_INVALIDATE
        )?;
        let ip = discovery::find_ip(&gpu.ip_blocks, discovery::HW_ID_HDP, 0)
            .ok_or(Error::Unsupported)?;
        if kind.rdna2_profile().is_some() && (ip.major, ip.minor) != (5, 0) {
            return Err(Error::Unsupported);
        }
        // gfx_v10_0_wait_for_rlc_autoload_complete reads CP_STAT and
        // RLC_RLCS_BOOTLOAD_STATUS from gc_10_3_0_offset.h on every GC 10.3
        // part, Raphael's 10.3.6 included.
        let gfx_status_regs = if let Some(profile) = kind.graphics_profile() {
            let r = crate::amdgpu_rdna2::PSP_GC_REGISTERS;
            let cp = bank(
                gpu,
                discovery::HW_ID_GC,
                &[profile.gc_version],
                r.gc_base_index,
                r.cp_status,
            )?;
            let rlc = bank(
                gpu,
                discovery::HW_ID_GC,
                &[profile.gc_version],
                r.rlc_base_index,
                r.rlc_status,
            )?;
            Some((
                cp + u64::from(r.cp_status) * 4,
                rlc + u64::from(r.rlc_status) * 4,
            ))
        } else if kind == Kind::Phoenix {
            // gfx_v11_0_wait_for_rlc_autoload_complete: GC11.0.1 has
            // its own RLC status offset (0x4e7e), not GC11.0.0's 0x4e82.
            let gc = bank(gpu, discovery::HW_ID_GC, &[(11, 0, 1)], 0, 0xf40)?;
            let rlc = bank(gpu, discovery::HW_ID_GC, &[(11, 0, 1)], 1, 0x4e7e)?;
            Some((gc + 0xf40 * 4, rlc + 0x4e7e * 4))
        } else if matches!(kind, Kind::Navi31 | Kind::Navi33) {
            // gfx_v11_0_wait_for_rlc_autoload_complete on GC 11.0.0
            // (Navi31; Navi33's 11.0.2 shares gc_11_0_0_offset.h, as
            // the FB-location arm above records): CP_STAT on BASE_IDX
            // 0, RLC_RLCS_BOOTLOAD_STATUS 0x4e82 on BASE_IDX 1.
            // Navi32's GC 11.0.3 RLC status offset is not grounded in
            // tree, so its wait stays refused rather than guessed.
            let chip = kind.rdna3_chip().unwrap();
            let gc = bank(gpu, discovery::HW_ID_GC, &[chip.gc_version()], 0, 0xf40)?;
            let rlc = bank(gpu, discovery::HW_ID_GC, &[chip.gc_version()], 1, 0x4e82)?;
            Some((gc + 0xf40 * 4, rlc + 0x4e82 * 4))
        } else {
            None
        };
        Ok(Self {
            mp0,
            nbio,
            invalidate_reg: ((ip.major, ip.minor, ip.revision) != (5, 2, 1))
                .then_some(hdp + 0xd1 * 4), // linux-lit: 0xd1=mmHDP_READ_CACHE_INVALIDATE
            fb_base,
            fb_top,
            fb_offset,
            gfx_status_regs,
        })
    }
}
/// Preflight used by the coordinated Navi22 bootstrap before uploading SOS.
/// Resolves all banks without MMIO or allocating device-owned memory.
pub(crate) fn validate_navi22_layout(gpu: &AmdGpu) -> Result<(), Error> {
    Layout::resolve(gpu, Kind::Navi22).map(|_| ())
}
pub(crate) fn validate_rdna2_layout(gpu: &AmdGpu) -> Result<(), Error> {
    let profile =
        crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did).ok_or(Error::Unsupported)?;
    Layout::resolve(gpu, Kind::Rdna2(profile)).map(|_| ())
}
pub(crate) fn validate_rdna2_pool(
    gpu: &AmdGpu,
    authority: &Cap<BusDeviceCap, Write>,
    pool: &Pool,
) -> Result<(), Error> {
    let profile =
        crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did).ok_or(Error::Unsupported)?;
    Layout::resolve(gpu, Kind::Rdna2(profile))?
        .validate_pool(gpu, authority, pool)
        .map(|_| ())
}
/// Resolve the PSP14/GMC12/HDP6 transport without touching hardware.
pub(crate) fn navi48_layout(gpu: &AmdGpu) -> Result<Layout, Error> {
    let ip =
        discovery::find_ip(&gpu.ip_blocks, discovery::HW_ID_MP0, 0).ok_or(Error::Unsupported)?;
    Layout::resolve(gpu, Kind::Navi48(ip.revision))
}
/// Navi31's PSP13.0.0 layout (MP0 13.0.0, ungated NBIO, GC 11.0.0 FB
/// triplet, HDP5 invalidate rule): the bank set `Trainer::new_navi31`
/// and the Navi31 ColdBoot constructor validate before any device
/// access. Navi32/33 are refused by the `Kind::Navi31` arm itself.
pub(crate) fn navi31_layout(gpu: &AmdGpu) -> Result<Layout, Error> {
    Layout::resolve(gpu, Kind::Navi31)
}
/// The discovered RDNA3 die's PSP13 layout (Navi31/32/33), for the
/// SMU owner and any caller that serves all three dies. A non-RDNA3
/// or mismatched die is refused, never resolved as a sibling.
pub(crate) fn rdna3_layout(gpu: &AmdGpu) -> Result<Layout, Error> {
    let kind = match crate::amdgpu_rdna3::Rdna3Chip::of(gpu) {
        Some(crate::amdgpu_rdna3::Rdna3Chip::Navi31) => Kind::Navi31,
        Some(crate::amdgpu_rdna3::Rdna3Chip::Navi32) => Kind::Navi32,
        Some(crate::amdgpu_rdna3::Rdna3Chip::Navi33) => Kind::Navi33,
        None => return Err(Error::Unsupported),
    };
    Layout::resolve(gpu, kind)
}
/// One IP version's register window, for a caller whose register ids are only
/// valid on some of the versions an IP reports.
///
/// Sibling revisions of the same IP agree on neither their SOC15 `_BASE_IDX`
/// nor their offsets — MMHUB 3.0.0 and 3.0.1 put `regMMVM_CONTEXT0_CNTL` at
/// the same 0x0740 on different base indices, 3.0.2 moves it to 0x06c0, and
/// DCN 3.5 shifts `regHUBPREQ0_DCSURF_SURFACE_INUSE` one dword down from
/// 3.1.4's. So a window belongs to exactly one version, and widening a
/// version list without widening its register table turns a clean
/// `Unsupported` into a write to an unrelated register.
///
/// Implement this on a row type that carries whatever offsets the caller
/// needs, put one row per supported version in a table, and resolve it with
/// [`bank_for`]. Supporting another GPU is then adding rows.
pub(crate) trait RegWindow: Copy {
    /// Discovery-blob version this window describes: (major, minor, revision).
    fn version(&self) -> (u8, u8, u8);
    /// The `_BASE_IDX` every register in this window carries.
    fn base_idx(&self) -> usize;
    /// Highest dword the caller reads or writes through this base.
    fn last(&self) -> u32;
}

/// Resolve the instance-0 bank for `id` and return it with the window row
/// matching the version discovery reports.
///
/// `Unsupported` when no row covers that version — never a fallback to another
/// generation's row.
pub(crate) fn bank_for<W: RegWindow>(
    gpu: &AmdGpu,
    id: u16,
    windows: &[W],
) -> Result<(u64, W), Error> {
    let ip = discovery::find_ip(&gpu.ip_blocks, id, 0).ok_or(Error::Unsupported)?;
    let window = windows
        .iter()
        .find(|w| w.version() == (ip.major, ip.minor, ip.revision))
        .ok_or(Error::Unsupported)?;
    let base = bank(
        gpu,
        id,
        &[window.version()],
        window.base_idx(),
        window.last(),
    )?;
    Ok((base, *window))
}

pub(crate) fn bank(
    gpu: &AmdGpu,
    id: u16,
    versions: &[(u8, u8, u8)],
    index: usize,
    last: u32,
) -> Result<u64, Error> {
    let mut blocks = gpu
        .ip_blocks
        .iter()
        .filter(|ip| ip.hw_id == id && ip.instance == 0);
    let ip = blocks.next().ok_or(Error::Unsupported)?;
    if blocks.next().is_some()
        || !versions.contains(&(ip.major, ip.minor, ip.revision))
        || ip.num_bases as usize <= index
    {
        return Err(Error::Unsupported);
    }
    let base = ip.base_addrs[index] as u64 * 4;
    if base
        .checked_add((last as u64 + 1) * 4)
        .is_none_or(|end| end > gpu.regs.len)
    {
        return Err(Error::Invalid);
    }
    Ok(base)
}
/// Resolve the NBIF bank without gating on an NBIO version: no Linux
/// source maps a Navi3x die to an NBIO version (versions come from the
/// firmware discovery blob), so the caller takes discovery's NBIF block
/// at BASE_IDX 2 and validates it with the remap magic — the
/// `REMAP_HDP_MEM_FLUSH_CNTL` dword is 0x12d on every NBIO generation
/// NARF has (`nbio_2_3`, `nbio_6_3_2`, `nbio_7_2_0`, `nbio_7_7_0`
/// offset headers). Same shape as the GMC v11 owner's `nbio_bank`.
/// Unexamined lead, NOT a rule: tinygrad's device table maps gfx1100
/// (Navi31) to NBIO 4.3.0.
pub(crate) fn nbio_bank_ungated(gpu: &AmdGpu) -> Result<u64, Error> {
    let mut blocks = gpu
        .ip_blocks
        .iter()
        .filter(|ip| ip.hw_id == discovery::HW_ID_NBIF && ip.instance == 0);
    let ip = blocks.next().ok_or(Error::Unsupported)?;
    if blocks.next().is_some() || ip.num_bases < 3 {
        return Err(Error::Unsupported);
    }
    let base = ip.base_addrs[2] as u64 * 4;
    if base
        .checked_add((0x12d_u64 + 1) * 4)
        .is_none_or(|end| end > gpu.regs.len)
    {
        return Err(Error::Invalid);
    }
    Ok(base)
}

/// Build the whole `[Image; 11]` set straight into its heap allocation,
/// one image at a time: no `[Image; 11]` value is ever constructed on any
/// stack. `Box::new(firmware.images()...)` inside the async
/// `load_gfx_navi48` builds the 3872-byte array on the poll function's own
/// frame first and only then moves it into the box (8568 -> 12408 in
/// #2521); moving the boxing into a `#[inline(never)]` helper was not
/// enough either (7744 bytes, measured — `images()` inlines and leaves
/// the array twice there). Same `Box::new_uninit` species as
/// `after_reset_boxed` in `amdgpu_navi48_platform.rs`.
#[inline(never)]
fn boxed_navi48_images(
    firmware: &crate::amdgpu_navi48_firmware::Firmware,
) -> Result<alloc::boxed::Box<[crate::amdgpu_navi48_firmware::Image<'_>; 11]>, Error> {
    let mut slot =
        alloc::boxed::Box::<[crate::amdgpu_navi48_firmware::Image<'_>; 11]>::new_uninit();
    for (index, source) in crate::amdgpu_navi48_firmware::Source::ALL
        .iter()
        .enumerate()
    {
        let image = firmware.image(*source).map_err(|_| Error::Invalid)?;
        let base = core::ptr::addr_of_mut!(*slot) as *mut crate::amdgpu_navi48_firmware::Image<'_>;
        // SAFETY: `index` counts 0..11 over `Source::ALL`'s exactly 11
        // entries, so each heap slot is written exactly once before
        // `assume_init` below. An early `?` drops the box with some
        // slots unwritten; that leaks nothing, because `Image` owns no
        // allocation and has no `Drop` impl.
        unsafe {
            base.add(index).write(image);
        }
    }
    // SAFETY: every slot was written by the loop just above.
    Ok(unsafe { slot.assume_init() })
}
impl Psp {
    /// Claim an APU PSP13 ring (Phoenix, Raphael or Rembrandt). Navi22 uses
    /// `new_navi22` instead.
    /// # Safety
    /// Caller owns this physical GPU (not an SR-IOV VF), PSP/PM/HDP exclusively,
    /// with permanent mappings and this GPU's exclusively free VRAM pool. No
    /// legacy PSP helper may run concurrently. All firmware-consuming engines
    /// must be stopped before destroying or replacing their TMR.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        // PSP 13.0.5 is Raphael's, and only with DCN 3.1.5 beside it; PSP
        // 13.0.1/13.0.3 is Rembrandt's, and only with DCN 3.1.2 beside it.
        // Anything else falls through to Phoenix's 13.0.4 ring.
        let kind = if crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_MP0, &[(13, 0, 5)], 0, 0)
            .is_ok()
        {
            if crate::amdgpu_dcn_profile::Profile::resolve(gpu)
                != Ok(crate::amdgpu_dcn_profile::Profile::Dcn315)
            {
                return Err(Error::Unsupported);
            }
            Kind::Raphael
        } else if crate::amdgpu_psp_ring::bank(
            gpu,
            discovery::HW_ID_MP0,
            &[(13, 0, 1), (13, 0, 3)],
            0,
            0,
        )
        .is_ok()
        {
            if crate::amdgpu_dcn_profile::Profile::resolve(gpu)
                != Ok(crate::amdgpu_dcn_profile::Profile::Dcn312)
            {
                return Err(Error::Unsupported);
            }
            Kind::Rembrandt
        } else {
            Kind::Phoenix
        };
        // SAFETY: forwarded exclusive device/mapping/pool contract.
        unsafe { Self::with_kind(gpu, authority, pool, kind) }
    }
    /// Claim the Renoir/Cezanne PSP 12.0 ring. Selection requires MP0
    /// 11.0.3 or 12.0.1 beside DCN 2.1; any other pairing is refused.
    ///
    /// # Safety
    /// `new`'s exclusive GPU, PSP/HDP/reset/PM ownership, trained VRAM,
    /// permanent mapping and excluded pool contract applies. SOS is
    /// BIOS-started on these APUs (`psp_v12_0_bootloader_load_sos`
    /// returns early on a non-zero C2PMSG_81 sign-of-life);
    /// `Engine::start` fails closed (`DeviceGone`) on a zero
    /// sign-of-life register.
    pub unsafe fn new_psp12(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        if crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_MP0, &[(11, 0, 3), (12, 0, 1)], 0, 0)
            .is_err()
            || crate::amdgpu_dcn_profile::Profile::resolve(gpu)
                != Ok(crate::amdgpu_dcn_profile::Profile::Dcn21)
        {
            return Err(Error::Unsupported);
        }
        // SAFETY: caller supplies the complete exclusive ownership contract.
        unsafe { Self::with_kind(gpu, authority, pool, Kind::Psp12) }
    }
    /// Claim Navi31's PSP13.0.0 ring after SOS bootstrap (or verified
    /// resident SOS). Selection requires the exact PCI/GC/MP0 identities
    /// (Navi31 DID, GC 11.0.0, MP0 13.0.0); Navi32/33 dies are refused.
    ///
    /// # Safety
    /// `new`'s exclusive GPU, PSP/HDP/reset/PM ownership, trained VRAM,
    /// permanent mapping and excluded pool contract applies. SOS must
    /// already be running: `Engine::start` fails closed (`DeviceGone`)
    /// on a zero sign-of-life register. The SOS bootstrap is
    /// `amdgpu_psp_boot`'s `Psp13_0_0` target (Navi31-only, base set;
    /// the kicker rule is still unresolved).
    pub unsafe fn new_navi31(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        if gpu.chip.did != crate::amdgpu::NAVI31 {
            return Err(Error::Unsupported);
        }
        // SAFETY: caller supplies the complete exclusive ownership contract.
        unsafe { Self::with_kind(gpu, authority, pool, Kind::Navi31) }
    }
    /// Claim the discovered RDNA3 die's PSP13 ring (Navi31/32/33)
    /// after SOS bootstrap. Selection is the exact GC/MP0 pairing
    /// (`Rdna3Chip::of` plus the layout gates); the SOS bootstrap is
    /// `amdgpu_psp_boot`'s matching 13.0.0/7/10 target.
    ///
    /// # Safety
    /// `new_navi31`'s exclusive ownership contract applies.
    pub unsafe fn new_rdna3(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let kind = match crate::amdgpu_rdna3::Rdna3Chip::of(gpu) {
            Some(crate::amdgpu_rdna3::Rdna3Chip::Navi31) => Kind::Navi31,
            Some(crate::amdgpu_rdna3::Rdna3Chip::Navi32) => Kind::Navi32,
            Some(crate::amdgpu_rdna3::Rdna3Chip::Navi33) => Kind::Navi33,
            None => return Err(Error::Unsupported),
        };
        // SAFETY: caller supplies the complete exclusive ownership contract.
        unsafe { Self::with_kind(gpu, authority, pool, kind) }
    }
    /// Claim the Navi22 PSP11 ring after SOS bootstrap (or verified resident SOS).
    /// Validates GMC10 GPU VRAM addresses against the caller's BAR0 pool.
    ///
    /// # Safety
    /// `new`'s exclusive GPU, PSP, HDP, reset/PM and pool contract applies.
    /// VRAM must already be trained. This neither trains VRAM nor resets SOS.
    pub unsafe fn new_navi22(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        // SAFETY: same exclusive ownership and initialized VRAM contract.
        unsafe { Self::with_kind(gpu, authority, pool, Kind::Navi22) }
    }
    /// Claim a discrete RDNA2 PSP11 ring after SOS bootstrap. Selection requires
    /// exact PCI/GC/MP0/MP1/SDMA identities plus NBIO2.3 and HDP5 register layouts.
    /// This does not enable the board's native startup or power policy.
    ///
    /// # Safety
    /// Same exclusive physical GPU, PSP/HDP/reset/PM ownership, trained VRAM,
    /// permanent mapping and excluded pool contract as `new_navi22`.
    pub unsafe fn new_rdna2(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        // SAFETY: caller supplies the complete exclusive ownership contract.
        unsafe { Self::with_kind(gpu, authority, pool, Kind::Rdna2(profile)) }
    }
    /// Claim Navi48's PSP14 ring using discovered MP0 and GMC12 addresses.
    ///
    /// # Safety
    /// Same exclusive physical GPU, PSP/HDP/reset ownership and trained-VRAM
    /// pool contract as `new_navi22`. SOS must already be running.
    pub unsafe fn new_navi48(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        navi48_layout(gpu)?;
        let revision = discovery::find_ip(&gpu.ip_blocks, discovery::HW_ID_MP0, 0)
            .ok_or(Error::Unsupported)?
            .revision;
        // SAFETY: caller supplies permanent mappings and exclusive ownership.
        unsafe { Self::with_kind(gpu, authority, pool, Kind::Navi48(revision)) }
    }
    unsafe fn with_kind(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        kind: Kind,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve(gpu, kind)?;
        let (fb_base, fb_offset) = layout.validate_pool(gpu, &authority, pool)?;
        let size = if kind == Kind::Phoenix {
            SHARED + SHARED_SIZE
        } else {
            BUFFER_SIZE
        };
        let memory = pool.reserve(size).map_err(|_| Error::Allocation)?;
        Ok(Self {
            kind,
            navi48_target: if matches!(kind, Kind::Navi48(_)) {
                crate::amdgpu_navi48_firmware::Target::resolve(gpu).ok()
            } else {
                None
            },
            session: Session {
                engine: Engine {
                    io: Mmio {
                        regs: gpu.regs,
                        mp0: layout.mp0,
                        nbio: layout.nbio,
                        invalidate_reg: layout.invalidate_reg,
                        memory: memory.mapping(),
                        gfx_status_regs: layout.gfx_status_regs,
                    },
                    authority,
                    memory,
                    state: State::Prepared,
                    sequence: 0,
                    lenient: kind.rdna2_profile().is_some() || kind == Kind::Phoenix,
                },
                pool: pool.clone(),
                payload: None,
                tmr: None,
                kept_tmr: None,
                tmr_ready: false,
                smc_state: SmcState::Absent,
                smc_resident: matches!(
                    kind,
                    Kind::Phoenix | Kind::Raphael | Kind::Rembrandt | Kind::Psp12
                ),
                gfx_state: GfxLoadState::Absent,
                gfx_status: None,
                media_firmware: MediaFirmware::default(),
                dmub_image: None,
                gfx12_vcn_version: None,
                fb_base,
                fb_offset,
                secure_dmub: None,
                applications: Applications::default(),
            },
        })
    }
    pub fn state(&self) -> State {
        self.session.engine.state
    }
    pub async fn start(&mut self) -> Result<(), Error> {
        self.session.engine.start().await
    }
    /// Phoenix's standalone authenticated TOC container. Navi22 uses the
    /// embedded TOC from the SOS container through `setup_tmr_navi22`.
    pub async fn setup_tmr(&mut self, toc: &[u8]) -> Result<(), Error> {
        if !matches!(self.kind, Kind::Phoenix | Kind::Raphael | Kind::Rembrandt) {
            return Err(Error::Unsupported);
        }
        self.session
            .setup_tmr_payload(Some(toc_payload(toc)?))
            .await
    }
    /// Reserve this Renoir/Cezanne ASIC's TMR with no TOC: PSP 12.0 has
    /// no TOC mechanism (`psp_v12_0_init_microcode` loads ASD + TA
    /// only), so `psp_tmr_init` uses the default 4 MiB TMR
    /// (`PSP_TMR_SIZE`) and `psp_tmr_load` follows.
    pub async fn setup_tmr_psp12(&mut self) -> Result<(), Error> {
        if self.kind != Kind::Psp12 {
            return Err(Error::Unsupported);
        }
        self.session.setup_tmr_payload(None).await
    }
    /// Reserve this Navi31 ASIC's TMR from its SOS container's embedded
    /// TOC. MP0 13.0.0 takes the SOS branch in
    /// `psp_v13_0_init_microcode` (`psp_init_sos_microcode`), so there is
    /// no standalone TOC blob: `toc` is the embedded TOC bytes already
    /// selected from the validated PSP 13.0.0 SOS container, as
    /// `setup_tmr_navi22` takes them from the PSP11 SOS container.
    /// SETUP_TMR remains deferred until `load_smc_navi31` has loaded
    /// PMFW (PMFW-centralized C-state order, which
    /// `load_smc_centralized` lists 13.0.0 under).
    pub async fn setup_tmr_navi31(&mut self, toc: &[u8]) -> Result<(), Error> {
        if self.kind != Kind::Navi31 {
            return Err(Error::Unsupported);
        }
        if toc.is_empty() {
            return Err(Error::Invalid);
        }
        self.session.init_tmr(Some(toc)).await
    }
    /// RDNA3 TMR reservation from the SOS container's embedded TOC.
    /// Navi31/33 are PMFW-centralized: reserve only, SETUP_TMR runs
    /// inside `load_smc_rdna3` after PMFW. Navi32 (13.0.10) is not
    /// centralized in Linux, so its SETUP_TMR runs here, before the
    /// SMC load. A container with no embedded TOC fails closed: no
    /// default-TMR entry is grounded for PSP 13.0.x discrete.
    pub async fn setup_tmr_rdna3(&mut self, toc: &[u8]) -> Result<(), Error> {
        if toc.is_empty() {
            return Err(Error::Invalid);
        }
        match self.kind {
            Kind::Navi31 | Kind::Navi33 => self.session.init_tmr(Some(toc)).await,
            Kind::Navi32 => self.session.setup_tmr_payload(Some(toc)).await,
            _ => Err(Error::Unsupported),
        }
    }
    /// `psp_tmr_init`: LOAD_TOC from the validated SOS container's embedded
    /// TOC (or PSP11's 4 MiB default) and reserve the TMR. MP0 11.0.11 has
    /// PMFW-centralized C-state management, so SETUP_TMR is deferred until
    /// `load_smc_navi22` has loaded PMFW (amdgpu_psp.c psp_hw_start: "TMR
    /// setup should be performed after PMFW loaded"). The allocation remains
    /// owned until verified stop.
    pub async fn setup_tmr_navi22(
        &mut self,
        firmware: &crate::amdgpu_psp_boot::Firmware,
    ) -> Result<(), Error> {
        if self.kind != Kind::Navi22 || !firmware.is_navi22() {
            return Err(Error::Unsupported);
        }
        let image = firmware.image().map_err(|_| Error::Invalid)?;
        self.session.init_tmr(image.toc()).await
    }
    /// Reserve this RDNA2 ASIC's TMR from its authenticated SOS TOC, falling
    /// back to PSP11's 4 MiB default when absent. SETUP_TMR remains deferred
    /// until PMFW upload, as required by centralized C-state management.
    pub async fn setup_tmr_rdna2(
        &mut self,
        firmware: &crate::amdgpu_psp_boot::Firmware,
    ) -> Result<(), Error> {
        if self.kind.rdna2_profile().is_none()
            || self.kind.rdna2_profile() != firmware.rdna2_profile()
        {
            return Err(Error::Unsupported);
        }
        let image = firmware.image().map_err(|_| Error::Invalid)?;
        self.session.init_tmr(image.toc()).await
    }
    /// Upload this ASIC's validated SMC payload, then install the reserved
    /// TMR. No board table, clock policy or SMU runtime command is applied.
    pub async fn load_smc_rdna2(
        &mut self,
        firmware: &crate::amdgpu_smu_navi22::Firmware,
    ) -> Result<(), Error> {
        if self.kind.rdna2_profile() != Some(firmware.profile()) {
            return Err(Error::Unsupported);
        }
        let image = firmware.image().map_err(|_| Error::Invalid)?;
        self.session.load_smc_centralized(image.payload()).await
    }
    /// Install the trusted region described by this PSP14 target's embedded
    /// TOC. A missing TOC is rejected; no size from another GPU is substituted.
    pub async fn setup_tmr_navi48(
        &mut self,
        firmware: &crate::amdgpu_psp_boot::Firmware,
    ) -> Result<(), Error> {
        let Kind::Navi48(revision) = self.kind else {
            return Err(Error::Unsupported);
        };
        if !firmware.is_psp14(revision) {
            return Err(Error::Unsupported);
        }
        let image = firmware.image().map_err(|_| Error::Invalid)?;
        let toc = image.toc().ok_or(Error::Invalid)?;
        self.session.setup_tmr_payload(Some(toc)).await
    }
    /// psp_update_fw_reservation's PSP half, run right after the KM ring is
    /// created and before the TMR (psp_hw_start). `None` when Linux returns
    /// early: an MP0 other than 14.0.2/14.0.3, an SOS older than 0x3b0e0d
    /// (14.0.2) / 0x3a0e14 (14.0.3), or a firmware region that does not end
    /// at `vram_size` ("reserve fw region is not valid!"). A failed query
    /// fails the call, as it fails psp_hw_start. The caller pins the result
    /// in both VRAM pools before the TMR or any later client allocates.
    pub async fn update_fw_reservation_navi48(
        &mut self,
        sos_version: u32,
        vram_size: u64,
    ) -> Result<Option<FwReservation>, Error> {
        let Kind::Navi48(revision) = self.kind else {
            return Err(Error::Unsupported);
        };
        self.session
            .engine
            .update_fw_reservation(revision, sos_version, vram_size)
            .await
    }
    /// Load signed DMUB instructions through PSP (GFX_FW_TYPE_DMUB = 51).
    /// The DCN314 loader is the currently audited consumer of this operation.
    pub async fn load_dmub(&mut self, signed_instructions: &[u8]) -> Result<(), Error> {
        if !matches!(
            self.kind,
            Kind::Phoenix | Kind::Raphael | Kind::Rembrandt | Kind::Psp12
        ) {
            return Err(Error::Unsupported);
        }
        self.session
            .load_ip(signed_instructions, 51) // linux-lit: 51=GFX_FW_TYPE_DMUB
            .await
            .map(|_| ())
    }
    /// Load the ASD application through PSP (GFX_CMD_ID_LOAD_ASD = 4).
    /// PSP 12.0 only: Renoir/Cezanne load no TOC and no SOS, so the ASD
    /// container is the PSP image `prepare()` authenticated. The payload
    /// is the ASD ucode slice (`asd_payload`), staged like every other
    /// PSP load; the shared address/length are zero
    /// (`psp_asd_initialize` sets PSP_ASD_SHARED_MEM_SIZE = 0).
    pub async fn load_asd(&mut self, asd: &[u8]) -> Result<(), Error> {
        if self.kind != Kind::Psp12 {
            return Err(Error::Unsupported);
        }
        self.session.load_asd(asd).await
    }
    /// `psp_asd_initialize` and `psp_dtm_initialize`: run the applications that
    /// the display needs, from the validated `_ta.bin` container. The PSP keeps
    /// them until the TMR goes.
    pub(crate) async fn load_applications(&mut self, container: &[u8]) -> Result<(), Error> {
        if self.kind != Kind::Phoenix {
            return Err(Error::Unsupported);
        }
        let images = crate::amdgpu_psp_firmware::Applications::parse(container)
            .map_err(|_| Error::Invalid)?;
        self.session.load_applications(images).await
    }
    /// `enable_assr`: let the link encoder `backend` use the alternate scrambler
    /// reset of an eDP panel. False if the PSP refuses.
    pub(crate) async fn unlock_assr(&mut self, backend: u8) -> Result<bool, Error> {
        self.session.unlock_assr(backend).await
    }
    /// `amdgpu_vcn_psp_update_sram`: LOAD_IP_FW of VCN 3.0 instance
    /// `instance`'s DPG register list (offset/value dword pairs) as
    /// GFX_FW_TYPE_VCN0_RAM / VCN1_RAM, which PSP writes into that
    /// instance's DPG SRAM. The instance's firmware must already be loaded.
    pub async fn load_vcn_sram(&mut self, instance: usize, words: &[u32]) -> Result<(), Error> {
        if self.kind.graphics_profile().is_none() {
            return Err(Error::Unsupported);
        }
        let firmware = self.session.media_firmware;
        let (loaded, kind) = match instance {
            0 => (firmware.vcn, 49),  // linux-lit: 49=GFX_FW_TYPE_VCN0_RAM
            1 => (firmware.vcn1, 50), // linux-lit: 50=GFX_FW_TYPE_VCN1_RAM
            _ => return Err(Error::Invalid),
        };
        if loaded.is_none() {
            return Err(Error::Busy);
        }
        // dpg_sram_bo holds 64 pairs.
        if words.is_empty() || words.len() % 2 != 0 || words.len() > 128 {
            return Err(Error::Invalid);
        }
        let bytes: alloc::vec::Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.session.load_ip(&bytes, kind).await.map(|_| ())
    }
    /// VCN5/JPEG5's indirect DPG SRAM. PSP patches the VCN firmware/stack
    /// placeholders against its retained TMR, as in amdgpu_vcn_psp_update_sram.
    /// JPEG uses its own internal address space and GFX_FW_TYPE_JPEG_RAM.
    pub(crate) async fn load_media_sram5(
        &mut self,
        jpeg: bool,
        words: &[u32],
    ) -> Result<(), Error> {
        if !matches!(self.kind, Kind::Navi48(_)) {
            return Err(Error::Unsupported);
        }
        let firmware_type = self
            .navi48_target
            .and_then(|target| target.media_sram_type(jpeg))
            .ok_or(Error::Unsupported)?;
        if self.session.media_firmware.vcn.is_none() {
            return Err(Error::Busy);
        }
        if words.is_empty() || words.len() % 2 != 0 || words.len() > 128 {
            return Err(Error::Invalid);
        }
        let bytes: alloc::vec::Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.session
            .load_ip(&bytes, firmware_type)
            .await
            .map(|_| ())
    }
    /// Load Navi31 SMU 13.0.0 once during cold boot, after LOAD_TOC/TMR
    /// reservation and before other IP firmware, then SETUP_TMR
    /// (PMFW-centralized C-state order, as `load_smc_navi22`). The
    /// payload is the `smu_13_0_0.bin` microcode (never the header/PPT);
    /// lane 2's PSP13 firmware set names the blob, and the SMU is
    /// PSP-loaded on this part, never MP1-mailbox-loaded. Completion
    /// means PSP accepted both the upload and the TMR setup; use the
    /// SMU bring-up handshake to check runtime responsiveness. This
    /// does not implement BACO/resume/reload.
    pub async fn load_smc_navi31(&mut self, smc: &[u8]) -> Result<(), Error> {
        if self.kind != Kind::Navi31 {
            return Err(Error::Unsupported);
        }
        self.session.load_smc_centralized(smc).await
    }
    /// Load the RDNA3 die's SMU microcode (`smu_13_0_0/7/10.bin`,
    /// PSP-loaded, never MP1-mailbox-loaded) after
    /// `setup_tmr_rdna3`. Navi31/33 take the centralized order
    /// (SMC, then SETUP_TMR); Navi32's TMR is already set up, so
    /// this is the plain SMC LOAD_IP_FW. Completion means PSP
    /// accepted the upload (and TMR setup where centralized); use
    /// the SMU handshake for runtime responsiveness.
    pub async fn load_smc_rdna3(&mut self, smc: &[u8]) -> Result<(), Error> {
        match self.kind {
            Kind::Navi31 | Kind::Navi33 => self.session.load_smc_centralized(smc).await,
            Kind::Navi32 => self.session.load_smc(smc).await,
            _ => Err(Error::Unsupported),
        }
    }
    /// Load Navi22 SMC once during cold boot, after LOAD_TOC/TMR reservation
    /// and before other IP firmware, then SETUP_TMR (psp_hw_start's
    /// psp_load_smu_fw then psp_tmr_load for pmfw_centralized_cstate_management).
    /// Only microcode is sent, never the header/PPT. Completion means PSP
    /// accepted both; use Smu::after_upload/verify to check runtime
    /// responsiveness. This does not implement BACO/resume/reload.
    pub async fn load_smc_navi22(
        &mut self,
        firmware: &crate::amdgpu_smu_navi22::Firmware,
    ) -> Result<(), Error> {
        if self.kind != Kind::Navi22 || firmware.profile() != &crate::amdgpu_rdna2::NAVI22 {
            return Err(Error::Unsupported);
        }
        let image = firmware.image().map_err(|_| Error::Invalid)?;
        self.session.load_smc_centralized(image.payload()).await
    }
    /// Load the complete Navi22 SDMA/CP/RLC set once, after SMC. Successful
    /// return acknowledges AUTOLOAD_RLC; GC/SDMA readiness, reset/golden-register
    /// programming and queue setup remain separate hardware bring-up steps.
    pub async fn load_gfx_navi22(
        &mut self,
        firmware: &crate::amdgpu_gfx_navi22::Firmware,
    ) -> Result<(), Error> {
        if self.kind != Kind::Navi22 || !firmware.is_navi22() {
            return Err(Error::Unsupported);
        }
        let images = firmware.images().map_err(|_| Error::Invalid)?;
        self.session.load_gfx(&images).await
    }
    /// Submit this RDNA2 ASIC's prepared graphics set after TMR setup and the
    /// SMC load (or, on Raphael, with its BIOS-resident PMFW).
    /// Acceptance is not proof of working engines or initialized queues.
    pub async fn load_gfx_rdna2(
        &mut self,
        firmware: &crate::amdgpu_gfx_navi22::Firmware,
    ) -> Result<(), Error> {
        if self.kind.graphics_profile() != Some(firmware.profile()) {
            return Err(Error::Unsupported);
        }
        let images = firmware.images().map_err(|error| {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: psp graphics image preparation failed: {error:?}"
            );
            Error::Invalid
        })?;
        self.session.load_gfx(&images).await
    }
    pub(crate) fn is_phoenix(&self) -> bool {
        self.kind == Kind::Phoenix
    }
    /// Phoenix's validated SDMA6/F32 CP/MES/IMU/RLC/media set. The
    /// caller has quiesced all replaced consumers and retains the pool.
    pub async fn load_gfx_phoenix(
        &mut self,
        firmware: &crate::amdgpu_phoenix_firmware::Firmware,
    ) -> Result<(), Error> {
        if !self.is_phoenix() {
            return Err(Error::Unsupported);
        }
        self.session.load_gfx11(firmware).await
    }
    /// GC11.0.1's own CP idle/RLC completion status; queue proofs follow.
    pub async fn wait_gfx_boot_phoenix(&mut self) -> Result<GfxBootStatus, Error> {
        if !self.is_phoenix() {
            return Err(Error::Unsupported);
        }
        self.session.wait_gfx_boot().await
    }
    /// Load this die's validated RDNA3 discrete graphics set (SDMA,
    /// PFP/ME/MEC, MES sched+KIQ, RLC with AUTOLOAD_RLC immediately
    /// after RLC_G, then VCN and DMCUB) once, after TMR setup and the
    /// SMC load. The set's die must match this ring's die exactly;
    /// acceptance is not proof of working queues.
    pub async fn load_gfx_rdna3(
        &mut self,
        firmware: &crate::amdgpu_rdna3_firmware::Firmware,
    ) -> Result<(), Error> {
        if self.kind.rdna3_chip() != Some(firmware.chip()) {
            return Err(Error::Unsupported);
        }
        self.session.load_gfx_rdna3(firmware).await
    }
    /// GC 11.0.0/11.0.2 CP idle/RLC completion status (Navi31/33).
    /// Navi32 is refused: its GC 11.0.3 RLC status offset is not
    /// grounded in tree and is never guessed.
    pub async fn wait_gfx_boot_rdna3(&mut self) -> Result<GfxBootStatus, Error> {
        if !matches!(self.kind, Kind::Navi31 | Kind::Navi33) {
            return Err(Error::Unsupported);
        }
        self.session.wait_gfx_boot().await
    }
    fn check_navi48_firmware(
        &self,
        firmware: &crate::amdgpu_navi48_firmware::Firmware,
    ) -> Result<(), Error> {
        if !matches!(self.kind, Kind::Navi48(_)) || self.navi48_target != Some(firmware.target()) {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
    /// Load SMU14 before the board-power handshake and graphics autoload.
    pub async fn load_smc_navi48(
        &mut self,
        firmware: &crate::amdgpu_navi48_firmware::Firmware,
    ) -> Result<(), Error> {
        self.check_navi48_firmware(firmware)?;
        // Only the SMC image is needed (`Source::ALL[0]`); parsing one
        // 352-byte `Image` instead of the whole `[Image; 11]` set (3872
        // bytes) keeps this future under the 8 KiB frame budget. Same
        // species as #2163's `Starts::from_firmware` fix.
        let image = firmware
            .image(crate::amdgpu_navi48_firmware::Source::Smc)
            .map_err(|_| Error::Invalid)?;
        let smc = image.payloads().next().ok_or(Error::Invalid)?;
        self.session.load_smc(smc.bytes()).await
    }
    /// Load GC12 RS64, MES12, IMU, RLC, SDMA7 and media payloads in UCODE_ID
    /// order. Caller must have stopped DMUB and every replaced firmware consumer.
    /// Completion acknowledges upload/autoload; it does not enable queues.
    pub async fn load_gfx_navi48(
        &mut self,
        firmware: &crate::amdgpu_navi48_firmware::Firmware,
    ) -> Result<(), Error> {
        self.check_navi48_firmware(firmware)?;
        // `load_gfx12` needs the whole `[Image; 11]` set (3872 bytes), so
        // it lives on the heap: holding the array in this future put its
        // frame over the 8 KiB budget (8568 bytes). The box holds only a
        // pointer across the await; the array is borrowed, never copied.
        // The boxing itself must happen out of line (`boxed_navi48_images`
        // above): boxing here built the array on this poll frame first
        // (12408 bytes, #2521 round 2).
        let images = boxed_navi48_images(firmware)?;
        self.session.load_gfx12(&images).await
    }
    /// Check GC12's own RLC status register after the accepted autoload.
    pub async fn wait_gfx_boot_navi48(&mut self) -> Result<GfxBootStatus, Error> {
        if !matches!(self.kind, Kind::Navi48(_)) {
            return Err(Error::Unsupported);
        }
        self.session.wait_gfx_boot().await
    }
    /// Graphics upload state for this retained PSP session.
    pub fn gfx_load_state(&self) -> GfxLoadState {
        self.session.gfx_state
    }
    pub fn gfx_boot_status(&self) -> Option<GfxBootStatus> {
        self.session.gfx_status
    }
    pub fn media_firmware(&self) -> MediaFirmware {
        self.session.media_firmware
    }
    /// Version from the retained GC12 container corresponding to PSP's
    /// authenticated VCN payload. The header itself is container metadata;
    /// only a complete upload, boot and still-owned TMR make it publishable.
    pub(crate) fn authenticated_vcn_version(&self) -> Option<u32> {
        if !matches!(self.kind, Kind::Navi48(_)) {
            return None;
        }
        self.session.authenticated_vcn_version()
    }
    /// The GMC system aperture validated against the pool at construction:
    /// (`gmc.fb_start`, `vm_manager.vram_base_offset`) in Linux terms.
    pub(crate) fn fb_location(&self) -> (u64, u64) {
        (self.session.fb_base, self.session.fb_offset)
    }
    /// MC physical bounds of this session's acknowledged TMR. Raphael's
    /// display loader reads back CW0/1 in this space before releasing reset.
    pub(crate) fn raphael_dmub_tmr(&self) -> Result<Option<core::ops::Range<u64>>, Error> {
        if self.kind != Kind::Raphael {
            return Ok(None);
        }
        let tmr = self
            .session
            .tmr
            .as_ref()
            .filter(|_| self.session.tmr_ready)
            .ok_or(Error::Invalid)?;
        let start = tmr
            .address()
            .checked_sub(self.session.fb_base)
            .and_then(|offset| self.session.fb_offset.checked_add(offset))
            .ok_or(Error::Invalid)?;
        let end = start
            .checked_add(tmr.size())
            .filter(|end| *end <= 1 << 48)
            .ok_or(Error::Invalid)?;
        Ok(Some(start..end))
    }
    pub(crate) fn dmub_tmr(&self) -> Result<core::ops::Range<u64>, Error> {
        if self.kind.rdna2_profile().is_none()
            || !self.session.tmr_ready
            || self.session.media_firmware.dmcub.is_none()
        {
            return Err(Error::Invalid);
        }
        let tmr = self.session.tmr.as_ref().ok_or(Error::Invalid)?;
        Ok(tmr.address()..tmr.address() + tmr.size())
    }
    pub(crate) fn set_secure_dmub(
        &mut self,
        windows: crate::amdgpu_vram_boot::SecureDmub,
        vram_size: u64,
    ) -> Result<(), Error> {
        if self.state() != State::Prepared
            || self.kind.rdna2_profile().is_none()
            || !windows.matches_aperture(self.session.fb_base, vram_size)
        {
            return Err(Error::Invalid);
        }
        self.session.secure_dmub = Some(windows);
        Ok(())
    }
    pub(crate) fn dmub_memory(&self) -> Result<DmubMemory, Error> {
        Ok(DmubMemory {
            tmr: self.dmub_tmr()?,
            inherited: self.session.secure_dmub.clone(),
            reported: self
                .session
                .dmub_image
                .as_ref()
                .map(|range| (range.clone(), self.session.pool.clone())),
        })
    }
    /// Wait for idle CP and RLC BOOTLOAD_COMPLETE after this session's accepted
    /// autoload. No GC writes, queue initialization or fw_loaded publication.
    pub async fn wait_gfx_boot_navi22(&mut self) -> Result<GfxBootStatus, Error> {
        if self.kind != Kind::Navi22 {
            return Err(Error::Unsupported);
        }
        self.session.wait_gfx_boot().await
    }
    /// Observe CP idle and RLC boot completion for the accepted RDNA2 autoload.
    /// Performs no GC writes and does not advertise acceleration.
    pub async fn wait_gfx_boot_rdna2(&mut self) -> Result<GfxBootStatus, Error> {
        if self.kind.graphics_profile().is_none() {
            return Err(Error::Unsupported);
        }
        self.session.wait_gfx_boot().await
    }
    /// Stop PSP transport ahead of a reset (`psp_suspend`). The TMR's memory
    /// is kept for the TMR that the session sets up after the reset, once
    /// [`Self::confirm_reset`] says that it happened.
    /// # Safety
    /// Exclusive reset ownership; clients remain withdrawn until rebuilt.
    pub(crate) async unsafe fn stop_for_reset(&mut self) -> Result<(), Error> {
        // SAFETY: the backing serves nothing but the next TMR.
        unsafe { self.session.stop_inner(false).await }
    }
    /// The reset that [`Self::stop_for_reset`] prepared is done: no engine runs
    /// from the kept TMR any more.
    pub(crate) fn confirm_reset(&mut self) {
        self.session.confirm_reset();
    }
    /// # Safety
    /// Every engine fetching from the TMR must have verified reset.
    pub async unsafe fn stop(&mut self) -> Result<(), Error> {
        // SAFETY: caller guarantees quiescence of every TMR consumer.
        unsafe { self.session.stop().await }
    }
}
impl<I: Io> Session<I> {
    async fn stage(&mut self, bytes: &[u8]) -> Result<(u64, u32), Error> {
        if self.engine.state != State::Ready || self.payload.is_some() {
            return Err(Error::Busy);
        }
        if bytes.is_empty() || bytes.len() > MAX_IMAGE {
            return Err(Error::Invalid);
        }
        let allocation = self
            .pool
            .reserve(bytes.len() as u64)
            .map_err(|_| Error::Allocation)?;
        let address = allocation.address();
        let map = allocation.mapping();
        self.payload = Some(allocation);
        for (index, chunk) in bytes.chunks(4096).enumerate() {
            self.engine.access(|io| {
                for (i, word) in chunk.chunks(4).enumerate() {
                    let mut padded = [0u8; 4];
                    padded[..word.len()].copy_from_slice(word);
                    io.write_payload(
                        map,
                        (index * 4096 + i * 4) as u64,
                        u32::from_le_bytes(padded),
                    );
                }
            })?;
            narf_scheduler::yield_now().await;
        }
        self.engine.access(|io| io.flush())?;
        self.payload.as_mut().unwrap().publish();
        Ok((address, bytes.len() as u32))
    }
    fn release_payload(&mut self) {
        if self.engine.state == State::Ready {
            if let Some(mut payload) = self.payload.take() {
                // SAFETY: exact fence completed the only command reading this image.
                unsafe {
                    payload.stopped();
                }
            }
        }
    }
    /// TOC bytes have already been selected from a validated firmware container.
    /// psp_tmr_init then psp_tmr_load, for PSPs without centralized C-states.
    async fn setup_tmr_payload(&mut self, toc: Option<&[u8]>) -> Result<(), Error> {
        self.init_tmr(toc).await?;
        self.load_tmr().await
    }
    /// psp_tmr_init: LOAD_TOC (size from PSP) and the TMR reservation. No
    /// address reaches PSP yet; an unloaded reservation is not published.
    async fn init_tmr(&mut self, toc: Option<&[u8]>) -> Result<(), Error> {
        if self.tmr.is_some() || self.payload.is_some() || self.engine.state != State::Ready {
            return Err(Error::Busy);
        }
        let size = if let Some(payload) = toc {
            let (address, size) = self.stage(payload).await?;
            let result = self
                .engine
                // linux-lit: 0x20=GFX_CMD_ID_LOAD_TOC
                .submit(&load_command(0x20, address, size, 0))
                .await;
            self.release_payload();
            result?.tmr_size as u64
        } else {
            DEFAULT_TMR_SIZE
        };
        if size == 0 || size > 64 * 1024 * 1024 || size % 4096 != 0 {
            return Err(Error::Invalid);
        }
        let reusable = |kept: &mut KeptTmr| kept.idle && kept.memory.size() == size;
        let tmr = match self.kept_tmr.take_if(reusable) {
            Some(kept) => kept.memory,
            None => self
                .pool
                // linux: n/a (1 << 20 is PSP_TMR_ALIGNMENT, amdgpu_psp.h)
                .reserve_aligned(size, 1 << 20)
                .map_err(|_| Error::Allocation)?,
        };
        tmr.address()
            .checked_sub(self.fb_base)
            .and_then(|n| n.checked_add(self.fb_offset))
            .filter(|n| n.checked_add(size).is_some_and(|end| end <= 1 << 48))
            .ok_or(Error::Invalid)?;
        self.tmr = Some(tmr);
        Ok(())
    }
    /// psp_tmr_load: SETUP_TMR for the reserved region, published first.
    async fn load_tmr(&mut self) -> Result<(), Error> {
        if self.tmr_ready || self.payload.is_some() || self.engine.state != State::Ready {
            return Err(Error::Busy);
        }
        let (fb_base, fb_offset) = (self.fb_base, self.fb_offset);
        let tmr = self.tmr.as_mut().ok_or(Error::Busy)?;
        let (address, size) = (tmr.address(), tmr.size());
        let physical = address - fb_base + fb_offset;
        tmr.publish();
        self.engine
            .submit(&command(
                5, // linux-lit: 5=GFX_CMD_ID_SETUP_TMR
                &[
                    address as u32,
                    (address >> 32) as u32,
                    size as u32,
                    // linux: n/a (tmr_flags bitfield.virt_phy_addr = 1, bit 1; amdgpu_psp.c:psp_prep_tmr_cmd_buf)
                    2,
                    physical as u32,
                    (physical >> 32) as u32,
                ],
            ))
            .await?;
        self.tmr_ready = true;
        Ok(())
    }
    /// Shared LOAD_IP_FW transport; public entry points select the image/type.
    async fn load_ip(&mut self, bytes: &[u8], firmware_type: u32) -> Result<Reply, Error> {
        if !self.tmr_ready {
            return Err(Error::Busy);
        }
        self.load_ip_unchecked(bytes, firmware_type).await
    }
    async fn load_ip_unchecked(
        &mut self,
        bytes: &[u8],
        firmware_type: u32,
    ) -> Result<Reply, Error> {
        let (address, size) = self.stage(bytes).await?;
        let result = self
            .engine
            // linux-lit: 6=GFX_CMD_ID_LOAD_IP_FW
            .submit(&load_command(6, address, size, firmware_type))
            .await;
        self.release_payload();
        result
    }
    /// `psp_asd_initialize` / `psp_ta_load` with
    /// `ta_load_type = GFX_CMD_ID_LOAD_ASD`: the ASD ucode payload
    /// staged in the PSP's private buffer, `app_len` the payload size,
    /// shared address/length zero.
    async fn load_asd(&mut self, asd: &[u8]) -> Result<(), Error> {
        if !self.tmr_ready {
            return Err(Error::Busy);
        }
        let payload = asd_payload(asd)?;
        self.load_application(gfx_cmd_id::LOAD_ASD, payload, (0, 0))
            .await
            .map(|_| ())
    }
    /// `psp_ta_load`: run `image` with the buffer `shared`, address and size.
    /// Returns the session that the PSP opened.
    async fn load_application(
        &mut self,
        id: u32,
        image: &[u8],
        shared: (u64, u32),
    ) -> Result<u32, Error> {
        if !self.tmr_ready {
            return Err(Error::Busy);
        }
        let (address, size) = self.stage(image).await?;
        let result = self
            .engine
            .submit(&command(
                id,
                &[
                    address as u32,
                    (address >> 32) as u32,
                    size,
                    shared.0 as u32,
                    (shared.0 >> 32) as u32,
                    shared.1,
                ],
            ))
            .await;
        self.release_payload();
        result?;
        // linux-lit: 868=offsetof(struct psp_gfx_cmd_resp, resp.session_id)
        self.engine.access(|io| io.read_mem(COMMAND + 868))
    }
    async fn load_applications(
        &mut self,
        images: crate::amdgpu_psp_firmware::Applications<'_>,
    ) -> Result<(), Error> {
        if self.engine.memory.size() < SHARED + SHARED_SIZE {
            return Err(Error::Unsupported);
        }
        if self.applications.asd.is_some() || self.applications.dtm.is_some() {
            return Err(Error::Busy);
        }
        if let Some(asd) = images.asd {
            let session = self
                .load_application(gfx_cmd_id::LOAD_ASD, asd, (0, 0))
                .await?;
            self.applications.asd = Some(session);
        }
        self.engine.access(|io| {
            for offset in (SHARED..SHARED + SHARED_SIZE).step_by(4) {
                io.write_mem(offset, 0);
            }
        })?;
        let shared = (self.engine.memory.address() + SHARED, SHARED_SIZE as u32);
        let session = self
            .load_application(gfx_cmd_id::LOAD_TA, images.dtm, shared)
            .await?;
        self.applications.dtm = Some(session);
        Ok(())
    }
    async fn unlock_assr(&mut self, backend: u8) -> Result<bool, Error> {
        let session = self.applications.dtm.ok_or(Error::Unsupported)?;
        // linux-lit: 20=sizeof(struct ta_dtm_shared_memory) / 4
        let mut message = [0u32; 20];
        // linux-lit: 0=offsetof(struct ta_dtm_shared_memory, cmd_id) / 4
        message[0] = ASSR_ENABLE;
        // linux-lit: 2=offsetof(struct ta_dtm_shared_memory, dtm_status) / 4; 1=TA_DTM_STATUS__GENERIC_FAILURE
        message[2] = 1;
        // linux-lit: 4=offsetof(struct ta_dtm_shared_memory, dtm_in_message) / 4
        message[4] = u32::from(backend);
        self.engine.access(|io| {
            for (offset, value) in (SHARED..).step_by(4).zip(message) {
                io.write_mem(offset, value);
            }
        })?;
        self.engine
            .submit(&command(gfx_cmd_id::INVOKE_CMD, &[session, ASSR_ENABLE]))
            .await?;
        // linux-lit: 8=offsetof(struct ta_dtm_shared_memory, dtm_status); 0=TA_DTM_STATUS__SUCCESS
        Ok(self.engine.access(|io| io.read_mem(SHARED + 8))? == 0)
    }
    /// Whether the SMU firmware the graphics autoload needs is running.
    fn smc_ready(&self) -> bool {
        self.smc_resident || self.smc_state == SmcState::Loaded
    }
    async fn load_smc(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.smc_resident {
            return Err(Error::Unsupported);
        }
        if self.smc_state != SmcState::Absent
            || !self.tmr_ready
            || self.engine.state != State::Ready
            || self.payload.is_some()
        {
            return Err(Error::Busy);
        }
        self.smc_state = SmcState::Pending;
        let result = self.load_ip(bytes, 18).await.map(|_| ()); // GFX_FW_TYPE_SMU
        self.smc_state = if result.is_ok() {
            SmcState::Loaded
        } else {
            SmcState::Failed
        };
        result
    }
    /// PMFW-centralized C-state order (MP0 11.0.0..13, 13.0.0/2/7): SMC
    /// LOAD_IP_FW after LOAD_TOC/TMR reservation but before SETUP_TMR, which
    /// follows immediately (psp_hw_start).
    async fn load_smc_centralized(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.smc_resident {
            return Err(Error::Unsupported);
        }
        if self.smc_state != SmcState::Absent
            || self.tmr.is_none()
            || self.tmr_ready
            || self.engine.state != State::Ready
            || self.payload.is_some()
        {
            return Err(Error::Busy);
        }
        self.smc_state = SmcState::Pending;
        // linux-lit: 18=GFX_FW_TYPE_SMU
        let result = self.load_ip_unchecked(bytes, 18).await.map(|_| ());
        self.smc_state = if result.is_ok() {
            SmcState::Loaded
        } else {
            SmcState::Failed
        };
        result?;
        self.load_tmr().await
    }
    async fn load_gfx(
        &mut self,
        images: &[Option<crate::amdgpu_gfx_firmware::Image<'_>>;
             crate::amdgpu_gfx_firmware::Source::ORDER.len()],
    ) -> Result<(), Error> {
        use crate::amdgpu_gfx_firmware::Source;
        if self.gfx_state != GfxLoadState::Absent
            || !self.smc_ready()
            || !self.tmr_ready
            || self.engine.state != State::Ready
            || self.payload.is_some()
        {
            return Err(Error::Busy);
        }
        // Validate completeness/order before publishing any part of the set.
        for (image, source) in images.iter().zip(Source::ORDER) {
            match image {
                Some(image) if image.source() == source => {}
                None if source == Source::Mec2 => {}
                _ => return Err(Error::Invalid),
            }
        }
        self.gfx_state = GfxLoadState::Loading;
        let result = self.load_gfx_inner(images).await;
        self.gfx_state = if result.is_ok() {
            GfxLoadState::Accepted
        } else {
            GfxLoadState::Failed
        };
        result
    }
    async fn load_gfx11(
        &mut self,
        firmware: &crate::amdgpu_phoenix_firmware::Firmware,
    ) -> Result<(), Error> {
        if self.gfx_state != GfxLoadState::Absent
            || !self.smc_ready()
            || !self.tmr_ready
            || self.engine.state != State::Ready
            || self.payload.is_some()
        {
            return Err(Error::Busy);
        }
        // Validate the complete set before the first irreversible upload.
        firmware.validate().map_err(|_| Error::Invalid)?;
        self.gfx_state = GfxLoadState::Loading;
        let result = self.load_gfx11_inner(firmware).await;
        self.gfx_state = if result.is_ok() {
            GfxLoadState::Accepted
        } else {
            GfxLoadState::Failed
        };
        result
    }
    async fn load_gfx11_inner(
        &mut self,
        firmware: &crate::amdgpu_phoenix_firmware::Firmware,
    ) -> Result<(), Error> {
        use crate::amdgpu_phoenix_firmware::Source;
        // One parsed image at a time keeps the poll frame bounded; the
        // complete immutable set was checked before Loading was published.
        for source in Source::ALL {
            let image = firmware.image(source).map_err(|_| Error::Invalid)?;
            for payload in image.payloads() {
                let kind = payload.firmware_type();
                let reply = self
                    .load_ip(payload.bytes(), kind)
                    .await
                    .inspect_err(|error| {
                        use core::fmt::Write as _;
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: PSP firmware {source:?} type={kind} bytes={:#x}: {error:?}",
                            payload.bytes().len()
                        );
                    })?;
                if matches!(kind, 13 | 51) {
                    self.record_media(reply, kind, payload.bytes().len() as u64)?;
                }
                if kind == 8 {
                    // amdgpu_psp.c: start immediately after UCODE_ID_RLC_G.
                    self.engine.submit(&command(0x21, &[])).await?;
                }
            }
        }
        Ok(())
    }
    async fn load_gfx_rdna3(
        &mut self,
        firmware: &crate::amdgpu_rdna3_firmware::Firmware,
    ) -> Result<(), Error> {
        if self.gfx_state != GfxLoadState::Absent
            || !self.smc_ready()
            || !self.tmr_ready
            || self.engine.state != State::Ready
            || self.payload.is_some()
        {
            return Err(Error::Busy);
        }
        // Validate the complete set before the first irreversible upload.
        firmware.validate().map_err(|_| Error::Invalid)?;
        self.gfx_state = GfxLoadState::Loading;
        let result = self.load_gfx_rdna3_inner(firmware).await;
        self.gfx_state = if result.is_ok() {
            GfxLoadState::Accepted
        } else {
            GfxLoadState::Failed
        };
        result
    }
    async fn load_gfx_rdna3_inner(
        &mut self,
        firmware: &crate::amdgpu_rdna3_firmware::Firmware,
    ) -> Result<(), Error> {
        use crate::amdgpu_rdna3_firmware::Source;
        // Source::ALL is Linux's load order for the discrete set (the
        // Phoenix GC11 order minus IMU, which does not exist here).
        // One parsed image at a time keeps the poll frame bounded; the
        // complete immutable set was checked before Loading published.
        for source in Source::ALL {
            let image = firmware.image(source).map_err(|_| Error::Invalid)?;
            for payload in image.payloads() {
                let kind = payload.firmware_type();
                let reply = self
                    .load_ip(payload.bytes(), kind)
                    .await
                    .inspect_err(|error| {
                        use core::fmt::Write as _;
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: PSP rdna3 firmware {source:?} type={kind} bytes={:#x}: {error:?}",
                            payload.bytes().len()
                        );
                    })?;
                // linux-lit: 13=GFX_FW_TYPE_VCN; 51=GFX_FW_TYPE_DMUB
                if matches!(kind, 13 | 51) {
                    self.record_media(reply, kind, payload.bytes().len() as u64)?;
                }
                // linux-lit: 8=GFX_FW_TYPE_RLC_G
                if kind == 8 {
                    // Linux starts RLC immediately after RLC_G, before
                    // the VCN and DMCUB uploads.
                    // linux-lit: 0x21=GFX_CMD_ID_AUTOLOAD_RLC
                    self.engine.submit(&command(0x21, &[])).await?;
                }
            }
        }
        Ok(())
    }
    async fn load_gfx12(
        &mut self,
        images: &[crate::amdgpu_navi48_ucode::Image<'_>; 11],
    ) -> Result<(), Error> {
        use crate::amdgpu_navi48_ucode::{Source, UPLOAD_ORDER};
        if self.gfx_state != GfxLoadState::Absent
            || self.smc_state != SmcState::Loaded
            || !self.tmr_ready
            || self.engine.state != State::Ready
            || self.payload.is_some()
        {
            return Err(Error::Busy);
        }
        if images
            .iter()
            .zip(Source::ALL)
            .any(|(image, source)| image.source() != source)
        {
            return Err(Error::Invalid);
        }
        self.gfx_state = GfxLoadState::Loading;
        let result = async {
            for kind in UPLOAD_ORDER.into_iter().skip(1) {
                // RLC restore-list payloads may be empty. The parsers require
                // every other payload, and Source::ALL is checked above.
                let payload = images
                    .iter()
                    .flat_map(|i| i.payloads())
                    .find(|p| p.firmware_type() == kind);
                let Some(payload) = payload else {
                    // linux-lit: 22=GFX_FW_TYPE_RLC_RESTORE_LIST_SRM_CNTL; 20=GFX_FW_TYPE_RLC_RESTORE_LIST_GPM_MEM; 21=GFX_FW_TYPE_RLC_RESTORE_LIST_SRM_MEM; 26=GFX_FW_TYPE_RLC_IRAM; 48=GFX_FW_TYPE_RLC_DRAM_BOOT
                    if matches!(kind, 22 | 20 | 21 | 26 | 48) {
                        continue;
                    }
                    return Err(Error::Invalid);
                };
                let reply = self.load_ip(payload.bytes(), kind).await?;
                // linux-lit: 13=GFX_FW_TYPE_VCN; 51=GFX_FW_TYPE_DMUB
                if matches!(kind, 13 | 51) {
                    self.record_media(reply, kind, payload.bytes().len() as u64)?;
                }
                // linux-lit: 8=GFX_FW_TYPE_RLC_G
                if kind == 8 {
                    // linux-lit: 0x21=GFX_CMD_ID_AUTOLOAD_RLC
                    self.engine.submit(&command(0x21, &[])).await?;
                }
            }
            Ok(())
        }
        .await;
        self.gfx_state = if result.is_ok() {
            self.gfx12_vcn_version = images
                .iter()
                .find(|image| image.source() == Source::Vcn)
                .map(|image| image.version());
            GfxLoadState::Accepted
        } else {
            GfxLoadState::Failed
        };
        result
    }
    fn authenticated_vcn_version(&self) -> Option<u32> {
        if self.gfx_state != GfxLoadState::BootComplete
            || !self.tmr_ready
            || self.tmr.is_none()
            || self.media_firmware.vcn.is_none()
        {
            return None;
        }
        self.gfx12_vcn_version
    }
    fn record_media(&mut self, reply: Reply, kind: u32, firmware_size: u64) -> Result<(), Error> {
        let tmr = self.tmr.as_ref().ok_or(Error::Invalid)?;
        let end = reply
            .address
            .checked_add(firmware_size)
            .filter(|end| firmware_size != 0 && *end <= 1 << 48);
        let tmr_end = tmr.address().checked_add(tmr.size());
        let in_tmr = end.is_some_and(|end| {
            reply.address >= tmr.address() && tmr_end.is_some_and(|tmr_end| end <= tmr_end)
        });
        // PSP may load DMCUB into its inherited secure instruction window
        // rather than this session's TMR BO (Linux dmub_dcn30_setup_windows
        // preserves CW0/1). Some Navi22 PSP firmware also reports its newly
        // authenticated DMCUB image outside both ranges. In that case the PSP
        // reply is the placement authority: claim the complete image range in
        // the owned VRAM pool before publishing it, and refuse any live overlap.
        // VCN and arbitrary protected VRAM remain TMR-only.
        let range = end.map(|end| reply.address..end);
        let inherited = kind == 51 // linux-lit: 51=GFX_FW_TYPE_DMUB
            && range.as_ref().is_some_and(|range| {
                self.secure_dmub
                    .as_ref()
                    .is_some_and(|windows| windows.contains(0, range))
            });
        let claimed = kind == 51
            && reply.address % 4 == 0
            && !in_tmr
            && !inherited
            && range.as_ref().is_some_and(|range| {
                self.pool
                    .address()
                    .checked_add(self.pool.size())
                    .is_some_and(|pool_end| {
                        range.start >= self.pool.address()
                            && range.end <= pool_end
                            && self
                                .pool
                                .claim(
                                    range.start - self.pool.address()
                                        ..range.end - self.pool.address(),
                                )
                                .is_ok()
                    })
            });
        if reply.address % 4 != 0 || !(in_tmr || inherited || claimed) {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: psp media type {kind} returned invalid range {:#x} + {:#x}; TMR {:#x}..{:#x}; inherited {:?}",
                reply.address,
                firmware_size,
                tmr.address(),
                tmr_end.unwrap_or(u64::MAX),
                self.secure_dmub
            );
            return Err(Error::Invalid);
        }
        match kind {
            13 => self.media_firmware.vcn = Some(reply.address), // linux-lit: 13=GFX_FW_TYPE_VCN
            crate::amdgpu_gfx_firmware::VCN1_TYPE => self.media_firmware.vcn1 = Some(reply.address),
            _ => {
                self.media_firmware.dmcub = Some(reply.address);
                // Linux's compatibility policy may tolerate a nonzero status
                // on other bring-up paths. Opaque secure-window readback
                // needs an unambiguous successful load from this session.
                self.dmub_image = if reply.status == 0 { range } else { None };
            }
        }
        Ok(())
    }
    async fn load_gfx_inner(
        &mut self,
        images: &[Option<crate::amdgpu_gfx_firmware::Image<'_>>;
             crate::amdgpu_gfx_firmware::Source::ORDER.len()],
    ) -> Result<(), Error> {
        for image in images.iter().flatten() {
            for payload in image.payloads() {
                let reply = self
                    .load_ip(payload.bytes(), payload.firmware_type())
                    .await
                    .inspect_err(|error| {
                        use core::fmt::Write;
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: psp graphics {:?} type {} bytes {:#x}: {error:?}",
                            image.source(),
                            payload.firmware_type(),
                            payload.bytes().len()
                        );
                    })?;
                if matches!(
                    image.source(),
                    crate::amdgpu_gfx_firmware::Source::Vcn
                        | crate::amdgpu_gfx_firmware::Source::Dmcub
                ) {
                    self.record_media(
                        reply,
                        payload.firmware_type(),
                        payload.bytes().len() as u64,
                    )?;
                }
            }
            if image.source() == crate::amdgpu_gfx_firmware::Source::Rlc {
                // Linux starts RLC immediately after RLC_G, before the later
                // VCN and DMCUB uploads. Never delay/replay autoload for media.
                // linux-lit: 0x21=GFX_CMD_ID_AUTOLOAD_RLC
                self.engine.submit(&command(0x21, &[])).await?;
            }
        }
        Ok(())
    }
    async fn wait_gfx_boot(&mut self) -> Result<GfxBootStatus, Error> {
        if self.gfx_state != GfxLoadState::Accepted
            || self.engine.state != State::Ready
            || !self.tmr_ready
            || !self.smc_ready()
        {
            return Err(Error::Busy);
        }
        self.gfx_state = GfxLoadState::Checking;
        let result = self.wait_gfx_boot_inner().await;
        if let Err(error) = result {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: PSP RLC autoload {error:?}, CP/RLC={:x?}",
                self.gfx_status
            );
        }
        self.gfx_state = if result.is_ok() {
            GfxLoadState::BootComplete
        } else {
            GfxLoadState::Failed
        };
        result
    }
    async fn wait_gfx_boot_inner(&mut self) -> Result<GfxBootStatus, Error> {
        let deadline = narf_time::Deadline::after_ms(1000);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.engine.io.wait_poll_limit();
        loop {
            let status = self.engine.access(|io| io.gfx_boot_status())??;
            self.gfx_status = Some(status);
            if status.cp_stat == u32::MAX || status.rlc_bootload == u32::MAX {
                return Err(Error::DeviceGone);
            }
            // linux-lit: 31=RLC_RLCS_BOOTLOAD_STATUS__BOOTLOAD_COMPLETE__SHIFT
            if status.cp_stat == 0 && status.rlc_bootload & (1 << 31) != 0 {
                return Ok(status);
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            delay(1).await;
        }
    }
    /// # Safety
    /// Every engine using this TMR (including DMUB) must have verified reset.
    /// Ring destruction alone does not stop instruction fetches from the TMR.
    async unsafe fn stop(&mut self) -> Result<(), Error> {
        // SAFETY: inherited all-engines-stopped contract.
        unsafe { self.stop_inner(true).await }
    }
    fn confirm_reset(&mut self) {
        if let Some(kept) = self.kept_tmr.as_mut() {
            kept.idle = true;
        }
    }
    async unsafe fn stop_inner(&mut self, all_engines_stopped: bool) -> Result<(), Error> {
        if self.tmr.is_some() {
            if self.engine.state != State::Ready {
                return Err(Error::Busy);
            }
            // psp_dtm_terminate, psp_asd_terminate: they use the TMR and the
            // buffer behind the ring.
            let sessions = [self.applications.dtm.take(), self.applications.asd.take()];
            for session in sessions.into_iter().flatten() {
                self.engine
                    .submit(&command(gfx_cmd_id::UNLOAD_TA, &[session]))
                    .await?;
            }
            self.engine.submit(&command(7, &[])).await?; // linux-lit: 7=GFX_CMD_ID_DESTROY_TMR
            self.tmr_ready = false;
            if let Some(mut tmr) = self.tmr.take() {
                if all_engines_stopped {
                    // SAFETY: caller stopped all engines; PSP acknowledged TMR release.
                    unsafe { tmr.stopped() };
                } else {
                    self.kept_tmr = Some(KeptTmr {
                        memory: tmr,
                        idle: false,
                    });
                }
            }
        }
        self.engine.stop().await?;
        if let Some(mut payload) = self.payload.take() {
            // SAFETY: ring destruction acknowledged that PSP no longer reads it.
            unsafe {
                payload.stopped();
            }
        }
        self.smc_state = SmcState::Absent;
        self.gfx_state = GfxLoadState::Absent;
        self.gfx_status = None;
        self.gfx12_vcn_version = None;
        Ok(())
    }
}
pub(crate) fn toc_payload(bytes: &[u8]) -> Result<&[u8], Error> {
    let h = crate::amdgpu_ucode_header::parse_common(bytes).map_err(|_| Error::Invalid)?;
    let end = h
        .ucode_array_offset_bytes
        .checked_add(h.ucode_size_bytes)
        .ok_or(Error::Invalid)?;
    if bytes.len() > MAX_IMAGE + 4096
        || h.size_bytes as usize != bytes.len()
        || h.header_size_bytes < 44 // linux-lit: 44=sizeof(struct psp_firmware_header_v1_0)
        || (h.header_version_major, h.header_version_minor) != (1, 0)
        || h.ucode_array_offset_bytes < h.header_size_bytes
        || h.ucode_size_bytes == 0
        || h.ucode_size_bytes as usize > MAX_IMAGE
    {
        return Err(Error::Invalid);
    }
    bytes
        .get(h.ucode_array_offset_bytes as usize..end as usize)
        .ok_or(Error::Invalid)
}
/// The ASD application's ucode slice from a validated ASD container.
/// `parse_psp_v1_bin_descriptor` performs no validation at all — it
/// just reads `ucode_version`, `ucode_size_bytes` and
/// `ucode_array_offset_bytes` — so this mirrors `toc_payload`'s
/// structural checks without a header-version pin.
pub(crate) fn asd_payload(bytes: &[u8]) -> Result<&[u8], Error> {
    let h = crate::amdgpu_ucode_header::parse_common(bytes).map_err(|_| Error::Invalid)?;
    let end = h
        .ucode_array_offset_bytes
        .checked_add(h.ucode_size_bytes)
        .ok_or(Error::Invalid)?;
    if bytes.len() > MAX_IMAGE + 4096
        || h.size_bytes as usize != bytes.len()
        || h.header_size_bytes < 44 // linux-lit: 44=sizeof(struct psp_firmware_header_v1_0)
        || h.ucode_array_offset_bytes < h.header_size_bytes
        || h.ucode_size_bytes == 0
        || h.ucode_size_bytes as usize > MAX_IMAGE
    {
        return Err(Error::Invalid);
    }
    bytes
        .get(h.ucode_array_offset_bytes as usize..end as usize)
        .ok_or(Error::Invalid)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_psp_ring_tests.rs"]
mod tests;
