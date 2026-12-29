// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The DisplayPort AUX helpers of Linux's DRM display core
//! (`drivers/gpu/drm/display/drm_dp_helper.c`, v7.4): one `drm_dp_aux` per
//! DP / eDP AUX channel, the DPCD access the AUX character device uses, and
//! the I2C-over-AUX algorithm behind the channel's I2C adapter.
//!
//! - [`DpAux`] is `struct drm_dp_aux`: a name, the driver's transfer
//!   ([`DpAuxBus`], `drm_dp_aux.transfer`) and the DPCD probe flag
//!   (`dpcd_probe_disabled`).
//! - [`DpAuxBus::lock`] stands in for `drm_dp_aux.hw_mutex`. A NARF display
//!   owner already serializes its AUX users (link training, EDID, MST
//!   sideband, PSR) behind one lock, so the channel takes that lock rather
//!   than a mutex of its own. One I2C transfer (`lock_bus` in Linux) or one
//!   DPCD access (`drm_dp_dpcd_access`) runs under one acquisition.
//! - [`dpcd_access`] is `drm_dp_dpcd_access`: up to 32 attempts, a 500 us
//!   pause before any retry that did not follow a timeout, and the first
//!   attempt's error when all fail. [`DpAux::dpcd_read`] adds the throw-away
//!   probe of `DP_TRAINING_PATTERN_SET` (`drm_dp_dpcd_read`).
//! - [`i2c_xfer`] is `drm_dp_i2c_xfer` with `drm_dp_i2c_do_msg`'s retry
//!   rules: a bare-address request opens every message and one closes the
//!   transfer, 16-byte chunks that shrink to a sink's partial reply, at
//!   least seven retries on AUX DEFER (more for slow I2C, counted at the
//!   10 kHz `dp_aux_i2c_speed_khz` default), seven extra on I2C DEFER, and a
//!   write-status-update request after a short write ACK or I2C DEFER.
//! - [`DpAuxI2c`] is `drm_dp_aux.ddc`, the adapter `drm_dp_aux_register`
//!   adds: named after the channel and with `drm_dp_i2c_functionality`.
//! - [`register`] is `drm_dp_aux_register`: the `/dev/drm_dp_aux<N>` node
//!   ([`crate::drm_dp_aux_dev`]) and then the I2C adapter, both removed
//!   again with their card ([`unregister_card`]).
//!
//! The 7-bit / 10-bit target address goes into the AUX address field
//! unchanged, and the only `i2c_msg` flags looked at are `I2C_M_RD` and
//! `I2C_M_STOP` (`drm_dp_i2c_msg_set_request`). `I2C_M_RECV_LEN` is not
//! honoured, as in Linux: an SMBus block read returns the count byte the
//! one-byte message read.
//!
//! LINUX-GAP: `dp_aux_i2c_speed_khz` and `dp_aux_i2c_transfer_size` are
//! fixed at their defaults (10 kHz, 16 bytes); NARF has no module
//! parameters for them. `aux->powered_down` (`drm_dp_dpcd_set_powered`)
//! has no NARF caller, so a channel is always considered powered; a driver
//! whose AUX is off answers `-EBUSY` from its own transfer instead. CEC
//! over AUX (`drm_dp_cec_*`) and the CRC worker are not implemented. MST
//! remote AUX channels (`is_remote`) are not registered.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use narf_drivers_i2c::msg_flags::{I2C_M_RD, I2C_M_STOP};
use narf_drivers_i2c::registry::I2cAdapter;
use narf_drivers_i2c::smbus::{I2cFunc, SmbusOp};
use narf_drivers_i2c::xfer::errno::{EBUSY, EIO, EPROTO, EREMOTEIO, ETIMEDOUT};
use narf_drivers_i2c::{I2cBus, I2cError, I2cMsg, I2cOp};
use narf_lib::sync::IrqSafeSpinLock;

// ── drm_dp.h request / reply encoding ────────────────────────────────

/// `DP_AUX_I2C_WRITE`.
pub const DP_AUX_I2C_WRITE: u8 = 0x0;
/// `DP_AUX_I2C_READ`.
pub const DP_AUX_I2C_READ: u8 = 0x1;
/// `DP_AUX_I2C_WRITE_STATUS_UPDATE`.
pub const DP_AUX_I2C_WRITE_STATUS_UPDATE: u8 = 0x2;
/// `DP_AUX_I2C_MOT`: middle of transaction, no STOP after the request.
pub const DP_AUX_I2C_MOT: u8 = 0x4;
/// `DP_AUX_NATIVE_WRITE`.
pub const DP_AUX_NATIVE_WRITE: u8 = 0x8;
/// `DP_AUX_NATIVE_READ`.
pub const DP_AUX_NATIVE_READ: u8 = 0x9;

/// `DP_AUX_NATIVE_REPLY_ACK` / `_NACK` / `_DEFER` / `_MASK`.
pub const DP_AUX_NATIVE_REPLY_ACK: u8 = 0x0;
pub const DP_AUX_NATIVE_REPLY_NACK: u8 = 0x1;
pub const DP_AUX_NATIVE_REPLY_DEFER: u8 = 0x2;
pub const DP_AUX_NATIVE_REPLY_MASK: u8 = 0x3;
/// `DP_AUX_I2C_REPLY_ACK` / `_NACK` / `_DEFER` / `_MASK`.
pub const DP_AUX_I2C_REPLY_ACK: u8 = 0x0;
pub const DP_AUX_I2C_REPLY_NACK: u8 = 0x4;
pub const DP_AUX_I2C_REPLY_DEFER: u8 = 0x8;
pub const DP_AUX_I2C_REPLY_MASK: u8 = 0xc;

/// `DP_AUX_MAX_PAYLOAD_BYTES`.
pub const DP_AUX_MAX_PAYLOAD_BYTES: usize = 16;
/// `DP_TRAINING_PATTERN_SET`, the register `drm_dp_dpcd_read` probes.
pub const DP_TRAINING_PATTERN_SET: u32 = 0x102;

/// `E2BIG` (include/uapi/asm-generic/errno-base.h).
pub const E2BIG: i32 = 7;

/// `AUX_RETRY_INTERVAL`, in microseconds.
const AUX_RETRY_INTERVAL_US: u64 = 500;
/// `dp_aux_i2c_speed_khz`'s default.
const DP_AUX_I2C_SPEED_KHZ: usize = 10;
/// `dp_aux_i2c_transfer_size`'s default (`DP_AUX_MAX_PAYLOAD_BYTES`).
const DP_AUX_I2C_TRANSFER_SIZE: usize = DP_AUX_MAX_PAYLOAD_BYTES;

/// `struct drm_dp_aux_msg`: one AUX request and its reply. The request's
/// size is `buffer.len()` (zero for an I2C bare-address request).
#[derive(Debug)]
pub struct AuxMsg<'a> {
    pub address: u32,
    /// `DP_AUX_*` request, with [`DP_AUX_I2C_MOT`] for I2C requests that
    /// leave the transaction open.
    pub request: u8,
    /// The reply the transfer received: native bits 1:0, I2C bits 3:2.
    pub reply: u8,
    pub buffer: &'a mut [u8],
}

/// A locked AUX channel: `drm_dp_aux.transfer`.
#[async_trait]
pub trait DpAuxTransfer: Send {
    /// Send `msg` and store the reply nibble in `msg.reply`. Returns the
    /// bytes transferred (a read's reply length; a write's count, which a
    /// short ACK makes smaller than the request) or a positive errno. A
    /// NACK or DEFER is not an error: it is a reply.
    async fn transfer(&mut self, msg: &mut AuxMsg<'_>) -> Result<usize, i32>;
}

/// The owner of one AUX channel.
#[async_trait]
pub trait DpAuxBus: Send + Sync + core::fmt::Debug + 'static {
    /// Take the channel (`drm_dp_aux.hw_mutex`): the lock every in-kernel
    /// user of the channel takes. A positive errno when the owner is gone.
    async fn lock(&self) -> Result<Box<dyn DpAuxTransfer + '_>, i32>;
}

/// `struct drm_dp_aux`.
#[derive(Debug)]
pub struct DpAux {
    /// `aux->name`, the adapter's and the aux device's `name`.
    name: String,
    bus: Arc<dyn DpAuxBus>,
    /// `!aux->dpcd_probe_disabled` (`drm_dp_dpcd_set_probe`).
    probe: bool,
    /// `aux->i2c_nack_count` / `aux->i2c_defer_count`.
    i2c_nack_count: AtomicU32,
    i2c_defer_count: AtomicU32,
}

impl DpAux {
    /// `drm_dp_aux_init` for a channel named `name` (`aux->name`) whose
    /// transfers run through `bus`. `probe` is `drm_dp_dpcd_set_probe`.
    pub fn new(name: String, bus: Arc<dyn DpAuxBus>, probe: bool) -> Self {
        Self {
            name,
            bus,
            probe,
            i2c_nack_count: AtomicU32::new(0),
            i2c_defer_count: AtomicU32::new(0),
        }
    }

    /// `aux->name`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The channel's owner.
    pub fn bus(&self) -> &Arc<dyn DpAuxBus> {
        &self.bus
    }

    /// `aux->i2c_nack_count` and `aux->i2c_defer_count`.
    pub fn i2c_counts(&self) -> (u32, u32) {
        (
            self.i2c_nack_count.load(Ordering::Relaxed),
            self.i2c_defer_count.load(Ordering::Relaxed),
        )
    }

    /// `drm_dp_dpcd_read`: `buf.len()` bytes from DPCD `offset`, after the
    /// probe read when the channel asks for one (`dpcd_access_needs_probe`).
    /// The byte count, or a positive errno: `EIO` for a NACK or retries
    /// run out, `EPROTO` for a short reply.
    pub async fn dpcd_read(&self, offset: u32, buf: &mut [u8]) -> Result<usize, i32> {
        if self.probe {
            // drm_dp_dpcd_probe: a one-byte read, its value dropped.
            let mut byte = [0u8];
            let mut x = self.bus.lock().await?;
            dpcd_access(
                &mut *x,
                DP_AUX_NATIVE_READ,
                DP_TRAINING_PATTERN_SET,
                &mut byte,
            )
            .await?;
        }
        let mut x = self.bus.lock().await?;
        dpcd_access(&mut *x, DP_AUX_NATIVE_READ, offset, buf).await
    }

    /// `drm_dp_dpcd_write`: the bytes of `buf` to DPCD `offset`.
    pub async fn dpcd_write(&self, offset: u32, buf: &mut [u8]) -> Result<usize, i32> {
        let mut x = self.bus.lock().await?;
        dpcd_access(&mut *x, DP_AUX_NATIVE_WRITE, offset, buf).await
    }

    /// `drm_dp_i2c_xfer` under the channel lock (`lock_bus`).
    pub async fn i2c_transfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, i32> {
        let mut x = self.bus.lock().await?;
        let counts = (&self.i2c_nack_count, &self.i2c_defer_count);
        i2c_xfer_counted(&mut *x, msgs, Some(counts)).await
    }
}

/// `usleep_range(AUX_RETRY_INTERVAL, AUX_RETRY_INTERVAL + 100)`.
async fn retry_pause() {
    narf_time::usleep_range(AUX_RETRY_INTERVAL_US, AUX_RETRY_INTERVAL_US + 100).await;
}

/// `drm_dp_dpcd_access`: one native request for `buf`, retried up to 32
/// times. Returns `buf.len()` or the first attempt's error.
pub async fn dpcd_access(
    x: &mut dyn DpAuxTransfer,
    request: u8,
    offset: u32,
    buf: &mut [u8],
) -> Result<usize, i32> {
    let size = buf.len();
    let mut msg = AuxMsg {
        address: offset,
        request,
        reply: 0,
        buffer: buf,
    };
    // `ret` of the previous attempt: 0 before the first.
    let mut last: Result<usize, i32> = Ok(0);
    let mut first_err: Option<i32> = None;
    for _ in 0..32 {
        if !matches!(last, Ok(0) | Err(ETIMEDOUT)) {
            retry_pause().await;
        }
        last = match x.transfer(&mut msg).await {
            Ok(n) if msg.reply & DP_AUX_NATIVE_REPLY_MASK == DP_AUX_NATIVE_REPLY_ACK => {
                if n == size {
                    return Ok(n);
                }
                Err(EPROTO)
            }
            Ok(_) => Err(EIO),
            Err(e) => Err(e),
        };
        if first_err.is_none() {
            if let Err(e) = last {
                first_err = Some(e);
            }
        }
    }
    Err(first_err.unwrap_or(EIO))
}

// ── I2C-over-AUX ─────────────────────────────────────────────────────

/// `drm_dp_functionality`'s `drm_dp_i2c_functionality`.
pub const fn i2c_functionality() -> I2cFunc {
    I2cFunc::from_bits(
        I2cFunc::I2C.bits()
            | I2cFunc::SMBUS_EMUL.bits()
            | I2cFunc::SMBUS_READ_BLOCK_DATA.bits()
            | I2cFunc::SMBUS_BLOCK_PROC_CALL.bits()
            | I2cFunc::TEN_BIT_ADDR.bits(),
    )
}

/// `drm_dp_aux_req_duration`: the best-case request time in us.
fn aux_req_duration(request: u8, size: usize) -> usize {
    // PRECHARGE + SYNC + STOP + CMD + ADDRESS + LENGTH.
    let mut len = 10 + (16 + 4) + 4 + 4 + 20 + 8;
    if request & DP_AUX_I2C_READ == 0 {
        len += size * 8;
    }
    len
}

/// `drm_dp_aux_reply_duration`.
fn aux_reply_duration(request: u8, size: usize) -> usize {
    // PRECHARGE + SYNC + STOP + CMD + REPLY_PAD.
    let mut len = 10 + (16 + 4) + 4 + 4 + 4;
    if request & DP_AUX_I2C_READ != 0 {
        len += size * 8;
    }
    len
}

/// `drm_dp_i2c_msg_duration`: the worst-case I2C time in us at
/// `speed_khz`.
fn i2c_msg_duration(size: usize, speed_khz: usize) -> usize {
    // START + ADDR + size * DATA + STOP, rounded up.
    ((1 + 9 + size * 9 + 1) * 1000).div_ceil(speed_khz)
}

/// `drm_dp_i2c_retry_count`.
pub fn i2c_retry_count(request: u8, size: usize) -> usize {
    let aux_time = aux_req_duration(request, size) + aux_reply_duration(request, size);
    let i2c_time = i2c_msg_duration(size, DP_AUX_I2C_SPEED_KHZ);
    i2c_time.div_ceil(aux_time + AUX_RETRY_INTERVAL_US as usize)
}

/// `drm_dp_i2c_msg_write_status_update`: an I2C write becomes a write
/// status update, keeping MOT.
fn write_status_update(msg: &mut AuxMsg<'_>) {
    if msg.request & !DP_AUX_I2C_MOT == DP_AUX_I2C_WRITE {
        msg.request &= DP_AUX_I2C_MOT;
        msg.request |= DP_AUX_I2C_WRITE_STATUS_UPDATE;
    }
}

type Counters<'a> = Option<(&'a AtomicU32, &'a AtomicU32)>;

/// `drm_dp_i2c_do_msg`: one I2C-over-AUX request, retried per its reply.
/// The bytes the sink took or returned, or a positive errno.
async fn i2c_do_msg(
    x: &mut dyn DpAuxTransfer,
    msg: &mut AuxMsg<'_>,
    counts: Counters<'_>,
) -> Result<usize, i32> {
    let size = msg.buffer.len();
    let max_retries = i2c_retry_count(msg.request, size).max(7);
    let mut defer_i2c = 0;
    let mut retry = 0;
    while retry < max_retries + defer_i2c {
        retry += 1;
        let ret = match x.transfer(msg).await {
            Ok(n) => n,
            Err(EBUSY) => continue,
            Err(e) => return Err(e),
        };
        match msg.reply & DP_AUX_NATIVE_REPLY_MASK {
            DP_AUX_NATIVE_REPLY_ACK => {}
            DP_AUX_NATIVE_REPLY_NACK => return Err(EREMOTEIO),
            DP_AUX_NATIVE_REPLY_DEFER => {
                retry_pause().await;
                continue;
            }
            _ => return Err(EREMOTEIO),
        }
        match msg.reply & DP_AUX_I2C_REPLY_MASK {
            DP_AUX_I2C_REPLY_ACK => {
                if ret != size {
                    write_status_update(msg);
                }
                return Ok(ret);
            }
            DP_AUX_I2C_REPLY_NACK => {
                if let Some((nack, _)) = counts {
                    nack.fetch_add(1, Ordering::Relaxed);
                }
                return Err(EREMOTEIO);
            }
            DP_AUX_I2C_REPLY_DEFER => {
                if let Some((_, defer)) = counts {
                    defer.fetch_add(1, Ordering::Relaxed);
                }
                // DP compliance 4.2.2.5: at least 7 retries on I2C defer.
                if defer_i2c < 7 {
                    defer_i2c += 1;
                }
                retry_pause().await;
                write_status_update(msg);
                continue;
            }
            _ => return Err(EREMOTEIO),
        }
    }
    Err(EREMOTEIO)
}

/// `drm_dp_i2c_drain_msg`: repeat `msg` until all its bytes went through.
/// Returns the smallest partial reply seen (the recommended chunk size).
async fn i2c_drain_msg(
    x: &mut dyn DpAuxTransfer,
    address: u32,
    request: u8,
    buf: &mut [u8],
    counts: Counters<'_>,
) -> Result<usize, i32> {
    let mut ret = buf.len();
    let mut request = request;
    let mut rest = buf;
    while !rest.is_empty() {
        let mut msg = AuxMsg {
            address,
            request,
            reply: 0,
            buffer: &mut *rest,
        };
        let size = msg.buffer.len();
        let err = i2c_do_msg(x, &mut msg, counts).await?;
        // A write status update persists across the drain's requests.
        request = msg.request;
        if err == 0 {
            return Err(EPROTO);
        }
        if err < size && err < ret {
            ret = err;
        }
        rest = &mut rest[err.min(size)..];
    }
    Ok(ret)
}

/// `drm_dp_i2c_msg_set_request`.
fn i2c_request(msg: &I2cMsg<'_>) -> u8 {
    let mut request = if msg.flags & I2C_M_RD != 0 {
        DP_AUX_I2C_READ
    } else {
        DP_AUX_I2C_WRITE
    };
    if msg.flags & I2C_M_STOP == 0 {
        request |= DP_AUX_I2C_MOT;
    }
    request
}

/// `drm_dp_i2c_xfer` on a locked channel: `msgs` as I2C-over-AUX
/// requests. The message count, or a positive errno.
pub async fn i2c_xfer(x: &mut dyn DpAuxTransfer, msgs: &mut [I2cMsg<'_>]) -> Result<usize, i32> {
    i2c_xfer_counted(x, msgs, None).await
}

async fn i2c_xfer_counted(
    x: &mut dyn DpAuxTransfer,
    msgs: &mut [I2cMsg<'_>],
    counts: Counters<'_>,
) -> Result<usize, i32> {
    let num = msgs.len();
    let mut result: Result<usize, i32> = Ok(0);
    // The request and address the closing bare-address packet carries.
    let mut last = (0u32, DP_AUX_I2C_WRITE);
    for m in msgs.iter_mut() {
        let address = u32::from(m.addr);
        let request = i2c_request(m);
        last = (address, request);
        // A bare address packet starts the transaction.
        let mut bare = AuxMsg {
            address,
            request,
            reply: 0,
            buffer: &mut [],
        };
        if let Err(e) = i2c_do_msg(x, &mut bare, counts).await {
            result = Err(e);
            break;
        }
        // As large as possible, smaller after a short reply.
        let mut transfer_size = DP_AUX_I2C_TRANSFER_SIZE;
        let len = m.buf.len();
        let mut j = 0;
        while j < len {
            let size = transfer_size.min(len - j);
            match i2c_drain_msg(x, address, request, &mut m.buf[j..j + size], counts).await {
                Ok(n) => transfer_size = n,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
            j += size;
        }
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = Ok(num);
    }
    // A bare address packet closes the transaction (MOT clear).
    let mut close = AuxMsg {
        address: last.0,
        request: last.1 & !DP_AUX_I2C_MOT,
        reply: 0,
        buffer: &mut [],
    };
    let _ = i2c_do_msg(x, &mut close, counts).await;
    result
}

/// `drm_dp_aux.ddc`: the channel's I2C adapter (`drm_dp_i2c_algo`).
#[derive(Debug)]
pub struct DpAuxI2c {
    /// Registry key, unique per card and channel.
    key: String,
    aux: Arc<DpAux>,
    parent: Option<String>,
}

impl DpAuxI2c {
    /// The adapter of `aux`, registered as `key`, its device below the
    /// `/sys/devices/` path `parent` (`aux->ddc.dev.parent = aux->dev`).
    pub fn new(key: String, aux: Arc<DpAux>, parent: Option<String>) -> Self {
        Self { key, aux, parent }
    }

    /// The channel.
    pub fn aux(&self) -> &Arc<DpAux> {
        &self.aux
    }
}

/// An errno from the AUX helpers as the adapter's error: every value is
/// carried as itself and handed back by [`I2cBus::linux_errno`].
fn errno_error(errno: i32) -> I2cError {
    I2cError::Abort(errno as u32)
}

#[async_trait]
impl I2cBus for DpAuxI2c {
    /// `i2c_transfer` of plain messages (no `I2C_M_STOP`, as in-kernel
    /// users build them) through `drm_dp_i2c_xfer`.
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        // `i2c_msg.buf` is one mutable pointer for both directions; writes
        // go out from copies (`drm_dp_i2c_xfer` never writes into them).
        let mut copies: Vec<Vec<u8>> = ops
            .iter()
            .map(|op| match op {
                I2cOp::Write(data) => data.to_vec(),
                I2cOp::Read(_) => Vec::new(),
            })
            .collect();
        let mut msgs: Vec<I2cMsg<'_>> = ops
            .iter_mut()
            .zip(copies.iter_mut())
            .map(|(op, copy)| match op {
                I2cOp::Write(_) => I2cMsg {
                    addr: u16::from(addr),
                    flags: 0,
                    buf: copy.as_mut_slice(),
                },
                I2cOp::Read(buf) => I2cMsg {
                    addr: u16::from(addr),
                    flags: I2C_M_RD,
                    buf,
                },
            })
            .collect();
        self.aux
            .i2c_transfer(&mut msgs)
            .await
            .map(|_| ())
            .map_err(errno_error)
    }

    /// `drm_dp_i2c_xfer`.
    async fn master_xfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, I2cError> {
        self.aux.i2c_transfer(msgs).await.map_err(errno_error)
    }

    /// No native SMBus: the core emulates every size over
    /// [`I2cBus::master_xfer`] (`i2c_smbus_xfer_emulated`), as for an
    /// adapter whose algorithm has no `smbus_xfer`.
    async fn smbus_xfer(&self, _addr: u8, _op: SmbusOp<'_>) -> Result<(), I2cError> {
        Err(I2cError::Unsupported)
    }

    fn name(&self) -> &str {
        &self.key
    }

    fn adapter_name(&self) -> &str {
        self.aux.name()
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    fn functionality(&self) -> I2cFunc {
        i2c_functionality()
    }

    fn linux_errno(&self, e: I2cError) -> i32 {
        match e {
            I2cError::Abort(errno) => errno as i32,
            e => narf_drivers_i2c::xfer::default_errno(self.functionality(), e),
        }
    }
}

// ── Registration ─────────────────────────────────────────────────────

/// One registered channel.
struct Registered {
    card: u64,
    aux: Arc<DpAux>,
    adapter: Arc<I2cAdapter>,
}

static CHANNELS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Registered>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `drm_dp_aux_register` for a channel of card `card` (the key the
/// card's [`crate::drm_i2c`] adapters use): the `/dev/drm_dp_aux<N>`
/// device, then the I2C adapter `key`, both below the `/sys/devices/`
/// path `parent`. `i2c_add_adapter` failing (a re-probe whose adapter is
/// already registered) unregisters the device again and returns `None`.
pub fn register(
    card: u64,
    key: String,
    aux: Arc<DpAux>,
    parent: Option<String>,
) -> Option<Arc<I2cAdapter>> {
    if narf_drivers_i2c::registry::find(&key).is_some() {
        return None;
    }
    crate::drm_dp_aux_dev::register_devnode(&aux, parent.as_deref())?;
    let bus = Arc::new(DpAuxI2c::new(key, aux.clone(), parent));
    let Some(adapter) = crate::drm_i2c::register_core_smbus(card, bus) else {
        crate::drm_dp_aux_dev::unregister_devnode(&aux);
        return None;
    };
    // drm_dp_aux_init: `aux->ddc.retries = 3`.
    adapter.set_retries(3);
    CHANNELS.lock().push(Registered {
        card,
        aux,
        adapter: adapter.clone(),
    });
    Some(adapter)
}

/// `drm_dp_aux_unregister` for every channel of `card`: its device node
/// and its I2C adapter. Returns how many channels went.
pub fn unregister_card(card: u64) -> usize {
    let gone: Vec<Registered> = {
        let mut channels = CHANNELS.lock();
        let mut gone = Vec::new();
        let mut i = 0;
        while i < channels.len() {
            if channels[i].card == card {
                gone.push(channels.swap_remove(i));
            } else {
                i += 1;
            }
        }
        gone
    };
    for r in &gone {
        crate::drm_dp_aux_dev::unregister_devnode(&r.aux);
        crate::drm_i2c::unregister(&r.adapter);
    }
    gone.len()
}

/// The channels registered for `card`, with their I2C adapters.
pub fn channels_of(card: u64) -> Vec<(Arc<DpAux>, Arc<I2cAdapter>)> {
    CHANNELS
        .lock()
        .iter()
        .filter(|r| r.card == card)
        .map(|r| (r.aux.clone(), r.adapter.clone()))
        .collect()
}

#[cfg(feature = "kernel-test")]
#[path = "drm_dp_helper_tests.rs"]
pub(crate) mod tests;
