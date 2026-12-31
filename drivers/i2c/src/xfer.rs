// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The I2C core's transfer entry points, as i2c-dev drives them.
//!
//! - [`transfer`] is `i2c_transfer` / `__i2c_transfer`: run a combined
//!   message transfer through the adapter's `master_xfer`, retrying an
//!   arbitration loss up to `adap->retries` times while `adap->timeout`
//!   has not run out.
//! - [`smbus_xfer`] is `i2c_smbus_xfer` / `__i2c_smbus_xfer`: the native
//!   SMBus path first ([`I2cBus::smbus_xfer`], with the same retry loop),
//!   then `i2c_smbus_xfer_emulated` over I2C messages when the adapter
//!   can run them — including Packet Error Checking (`I2C_CLIENT_PEC`),
//!   process calls and I2C block transfers.
//!
//! Both answer with the positive Linux errno of a failure, from the
//! adapter's [`I2cBus::linux_errno`], so i2c-dev returns exactly what the
//! Linux driver would.
//!
//! Ref: drivers/i2c/i2c-core-base.c (`__i2c_transfer`,
//! `i2c_check_for_quirks`), drivers/i2c/i2c-core-smbus.c (`crc8`,
//! `i2c_smbus_pec`, `i2c_smbus_msg_pec`, `i2c_smbus_add_pec`,
//! `i2c_smbus_check_pec`, `i2c_smbus_xfer_emulated`, `__i2c_smbus_xfer`).

use alloc::vec::Vec;

use crate::msg_flags::*;
use crate::registry::I2cAdapter;
use crate::smbus::{I2cFunc, SmbusOp, SMBUS_BLOCK_MAX};
use crate::{I2cBus, I2cError, I2cMsg, I2cOp};

/// Linux errno values the core and i2c-dev return (positive).
pub mod errno {
    pub const EIO: i32 = 5;
    pub const ENXIO: i32 = 6;
    pub const EAGAIN: i32 = 11;
    pub const EFAULT: i32 = 14;
    pub const EBUSY: i32 = 16;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ENOTTY: i32 = 25;
    pub const EPROTO: i32 = 71;
    pub const EBADMSG: i32 = 74;
    pub const EOPNOTSUPP: i32 = 95;
    pub const ESHUTDOWN: i32 = 108;
    pub const ETIMEDOUT: i32 = 110;
    pub const EREMOTEIO: i32 = 121;
}
use errno::*;

/// `I2C_SMBUS_READ` / `I2C_SMBUS_WRITE` (the `read_write` field).
pub const I2C_SMBUS_READ: u8 = 1;
pub const I2C_SMBUS_WRITE: u8 = 0;

/// SMBus transaction sizes (`size` / `protocol`).
pub const I2C_SMBUS_QUICK: u32 = 0;
pub const I2C_SMBUS_BYTE: u32 = 1;
pub const I2C_SMBUS_BYTE_DATA: u32 = 2;
pub const I2C_SMBUS_WORD_DATA: u32 = 3;
pub const I2C_SMBUS_PROC_CALL: u32 = 4;
pub const I2C_SMBUS_BLOCK_DATA: u32 = 5;
/// The pre-2.6 I2C block layout i2c-dev still converts.
pub const I2C_SMBUS_I2C_BLOCK_BROKEN: u32 = 6;
pub const I2C_SMBUS_BLOCK_PROC_CALL: u32 = 7;
pub const I2C_SMBUS_I2C_BLOCK_DATA: u32 = 8;

/// `I2C_CLIENT_PEC` / `I2C_CLIENT_TEN` (`client->flags`).
pub const I2C_CLIENT_PEC: u16 = 0x04;
pub const I2C_CLIENT_TEN: u16 = 0x10;

/// `sizeof(union i2c_smbus_data)`: `block[I2C_SMBUS_BLOCK_MAX + 2]`.
/// `byte` is `[0]`, `word` is the little-endian `[0..2]`, a block is the
/// count at `[0]` followed by the data.
pub const SMBUS_DATA_LEN: usize = SMBUS_BLOCK_MAX + 2;

/// The errno a NARF adapter driver answers for `e`, given its
/// functionality: a NAK is `-EREMOTEIO` from an I2C master
/// (`i2c_dw_handle_tx_abort`) and `-ENXIO` from an SMBus host
/// (`piix4_transaction`, `i801_check_post`).
pub fn default_errno(func: I2cFunc, e: I2cError) -> i32 {
    match e {
        I2cError::Nack if func.contains(I2cFunc::I2C) => EREMOTEIO,
        I2cError::Nack => ENXIO,
        I2cError::ArbLost => EAGAIN,
        I2cError::Abort(_) | I2cError::BadHardware => EIO,
        I2cError::Timeout => ETIMEDOUT,
        I2cError::Busy => EBUSY,
        I2cError::Unsupported => EOPNOTSUPP,
        I2cError::InvalidArgs => EINVAL,
        I2cError::Protocol => EPROTO,
        I2cError::Suspended => ESHUTDOWN,
    }
}

/// [`I2cBus::master_xfer`]'s default: the messages as one
/// [`I2cBus::transfer`] to a single 7-bit target.
pub async fn default_master_xfer<B: I2cBus + ?Sized>(
    bus: &B,
    msgs: &mut [I2cMsg<'_>],
) -> Result<usize, I2cError> {
    if !bus.functionality().contains(I2cFunc::I2C) {
        return Err(I2cError::Unsupported);
    }
    let Some(addr) = msgs.first().map(|m| m.addr) else {
        return Err(I2cError::InvalidArgs);
    };
    let n = msgs.len();
    for (i, m) in msgs.iter().enumerate() {
        // A STOP after the last message is what every transfer ends with.
        let allowed = I2C_M_RD | I2C_M_DMA_SAFE | if i + 1 == n { I2C_M_STOP } else { 0 };
        // `i2c_check_for_quirks` with I2C_AQ_NO_ZERO_LEN: the DesignWare
        // FIFO cannot clock a message with no data byte.
        if m.flags & !allowed != 0 || m.buf.is_empty() {
            return Err(I2cError::Unsupported);
        }
        if m.addr != addr {
            return Err(I2cError::InvalidArgs);
        }
    }
    let addr = u8::try_from(addr)
        .ok()
        .filter(|a| *a <= 0x7f)
        .ok_or(I2cError::InvalidArgs)?;
    let mut ops: Vec<I2cOp<'_>> = msgs
        .iter_mut()
        .map(|m| {
            if m.flags & I2C_M_RD != 0 {
                I2cOp::Read(&mut *m.buf)
            } else {
                I2cOp::Write(&*m.buf)
            }
        })
        .collect();
    bus.transfer(addr, &mut ops).await?;
    Ok(n)
}

/// Whether the `__i2c_transfer` retry loop may try again: tries left and
/// `adap->timeout` not yet passed since `start_ns`.
fn may_retry(adapter: &I2cAdapter, tries: u32, start_ns: u64) -> bool {
    let timeout_ns = u64::from(adapter.timeout_ms()) * 1_000_000;
    tries < adapter.retries()
        && narf_time::wall::monotonic_ns().saturating_sub(start_ns) <= timeout_ns
}

/// `i2c_transfer`: run `msgs` on `adapter`, returning how many messages
/// ran. An empty list is EINVAL (`WARN_ON(!msgs || num < 1)`); an
/// arbitration loss is retried per `adap->retries` / `adap->timeout`.
pub async fn transfer(adapter: &I2cAdapter, msgs: &mut [I2cMsg<'_>]) -> Result<usize, i32> {
    if !adapter.is_live() {
        return Err(ENODEV);
    }
    if msgs.is_empty() {
        return Err(EINVAL);
    }
    let bus = adapter.bus();
    let start = narf_time::wall::monotonic_ns();
    let mut tries = 0;
    loop {
        match bus.master_xfer(msgs).await {
            Ok(n) => return Ok(n),
            Err(I2cError::ArbLost) if may_retry(adapter, tries, start) => tries += 1,
            Err(e) => return Err(bus.linux_errno(e)),
        }
    }
}

// ── PEC (SMBus 3.2 §6.4: CRC-8, polynomial x^8 + x^2 + x + 1) ─────────

/// `crc8`: one byte (in the high half of `data`) through the PEC CRC.
fn crc8(mut data: u16) -> u8 {
    const POLY: u16 = 0x1070 << 3;
    for _ in 0..8 {
        if data & 0x8000 != 0 {
            data ^= POLY;
        }
        data <<= 1;
    }
    (data >> 8) as u8
}

/// `i2c_smbus_pec`: fold `bytes` into the running PEC `crc`.
pub fn smbus_pec(mut crc: u8, bytes: &[u8]) -> u8 {
    for &b in bytes {
        crc = crc8(u16::from(crc ^ b) << 8);
    }
    crc
}

/// `i2c_smbus_msg_pec`: the 8-bit address byte (`i2c_8bit_addr_from_msg`)
/// and then the first `len` bytes of the message.
fn msg_pec(pec: u8, addr: u16, flags: u16, buf: &[u8]) -> u8 {
    let addr8 = ((addr << 1) as u8) | (flags & I2C_M_RD) as u8;
    smbus_pec(smbus_pec(pec, &[addr8]), buf)
}

// ── SMBus ──────────────────────────────────────────────────────────────

/// Run the native SMBus path once (no retry) for `protocol`: `None` when
/// the protocol has no [`SmbusOp`] (process calls, I2C blocks).
async fn native_once(
    bus: &dyn I2cBus,
    addr: u8,
    read: bool,
    command: u8,
    protocol: u32,
    data: &mut [u8; SMBUS_DATA_LEN],
) -> Option<Result<(), I2cError>> {
    let mut byte = 0u8;
    let mut word = 0u16;
    let mut block = [0u8; SMBUS_BLOCK_MAX];
    let mut block_len = 0usize;
    let payload: Vec<u8> = if (protocol, read) == (I2C_SMBUS_BLOCK_DATA, false) {
        data[1..=usize::from(data[0])].to_vec()
    } else {
        Vec::new()
    };
    let op = match (protocol, read) {
        (I2C_SMBUS_QUICK, _) => SmbusOp::Quick { read },
        (I2C_SMBUS_BYTE, true) => SmbusOp::ReceiveByte { out: &mut byte },
        // `i2c_smbus_write_byte`: the byte is the command field.
        (I2C_SMBUS_BYTE, false) => SmbusOp::SendByte { value: command },
        (I2C_SMBUS_BYTE_DATA, true) => SmbusOp::ReadByteData {
            cmd: command,
            out: &mut byte,
        },
        (I2C_SMBUS_BYTE_DATA, false) => SmbusOp::WriteByteData {
            cmd: command,
            value: data[0],
        },
        (I2C_SMBUS_WORD_DATA, true) => SmbusOp::ReadWordData {
            cmd: command,
            out: &mut word,
        },
        (I2C_SMBUS_WORD_DATA, false) => SmbusOp::WriteWordData {
            cmd: command,
            value: u16::from_le_bytes([data[0], data[1]]),
        },
        (I2C_SMBUS_BLOCK_DATA, true) => SmbusOp::ReadBlockData {
            cmd: command,
            out: &mut block,
            len: &mut block_len,
        },
        (I2C_SMBUS_BLOCK_DATA, false) => SmbusOp::WriteBlockData {
            cmd: command,
            data: &payload,
        },
        _ => return None,
    };
    let r = bus.smbus_xfer(addr, op).await;
    if r.is_ok() && read {
        match protocol {
            I2C_SMBUS_BYTE | I2C_SMBUS_BYTE_DATA => data[0] = byte,
            I2C_SMBUS_WORD_DATA => data[..2].copy_from_slice(&word.to_le_bytes()),
            I2C_SMBUS_BLOCK_DATA => {
                let n = block_len.min(SMBUS_BLOCK_MAX);
                data[0] = n as u8;
                data[1..=n].copy_from_slice(&block[..n]);
            }
            _ => {}
        }
    }
    Some(r)
}

/// `i2c_smbus_xfer`: one SMBus transaction to `addr` on `adapter`, with
/// the `I2C_CLIENT_*` `flags`. `data` is `union i2c_smbus_data`, read for
/// writes and process calls and written back for reads.
pub async fn smbus_xfer(
    adapter: &I2cAdapter,
    addr: u16,
    flags: u16,
    read_write: u8,
    command: u8,
    protocol: u32,
    data: &mut [u8; SMBUS_DATA_LEN],
) -> Result<(), i32> {
    if !adapter.is_live() {
        return Err(ENODEV);
    }
    // "Reject invalid caller-supplied block lengths before any tracepoint
    // or native smbus_xfer callback runs."
    let block_in = protocol == I2C_SMBUS_I2C_BLOCK_DATA
        || protocol == I2C_SMBUS_BLOCK_PROC_CALL
        || (protocol == I2C_SMBUS_BLOCK_DATA && read_write == I2C_SMBUS_WRITE);
    if block_in && (data[0] == 0 || usize::from(data[0]) > SMBUS_BLOCK_MAX) {
        return Err(EINVAL);
    }
    let flags = flags & (I2C_CLIENT_TEN | I2C_CLIENT_PEC);
    let bus = adapter.bus();
    let has_i2c = bus.functionality().contains(I2cFunc::I2C);
    let read = read_write == I2C_SMBUS_READ;
    // NARF's native hosts and the default emulation carry no PEC: with PEC
    // asked of an I2C-capable adapter, only the core emulation honours it.
    // An SMBus-only host ignores the flag, as piix4 does.
    let pec_emulated = flags & I2C_CLIENT_PEC != 0 && has_i2c;
    if !pec_emulated && flags & I2C_CLIENT_TEN == 0 {
        if let Ok(addr7) = u8::try_from(addr) {
            let start = narf_time::wall::monotonic_ns();
            let mut tries = 0;
            loop {
                let Some(r) = native_once(bus.as_ref(), addr7, read, command, protocol, data).await
                else {
                    break;
                };
                match r {
                    Err(I2cError::ArbLost) if may_retry(adapter, tries, start) => tries += 1,
                    // `res != -EOPNOTSUPP || !adapter->algo->master_xfer`.
                    Err(I2cError::Unsupported) if has_i2c => break,
                    Err(e) => return Err(bus.linux_errno(e)),
                    Ok(()) => return Ok(()),
                }
            }
        }
    }
    if !has_i2c {
        return Err(EOPNOTSUPP);
    }
    smbus_xfer_emulated(adapter, addr, flags, read_write, command, protocol, data).await
}

/// `i2c_smbus_xfer_emulated`: the transaction as one or two I2C messages.
async fn smbus_xfer_emulated(
    adapter: &I2cAdapter,
    addr: u16,
    flags: u16,
    mut read_write: u8,
    command: u8,
    protocol: u32,
    data: &mut [u8; SMBUS_DATA_LEN],
) -> Result<(), i32> {
    let mflags = flags & I2C_M_TEN;
    let mut buf0 = [0u8; SMBUS_BLOCK_MAX + 3];
    let mut buf1 = [0u8; SMBUS_BLOCK_MAX + 2];
    let mut nmsgs = if read_write == I2C_SMBUS_READ { 2 } else { 1 };
    let mut len0 = 1usize;
    let mut len1 = 0usize;
    let mut flags0 = mflags;
    let flags1 = mflags | I2C_M_RD;
    let wants_pec = flags & I2C_CLIENT_PEC != 0
        && protocol != I2C_SMBUS_QUICK
        && protocol != I2C_SMBUS_I2C_BLOCK_DATA;
    buf0[0] = command;
    match protocol {
        I2C_SMBUS_QUICK => {
            len0 = 0;
            if read_write == I2C_SMBUS_READ {
                flags0 |= I2C_M_RD;
            }
            nmsgs = 1;
        }
        I2C_SMBUS_BYTE => {
            if read_write == I2C_SMBUS_READ {
                flags0 |= I2C_M_RD;
                nmsgs = 1;
            }
        }
        I2C_SMBUS_BYTE_DATA => {
            if read_write == I2C_SMBUS_READ {
                len1 = 1;
            } else {
                len0 = 2;
                buf0[1] = data[0];
            }
        }
        I2C_SMBUS_WORD_DATA => {
            if read_write == I2C_SMBUS_READ {
                len1 = 2;
            } else {
                len0 = 3;
                buf0[1] = data[0];
                buf0[2] = data[1];
            }
        }
        I2C_SMBUS_PROC_CALL => {
            nmsgs = 2;
            read_write = I2C_SMBUS_READ;
            len0 = 3;
            len1 = 2;
            buf0[1] = data[0];
            buf0[2] = data[1];
        }
        I2C_SMBUS_BLOCK_DATA if read_write == I2C_SMBUS_WRITE => {
            len0 = usize::from(data[0]) + 2;
            if len0 > SMBUS_BLOCK_MAX + 2 {
                return Err(EINVAL);
            }
            buf0[1..len0].copy_from_slice(&data[..len0 - 1]);
        }
        // Block read and block process call need I2C_M_RECV_LEN, which no
        // NARF adapter's `master_xfer` implements: the transfer below
        // reports EOPNOTSUPP for the receive-length message.
        I2C_SMBUS_BLOCK_DATA | I2C_SMBUS_BLOCK_PROC_CALL => {
            if protocol == I2C_SMBUS_BLOCK_PROC_CALL {
                nmsgs = 2;
                read_write = I2C_SMBUS_READ;
                if usize::from(data[0]) > SMBUS_BLOCK_MAX {
                    return Err(EINVAL);
                }
                len0 = usize::from(data[0]) + 2;
                buf0[1..len0].copy_from_slice(&data[..len0 - 1]);
            }
            len1 = 1;
        }
        I2C_SMBUS_I2C_BLOCK_DATA => {
            if usize::from(data[0]) > SMBUS_BLOCK_MAX {
                return Err(EINVAL);
            }
            if read_write == I2C_SMBUS_READ {
                len1 = usize::from(data[0]);
            } else {
                len0 = usize::from(data[0]) + 1;
                buf0[1..len0].copy_from_slice(&data[1..len0]);
            }
        }
        _ => return Err(EOPNOTSUPP),
    }
    let recv_len = matches!(protocol, I2C_SMBUS_BLOCK_PROC_CALL | I2C_SMBUS_BLOCK_DATA)
        && read_write == I2C_SMBUS_READ;
    let mut partial_pec = 0u8;
    if wants_pec {
        // Compute PEC if the first message is a write.
        if flags0 & I2C_M_RD == 0 {
            if nmsgs == 1 {
                // `i2c_smbus_add_pec`.
                buf0[len0] = msg_pec(0, addr, flags0, &buf0[..len0]);
                len0 += 1;
            } else {
                partial_pec = msg_pec(0, addr, flags0, &buf0[..len0]);
            }
        }
        // Ask for PEC if the last message is a read.
        if nmsgs == 2 {
            len1 += 1;
        } else if flags0 & I2C_M_RD != 0 {
            len0 += 1;
        }
    }
    let status = {
        let (b0, _) = buf0.split_at_mut(len0);
        let (b1, _) = buf1.split_at_mut(len1);
        let mut msgs = [
            I2cMsg {
                addr,
                flags: flags0,
                buf: b0,
            },
            I2cMsg {
                addr,
                flags: flags1 | if recv_len { I2C_M_RECV_LEN } else { 0 },
                buf: b1,
            },
        ];
        transfer(adapter, &mut msgs[..nmsgs]).await?
    };
    if status != nmsgs {
        return Err(EIO);
    }
    // Check PEC if the last message is a read (`i2c_smbus_check_pec`).
    if wants_pec {
        let (last_flags, last): (u16, &mut [u8]) = if nmsgs == 2 {
            (flags1, &mut buf1[..len1])
        } else if flags0 & I2C_M_RD != 0 {
            (flags0, &mut buf0[..len0])
        } else {
            (0, &mut [])
        };
        if let Some((&rpec, body)) = last.split_last() {
            if rpec != msg_pec(partial_pec, addr, last_flags, body) {
                return Err(EBADMSG);
            }
        }
    }
    if read_write == I2C_SMBUS_READ {
        match protocol {
            I2C_SMBUS_BYTE => data[0] = buf0[0],
            I2C_SMBUS_BYTE_DATA => data[0] = buf1[0],
            I2C_SMBUS_WORD_DATA | I2C_SMBUS_PROC_CALL => {
                data[0] = buf1[0];
                data[1] = buf1[1];
            }
            I2C_SMBUS_I2C_BLOCK_DATA => {
                let n = usize::from(data[0]);
                data[1..=n].copy_from_slice(&buf1[..n]);
            }
            I2C_SMBUS_BLOCK_DATA | I2C_SMBUS_BLOCK_PROC_CALL => {
                let n = usize::from(buf1[0]);
                if n > SMBUS_BLOCK_MAX {
                    return Err(EPROTO);
                }
                data[..=n].copy_from_slice(&buf1[..=n]);
            }
            _ => {}
        }
    }
    Ok(())
}
