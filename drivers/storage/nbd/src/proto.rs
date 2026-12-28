// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/nbd.h
// Modified 2026-12-24: rewritten in Rust for NARF; the messages are encoded
// and decoded by hand instead of laid over packed structures.
// Linux kernel credits: see LICENSES.md.

//! What goes over the wire. All of it is big endian.

const REQUEST_MAGIC: u32 = 0x2560_9513;
const REPLY_MAGIC: u32 = 0x6744_6698;

/// The server gave these flags (`NBD_FLAG_HAS_FLAGS`).
pub const FLAG_HAS_FLAGS: u32 = 1 << 0;
pub const FLAG_READ_ONLY: u32 = 1 << 1;
/// The server has a cache that can be flushed.
pub const FLAG_SEND_FLUSH: u32 = 1 << 2;
pub const FLAG_SEND_FUA: u32 = 1 << 3;
pub const FLAG_SEND_TRIM: u32 = 1 << 5;
/// A flush on one connection covers the writes of all.
pub const FLAG_CAN_MULTI_CONN: u32 = 1 << 8;

const CMD_FLAG_FUA: u32 = 1 << 16;

/// A request's length on the wire.
pub const REQUEST_LEN: usize = 28;
/// A reply's, without the data that follows that of a read.
pub const REPLY_LEN: usize = 16;

/// `NBD_CMD_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read,
    Write { fua: bool },
    Disconnect,
    Flush,
    Trim,
}

impl Op {
    fn code(self) -> u32 {
        match self {
            Self::Read => 0,
            Self::Write { fua: false } => 1,
            Self::Write { fua: true } => 1 | CMD_FLAG_FUA,
            Self::Disconnect => 2,
            Self::Flush => 3,
            Self::Trim => 4,
        }
    }

    pub fn is_write(self) -> bool {
        matches!(self, Self::Write { .. })
    }

    /// It changes the disk, which a read-only server does not let happen.
    pub fn modifies(self) -> bool {
        matches!(self, Self::Write { .. } | Self::Trim)
    }

    /// `nbdcmd_to_ascii`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write { .. } => "write",
            Self::Disconnect => "disconnect",
            Self::Flush => "flush",
            Self::Trim => "trim/discard",
        }
    }
}

/// `struct nbd_request`.
pub fn request(op: Op, cookie: u64, from: u64, len: u32) -> [u8; REQUEST_LEN] {
    let mut out = [0; REQUEST_LEN];
    out[..4].copy_from_slice(&REQUEST_MAGIC.to_be_bytes());
    out[4..8].copy_from_slice(&op.code().to_be_bytes());
    out[8..16].copy_from_slice(&cookie.to_be_bytes());
    out[16..24].copy_from_slice(&from.to_be_bytes());
    out[24..].copy_from_slice(&len.to_be_bytes());
    out
}

/// `struct nbd_reply`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// 0, or what went wrong at the server.
    pub error: u32,
    pub cookie: u64,
}

impl Reply {
    /// The error is the magic number found when it is not that of a reply.
    pub fn decode(raw: &[u8; REPLY_LEN]) -> Result<Self, u32> {
        let word = |i: usize| u32::from_be_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
        let magic = word(0);
        if magic != REPLY_MAGIC {
            return Err(magic);
        }
        Ok(Self {
            error: word(4),
            cookie: u64::from(word(8)) << 32 | u64::from(word(12)),
        })
    }
}

/// The server's side, for the server of the tests.
#[cfg(feature = "kernel-test")]
pub mod server {
    use super::*;

    /// A request as the server sees it: code with flags, cookie, offset and
    /// length.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Request {
        pub code: u32,
        pub cookie: u64,
        pub from: u64,
        pub len: u32,
    }

    pub const FUA: u32 = CMD_FLAG_FUA;

    pub fn decode(raw: &[u8; REQUEST_LEN]) -> Option<Request> {
        let word = |i: usize| u32::from_be_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
        let long = |i: usize| u64::from(word(i)) << 32 | u64::from(word(i + 4));
        (word(0) == REQUEST_MAGIC).then(|| Request {
            code: word(4),
            cookie: long(8),
            from: long(16),
            len: word(24),
        })
    }

    pub fn reply(error: u32, cookie: u64) -> [u8; REPLY_LEN] {
        let mut out = [0; REPLY_LEN];
        out[..4].copy_from_slice(&REPLY_MAGIC.to_be_bytes());
        out[4..8].copy_from_slice(&error.to_be_bytes());
        out[8..].copy_from_slice(&cookie.to_be_bytes());
        out
    }
}
