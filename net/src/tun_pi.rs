// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! tun/tap device ABI model (#4092 remainder).
//!
//! No `/dev/net/tun` exists; tun/tap is the ranked-first gap
//! (container/VPN forcing function). This module is the ABI
//! validation core from Linux `drivers/net/tun.c` and
//! `include/uapi/linux/if_tun.h`: `TUNSETIFF` flag validation,
//! interface-name rules (including the `%d` template), the
//! packet-information header codec, and multi-queue attach
//! rules. The chardev, netdev registration, and datapath remain
//! the #4092 remainder.

use alloc::string::String;

/// `IFF_TUN`: IP packet device.
pub const IFF_TUN: u16 = 0x0001;
/// `IFF_TAP`: Ethernet frame device.
pub const IFF_TAP: u16 = 0x0002;
/// `IFF_NO_PI`: no packet-information header.
pub const IFF_NO_PI: u16 = 0x1000;
/// `IFF_ONE_QUEUE`: single queue (legacy).
pub const IFF_ONE_QUEUE: u16 = 0x2000;
/// `IFF_VNET_HDR`: virtio-net header present.
pub const IFF_VNET_HDR: u16 = 0x4000;
/// `IFF_TUN_EXCL`: exclusive device creation.
pub const IFF_TUN_EXCL: u16 = 0x8000;
/// `IFF_MULTI_QUEUE`: multi-queue device.
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
/// `IFF_ATTACH_QUEUE`: attach to an existing queue.
pub const IFF_ATTACH_QUEUE: u16 = 0x0200;
/// `IFF_DETACH_QUEUE`: detach from a queue.
pub const IFF_DETACH_QUEUE: u16 = 0x0400;

const KNOWN_FLAGS: u16 = IFF_TUN
    | IFF_TAP
    | IFF_NO_PI
    | IFF_ONE_QUEUE
    | IFF_VNET_HDR
    | IFF_TUN_EXCL
    | IFF_MULTI_QUEUE
    | IFF_ATTACH_QUEUE
    | IFF_DETACH_QUEUE;

/// Device kind from `TUNSETIFF` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunKind {
    /// Layer-3 IP device.
    Tun,
    /// Layer-2 Ethernet device.
    Tap,
}

/// Why a `TUNSETIFF` request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunError {
    /// Neither or both of IFF_TUN/IFF_TAP.
    BadKind,
    /// Unknown flag bits.
    UnknownFlags,
    /// Attach and detach in one request.
    AttachDetach,
    /// Multi-queue flags without IFF_MULTI_QUEUE.
    QueueFlagsWithoutMulti,
    /// Name too long, empty, or with illegal characters.
    BadName,
}

/// Validate `TUNSETIFF` flags, returning the device kind.
pub fn validate_flags(flags: u16) -> Result<TunKind, TunError> {
    if flags & !KNOWN_FLAGS != 0 {
        return Err(TunError::UnknownFlags);
    }
    let kind = match (flags & IFF_TUN != 0, flags & IFF_TAP != 0) {
        (true, false) => TunKind::Tun,
        (false, true) => TunKind::Tap,
        _ => return Err(TunError::BadKind),
    };
    if flags & IFF_ATTACH_QUEUE != 0 && flags & IFF_DETACH_QUEUE != 0 {
        return Err(TunError::AttachDetach);
    }
    if flags & (IFF_ATTACH_QUEUE | IFF_DETACH_QUEUE) != 0 && flags & IFF_MULTI_QUEUE == 0 {
        return Err(TunError::QueueFlagsWithoutMulti);
    }
    Ok(kind)
}

/// Validate an interface name for `TUNSETIFF`: at most 15 bytes
/// (`IFNAMSIZ - 1`), no slash/space/control characters, and at
/// most one `%d` unit template.
pub fn validate_name(name: &str) -> Result<(), TunError> {
    if name.is_empty() || name.len() > 15 {
        return Err(TunError::BadName);
    }
    if name.bytes().any(|b| b <= b' ' || b == b'/' || b == 0x7f) {
        return Err(TunError::BadName);
    }
    if name.matches("%d").count() > 1 || (name.contains('%') && !name.contains("%d")) {
        return Err(TunError::BadName);
    }
    Ok(())
}

/// Expand a `%d` name template with the allocated unit number.
pub fn expand_name(template: &str, unit: u32) -> String {
    match template.split_once("%d") {
        Some((before, after)) => alloc::format!("{before}{unit}{after}"),
        None => String::from(template),
    }
}

/// Packet-information header (`struct tun_pi`): flags + protocol,
/// both big-endian on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    /// `TUN_PKT_STRIP` and friends.
    pub flags: u16,
    /// EtherType of the payload (e.g. 0x0800 IPv4, 0x86dd IPv6).
    pub proto: u16,
}

impl PacketInfo {
    /// Encode the 4-byte header.
    pub fn encode(self) -> [u8; 4] {
        let f = self.flags.to_be_bytes();
        let p = self.proto.to_be_bytes();
        [f[0], f[1], p[0], p[1]]
    }

    /// Decode a header from the front of a packet.
    pub fn decode(data: &[u8]) -> Option<PacketInfo> {
        if data.len() < 4 {
            return None;
        }
        Some(PacketInfo {
            flags: u16::from_be_bytes([data[0], data[1]]),
            proto: u16::from_be_bytes([data[2], data[3]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_validation() {
        assert_eq!(validate_flags(IFF_TUN | IFF_NO_PI), Ok(TunKind::Tun));
        assert_eq!(validate_flags(IFF_TAP), Ok(TunKind::Tap));
        assert_eq!(validate_flags(IFF_TUN | IFF_TAP), Err(TunError::BadKind));
        assert_eq!(validate_flags(0), Err(TunError::BadKind));
        assert_eq!(
            validate_flags(IFF_TUN | 0x0004),
            Err(TunError::UnknownFlags)
        );
        assert_eq!(
            validate_flags(IFF_TUN | IFF_ATTACH_QUEUE),
            Err(TunError::QueueFlagsWithoutMulti)
        );
        assert!(validate_flags(IFF_TUN | IFF_MULTI_QUEUE | IFF_ATTACH_QUEUE).is_ok());
    }

    #[test]
    fn name_rules() {
        assert!(validate_name("tun0").is_ok());
        assert!(validate_name("tun%d").is_ok());
        assert_eq!(validate_name(""), Err(TunError::BadName));
        assert_eq!(validate_name("a/b"), Err(TunError::BadName));
        assert_eq!(validate_name("tun%d%d"), Err(TunError::BadName));
        assert_eq!(validate_name("0123456789abcdef"), Err(TunError::BadName));
        assert_eq!(expand_name("tun%d", 3), "tun3");
        assert_eq!(expand_name("wg0", 3), "wg0");
    }

    #[test]
    fn pi_header_codec() {
        let pi = PacketInfo {
            flags: 0,
            proto: 0x86dd,
        };
        assert_eq!(pi.encode(), [0, 0, 0x86, 0xdd]);
        assert_eq!(PacketInfo::decode(&pi.encode()), Some(pi));
        assert_eq!(PacketInfo::decode(&[0, 0]), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tun_pi() -> TestResult {
        if validate_flags(IFF_TUN | IFF_NO_PI) != Ok(TunKind::Tun)
            || validate_name("tun%d").is_err()
        {
            return TestResult::Fail("tun ABI validation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tun", smoke_tun_pi);
}
