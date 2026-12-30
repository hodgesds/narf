// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The socket options about multicast groups that take a `struct group_req`,
//! `group_source_req` or `group_filter` (`copy_group_source_from_sockptr`,
//! `compat_ipv6_mcast_join_leave`, `compat_ipv6_set_mcast_msfilter`,
//! `compat_ipv6_get_msfilter`, net/ipv6/ipv6_sockglue.c, and the like for IPv4). An i386
//! program has the first address in them right behind the number of the interface, and
//! not at the next multiple of 8.

use alloc::vec::Vec;

use super::conv;
use crate::errno::{EINVAL, ENOBUFS};
use crate::handlers::current_socket_result;
use crate::socket::{SocketFile, SocketOp, SocketOpResult, FILTER_HEADER};
use crate::syscall::SyscallReturn;

/// Where the first address is in the structures of the program, and where it belongs.
const ADDRESS: usize = 4;
const NATIVE_ADDRESS: usize = 8;
const PADDING: usize = NATIVE_ADDRESS - ADDRESS;

/// Longer than every one of them but a `group_filter`.
const LONGEST: usize = 512;

/// Whether the option is one of these: `MCAST_JOIN_GROUP` to `MCAST_MSFILTER`.
pub(super) fn is_one(level: u64, name: u64) -> bool {
    matches!(level, 0 | 41) && (42..=48).contains(&name)
}

/// What `given` is with its addresses in their places.
fn widen(given: &[u8]) -> Vec<u8> {
    let (interface, rest) = given.split_at(given.len().min(ADDRESS));
    let mut native = interface.to_vec();
    if !rest.is_empty() {
        native.extend_from_slice(&[0; PADDING]);
        native.extend_from_slice(rest);
    }
    native
}

/// The opposite, for an answer.
fn narrow(native: &[u8]) -> Vec<u8> {
    let mut answer = native[..ADDRESS].to_vec();
    answer.extend_from_slice(&native[NATIVE_ADDRESS..]);
    answer
}

/// `compat_ip_set_mcast_msfilter` looks for the sources that a `struct compat_group_filter`
/// tells of before it asks whether there may be so many.
fn lacks_sources(given: &[u8]) -> bool {
    const HEADER: usize = FILTER_HEADER - PADDING;
    const STORAGE: usize = 128;
    let Some(count) = given.get(HEADER - 4..HEADER) else {
        return true;
    };
    let count = count
        .iter()
        .rev()
        .fold(0, |n, byte| (n << 8) | usize::from(*byte));
    count < 0x01ff_ffff && HEADER + count * STORAGE > given.len()
}

pub(super) fn set(
    fd: u64,
    level: u64,
    name: u64,
    optval: u64,
    optlen: u64,
) -> Result<Option<SyscallReturn>, i64> {
    let sock = current_socket_result(fd as u32)?;
    let len = usize::try_from(optlen as u32 as i32).map_err(|_| EINVAL)?;
    let (level, name) = (level as u32, name as u32);
    let taken = if sock.is_group_filter(level, name) {
        if len + PADDING > narf_filesystem::procfs::sys_net::optmem_max(sock.net_ns_id()) {
            return Err(ENOBUFS);
        }
        len
    } else {
        len.min(LONGEST)
    };
    let mut given = alloc::vec![0u8; taken];
    conv::read_user(optval, &mut given)?;
    if level == 0 && sock.is_group_filter(level, name) && lacks_sources(&given) {
        return Err(EINVAL);
    }
    let value = widen(&given);
    let set = SocketOp::SetSockOpt {
        level,
        name,
        value: &value,
    };
    match sock.dispatch_op(set) {
        SocketOpResult::Ok(_) => Ok(Some(SyscallReturn::ok(0))),
        SocketOpResult::Err(e) => Err(i64::from(e.errno())),
        _ => Err(EINVAL),
    }
}

/// `compat_ipv6_get_msfilter`, `compat_ip_get_mcast_msfilter`.
pub(super) fn get_filter(
    sock: &SocketFile,
    level: u32,
    optval: u64,
    optlen: u64,
) -> Result<Option<SyscallReturn>, i64> {
    let mut len = [0u8; 4];
    conv::read_user(optlen, &mut len)?;
    let mut given = [0u8; FILTER_HEADER - PADDING];
    let len = usize::try_from(i32::from_le_bytes(len)).unwrap_or(0);
    if len < given.len() {
        return Err(EINVAL);
    }
    conv::read_user(optval, &mut given)?;
    let mut asked = [0u8; FILTER_HEADER];
    asked.copy_from_slice(&widen(&given));
    let filter = sock.filter(level, &asked);
    let answer = narrow(&filter.map_err(|e| i64::from(e.errno()))?);
    conv::write_user(optval, &answer)?;
    let len = u32::try_from(answer.len()).unwrap_or(u32::MAX);
    conv::write_user(optlen, &len.to_le_bytes())?;
    Ok(Some(SyscallReturn::ok(0)))
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `struct compat_group_source_req` and `struct compat_group_filter`: the interface,
    /// and the rest without a gap behind it.
    fn group_options_of_an_i386_program_are_widened() -> TestResult {
        let mut given = alloc::vec![7u8, 0, 0, 0, 10, 0];
        given.resize(260, 0x5a);
        let native = widen(&given);
        let moved = native.len() == 264
            && native[..8] == [7, 0, 0, 0, 0, 0, 0, 0]
            && native[8..] == given[4..];
        if !moved || narrow(&native) != given {
            return TestResult::Fail("the addresses are not where the native handler reads them");
        }
        let mut filter = alloc::vec![0u8; 140 + 128];
        filter[136] = 1;
        let whole = !lacks_sources(&filter);
        filter[136] = 2;
        if !whole || !lacks_sources(&filter) || !lacks_sources(&filter[..139]) {
            return TestResult::Fail("the sources of a filter are not looked for");
        }
        let short = widen(&[1, 2, 3]) == [1, 2, 3];
        if !short || !is_one(41, 48) || is_one(41, 41) || is_one(1, 42) {
            return TestResult::Fail("too short a value, or another option, is changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("compat32", group_options_of_an_i386_program_are_widened);
}
