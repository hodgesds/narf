// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_diag.c (inet_diag_bc_audit, inet_diag_bc_run).
// Linux kernel credits: see LICENSES.md.

//! `INET_DIAG_REQ_BYTECODE`: the program by which a dump picks its sockets, as `ss`
//! makes it of the filter that it is given.

use alloc::vec::Vec;

use super::{DiagRecord, DiagTraits, AF_INET, AF_INET6, EINVAL};

const EPERM: i32 = 1;

// `struct inet_diag_bc_op` { code, yes, no: u16 }: the operations.
const NOP: u8 = 0;
const JMP: u8 = 1;
const S_GE: u8 = 2;
const S_LE: u8 = 3;
const D_GE: u8 = 4;
const D_LE: u8 = 5;
const AUTO: u8 = 6;
const S_COND: u8 = 7;
const D_COND: u8 = 8;
const DEV_COND: u8 = 9;
const MARK_COND: u8 = 10;
const S_EQ: u8 = 11;
const D_EQ: u8 = 12;
const CGROUP_COND: u8 = 13;

/// `sizeof(struct inet_diag_bc_op)`.
const OP: usize = 4;
/// `struct inet_diag_hostcond` without its address.
const HOST: usize = 8;

/// A program that was found to be well-formed.
pub(super) struct Filter(Vec<u8>);

/// The operation at the beginning of `code`: what it is, and how far to go on from it
/// where it holds and where it does not.
fn op(code: &[u8]) -> Option<(u8, usize, usize)> {
    let [kind, yes, low, high, ..] = code else {
        return None;
    };
    let no = usize::from(u16::from_ne_bytes([*low, *high]));
    Some((*kind, usize::from(*yes), no))
}

fn word(code: &[u8], at: usize) -> Option<u32> {
    let bytes = code.get(at..at + 4)?;
    Some(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// `inet_diag_bc_audit`'s length of the operation `kind` at the beginning of `code`.
fn length(kind: u8, code: &[u8], net_admin: bool) -> Result<usize, i32> {
    let length = match kind {
        NOP | JMP | AUTO => OP,
        S_GE | S_LE | D_GE | D_LE | S_EQ | D_EQ => 2 * OP,
        DEV_COND => OP + 4,
        MARK_COND if !net_admin => return Err(EPERM),
        // `CONFIG_SOCK_CGROUP_DATA`.
        CGROUP_COND if !cfg!(feature = "cgroup") => return Err(EINVAL),
        MARK_COND | CGROUP_COND => OP + 8,
        S_COND | D_COND => {
            let (family, prefix) = match code.get(OP..OP + HOST) {
                Some(host) => (host[0], usize::from(host[1])),
                None => return Err(EINVAL),
            };
            let address = match family {
                0 => 0,
                AF_INET => 4,
                AF_INET6 => 16,
                _ => return Err(EINVAL),
            };
            if prefix > 8 * address {
                return Err(EINVAL);
            }
            OP + HOST + address
        }
        _ => return Err(EINVAL),
    };
    match code.len() {
        len if len < length => Err(EINVAL),
        _ => Ok(length),
    }
}

/// `valid_cc`: an operation begins `left` bytes before the end of `code`.
fn begins_before_end(mut code: &[u8], left: usize) -> bool {
    while left < code.len() {
        match op(code) {
            Some((_, yes, _)) if yes >= OP && yes % 4 == 0 && yes <= code.len() => {
                code = &code[yes..];
            }
            _ => return false,
        }
    }
    left == code.len()
}

/// `bitstring_match`.
fn same_prefix(a: &[u8], b: &[u8], bits: usize) -> bool {
    let (whole, rest) = (bits / 8, bits % 8);
    if a[..whole] != b[..whole] {
        return false;
    }
    rest == 0 || (a[whole] ^ b[whole]) >> (8 - rest) == 0
}

impl Filter {
    /// `inet_diag_bc_audit`: every jump is to an operation behind it or just past the end.
    pub(super) fn new(program: &[u8], net_admin: bool) -> Result<Self, i32> {
        if program.len() < OP {
            return Err(EINVAL);
        }
        let mut code = program;
        while !code.is_empty() {
            let (kind, yes, no) = op(code).ok_or(EINVAL)?;
            let least = length(kind, code, net_admin)?;
            let fits = |jump: usize| jump >= least && jump <= code.len() + 4 && jump % 4 == 0;
            if kind != NOP {
                let lands = no >= code.len() || begins_before_end(program, code.len() - no);
                if !fits(no) || !lands {
                    return Err(EINVAL);
                }
            }
            if !fits(yes) {
                return Err(EINVAL);
            }
            code = code.get(yes..).ok_or(EINVAL)?;
        }
        Ok(Self(program.to_vec()))
    }

    /// `inet_diag_bc_run`: whether the program picks the socket `record`, which `traits`
    /// say more of.
    pub(super) fn takes(&self, record: &DiagRecord, traits: DiagTraits) -> bool {
        let mut code = &self.0[..];
        while let Some((kind, yes, no)) = op(code) {
            let holds = holds(kind, code, record, traits);
            match code.get(if holds { yes } else { no }..) {
                Some(rest) => code = rest,
                // Past the end: no.
                None => return false,
            }
        }
        code.is_empty()
    }
}

fn holds(kind: u8, code: &[u8], record: &DiagRecord, traits: DiagTraits) -> bool {
    let port = op(&code[OP..]).map_or(0, |(_, _, port)| port);
    let (sport, dport) = (
        usize::from(record.local_port),
        usize::from(record.remote_port),
    );
    match kind {
        NOP => true,
        S_EQ => sport == port,
        S_GE => sport >= port,
        S_LE => sport <= port,
        D_EQ => dport == port,
        D_GE => dport >= port,
        D_LE => dport <= port,
        AUTO => !traits.port_named,
        S_COND => on_host(&code[OP..], record.family, &record.local_addr, sport),
        D_COND => on_host(&code[OP..], record.family, &record.remote_addr, dport),
        DEV_COND => word(code, OP) == Some(record.ifindex),
        MARK_COND => {
            let (mark, mask) = (word(code, OP), word(code, OP + 4));
            mark.is_some() && mark == mask.map(|mask| traits.mark & mask)
        }
        CGROUP_COND => code.get(OP..OP + 8) == Some(&traits.cgroup.to_ne_bytes()[..]),
        // JMP.
        _ => false,
    }
}

/// `struct inet_diag_hostcond`: { family, prefix_len, port: int, addr }.
fn on_host(host: &[u8], family: u8, addr: &[u8; 16], port: usize) -> bool {
    let (wanted, bits) = (host[0], usize::from(host[1]));
    let asked = word(host, 4).unwrap_or(0);
    if asked != u32::MAX && asked as usize != port {
        return false;
    }
    let prefix = &host[HOST..];
    if wanted != 0 && wanted != family {
        // A v4-mapped address is of IPv4 as well.
        let mapped = addr[..10] == [0; 10] && addr[10..12] == [0xff, 0xff];
        return family == AF_INET6
            && wanted == AF_INET
            && mapped
            && same_prefix(&addr[12..], prefix, bits);
    }
    bits == 0 || same_prefix(addr, prefix, bits)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// `struct inet_diag_bc_op`.
    fn step(kind: u8, yes: u8, no: u16) -> Vec<u8> {
        let mut op = alloc::vec![kind, yes];
        op.extend_from_slice(&no.to_ne_bytes());
        op
    }

    fn host(kind: u8, family: u8, bits: u8, port: i32, addr: &[u8], no: u16) -> Vec<u8> {
        let mut op = step(kind, (OP + HOST + addr.len()) as u8, no);
        op.extend_from_slice(&[family, bits, 0, 0]);
        op.extend_from_slice(&port.to_ne_bytes());
        op.extend_from_slice(addr);
        op
    }

    /// 10.1.2.3:80 to 10.9.9.9:4000 on device 7, of a family.
    fn record(family: u8) -> DiagRecord {
        let place = |addr: [u8; 4]| {
            let mut wide = [0; 16];
            if family == AF_INET {
                wide[..4].copy_from_slice(&addr);
            } else {
                wide[10..12].copy_from_slice(&[0xff; 2]);
                wide[12..].copy_from_slice(&addr);
            }
            wide
        };
        DiagRecord {
            family,
            state: 1,
            local_addr: place([10, 1, 2, 3]),
            local_port: 80,
            remote_addr: place([10, 9, 9, 9]),
            remote_port: 4000,
            tx_queue: 0,
            rx_queue: 0,
            timer: 0,
            retransmits: 0,
            expires_ms: 0,
            uid: 0,
            inode: 1,
            tcb: None,
            v6only: false,
            ifindex: 7,
            traits: DiagTraits::default(),
        }
    }

    const TRAITS: DiagTraits = DiagTraits {
        port_named: true,
        mark: 0x123,
        cgroup: 0x4_0000_0021,
    };

    fn takes(program: &[u8], family: u8) -> Option<bool> {
        let filter = Filter::new(program, true).ok()?;
        Some(filter.takes(&record(family), TRAITS))
    }

    /// `inet_diag_bc_run`: each operation goes on where it holds, and leaves the
    /// program past its end where it does not.
    fn diag_filter_picks_by_every_operation() -> TestResult {
        let port = |kind, port: u16| [step(kind, 8, 12), step(NOP, 0, port)].concat();
        for (kind, at, holds) in [
            (S_EQ, 80, true),
            (S_EQ, 81, false),
            (S_GE, 80, true),
            (S_GE, 81, false),
            (S_LE, 80, true),
            (S_LE, 79, false),
            (D_EQ, 4000, true),
            (D_EQ, 80, false),
            (D_GE, 4001, false),
            (D_LE, 3999, false),
        ] {
            kt_assert_eq!(takes(&port(kind, at), AF_INET), Some(holds));
        }
        // Not: jump over the end where the port is the asked one.
        let not = [step(S_EQ, 8, 12), step(NOP, 0, 80), step(JMP, 4, 8)].concat();
        kt_assert_eq!(takes(&not, AF_INET), Some(false));
        for (family, wanted, bits, addr, holds) in [
            (AF_INET, AF_INET, 16, &[10, 1, 0, 0][..], true),
            (AF_INET, AF_INET, 15, &[10, 0, 0, 0], true),
            (AF_INET, AF_INET, 24, &[10, 1, 3, 0], false),
            (AF_INET6, AF_INET, 32, &[10, 1, 2, 3], true),
            (AF_INET, 0, 0, &[], true),
            (AF_INET6, AF_INET6, 128, &[0; 16], false),
            (AF_INET, AF_INET6, 0, &[0; 16], false),
        ] {
            let length = (OP + HOST + addr.len()) as u16;
            for (port, right) in [(-1, true), (80, true), (81, false)] {
                let program = host(S_COND, wanted, bits, port, addr, length + 4);
                kt_assert_eq!(takes(&program, family), Some(holds && right));
            }
        }
        let peer = host(D_COND, AF_INET, 32, 4000, &[10, 9, 9, 9], 20);
        kt_assert_eq!(takes(&peer, AF_INET), Some(true));
        for (index, holds) in [(7u32, true), (8, false)] {
            let device = [step(DEV_COND, 8, 12), index.to_ne_bytes().to_vec()].concat();
            kt_assert_eq!(takes(&device, AF_INET), Some(holds));
        }
        for (mark, holds) in [(0x23u32, true), (0x24, false)] {
            let mask = 0xffu32.to_ne_bytes().to_vec();
            let mark = [step(MARK_COND, 12, 16), mark.to_ne_bytes().to_vec(), mask].concat();
            kt_assert_eq!(takes(&mark, AF_INET), Some(holds));
            kt_assert!(matches!(Filter::new(&mark, false), Err(EPERM)));
        }
        // `ss cgroup`: all 64 bits of the id count.
        for (id, holds) in [(0x4_0000_0021u64, true), (0x21, false), (0, false)] {
            let cgroup = [step(CGROUP_COND, 12, 16), id.to_ne_bytes().to_vec()].concat();
            let holds = cfg!(feature = "cgroup").then_some(holds);
            kt_assert_eq!(takes(&cgroup, AF_INET), holds);
        }
        // bind(2) named the port.
        kt_assert_eq!(takes(&step(AUTO, 4, 8), AF_INET), Some(false));
        TestResult::Pass
    }
    kernel_test_in!("net/netlink_diag", diag_filter_picks_by_every_operation);

    /// `inet_diag_bc_audit`: a program that is cut off, has an unknown operation or
    /// jumps to where none begins is EINVAL.
    fn diag_filter_is_checked_first() -> TestResult {
        for program in [
            alloc::vec![],
            alloc::vec![0; 3],
            step(14, 4, 8),
            step(NOP, 0, 0),
            step(NOP, 6, 0),
            step(NOP, 12, 0),
            step(S_EQ, 8, 12),
            step(JMP, 4, 2),
            step(JMP, 4, 12),
            host(S_COND, AF_INET, 33, -1, &[0; 4], 20),
            host(S_COND, 3, 0, -1, &[], 16),
            host(S_COND, AF_INET6, 0, -1, &[0; 4], 20),
            // Into the middle of the port comparison behind it.
            [step(JMP, 4, 8), step(S_EQ, 8, 12), step(NOP, 0, 1)].concat(),
        ] {
            kt_assert!(matches!(Filter::new(&program, true), Err(EINVAL)));
        }
        TestResult::Pass
    }
    kernel_test_in!("net/netlink_diag", diag_filter_is_checked_first);
}
