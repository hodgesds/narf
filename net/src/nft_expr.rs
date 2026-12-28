// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The expressions of an nftables rule and what they do to the registers
//! (`net/netfilter/nft_*.c`, `nf_tables_core.c`).
//!
//! A rule is a list of expressions run in order. An expression loads a
//! register, compares one, looks one up in a set, or ends the rule with a
//! verdict. One that does not match ends the rule with `NFT_BREAK`, and the
//! chain goes on with its next rule. `netlink_nft` makes the expressions from
//! netlink messages and has checked every register, length and operator
//! before a packet meets them.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::SharedRegistryLock;

use crate::netfilter::rules::{ElemData, NftSet};

/// The data registers of `struct nft_regs`: `NFT_REG32_COUNT` of 4 bytes.
pub const REG_BYTES: usize = 64;
/// `NFT_DATA_VALUE_MAXLEN` as far as an expression carries it
/// (`struct nft_data`).
pub const DATA_BYTES: usize = 16;
/// `IFNAMSIZ`.
const IFNAMSIZ: usize = 16;

/// The transport header of a packet (`struct nft_pktinfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transport {
    /// `tprot`.
    pub proto: u8,
    /// `thoff`, from the network header.
    pub offset: usize,
    /// `fragoff`: the packet is a later fragment, and the header is in the
    /// first one.
    pub later_fragment: bool,
}

/// A packet as the rules of a hook see it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Packet<'a> {
    /// The packet from its network header to its end.
    pub data: &'a [u8],
    /// `NFPROTO_IPV4` or `NFPROTO_IPV6`.
    pub nfproto: u8,
    /// `None` where no transport protocol could be found
    /// (`NFT_PKTINFO_L4PROTO` is not set).
    pub transport: Option<Transport>,
    /// Index and name ([`ifname`]) of the device it came in by; 0 and empty
    /// without one.
    pub iif: u32,
    pub iifname: [u8; IFNAMSIZ],
    /// Index and name of the device it leaves by.
    pub oif: u32,
    pub oifname: [u8; IFNAMSIZ],
    /// The `NF_CT_STATE_BIT` of its connection state.
    pub ct_state: u32,
}

/// A value of up to [`DATA_BYTES`] bytes in an expression or a map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data {
    bytes: [u8; DATA_BYTES],
    len: u8,
}

impl Data {
    /// `None` when `value` is longer than an expression can hold.
    pub fn new(value: &[u8]) -> Option<Self> {
        let mut bytes = [0; DATA_BYTES];
        bytes.get_mut(..value.len())?.copy_from_slice(value);
        Some(Self {
            bytes,
            len: value.len() as u8,
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len()]
    }

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The first 4-byte register of a value, 0 to 15.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg(u8);

impl Reg {
    /// The register that `enum nft_registers` calls `number`
    /// (`nft_parse_register`). `None` for a number that is no register;
    /// `Some(None)` for `NFT_REG_VERDICT`.
    pub fn from_number(number: u32) -> Option<Option<Self>> {
        match number {
            0 => Some(None),
            1..=4 => Some(Some(Self((number as u8 - 1) * 4))),
            8..=23 => Some(Some(Self(number as u8 - 8))),
            _ => None,
        }
    }

    /// `nft_dump_register`: a register that begins one of 16 bytes goes by
    /// that one's number.
    pub fn number(self) -> u32 {
        if self.0 % 4 == 0 {
            u32::from(self.0 / 4) + 1
        } else {
            u32::from(self.0) + 8
        }
    }

    /// Whether `len` bytes from here on are still registers.
    pub fn holds(self, len: usize) -> bool {
        self.at() + len <= REG_BYTES
    }

    /// The registers `len` bytes from here on touch, a bit each.
    pub fn mask(self, len: usize) -> u16 {
        let count = len.div_ceil(4) as u32;
        (((1u32 << count) - 1) << self.0) as u16
    }

    fn at(self) -> usize {
        usize::from(self.0) * 4
    }
}

/// The data registers while a rule runs.
#[derive(Debug)]
pub struct Regs([u8; REG_BYTES]);

impl Default for Regs {
    fn default() -> Self {
        Self([0; REG_BYTES])
    }
}

impl Regs {
    fn load(&self, reg: Reg, len: usize) -> &[u8] {
        &self.0[reg.at()..reg.at() + len]
    }

    /// The rest of the last 4-byte register is zero, as after
    /// `nft_reg_store8` and in `nft_payload_eval`.
    fn store(&mut self, reg: Reg, value: &[u8]) {
        let (at, len) = (reg.at(), value.len());
        self.0[at..at + len.next_multiple_of(4)].fill(0);
        self.0[at..at + len].copy_from_slice(value);
    }
}

/// `enum nft_payload_bases`, as far as there is a header to read here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Base {
    Network = 1,
    Transport = 2,
}

/// `enum nft_meta_keys` with a value here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MetaKey {
    Len = 0,
    Protocol = 1,
    Iif = 4,
    Oif = 5,
    Iifname = 6,
    Oifname = 7,
    Nfproto = 15,
    L4proto = 16,
}

impl MetaKey {
    pub fn from_number(key: u32) -> Option<Self> {
        Some(match key {
            0 => Self::Len,
            1 => Self::Protocol,
            4 => Self::Iif,
            5 => Self::Oif,
            6 => Self::Iifname,
            7 => Self::Oifname,
            15 => Self::Nfproto,
            16 => Self::L4proto,
            _ => return None,
        })
    }

    /// Bytes loaded (`nft_meta_get_init`).
    pub fn size(self) -> usize {
        match self {
            Self::Len | Self::Iif | Self::Oif => 4,
            Self::Protocol => 2,
            Self::Iifname | Self::Oifname => IFNAMSIZ,
            Self::Nfproto | Self::L4proto => 1,
        }
    }
}

/// `enum nft_cmp_ops`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CmpOp {
    Eq = 0,
    Neq = 1,
    Lt = 2,
    Lte = 3,
    Gt = 4,
    Gte = 5,
}

impl CmpOp {
    pub fn from_number(op: u32) -> Option<Self> {
        Some(match op {
            0 => Self::Eq,
            1 => Self::Neq,
            2 => Self::Lt,
            3 => Self::Lte,
            4 => Self::Gt,
            5 => Self::Gte,
            _ => return None,
        })
    }

    /// `nft_cmp_eval`: values are compared byte by byte, first byte first.
    fn holds(self, left: &[u8], right: &[u8]) -> bool {
        match self {
            Self::Eq => left == right,
            Self::Neq => left != right,
            Self::Lt => left < right,
            Self::Lte => left <= right,
            Self::Gt => left > right,
            Self::Gte => left >= right,
        }
    }
}

/// What a rule, or an element of a verdict map, decides
/// (`struct nft_verdict`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    /// On with the next expression.
    Continue,
    /// On with the next rule.
    Break,
    /// Back to the chain that jumped here, or to the policy.
    Return,
    /// On in the regular chain with this handle; `goto` does not come back.
    Jump {
        chain: u64,
        goto: bool,
    },
}

/// `struct nft_counter`.
#[derive(Debug, Default)]
pub struct Counter {
    packets: AtomicU64,
    bytes: AtomicU64,
}

impl Counter {
    pub fn new(packets: u64, bytes: u64) -> Self {
        Self {
            packets: AtomicU64::new(packets),
            bytes: AtomicU64::new(bytes),
        }
    }

    fn add(&self, bytes: usize) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// `(packets, bytes)` so far.
    pub fn read(&self) -> (u64, u64) {
        (
            self.packets.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
        )
    }

    /// [`Self::read`], and count from there (`nft_counter_reset`).
    pub fn take(&self) -> (u64, u64) {
        let (packets, bytes) = self.read();
        self.packets.fetch_sub(packets, Ordering::Relaxed);
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        (packets, bytes)
    }
}

/// `struct nft_limit_priv`: a bucket of nanoseconds that packets or bytes
/// are paid from.
#[derive(Debug)]
pub struct Limit {
    pub rate: u64,
    pub unit_secs: u64,
    pub burst: u32,
    /// `NFT_LIMIT_PKT_BYTES` instead of `NFT_LIMIT_PKTS`.
    pub bytes: bool,
    /// `NFT_LIMIT_F_INV`: match what is over the limit.
    pub invert: bool,
    nsecs: u64,
    tokens_max: u64,
    /// Tokens left, and when they were counted.
    bucket: SharedRegistryLock<(u64, u64)>,
}

impl Limit {
    /// `nft_limit_init`; `None` where a product leaves 64 bits. `rate` is not
    /// zero.
    pub fn new(
        rate: u64,
        unit_secs: u64,
        burst: u32,
        bytes: bool,
        invert: bool,
        now_ns: u64,
    ) -> Option<Self> {
        const NSEC_PER_SEC: u64 = 1_000_000_000;
        // `NFT_LIMIT_PKT_BURST_DEFAULT`.
        let burst = if burst == 0 && !bytes { 5 } else { burst };
        let nsecs = unit_secs.checked_mul(NSEC_PER_SEC)?;
        let rate_with_burst = rate.checked_add(u64::from(burst))?;
        let tokens_max = if bytes {
            nsecs.checked_mul(rate_with_burst)? / rate
        } else {
            (nsecs / rate).checked_mul(u64::from(burst))?
        };
        Some(Self {
            rate,
            unit_secs,
            burst,
            bytes,
            invert,
            nsecs,
            tokens_max,
            bucket: SharedRegistryLock::new((tokens_max, now_ns)),
        })
    }

    /// `nft_limit_eval`: whether a packet of `len` bytes matches.
    fn matches(&self, len: usize, now_ns: u64) -> bool {
        let cost = if self.bytes {
            self.nsecs.wrapping_mul(len as u64) / self.rate
        } else {
            self.nsecs / self.rate
        };
        let mut bucket = self.bucket.lock();
        let (tokens, last) = *bucket;
        let tokens = tokens
            .saturating_add(now_ns.saturating_sub(last))
            .min(self.tokens_max);
        let within = tokens >= cost;
        *bucket = (if within { tokens - cost } else { tokens }, now_ns);
        within != self.invert
    }
}

/// One expression of a rule. Registers and lengths are those of `init`, which
/// `netlink_nft` has checked: what is loaded was stored before, and nothing
/// reaches past the last register.
#[derive(Debug)]
pub enum Expr {
    /// `nft_immediate`: a value into a register.
    Immediate { dreg: Reg, data: Data },
    /// `nft_immediate` into `NFT_REG_VERDICT`.
    Verdict(Verdict),
    /// `nft_payload`: bytes of the packet into a register.
    Payload {
        base: Base,
        offset: u16,
        len: u8,
        dreg: Reg,
    },
    /// `nft_meta`.
    Meta { key: MetaKey, dreg: Reg },
    /// `nft_ct` with `NFT_CT_STATE`.
    CtState { dreg: Reg },
    /// `nft_cmp`.
    Cmp { sreg: Reg, op: CmpOp, data: Data },
    /// `nft_range`, both ends included.
    Range {
        sreg: Reg,
        /// `NFT_RANGE_NEQ`.
        invert: bool,
        from: Data,
        to: Data,
    },
    /// `nft_bitwise` with `NFT_BITWISE_MASK_XOR`; `mask` and `xor` have one
    /// length.
    Bitwise {
        sreg: Reg,
        dreg: Reg,
        mask: Data,
        xor: Data,
    },
    /// `nft_byteorder`: turn a number of `size` bytes, 2, 4 or 8, round.
    Byteorder {
        sreg: Reg,
        dreg: Reg,
        /// `NFT_BYTEORDER_HTON` instead of `NFT_BYTEORDER_NTOH`.
        hton: bool,
        size: u8,
    },
    /// `nft_lookup` in the set with this handle; into `dreg` what a map has
    /// for the key.
    Lookup {
        set: u64,
        sreg: Reg,
        dreg: Option<MapTarget>,
        invert: bool,
    },
    /// `nft_counter`.
    Counter(Counter),
    /// `nft_limit`.
    Limit(Limit),
}

/// Where a map lookup puts what it found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapTarget {
    /// A verdict map.
    Verdict,
    Reg(Reg),
}

/// The set with `handle` among `sets`, which are in the order of their
/// handles.
pub fn find_set(sets: &[Arc<NftSet>], handle: u64) -> Option<&Arc<NftSet>> {
    let at = sets.binary_search_by_key(&handle, |set| set.handle).ok()?;
    sets.get(at)
}

/// Run a rule: the verdict it reached, [`Verdict::Continue`] at its end, or
/// [`Verdict::Break`] where an expression did not match
/// (`nft_rule_dp_for_each_expr` in `nft_do_chain`).
pub fn eval(exprs: &[Expr], regs: &mut Regs, packet: &Packet<'_>, sets: &[Arc<NftSet>]) -> Verdict {
    for expr in exprs {
        match eval_one(expr, regs, packet, sets) {
            Some(Verdict::Continue) => {}
            Some(verdict) => return verdict,
            None => return Verdict::Break,
        }
    }
    Verdict::Continue
}

/// `None` when the expression does not match or the packet has not what it
/// loads.
fn eval_one(
    expr: &Expr,
    regs: &mut Regs,
    packet: &Packet<'_>,
    sets: &[Arc<NftSet>],
) -> Option<Verdict> {
    let matches = match expr {
        Expr::Immediate { dreg, data } => {
            regs.store(*dreg, data.as_slice());
            true
        }
        Expr::Verdict(verdict) => return Some(*verdict),
        Expr::Payload {
            base,
            offset,
            len,
            dreg,
        } => {
            let start = match base {
                Base::Network => 0,
                Base::Transport => {
                    let header = packet.transport.filter(|header| !header.later_fragment)?;
                    header.offset
                }
            } + usize::from(*offset);
            let bytes = packet.data.get(start..start + usize::from(*len))?;
            regs.store(*dreg, bytes);
            true
        }
        Expr::Meta { key, dreg } => {
            load_meta(*key, *dreg, regs, packet)?;
            true
        }
        Expr::CtState { dreg } => {
            regs.store(*dreg, &packet.ct_state.to_ne_bytes());
            true
        }
        Expr::Cmp { sreg, op, data } => op.holds(regs.load(*sreg, data.len()), data.as_slice()),
        Expr::Range {
            sreg,
            invert,
            from,
            to,
        } => {
            let value = regs.load(*sreg, from.len());
            (value >= from.as_slice() && value <= to.as_slice()) != *invert
        }
        Expr::Bitwise {
            sreg,
            dreg,
            mask,
            xor,
        } => {
            let mut value = *mask;
            for ((byte, loaded), xor) in value
                .bytes
                .iter_mut()
                .zip(regs.load(*sreg, mask.len()))
                .zip(xor.as_slice())
            {
                *byte = (*byte & loaded) ^ xor;
            }
            regs.store(*dreg, value.as_slice());
            true
        }
        Expr::Byteorder {
            sreg,
            dreg,
            hton: _,
            size,
        } => {
            let mut value = [0u8; 8];
            let value = &mut value[..usize::from(*size)];
            value.copy_from_slice(regs.load(*sreg, value.len()));
            // Both ways turn the bytes round, unless the host has the
            // network's order.
            if cfg!(target_endian = "little") {
                value.reverse();
            }
            regs.store(*dreg, value);
            true
        }
        Expr::Lookup {
            set,
            sreg,
            dreg,
            invert,
        } => {
            let set = find_set(sets, *set)?;
            let found = set.lookup(regs.load(*sreg, set.key_len as usize));
            let Some(target) = dreg else {
                return (found.is_some() != *invert).then_some(Verdict::Continue);
            };
            match (target, found?.data?) {
                (MapTarget::Verdict, ElemData::Verdict(verdict)) => return Some(verdict),
                (MapTarget::Reg(dreg), ElemData::Value(value)) => {
                    regs.store(*dreg, value.as_slice());
                    true
                }
                _ => false,
            }
        }
        Expr::Counter(counter) => {
            counter.add(packet.data.len());
            true
        }
        Expr::Limit(limit) => {
            limit.matches(packet.data.len(), narf_scheduler::narf_time::monotonic_ns())
        }
    };
    matches.then_some(Verdict::Continue)
}

/// The name of a device as `meta iifname` loads it (`strscpy_pad`).
pub(crate) fn ifname(name: &str) -> [u8; IFNAMSIZ] {
    let mut padded = [0u8; IFNAMSIZ];
    let len = name.len().min(IFNAMSIZ - 1);
    padded[..len].copy_from_slice(&name.as_bytes()[..len]);
    padded
}

/// `nft_meta_get_eval`.
fn load_meta(key: MetaKey, dreg: Reg, regs: &mut Regs, packet: &Packet<'_>) -> Option<()> {
    match key {
        MetaKey::Len => regs.store(dreg, &(packet.data.len() as u32).to_ne_bytes()),
        MetaKey::Protocol => {
            let ethertype = if packet.nfproto == crate::netfilter::NFPROTO_IPV6 {
                crate::pkt::ETHERTYPE_IPV6
            } else {
                crate::pkt::ETHERTYPE_IPV4
            };
            regs.store(dreg, &ethertype.to_be_bytes());
        }
        MetaKey::Iif => regs.store(dreg, &packet.iif.to_ne_bytes()),
        MetaKey::Oif => regs.store(dreg, &packet.oif.to_ne_bytes()),
        MetaKey::Iifname => regs.store(dreg, &packet.iifname),
        MetaKey::Oifname => regs.store(dreg, &packet.oifname),
        MetaKey::Nfproto => regs.store(dreg, &[packet.nfproto]),
        MetaKey::L4proto => regs.store(dreg, &[packet.transport?.proto]),
    }
    Some(())
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    fn reg(number: u32) -> Reg {
        Reg::from_number(number).flatten().unwrap()
    }

    fn data(value: &[u8]) -> Data {
        Data::new(value).unwrap()
    }

    /// `nft_parse_register` and `nft_dump_register`: the old and the new
    /// numbers name the same 64 bytes.
    fn nft_register_numbers() -> TestResult {
        for (number, dumped) in [(1, 1), (2, 2), (4, 4), (8, 1), (9, 9), (12, 2), (23, 23)] {
            kt_assert_eq!(reg(number).number(), dumped);
        }
        kt_assert_eq!(Reg::from_number(0), Some(None));
        for number in [5, 7, 24, u32::MAX] {
            kt_assert_eq!(Reg::from_number(number), None);
        }
        kt_assert!(reg(4).holds(16) && !reg(4).holds(17));
        kt_assert!(reg(23).holds(4) && !reg(23).holds(5));
        kt_assert_eq!(reg(1).mask(6), 0b11);
        kt_assert_eq!(reg(4).mask(16), 0xf000);
        TestResult::Pass
    }
    kernel_test_in!("net/nft", nft_register_numbers);

    /// `enum nft_cmp_ops` by number: `value <operator> 80`.
    fn nft_cmp_operators_are_linux_numbers() -> TestResult {
        for (op, below, equal, above) in [
            (0, false, true, false),
            (1, true, false, true),
            (2, true, false, false),
            (3, true, true, false),
            (4, false, false, true),
            (5, false, true, true),
        ] {
            for (port, expected) in [(79u16, below), (80, equal), (81, above), (300, above)] {
                let rule = [
                    Expr::Immediate {
                        dreg: reg(1),
                        data: data(&port.to_be_bytes()),
                    },
                    Expr::Cmp {
                        sreg: reg(1),
                        op: CmpOp::from_number(op).unwrap(),
                        data: data(&80u16.to_be_bytes()),
                    },
                ];
                let reached = eval(&rule, &mut Regs::default(), &Packet::default(), &[]);
                kt_assert_eq!(reached == Verdict::Continue, expected);
            }
        }
        kt_assert_eq!(CmpOp::from_number(6), None);
        TestResult::Pass
    }
    kernel_test_in!("net/nft", nft_cmp_operators_are_linux_numbers);

    /// What a packet does not have is not compared: the rule breaks.
    fn nft_loads_break_past_the_packet() -> TestResult {
        let mut bytes = [0u8; 24];
        bytes[22..24].copy_from_slice(&22u16.to_be_bytes());
        let transport = Transport {
            proto: 6,
            offset: 20,
            later_fragment: false,
        };
        let packet = Packet {
            data: &bytes,
            transport: Some(transport),
            ..Packet::default()
        };
        let load = |offset: u16| {
            [
                Expr::Payload {
                    base: Base::Transport,
                    offset,
                    len: 2,
                    dreg: reg(1),
                },
                Expr::Verdict(Verdict::Drop),
            ]
        };
        let run =
            |rule: &[Expr], packet: &Packet<'_>| eval(rule, &mut Regs::default(), packet, &[]);
        kt_assert_eq!(run(&load(2), &packet), Verdict::Drop);
        kt_assert_eq!(run(&load(3), &packet), Verdict::Break);
        for transport in [
            None,
            Some(Transport {
                later_fragment: true,
                ..transport
            }),
        ] {
            let packet = Packet {
                transport,
                ..packet
            };
            kt_assert_eq!(run(&load(2), &packet), Verdict::Break);
        }
        TestResult::Pass
    }
    kernel_test_in!("net/nft", nft_loads_break_past_the_packet);

    /// `nft_limit_eval`: a burst passes, then as many as the rate allows.
    fn nft_limit_is_a_token_bucket() -> TestResult {
        const SECOND: u64 = 1_000_000_000;
        let limit = Limit::new(10, 1, 5, false, false, 0).unwrap();
        let passed = |now: u64| (0..20).filter(|_| limit.matches(100, now)).count();
        kt_assert_eq!(passed(0), 5);
        kt_assert_eq!(passed(SECOND / 10), 1);
        kt_assert_eq!(passed(100 * SECOND), 5);
        let over = Limit::new(1000, 1, 0, true, true, 0).unwrap();
        kt_assert!(!over.matches(1000, 0));
        kt_assert!(over.matches(1, 0));
        kt_assert!(Limit::new(1, u64::MAX, 0, false, false, 0).is_none());
        TestResult::Pass
    }
    kernel_test_in!("net/nft", nft_limit_is_a_token_bucket);
}
