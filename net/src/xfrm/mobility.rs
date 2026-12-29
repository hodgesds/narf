// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! States for the route optimization of mobile nodes (RFC 6275; net/ipv6/mip6.c, the mode
//! `XFRM_MODE_ROUTEOPTIMIZATION`, and `xfrm6_input_addr`, net/ipv6/xfrm6_input.c of v6.17):
//! one puts a Home Address option or a type 2 routing header into packets, and has the
//! packets taken that come with one.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::input::{current, SecPath};
use super::output::has_hao;
use super::policy::SpEntry;
use super::state::{StateConfig, XfrmState, EINVAL, EPROTONOSUPPORT};
use super::uapi::*;
use super::Mib;

/// `x->props.header_len` of both.
const HEADER_LEN: usize = 24;

/// Whether `x` is such a state.
pub(super) fn is_mobile(x: &XfrmState) -> bool {
    matches!(x.proto, IPPROTO_ROUTING | IPPROTO_DSTOPTS)
}

/// `mip6_destopt_init_state`, `mip6_rthdr_init_state`.
pub(super) fn init_state(cfg: &StateConfig) -> Result<(), i32> {
    if cfg.info.family != AF_INET6 {
        return Err(EPROTONOSUPPORT);
    }
    if cfg.info.id.spi != 0 || cfg.info.mode != XFRM_MODE_ROUTEOPTIMIZATION {
        return Err(EINVAL);
    }
    Ok(())
}

/// `mip6_rthdr_offset`, `mip6_destopt_offset`: where the number of the header that is to
/// come behind the new one is, and where the new one goes.
fn place(pkt: &[u8], proto: u8) -> Option<(usize, usize)> {
    let (mut nhoff, mut at) = (6, 40);
    let mut found_routing = false;
    loop {
        match *pkt.get(nhoff)? {
            IPPROTO_HOPOPTS => {}
            IPPROTO_ROUTING => {
                if proto == IPPROTO_ROUTING && pkt.get(at + 2).is_some_and(|kind| *kind != 0) {
                    return Some((nhoff, at));
                }
                found_routing = true;
            }
            IPPROTO_DSTOPTS => {
                if found_routing || (proto == IPPROTO_DSTOPTS && has_hao(pkt, at)) {
                    return Some((nhoff, at));
                }
            }
            _ => return Some((nhoff, at)),
        }
        let len = (usize::from(*pkt.get(at + 1)?) + 1) * 8;
        // The new header goes behind one that is there.
        pkt.get(at..at + len)?;
        (nhoff, at) = (at, at + len);
    }
}

/// `xfrm6_ro_output` with `mip6_destopt_output` or `mip6_rthdr_output`: the care-of address
/// takes the place of the home address, which goes into the new header.
pub(super) fn output(x: &XfrmState, mut pkt: Vec<u8>) -> Result<Vec<u8>, Mib> {
    let care_of = x.dynm.lock().coaddr.ok_or(Mib::OutStateProtoError)?;
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return Err(Mib::OutStateModeError);
    }
    let len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]])) + HEADER_LEN;
    let len = u16::try_from(len).map_err(|_| Mib::OutError)?;
    let (nhoff, at) = place(&pkt, x.proto).ok_or(Mib::OutStateModeError)?;
    let mut header = [0u8; HEADER_LEN];
    header[0] = pkt[nhoff];
    header[1] = (HEADER_LEN / 8 - 1) as u8;
    let home_at = if x.proto == IPPROTO_DSTOPTS {
        // PadN of four bytes, and the Home Address option.
        header[2..8].copy_from_slice(&[1, 2, 0, 0, 201, 16]);
        8
    } else {
        // Type 2 with one segment left.
        header[2..4].copy_from_slice(&[2, 1]);
        24
    };
    header[8..].copy_from_slice(&pkt[home_at..home_at + 16]);
    pkt[home_at..home_at + 16].copy_from_slice(&care_of);
    pkt[nhoff] = x.proto;
    pkt[4..6].copy_from_slice(&len.to_be_bytes());
    let rest = pkt.split_off(at);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&rest);
    Ok(pkt)
}

/// The addresses that a header for mobility has a packet handled by.
pub(crate) struct Mobile<'a> {
    pub(crate) dst: &'a XAddr,
    pub(crate) src: &'a XAddr,
    /// IPPROTO_DSTOPTS or IPPROTO_ROUTING.
    pub(crate) proto: u8,
    /// The address that the packet had in the place of the home address.
    pub(crate) care_of: &'a XAddr,
}

/// `xfrm6_input_addr`: the state that a packet of `len` bytes is handled by, one for its
/// addresses, or one for any with XFRM_STATE_WILDRECV. Returns the security path with it,
/// which was `so_far`, or `None` without such a state.
pub(crate) fn input_addr6(
    net_ns_id: u64,
    so_far: Option<Box<SecPath>>,
    len: usize,
    mobile: Mobile<'_>,
) -> Option<Box<SecPath>> {
    const ANY: XAddr = [0; 16];
    let n = super::net_if_exists(net_ns_id)?;
    let mut sp = so_far.unwrap_or_else(|| Box::new(current()));
    if sp.len + 1 >= XFRM_MAX_DEPTH {
        n.inc(Mib::InBufferError);
        return None;
    }
    let lookups = [(mobile.dst, mobile.src), (mobile.dst, &ANY), (&ANY, &ANY)];
    let mut lookups = lookups.into_iter().enumerate();
    let found = lookups.find_map(|(at, (dst, src))| {
        let x = n.state_find_byaddr(dst, src, AF_INET6, |x| x.proto == mobile.proto)?;
        if x.dir() != 0 && x.dir() != XFRM_SA_DIR_IN {
            n.inc(Mib::InStateDirError);
            return None;
        }
        // `mip6_destopt_input`, `mip6_rthdr_input`.
        let care_of = x.dynm.lock().coaddr;
        let for_it = care_of.is_none_or(|care_of| care_of == ANY || care_of == *mobile.care_of);
        let takes = (at == 0 || x.flags & XFRM_STATE_WILDRECV != 0)
            && x.is_valid()
            && x.check_expire().is_ok();
        (takes && for_it).then_some(x)
    });
    let Some(x) = found else {
        n.inc(Mib::InNoStates);
        return None;
    };
    let at = sp.len;
    sp.xvec[at] = SpEntry::of(&x);
    sp.len += 1;
    x.account(len);
    Some(sp)
}
