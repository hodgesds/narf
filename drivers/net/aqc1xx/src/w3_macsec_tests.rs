// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

#![cfg(target_arch = "x86_64")]
//! Wave-3 "macsec" fixtures: the Atlantic MACsec offload driven through
//! the live MACsec net device — `ip link add ... type macsec offload mac`,
//! `ip link set up/down`, `ip macsec add/set/show` and `ip link del` as
//! rtnetlink / generic-netlink requests (Linux `drivers/net/macsec.c`)
//! reaching `aq_macsec.c` (`aq_mdo_*`). The driver keeps the SecY as
//! Linux keeps `sw_secy` and reads `netif_running` from the MACsec
//! device. LUT expectations are the wave-1 Linux oracle's
//! (`macsec/tests.rs`, `harness_mdo.c`) for the same SecY / SC / SA
//! sequence.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::macsec::genl::*;
use narf_net::macsec::{secy_by_ifindex, SecYHandle};

use crate::macsec::aq_macsec_work;
use crate::macsec::tests::{check_step, fake_nic, k1, k2, peer, FakeMss, MAC0, ORACLE_TXSA};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const IFF_UP: u32 = 1;

fn nla(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(data);
    v.resize((v.len() + 3) & !3, 0);
    v
}
fn nl_msg(ty: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&ty.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&1u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(payload);
    m
}
/// `struct ifinfomsg` with `ifi_index`, `ifi_flags`, `ifi_change`.
fn ifinfo(ifindex: u32, flags: u32, change: u32) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}
fn errno(replies: &[Vec<u8>]) -> Result<(), i32> {
    let e = replies
        .iter()
        .find_map(|r| {
            (r.len() >= 20 && u16::from_ne_bytes([r[4], r[5]]) == 2)
                .then(|| -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]))
        })
        .unwrap_or(-1);
    if e == 0 {
        Ok(())
    } else {
        Err(e)
    }
}
fn rtnl(msg: &[u8]) -> Result<(), i32> {
    let replies = narf_net::netlink_route::build_replies_with_options(
        msg,
        None,
        narf_net::netlink_route::ReplyOptions {
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default();
    errno(&replies)
}
fn genl(cmd: u8, attrs: &[u8], dump: bool) -> Vec<Vec<u8>> {
    let mut p = vec![cmd, MACSEC_GENL_VERSION, 0, 0];
    p.extend_from_slice(attrs);
    let flags = NLM_F_REQUEST | if dump { NLM_F_DUMP } else { NLM_F_ACK };
    narf_net::netlink_generic::build_replies_with_context(
        &nl_msg(MACSEC_GENL_ID, flags, &p),
        Default::default(),
        narf_net::netlink_generic::RequestContext {
            init_net_admin: true,
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}
fn attr(attrs: &[u8], ty: u16) -> Option<&[u8]> {
    let mut off = 0;
    while off + 4 <= attrs.len() {
        let len = usize::from(u16::from_ne_bytes([attrs[off], attrs[off + 1]]));
        if len < 4 || off + len > attrs.len() {
            return None;
        }
        if u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3FFF == ty {
            return Some(&attrs[off + 4..off + len]);
        }
        off += (len + 3) & !3;
    }
    None
}
/// `ip macsec show`: the dump message of `ifindex`'s SecY.
fn show(ifindex: u32) -> Option<Vec<u8>> {
    genl(MACSEC_CMD_GET_TXSC, &[], true)
        .into_iter()
        .find_map(|m| {
            let a = m.get(20..)?;
            (attr(a, MACSEC_ATTR_IFINDEX) == Some(&ifindex.to_ne_bytes()[..])).then(|| a.to_vec())
        })
}
fn sa_attrs(an: u8, pn: Option<u32>, active: u8, key: Option<&[u8]>) -> Vec<u8> {
    let mut sa = nla(MACSEC_SA_ATTR_AN, &[an]);
    if let Some(pn) = pn {
        sa.extend(nla(MACSEC_SA_ATTR_PN, &pn.to_ne_bytes()));
    }
    sa.extend(nla(MACSEC_SA_ATTR_ACTIVE, &[active]));
    if let Some(key) = key {
        sa.extend(nla(MACSEC_SA_ATTR_KEY, key));
        sa.extend(nla(MACSEC_SA_ATTR_KEYID, &[an; 16]));
    }
    nla(MACSEC_ATTR_SA_CONFIG, &sa)
}

/// The oracle's `add_secy0` .. `add_rxsa0` steps, now as
/// `ip link add link aqms0 address 02:11:22:33:44:55 name msaq0 type
/// macsec replay on window 32 encrypt on offload mac` (send_sci and the
/// SCI port 1 are `macsec_init_secy`'s defaults), `ip link set msaq0 up`
/// (`macsec_dev_open` → `mdo_dev_open`) and `ip macsec add` (TX SA 0,
/// RX SC, RX SA 0); then the instant write-backs (`mdo_get_tx_sa_stats`
/// inside `ip macsec show`, `macsec_pn_wrapped` from `aq_macsec_work`),
/// `netif_running` after `ip link set down`, and `ip link del`.
fn smoke_aqc107_macsec_offload_through_netlink() -> TestResult {
    let fake = FakeMss::new();
    let (nic, name) = match fake_nic(&fake) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let r = (|| -> Result<(), &'static str> {
        let link = narf_net::iface::ifindex_of(&name).ok_or("aqms ifindex")?;
        let mut data = nla(IFLA_MACSEC_REPLAY_PROTECT, &[1]);
        data.extend(nla(IFLA_MACSEC_WINDOW, &32u32.to_ne_bytes()));
        data.extend(nla(IFLA_MACSEC_ENCRYPT, &[1]));
        data.extend(nla(IFLA_MACSEC_OFFLOAD, &[2]));
        let mut p = ifinfo(0, 0, 0);
        p.extend(nla(3, b"msaq0\0"));
        p.extend(nla(1, &MAC0));
        p.extend(nla(5, &link.to_ne_bytes()));
        let mut info = nla(1, b"macsec\0");
        info.extend(nla(2, &data));
        p.extend(nla(18, &info));
        let add = nl_msg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            &p,
        );
        check_step(&fake, "add_secy0", rtnl(&add))?;
        let ifindex = narf_net::iface::ifindex_of("msaq0").ok_or("msaq0 ifindex")?;
        let h: SecYHandle = secy_by_ifindex(0, ifindex).ok_or("no live SecY")?;
        {
            let g = nic.lock();
            let cfg = g.macsec_cfg.as_deref().ok_or("cfg")?;
            if cfg.aq_txsc[0].sw_secy.as_ref() != Some(&h) {
                return Err("sw_secy is not the MACsec device's SecY");
            }
        }
        let up = nl_msg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK,
            &ifinfo(ifindex, IFF_UP, IFF_UP),
        );
        let r = rtnl(&up);
        if !h.netif_running() {
            return Err("ip link set up did not run macsec_dev_open");
        }
        check_step(&fake, "dev_open0", r)?;
        let ifx = nla(MACSEC_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        let txsa = [ifx.clone(), sa_attrs(0, Some(1), 1, Some(&k1()))].concat();
        check_step(
            &fake,
            "add_txsa0",
            errno(&genl(MACSEC_CMD_ADD_TXSA, &txsa, false)),
        )?;
        let rxsc = nla(
            MACSEC_ATTR_RXSC_CONFIG,
            &nla(MACSEC_RXSC_ATTR_SCI, &peer().to_be_bytes()),
        );
        check_step(
            &fake,
            "add_rxsc0",
            errno(&genl(
                MACSEC_CMD_ADD_RXSC,
                &[ifx.clone(), rxsc.clone()].concat(),
                false,
            )),
        )?;
        let rxsa = [
            ifx.clone(),
            rxsc.clone(),
            sa_attrs(0, Some(1), 1, Some(&k2())),
        ]
        .concat();
        check_step(
            &fake,
            "add_rxsa0",
            errno(&genl(MACSEC_CMD_ADD_RXSA, &rxsa, false)),
        )?;

        // A stale PN in the live SA: `ip macsec show` runs
        // `mdo_get_tx_sa_stats` (which writes the hardware next PN back)
        // before it reads the PN, so the dump already shows the
        // hardware's.
        let secy = h.secy();
        secy.tx_sc.sa[0].as_ref().ok_or("TX SA 0")?.set_next_pn(999);
        fake.st.lock().counters = true;
        let shown = show(ifindex).ok_or("msaq0 not shown")?;
        let tx_list = attr(&shown, MACSEC_ATTR_TXSA_LIST).ok_or("no TXSA_LIST")?;
        let tx = attr(tx_list, 1).ok_or("no TX SA")?;
        let hw_pn = (ORACLE_TXSA.3 as u32).to_ne_bytes();
        if attr(tx, MACSEC_SA_ATTR_PN) != Some(&hw_pn[..]) {
            return Err("ip macsec show did not show the written-back PN");
        }
        let offload = attr(&shown, MACSEC_ATTR_OFFLOAD).ok_or("no OFFLOAD")?;
        if attr(offload, MACSEC_OFFLOAD_ATTR_TYPE) != Some(&[2u8][..]) {
            return Err("offload mode not shown as mac");
        }

        // SA 0 expired: `aq_check_txsa_expiration` → `macsec_pn_wrapped`
        // on the live SA, which `ip macsec show` sees at once.
        {
            let mut st = fake.st.lock();
            st.phy.insert(0x5060, 0x0001);
            st.phy.insert(0x5061, 0x0000);
            st.phy.insert(0x5062, 0x0000);
            st.phy.insert(0x5063, 0x0000);
        }
        aq_macsec_work(&mut nic.lock());
        let shown = show(ifindex).ok_or("msaq0 not shown")?;
        let secy_attrs = attr(&shown, MACSEC_ATTR_SECY).ok_or("no SECY")?;
        let tx_list = attr(&shown, MACSEC_ATTR_TXSA_LIST).ok_or("no TXSA_LIST")?;
        let tx = attr(tx_list, 1).ok_or("no TX SA")?;
        if attr(tx, MACSEC_SA_ATTR_ACTIVE) != Some(&[0u8][..])
            || attr(secy_attrs, MACSEC_SECY_ATTR_OPER) != Some(&[0u8][..])
        {
            return Err("macsec_pn_wrapped not visible in ip macsec show");
        }
        fake.st.lock().counters = false;

        // ip link set msaq0 down: `mdo_dev_stop`; the driver then sees the
        // device stopped and an SA update programs nothing.
        let down = nl_msg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK,
            &ifinfo(ifindex, 0, IFF_UP),
        );
        rtnl(&down).map_err(|_| "ip link set down failed")?;
        if h.netif_running() {
            return Err("still running after ip link set down");
        }
        fake.take_luts();
        let upd = [ifx.clone(), sa_attrs(0, Some(5), 1, None)].concat();
        if errno(&genl(MACSEC_CMD_UPD_TXSA, &upd, false)).is_err() || !fake.take_luts().is_empty() {
            return Err("upd_txsa programmed a stopped SecY");
        }

        // ip link del msaq0: `mdo_del_secy` frees the TX / RX SC slots.
        let del = nl_msg(
            RTM_DELLINK,
            NLM_F_REQUEST | NLM_F_ACK,
            &ifinfo(ifindex, 0, 0),
        );
        rtnl(&del).map_err(|_| "ip link del failed")?;
        let g = nic.lock();
        let cfg = g.macsec_cfg.as_deref().ok_or("cfg")?;
        if !h.is_dead()
            || cfg.txsc_idx_busy != 0
            || cfg.rxsc_idx_busy != 0
            || cfg.aq_txsc.iter().any(|t| t.sw_secy.is_some())
        {
            return Err("ip link del left driver state behind");
        }
        Ok(())
    })();
    narf_net::iface::unregister(&name);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc107_macsec_offload_through_netlink
);
