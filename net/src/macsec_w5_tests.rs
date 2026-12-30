// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MACsec kernel tests for the netdev-feature, VLAN-filter and receive
//! paths ported in wave 5 (group `net/macsec`). Expected values follow
//! `drivers/net/macsec.c`: `macsec_check_offload` (`NETIF_F_HW_MACSEC`),
//! `macsec_fix_features` / `MACSEC_FEATURES`, `macsec_update_offload`'s
//! VLAN filter hand-over, `macsec_vlan_rx_add_vid` /
//! `macsec_vlan_rx_kill_vid`, `macsec_finalize_skb` (`CHECKSUM_NONE`) and
//! `gro_cells_receive`.
use super::dev::{self, LinkData, MacsecDev, NewLink, PnAttr, SaRequest};
use super::genl::*;
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

const CTAG_FILTER: u64 = 1 << 9;
const HW_MACSEC: u64 = 1 << 58;
const LRO: u64 = 1 << 15;

fn quiet_send(_: u64, _: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
    Ok(())
}

static LOWER_INFO: IrqSafeSpinLock<Vec<(u64, crate::iface::TxSkbInfo)>> =
    IrqSafeSpinLock::new(Vec::new());

/// The lower device's send hook with the skb fields.
fn info_send(
    cookie: u64,
    _: &[u8],
    _: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
) -> core::result::Result<(), ()> {
    LOWER_INFO.lock().push((cookie, info));
    Ok(())
}

/// A lower device's `ndo_vlan_rx_add_vid` / `kill_vid`, recorded; `fail`
/// refuses one VID.
#[derive(Debug)]
struct VidLog {
    calls: IrqSafeSpinLock<Vec<(bool, u16, u16)>>,
    fail: AtomicU32,
}
impl crate::iface::DeviceControl for VidLog {
    fn configure(&self, _: &crate::iface::DeviceConfig) -> core::result::Result<(), i32> {
        Ok(())
    }
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }
}
impl crate::nic::NicControl for VidLog {
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> Result<()> {
        if u32::from(vid) == self.fail.load(Ordering::Relaxed) {
            return Err(5);
        }
        self.calls.lock().push((true, proto, vid));
        Ok(())
    }
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> Result<()> {
        self.calls.lock().push((false, proto, vid));
        Ok(())
    }
}
impl VidLog {
    fn take(&self) -> Vec<(bool, u16, u16)> {
        core::mem::take(&mut *self.calls.lock())
    }
}

/// An offload that accepts every op.
#[derive(Debug, Default)]
struct Accept;
impl MacsecOffload for Accept {
    fn dev_open(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn dev_stop(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn add_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn upd_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn del_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
}

struct Lower {
    name: String,
    ctl: TcbArc<VidLog>,
}
impl Lower {
    /// A lower Ethernet device with a CTAG filter and the given
    /// driver-owned `hw_features` / `features`.
    fn new(cookie: u64, mac: [u8; 6], hw: u64, features: u64) -> Self {
        let name = crate::iface::register_with_context("msw5l%d", mac, cookie, quiet_send);
        crate::iface::set_send_info(&name, cookie, info_send);
        crate::iface::set_mtu(&name, 1500);
        crate::iface::set_link_metadata(&name, true, None, None);
        let ctl = TcbArc::new(VidLog {
            calls: IrqSafeSpinLock::new(Vec::new()),
            fail: AtomicU32::new(u32::MAX),
        });
        crate::iface::set_device_control(&name, ctl.clone());
        crate::iface::set_offloads(
            &name,
            crate::OffloadCapabilities {
                tx_checksum: true,
                rx_checksum: true,
                max_tso_bytes: 32_768,
                vlan_insert: true,
                ..crate::OffloadCapabilities::NONE
            },
        );
        crate::iface::set_hw_features(&name, hw, features);
        Self { name, ctl }
    }
    fn ifindex(&self) -> u32 {
        crate::iface::ifindex_of(&self.name).unwrap_or(0)
    }
}
impl Drop for Lower {
    fn drop(&mut self) {
        clear_macsec_offload(&self.name);
        crate::iface::unregister(&self.name);
    }
}

fn newlink(lower: &Lower, data: LinkData) -> Result<TcbArc<MacsecDev>> {
    let name = dev::macsec_newlink(
        &NewLink {
            name: None,
            link: Some(lower.ifindex()),
            address: None,
            net_ns_id: 0,
        },
        Some(&data),
    )?;
    dev::by_name(&name).ok_or(19)
}

fn offload(kind: OffloadKind) -> LinkData {
    LinkData {
        offload: Some(kind as u8),
        ..LinkData::default()
    }
}

/// `macsec_check_offload` needs `NETIF_F_HW_MACSEC`: a driver that makes
/// it toggleable and has it off gets -EOPNOTSUPP for `offload mac`; with
/// it on, or with it fixed on (set in `features` only, as Atlantic), the
/// offload binds. `macsec_fix_features`: the MACsec device takes the
/// lower `MACSEC_FEATURES` (the CTAG filter), an offloaded one also
/// `MACSEC_OFFLOAD_FEATURES` (LRO) and the lower checksum / TSO offloads
/// with its `tso_max_size` (`netif_inherit_tso_max`), never tag insertion.
fn smoke_macsec_hw_macsec_feature_and_fix_features() -> TestResult {
    let r = (|| {
        let toggle = Lower::new(
            0x5E50,
            [2, 0x5e, 5, 0, 0, 1],
            HW_MACSEC | CTAG_FILTER | LRO,
            CTAG_FILTER | LRO,
        );
        set_macsec_offload(&toggle.name, Arc::new(Accept));
        if newlink(&toggle, offload(OffloadKind::Mac)).err() != Some(95) {
            return Err("offload mac accepted with NETIF_F_HW_MACSEC off");
        }
        crate::iface::set_hw_features(
            &toggle.name,
            HW_MACSEC | CTAG_FILTER | LRO,
            HW_MACSEC | CTAG_FILTER | LRO,
        );
        let on = newlink(&toggle, offload(OffloadKind::Mac)).map_err(|_| "offload mac refused")?;
        let snap = crate::iface::lookup(&on.name).ok_or("macsec dev")?;
        let feats = crate::iface::active_features(&on.name).unwrap_or(0);
        let ok = snap.offloads.tx_checksum
            && snap.offloads.max_tso_bytes == 32_768
            && !snap.offloads.vlan_insert
            && feats & CTAG_FILTER != 0
            && feats & LRO != 0
            && feats & HW_MACSEC == 0;
        dev::macsec_dellink(&on);
        if !ok {
            return Err("offloaded MACsec features differ from macsec_fix_features");
        }
        let sw = newlink(&toggle, LinkData::default()).map_err(|_| "software newlink")?;
        let snap = crate::iface::lookup(&sw.name).ok_or("macsec dev")?;
        let feats = crate::iface::active_features(&sw.name).unwrap_or(0);
        let ok = snap.offloads == crate::OffloadCapabilities::default()
            && feats & CTAG_FILTER != 0
            && feats & LRO == 0;
        dev::macsec_dellink(&sw);
        if !ok {
            return Err("software MACsec features differ from MACSEC_FEATURES");
        }
        // Fixed on: the bit is not in hw_features.
        let fixed = Lower::new(0x5E51, [2, 0x5e, 5, 0, 0, 2], CTAG_FILTER, CTAG_FILTER);
        set_macsec_offload(&fixed.name, Arc::new(Accept));
        let d = newlink(&fixed, offload(OffloadKind::Mac))
            .map_err(|_| "fixed-on NETIF_F_HW_MACSEC refused")?;
        dev::macsec_dellink(&d);
        if newlink(&fixed, offload(OffloadKind::Phy)).err() != Some(95) {
            return Err("offload phy accepted without phydev->macsec_ops");
        }
        Ok(())
    })();
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "net/macsec",
    smoke_macsec_hw_macsec_feature_and_fix_features
);

fn vlan_on(name: &str, vid: u16) -> core::result::Result<String, i32> {
    let ifindex = crate::iface::ifindex_of(name).ok_or(19)?;
    let mut data = Vec::new();
    data.extend_from_slice(&6u16.to_ne_bytes());
    data.extend_from_slice(&crate::vlan::IFLA_VLAN_ID.to_ne_bytes());
    data.extend_from_slice(&vid.to_ne_bytes());
    data.extend_from_slice(&[0, 0]);
    let req = crate::netlink_route::link_ops::LinkReq {
        link: Some(ifindex),
        ..Default::default()
    };
    (crate::vlan::VLAN_LINK_OPS.newlink)(&req, Some(&data))
}

/// `macsec_vlan_rx_add_vid` / `kill_vid` and the hand-over in
/// `macsec_update_offload`: a VLAN on a software SecY leaves the lower
/// device's filter alone; switching to `offload mac` pushes its VID
/// (`vlan_get_rx_ctag_filter_info`), switching off drops it first; a
/// failed push rolls the offload back (`mdo_del_secy`, offload off) and
/// returns the error; deleting the VLAN on an offloaded SecY kills it.
fn smoke_macsec_vlan_filter_handover() -> TestResult {
    let lower = Lower::new(
        0x5E52,
        [2, 0x5e, 5, 0, 0, 3],
        HW_MACSEC | CTAG_FILTER,
        HW_MACSEC | CTAG_FILTER,
    );
    set_macsec_offload(&lower.name, Arc::new(Accept));
    let r = (|| {
        let d = newlink(&lower, LinkData::default()).map_err(|_| "newlink")?;
        let r = (|| {
            let v = vlan_on(&d.name, 100).map_err(|_| "vlan on macsec")?;
            let q = crate::iface::ETH_P_8021Q;
            if lower.ctl.take().contains(&(true, q, 100)) {
                return Err("software SecY passed the VID down");
            }
            dev::macsec_upd_offload(&d, OffloadKind::Mac as u8).map_err(|_| "offload on")?;
            if !lower.ctl.take().contains(&(true, q, 100))
                || !crate::iface::vlan_vids(&lower.name).contains(&(q, 100))
            {
                return Err("VID not pushed when offload turned on");
            }
            dev::macsec_upd_offload(&d, OffloadKind::Off as u8).map_err(|_| "offload off")?;
            if !lower.ctl.take().contains(&(false, q, 100))
                || crate::iface::vlan_vids(&lower.name).contains(&(q, 100))
            {
                return Err("VID not dropped when offload turned off");
            }
            lower.ctl.fail.store(100, Ordering::Relaxed);
            let e = dev::macsec_upd_offload(&d, OffloadKind::Mac as u8);
            lower.ctl.fail.store(u32::MAX, Ordering::Relaxed);
            if e != Err(5) || d.offload() != OffloadKind::Off {
                return Err("failed VID push not rolled back");
            }
            dev::macsec_upd_offload(&d, OffloadKind::Mac as u8).map_err(|_| "offload on again")?;
            lower.ctl.take();
            let _ = (crate::vlan::VLAN_LINK_OPS.dellink.ok_or("dellink")?)(&v);
            if !lower.ctl.take().contains(&(false, q, 100)) {
                return Err("deleting the VLAN did not kill its VID below");
            }
            // A VLAN still on an offloaded SecY that is deleted.
            let _ = vlan_on(&d.name, 200).map_err(|_| "second vlan")?;
            Ok(())
        })();
        dev::macsec_dellink(&d);
        let q = crate::iface::ETH_P_8021Q;
        if r.is_ok() && crate::iface::vlan_vids(&lower.name).contains(&(q, 200)) {
            return Err("deleted SecY left its VLAN's VID on the lower device");
        }
        r
    })();
    lower.ctl.fail.store(u32::MAX, Ordering::Relaxed);
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_vlan_filter_handover);

static PROBE: IrqSafeSpinLock<Vec<(Option<u16>, crate::RxMeta, usize)>> =
    IrqSafeSpinLock::new(Vec::new());
fn probe(
    _: &crate::iface::NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> crate::iface::RxHandlerResult {
    PROBE.lock().push((queue, *meta, frame.len()));
    crate::iface::RxHandlerResult::Consumed
}

/// A decrypted frame reaches the MACsec device through `gro_cells_receive`
/// with the skb fields Linux keeps: the RX queue and hash stay, the
/// checksum state is reset (`macsec_finalize_skb`: `CHECKSUM_NONE`); the
/// device has GRO on (`gro_cells_init`, `NETIF_F_GRO`).
fn smoke_macsec_rx_keeps_queue_resets_csum() -> TestResult {
    let lower = Lower::new(0x5E53, [2, 0x5e, 5, 0, 0, 4], CTAG_FILTER, CTAG_FILTER);
    let r = (|| {
        let sci = make_sci([2, 0x5e, 5, 0, 0, 4], 1);
        let d = newlink(
            &lower,
            LinkData {
                sci: Some(sci),
                inc_sci: Some(true),
                encoding_sa: Some(0),
                ..LinkData::default()
            },
        )
        .map_err(|_| "newlink")?;
        let r = (|| {
            if !crate::iface::lookup(&d.name).is_some_and(|s| s.software_gro) {
                return Err("MACsec device without GRO");
            }
            let key = [0x33u8; 16];
            let sa = |pn| SaRequest {
                pn: Some(PnAttr { pn, len: 4 }),
                active: Some(true),
                key: Some(&key),
                key_id: Some([1; MACSEC_KEYID_LEN]),
                ssci: None,
                salt: None,
            };
            dev::macsec_add_txsa(&d, 0, sa(1)).map_err(|_| "txsa")?;
            dev::macsec_add_rxsc(&d, sci, None).map_err(|_| "rxsc")?;
            dev::macsec_add_rxsa(&d, sci, 0, sa(1)).map_err(|_| "rxsa")?;
            dev::dev_change_up(&d, true).map_err(|_| "open")?;
            let mut plain = alloc::vec![0xffu8; 6];
            plain.extend_from_slice(&[2, 0x5e, 5, 0, 0, 9]);
            plain.extend_from_slice(&0x88b5u16.to_be_bytes());
            plain.extend_from_slice(&[0x5a; 60]);
            let protected = dev::macsec_encrypt(&d, &plain).map_err(|_| "encrypt")?;
            crate::iface::netdev_rx_handler_register(&d.name, probe).map_err(|_| "probe")?;
            PROBE.lock().clear();
            let meta = crate::RxMeta {
                csum_l4: true,
                csum_level: Some(0),
                rx_hash: 77,
                rx_hash_type: crate::RxHashType::L4,
                ..crate::RxMeta::default()
            };
            let snap = crate::iface::lookup(&lower.name).ok_or("lower")?;
            crate::rx_core::netif_receive_skb_core(
                Some(&snap),
                Some(&snap.name),
                0,
                &protected,
                &meta,
                Some(3),
            );
            crate::iface::netdev_rx_handler_unregister(&d.name);
            let seen = PROBE.lock().clone();
            match seen.as_slice() {
                [(Some(3), m, len)]
                    if *len == plain.len()
                        && m.rx_hash == 77
                        && m.rx_hash_type == crate::RxHashType::L4
                        && !m.csum_unnecessary() =>
                {
                    Ok(())
                }
                [] => Err("decrypted frame not delivered on the MACsec device"),
                _ => Err("queue / hash / checksum state differ"),
            }
        })();
        dev::macsec_dellink(&d);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_rx_keeps_queue_resets_csum);

/// An offload whose device marks the frames it decrypted
/// (`ops->rx_uses_md_dst`).
#[derive(Debug)]
struct MdDst;
impl MacsecOffload for MdDst {
    fn dev_open(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn dev_stop(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn add_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn del_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn add_rxsc(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn del_rxsc(&self, _: &MacsecContext<'_>) -> Result<()> {
        Ok(())
    }
    fn rx_uses_md_dst(&self) -> bool {
        true
    }
}

/// `handle_not_macsec` with `rx_uses_md_dst`: a frame without a
/// `METADATA_MACSEC` dst is not diverted, even to the SecY's own address;
/// one whose dst names no RX SC of the SecY neither; one whose dst names
/// its RX SC goes to the MACsec device (`RX_HANDLER_ANOTHER`).
fn smoke_macsec_metadata_dst_diverts() -> TestResult {
    use crate::iface::RxHandlerResult::{Consumed, Pass};
    let lower = Lower::new(0x5E54, [2, 0x5e, 5, 0, 0, 5], CTAG_FILTER, CTAG_FILTER);
    set_macsec_offload(&lower.name, Arc::new(MdDst));
    let r = (|| {
        let d = newlink(&lower, offload(OffloadKind::Mac)).map_err(|_| "newlink")?;
        let r = (|| {
            let peer = make_sci([2, 0x5e, 5, 0, 0, 9], 1);
            dev::macsec_add_rxsc(&d, peer, None).map_err(|_| "rxsc")?;
            dev::dev_change_up(&d, true).map_err(|_| "open")?;
            crate::iface::netdev_rx_handler_register(&d.name, probe).map_err(|_| "probe")?;
            PROBE.lock().clear();
            let mac = crate::iface::lookup(&d.name).ok_or("dev")?.mac;
            let mut plain = Vec::from(mac);
            plain.extend_from_slice(&[2, 0x5e, 5, 0, 0, 9]);
            plain.extend_from_slice(&0x88b5u16.to_be_bytes());
            plain.extend_from_slice(&[0x5a; 50]);
            let snap = crate::iface::lookup(&lower.name).ok_or("lower")?;
            let meta = crate::RxMeta::default();
            let rx = |f: &[u8]| {
                let mut f = f.to_vec();
                dev::macsec_handle_frame(&snap, &mut f, &meta, Some(1))
            };
            let unmarked = rx(&plain);
            let other = netif_receive_with_md_dst(make_sci([2, 0, 0, 0, 0, 1], 1), || rx(&plain));
            let none_yet = PROBE.lock().is_empty();
            let marked = netif_receive_with_md_dst(peer, || rx(&plain));
            let after = super::rx_md_dst();
            crate::iface::netdev_rx_handler_unregister(&d.name);
            let seen = PROBE.lock().clone();
            if unmarked != Pass(None) || other != Pass(None) || !none_yet {
                return Err("a frame without the SecY's metadata dst was diverted");
            }
            if marked != Consumed || seen.len() != 1 || seen[0].0 != Some(1) || after.is_some() {
                return Err("a frame with the SecY's metadata dst was not diverted");
            }
            Ok(())
        })();
        dev::macsec_dellink(&d);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_metadata_dst_diverts);

fn genl_in(net_ns_id: u64, cmd: u8, attrs: &[u8], dump: bool) -> Vec<Vec<u8>> {
    super::genl::ensure_registered();
    let mut p = alloc::vec![cmd, MACSEC_GENL_VERSION, 0, 0];
    p.extend_from_slice(attrs);
    let flags: u16 = 1 | if dump { 0x300 } else { 4 };
    let mut m = Vec::new();
    m.extend_from_slice(&((16 + p.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&MACSEC_GENL_ID.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&9u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&p);
    crate::netlink_generic::build_replies_with_context(
        &m,
        Default::default(),
        crate::netlink_generic::RequestContext {
            net_ns_id,
            init_net_admin: true,
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}

/// The `MACSEC_ATTR_IFINDEX` and nlmsg flags of each `GET_TXSC` dump
/// message, and the flags of its `NLMSG_DONE`.
fn dumped(replies: &[Vec<u8>]) -> (Vec<(u32, u16)>, Option<u16>) {
    let mut msgs = Vec::new();
    let mut done = None;
    for r in replies {
        let kind = u16::from_ne_bytes([r[4], r[5]]);
        let flags = u16::from_ne_bytes([r[6], r[7]]);
        if kind == 3 {
            done = Some(flags);
        } else if kind == MACSEC_GENL_ID && r.len() >= 28 {
            // nlmsghdr, genlmsghdr, then MACSEC_ATTR_IFINDEX first.
            let ifindex = u32::from_ne_bytes([r[24], r[25], r[26], r[27]]);
            msgs.push((ifindex, flags));
        }
    }
    (msgs, done)
}

fn bump_generation() {
    // A device created and deleted between two passes moves
    // `macsec_generation` (`macsec_newlink`, `macsec_dellink`).
    if let Some(d) = dev::all().first() {
        if let Some(real) = crate::iface::lookup(&d.real_dev) {
            if let Ok(n) = dev::macsec_newlink(
                &NewLink {
                    name: Some("msw5x"),
                    link: Some(real.ifindex),
                    address: Some([2, 0x5e, 5, 0, 0x77, 1]),
                    net_ns_id: 0,
                },
                Some(&LinkData {
                    port: Some(77),
                    ..LinkData::default()
                }),
            ) {
                if let Some(x) = dev::by_name(&n) {
                    dev::macsec_dellink(&x);
                }
            }
        }
    }
}

/// `macsec_dump_txsc` over several dump skbs: every SecY once, in device
/// order, resuming at `cb->args[0]`; nothing marked while the generation
/// holds; a change between two passes marks the next message and
/// `NLMSG_DONE` with `NLM_F_DUMP_INTR` (`genl_dump_check_consistent`,
/// `nl_dump_check_consistent`).
fn smoke_macsec_genl_dump_continues() -> TestResult {
    const NLM_F_MULTI: u16 = 2;
    const NLM_F_DUMP_INTR: u16 = 0x10;
    let lower = Lower::new(0x5E55, [2, 0x5e, 5, 0, 0, 6], CTAG_FILTER, CTAG_FILTER);
    let r = (|| {
        let mut devs = Vec::new();
        for port in 1..=3u16 {
            let d = newlink(
                &lower,
                LinkData {
                    port: Some(port),
                    ..LinkData::default()
                },
            )
            .map_err(|_| "newlink")?;
            devs.push(d);
        }
        let r = (|| {
            let want: Vec<u32> = dev::all().iter().map(|d| d.ifindex()).collect();
            // One SecY message per skb.
            crate::netlink_generic::__dump_test_knobs(Some(400), None);
            let (msgs, done) = dumped(&genl_in(0, MACSEC_CMD_GET_TXSC, &[], true));
            let ids: Vec<u32> = msgs.iter().map(|m| m.0).collect();
            if ids != want || msgs.iter().any(|m| m.1 != NLM_F_MULTI) || done != Some(NLM_F_MULTI) {
                return Err("a multi-skb dump differs from a single one");
            }
            crate::netlink_generic::__dump_test_knobs(Some(400), Some(bump_generation));
            let (msgs, done) = dumped(&genl_in(0, MACSEC_CMD_GET_TXSC, &[], true));
            crate::netlink_generic::__dump_test_knobs(None, None);
            let flags: Vec<u16> = msgs.iter().map(|m| m.1).collect();
            let intr = NLM_F_MULTI | NLM_F_DUMP_INTR;
            if msgs.len() != want.len()
                || flags[0] != NLM_F_MULTI
                || flags[1..].iter().any(|f| *f != intr)
                || done != Some(intr)
            {
                return Err("a generation change between passes was not flagged");
            }
            Ok(())
        })();
        crate::netlink_generic::__dump_test_knobs(None, None);
        for d in devs {
            dev::macsec_dellink(&d);
        }
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_genl_dump_continues);

/// `macsec_start_xmit` keeps the skb: `skb->priority` and the recorded
/// queue reach the lower device with the frame, protected or not.
fn smoke_macsec_tx_keeps_priority_and_queue() -> TestResult {
    let lower = Lower::new(0x5E57, [2, 0x5e, 5, 0, 0, 8], CTAG_FILTER, CTAG_FILTER);
    let r = (|| {
        let d = newlink(
            &lower,
            LinkData {
                protect: Some(false),
                ..LinkData::default()
            },
        )
        .map_err(|_| "newlink")?;
        let r = (|| {
            dev::dev_change_up(&d, true).map_err(|_| "open")?;
            LOWER_INFO.lock().clear();
            let mut frame = alloc::vec![0xffu8; 6];
            frame.extend_from_slice(&[2, 0x5e, 5, 0, 0, 8]);
            frame.extend_from_slice(&0x88b5u16.to_be_bytes());
            frame.extend_from_slice(&[0x5a; 50]);
            let info = crate::iface::TxSkbInfo {
                priority: 6,
                rx_queue: Some(1),
                edt_ns: 0,
                ..Default::default()
            };
            let ndev = crate::iface::lookup(&d.name).ok_or("dev")?;
            ndev.xmit_meta_info(&frame, crate::TxMeta::plain(), info)
                .map_err(|_| "xmit")?;
            let seen: Vec<_> = LOWER_INFO
                .lock()
                .iter()
                .filter(|(c, _)| *c == 0x5E57)
                .map(|(_, i)| *i)
                .collect();
            if seen != [info] {
                return Err("skb->priority / the queue did not reach the lower device");
            }
            Ok(())
        })();
        dev::macsec_dellink(&d);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_tx_keeps_priority_and_queue);

/// The first `NLMSG_ERROR`'s errno (0: ACK), `None` without one.
fn ack(replies: &[Vec<u8>]) -> Option<i32> {
    replies.iter().find_map(|r| {
        (r.len() >= 20 && u16::from_ne_bytes([r[4], r[5]]) == 2)
            .then(|| -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]))
    })
}

fn mk_in(lower: &Lower, ns: u64, offload: OffloadKind, port: u16) -> Result<String> {
    dev::macsec_newlink(
        &NewLink {
            name: None,
            link: Some(lower.ifindex()),
            address: None,
            net_ns_id: ns,
        },
        Some(&LinkData {
            offload: Some(offload as u8),
            port: Some(port),
            ..LinkData::default()
        }),
    )
}

/// Namespaces: a MACsec device is created in the sender's namespace on a
/// real device of that namespace; the genl family reaches it only from
/// there (`get_dev_from_nl`'s `__dev_get_by_index(net, ...)`) and dumps
/// only that namespace's devices; a real device that moves takes its
/// MACsec devices with it (`macsec_notify(NETDEV_UNREGISTER)`);
/// `macsec_changelink_check_netns`: with the MACsec device moved away from
/// its real device, a change that reaches the real device's driver is
/// -EPERM, a local one of a software SecY is not.
fn smoke_macsec_netns() -> TestResult {
    const NS: u64 = 0x5e5e_0001;
    let lower = Lower::new(0x5E56, [2, 0x5e, 5, 0, 0, 7], CTAG_FILTER, CTAG_FILTER);
    set_macsec_offload(&lower.name, Arc::new(Accept));
    let r = (|| {
        crate::iface::dev_change_net_namespace(&lower.name, NS).map_err(|_| "move lower")?;
        let sw = mk_in(&lower, NS, OffloadKind::Off, 1).map_err(|_| "newlink in NS")?;
        let swd = dev::by_name(&sw).ok_or("sw")?;
        if crate::iface::lookup(&sw).map(|d| d.net_ns_id) != Some(NS) {
            return Err("MACsec device not in the sender's namespace");
        }
        let mut a = super::genl::Attrs::default();
        a.u32(MACSEC_ATTR_IFINDEX, swd.ifindex());
        let mut rx = super::genl::Attrs::default();
        rx.sci(MACSEC_RXSC_ATTR_SCI, make_sci([2, 0, 0, 0, 0, 3], 1));
        a.nest(MACSEC_ATTR_RXSC_CONFIG, rx);
        if ack(&genl_in(0, MACSEC_CMD_ADD_RXSC, &a.0, false)) != Some(19)
            || ack(&genl_in(NS, MACSEC_CMD_ADD_RXSC, &a.0, false)) != Some(0)
        {
            return Err("genl reached a device outside the sender's namespace");
        }
        let (in_ns, _) = dumped(&genl_in(NS, MACSEC_CMD_GET_TXSC, &[], true));
        let (in_init, _) = dumped(&genl_in(0, MACSEC_CMD_GET_TXSC, &[], true));
        let has = |m: &[(u32, u16)], i: u32| m.iter().any(|x| x.0 == i);
        if !has(&in_ns, swd.ifindex()) || has(&in_init, swd.ifindex()) {
            return Err("the dump crossed namespaces");
        }
        // The real device moves back: its MACsec device goes.
        crate::iface::dev_change_net_namespace(&lower.name, 0).map_err(|_| "move back")?;
        if dev::by_name(&sw).is_some() || crate::iface::lookup(&sw).is_some() {
            return Err("a moved real device kept its MACsec device");
        }
        // MACsec devices moved away from their real device.
        let sw = mk_in(&lower, 0, OffloadKind::Off, 2).map_err(|_| "sw")?;
        let hw = mk_in(&lower, 0, OffloadKind::Mac, 3).map_err(|_| "hw")?;
        let r = (|| {
            let (swd, hwd) = (
                dev::by_name(&sw).ok_or("sw")?,
                dev::by_name(&hw).ok_or("hw")?,
            );
            for n in [&sw, &hw] {
                crate::iface::dev_change_net_namespace(n, NS).map_err(|_| "move macsec")?;
            }
            let local = LinkData {
                encrypt: Some(true),
                ..LinkData::default()
            };
            let to_hw = LinkData {
                offload: Some(OffloadKind::Mac as u8),
                ..LinkData::default()
            };
            if dev::macsec_changelink(&swd, Some(&local)).is_err()
                || dev::macsec_changelink(&swd, Some(&to_hw)) != Err(1)
                || dev::macsec_changelink(&hwd, Some(&local)) != Err(1)
            {
                return Err("macsec_changelink_check_netns differs");
            }
            Ok(())
        })();
        for n in [&sw, &hw] {
            if let Some(d) = dev::by_name(n) {
                dev::macsec_dellink(&d);
            }
        }
        r
    })();
    let _ = crate::iface::dev_change_net_namespace(&lower.name, 0);
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_netns);

/// A receive mode set while somebody else holds rtnl does not wait for it, as
/// it may come from a poll pass that the holder waits for: the lower device
/// gets it once rtnl is free.
fn smoke_macsec_rx_mode_does_not_wait_for_rtnl() -> TestResult {
    const GROUP: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x79];
    let lower = Lower::new(0x5E5F, [2, 0x5e, 5, 0, 0, 0x5f], 0, 0);
    let has_group = |ifindex: u32| {
        let addrs = crate::iface::dev_hw_addrs(0, ifindex);
        addrs.iter().any(|a| a.addr == GROUP)
    };
    let r = (|| {
        crate::iface::set_link_state(&lower.name, true);
        let d = newlink(&lower, LinkData::default()).map_err(|_| "newlink")?;
        let r = (|| {
            dev::dev_change_up(&d, true).map_err(|_| "macsec up")?;
            let other = crate::rtnl::__lock_as_other_for_test().ok_or("rtnl is taken")?;
            let set = crate::iface::dev_hw_addr_add(0, d.ifindex(), GROUP, false);
            let early = has_group(lower.ifindex());
            drop(other);
            if set.is_err() || !has_group(d.ifindex()) {
                return Err("the group address was refused while rtnl was taken");
            }
            if early {
                return Err("the lower device was changed without rtnl");
            }
            if !crate::rx_mode::__run_for_test() || !has_group(lower.ifindex()) {
                return Err("the lower device did not get the group address");
            }
            Ok(())
        })();
        dev::macsec_dellink(&d);
        if r.is_ok() && has_group(lower.ifindex()) {
            return Err("the lower device kept the group address");
        }
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_rx_mode_does_not_wait_for_rtnl);

/// A lower device in the middle of another change gets the MACsec device's
/// receive mode later and keeps nothing after the MACsec device went down;
/// the groups go down again when it comes up.
fn smoke_macsec_busy_lower_gets_the_rx_mode_later() -> TestResult {
    const GROUP: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x7b];
    let lower = Lower::new(0x5E60, [2, 0x5e, 5, 0, 0, 0x60], 0, 0);
    let index = lower.ifindex();
    let has_group = || {
        let addrs = crate::iface::dev_hw_addrs(0, index);
        addrs.iter().any(|a| a.addr == GROUP)
    };
    let r = (|| {
        crate::iface::set_link_state(&lower.name, true);
        let d = newlink(&lower, LinkData::default()).map_err(|_| "newlink")?;
        let driver = TcbArc::new(crate::rx_mode::BusyDriver::default());
        crate::iface::set_device_control(&lower.name, driver.clone());
        // The lower device refused once, and got the mode after that.
        let passed_on =
            || driver.0.load(Ordering::Relaxed) == 0 && crate::rx_mode::__run_for_test();
        let r = (|| {
            dev::dev_change_up(&d, true).map_err(|_| "macsec up")?;
            driver.0.store(1, Ordering::Relaxed);
            crate::iface::dev_hw_addr_add(0, d.ifindex(), GROUP, false).map_err(|_| "join")?;
            if !passed_on() || !has_group() {
                return Err("a busy lower device did not get the group later");
            }
            driver.0.store(1, Ordering::Relaxed);
            crate::iface::dev_hw_addr_del(0, d.ifindex(), GROUP, false).map_err(|_| "leave")?;
            if !passed_on() || has_group() {
                return Err("a busy lower device kept the group");
            }
            crate::iface::dev_hw_addr_add(0, d.ifindex(), GROUP, false).map_err(|_| "again")?;
            if !passed_on() || !has_group() {
                return Err("the lower device did not get the group again");
            }
            driver.0.store(2, Ordering::Relaxed);
            dev::dev_change_up(&d, false).map_err(|_| "macsec down")?;
            let left = crate::iface::dev_hw_addrs(0, index);
            if has_group() || left.iter().any(|a| a.unicast) {
                return Err("a busy lower device kept addresses of a closed device");
            }
            dev::dev_change_up(&d, true).map_err(|_| "macsec up again")?;
            if !passed_on() || !has_group() {
                return Err("the group did not go down with the open");
            }
            Ok(())
        })();
        dev::macsec_dellink(&d);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_busy_lower_gets_the_rx_mode_later);
