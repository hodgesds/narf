// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The MACsec net device (Linux `drivers/net/macsec.c`): device life
//! cycle (`macsec_newlink`, `macsec_changelink`, `macsec_dellink`,
//! `macsec_dev_open` / `_stop`, `macsec_change_mtu`,
//! `macsec_set_mac_address`, `macsec_dev_change_rx_flags`,
//! `macsec_dev_set_rx_mode`), the SC / SA requests the generic-netlink
//! family and [`super::OffloadedSecY`] make (`macsec_add_rxsc` ...
//! `macsec_upd_offload`), the statistics (`get_*_stats`), the software
//! datapath (`macsec_start_xmit` / `macsec_encrypt`, `macsec_handle_frame`
//! / `handle_not_macsec` / `macsec_decrypt` / `macsec_post_decrypt`) and
//! the offload binding (`macsec_check_offload`, `macsec_get_ops`,
//! `macsec_offload`, `macsec_update_offload`).
//!
//! ## NARF shape
//!
//! * `rtnl_lock` is [`crate::rtnl::rtnl_lock`]: every configuration path
//!   holds it while it changes a SecY and calls the offload. The SecY tree itself sits under
//!   its device's leaf lock (`MacsecDev::secy`), which the datapath and
//!   offloads take only briefly and never across a call out. A receive mode
//!   may come from the receive path and does not wait for rtnl: it goes to
//!   the lower device at once or, while somebody else has it, from a work
//!   ([`crate::rx_mode`]).
//! * GCM runs synchronously (`crypto_aead_encrypt` never returns
//!   -EINPROGRESS), so `macsec_encrypt_done` / `macsec_decrypt_done` are
//!   the inline continuations.
//! * The lower device's `rx_handler` is [`crate::iface::netdev_rx_handler_register`];
//!   a frame "delivered on the MACsec port" is received again on the
//!   MACsec device with its skb fields and RX queue: a decrypted one
//!   through the device's GRO (`gro_cells_receive`), a clone or a frame
//!   an offload decrypted without GRO (`__netif_rx`, `RX_HANDLER_ANOTHER`).
//! * The device is an upper device of the lower one
//!   ([`crate::netdev_adj::netdev_upper_dev_link`]).
//! * The `METADATA_MACSEC` dst a driver puts on a frame it decrypted
//!   ([`super::netif_receive_with_md_dst`]) steers it in `handle_not_macsec`.
//! * Linux-only pieces with no NARF counterpart: the transmit side of the
//!   `METADATA_MACSEC` dst (no driver here reads it), the PHY
//!   offload (`phydev->macsec_ops`; `offload phy` is -EOPNOTSUPP as for a
//!   PHY without ops).
//! * Namespaces: a device is created with a real device of the sender's
//!   namespace or of the one that IFLA_LINK_NETNSID names;
//!   the genl family reaches only the sender's namespace's devices; a real
//!   device moved to another namespace takes its MACsec devices with it
//!   (`macsec_notify(NETDEV_UNREGISTER)`); a changelink that reaches the
//!   real device's driver across namespaces is refused
//!   (`macsec_changelink_check_netns`). LINUX-GAP: the rtnl link ops carry
//!   no sender credentials, so CAP_NET_ADMIN over the real device's
//!   namespace is never assumed (`rtnl_dev_link_net_capable` would allow
//!   it); a device created in another namespace is registered in the
//!   initial one and moved (NETDEV_UNREGISTER / NETDEV_REGISTER there).
use super::*;
use crate::rx_mode::{note_result, retry_busy};
use alloc::boxed::Box;
use core::sync::atomic::AtomicU8;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

/// The MACsec core's `rtnl_lock()`: the shared [`crate::rtnl`] lock, which
/// does not mask interrupts, so the offload ops and `iface` calls made
/// under it may wait on the hardware.
pub(crate) use crate::rtnl::rtnl_lock;

/// `MACSEC_TAG_LEN`: the SecTAG without the optional SCI.
pub const MACSEC_TAG_LEN: usize = 6;
/// `MIN_NON_SHORT_LEN` (IEEE 802.1AE-2006 9.7).
pub const MIN_NON_SHORT_LEN: usize = 48;
const ETH_HLEN: usize = 14;
const ETH_ALEN: usize = 6;
/// `MACSEC_NEEDED_HEADROOM` / `MACSEC_NEEDED_TAILROOM`.
pub const MACSEC_NEEDED_HEADROOM: usize = macsec_extra_len(true);
pub const MACSEC_NEEDED_TAILROOM: usize = MACSEC_STD_ICV_LEN as usize;

const ENOMEM: i32 = 12;
const ENOENT: i32 = 2;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const ENOLINK: i32 = 67;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;

/// `macsec_sectag_len`.
pub const fn macsec_sectag_len(sci_present: bool) -> usize {
    MACSEC_TAG_LEN + if sci_present { MACSEC_SCI_LEN } else { 0 }
}
/// `macsec_hdr_len`.
pub const fn macsec_hdr_len(sci_present: bool) -> usize {
    macsec_sectag_len(sci_present) + ETH_HLEN
}
/// `macsec_extra_len`.
pub const fn macsec_extra_len(sci_present: bool) -> usize {
    macsec_sectag_len(sci_present) + 2
}

/// `pn_same_half`.
const fn pn_same_half(pn1: u32, pn2: u32) -> bool {
    (pn1 >> 31) ^ (pn2 >> 31) == 0
}

/// `struct pcpu_secy_stats` (`struct macsec_dev_stats`, summed).
#[derive(Debug, Default)]
struct SecyCounters {
    out_pkts_untagged: AtomicU64,
    in_pkts_untagged: AtomicU64,
    out_pkts_too_long: AtomicU64,
    in_pkts_no_tag: AtomicU64,
    in_pkts_bad_tag: AtomicU64,
    in_pkts_unknown_sci: AtomicU64,
    in_pkts_no_sci: AtomicU64,
    in_pkts_overrun: AtomicU64,
}

/// The device flags and address lists `macsec_dev_change_rx_flags` /
/// `macsec_dev_set_rx_mode` mirror onto the lower device.
#[derive(Debug, Default)]
struct RxMode {
    mtu: u32,
    mac: [u8; 6],
    promisc: bool,
    allmulti: bool,
    /// `dev_uc_sync` / `dev_mc_sync`: what this device put on the lower
    /// device's lists.
    synced: TcbVec<crate::iface::HwAddr>,
}

/// `struct macsec_dev`.
#[derive(Debug)]
pub struct MacsecDev {
    pub(crate) uid: DevUid,
    pub(crate) name: narf_lib::tcb_arena::TcbString,
    /// `macsec->real_dev`.
    pub(crate) real_dev: narf_lib::tcb_arena::TcbString,
    pub(crate) real_uid: DevUid,
    offload: AtomicU8,
    /// `netif_running(dev)` (`__LINK_STATE_START`).
    running: AtomicBool,
    pub(crate) dead: AtomicBool,
    /// The VLAN ids registered on this device left the lower device when
    /// it was deleted ([`common_dellink_locked`]); a later
    /// `ndo_vlan_rx_kill_vid` has nothing to release.
    vids_released: AtomicBool,
    /// `macsec->secy`.
    pub(crate) secy: IrqSafeSpinLock<SecY>,
    stats: SecyCounters,
    rx_mode: IrqSafeSpinLock<RxMode>,
}

impl MacsecDev {
    /// The device's number in its network namespace; 0 once it is gone.
    pub(crate) fn ifindex(&self) -> u32 {
        crate::iface::lookup_uid(self.uid).map_or(0, |dev| dev.ifindex)
    }
    /// The network namespace and the number there of the lower device; 0, which
    /// is no number, once it is gone.
    fn real_index(&self) -> (u64, u32) {
        crate::iface::lookup_uid(self.real_uid).map_or((0, 0), |r| (r.net_ns_id, r.ifindex))
    }
    pub(crate) fn running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
    pub(crate) fn offload(&self) -> OffloadKind {
        OffloadKind::from_u8(self.offload.load(Ordering::Acquire)).unwrap_or_default()
    }
    /// `macsec_is_offloaded`.
    pub(crate) fn is_offloaded(&self) -> bool {
        matches!(self.offload(), OffloadKind::Mac | OffloadKind::Phy)
    }
    fn handle(dev: &TcbArc<Self>) -> SecYHandle {
        SecYHandle(dev.clone())
    }
}

/// Every MACsec device, in creation order (`for_each_netdev` order); a
/// lower device's `rxd->secys` is its devices in this order.
static DEVS: IrqSafeSpinLock<TcbVec<TcbArc<MacsecDev>>> = IrqSafeSpinLock::new(TcbVec::new());
/// `macsec_generation`.
static GENERATION: AtomicU32 = AtomicU32::new(1);

pub(crate) fn by_uid(uid: DevUid) -> Option<TcbArc<MacsecDev>> {
    DEVS.lock().iter().find(|d| d.uid == uid).cloned()
}
pub(crate) fn by_name(name: &str) -> Option<TcbArc<MacsecDev>> {
    DEVS.lock().iter().find(|d| d.name == name).cloned()
}
/// `macsec_data_rcu(real_dev)->secys`.
fn secys_on(real_dev: &str) -> Vec<TcbArc<MacsecDev>> {
    narf_lib::sync::snapshot_pre_reserved(
        || DEVS.lock(),
        |devs| devs.iter().filter(|d| d.real_dev == real_dev).count(),
        |devs, secys| secys.extend(devs.iter().filter(|d| d.real_dev == real_dev).cloned()),
    )
}
/// Every MACsec device, in creation order (tests).
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn all() -> Vec<TcbArc<MacsecDev>> {
    DEVS.lock().iter().cloned().collect()
}
/// `macsec_generation` (the dump's `cb->seq`).
pub fn generation() -> u32 {
    GENERATION.load(Ordering::Acquire)
}
/// `netif_is_macsec(dev)`.
pub fn netif_is_macsec(name: &str) -> bool {
    by_name(name).is_some()
}

// ── offload binding ─────────────────────────────────────────────────

// `netdev_features_t` bits (`NETIF_F_*_BIT`) the MACsec device looks at.
const NETIF_F_SG: u64 = 1 << 0;
const NETIF_F_HIGHDMA: u64 = 1 << 5;
const NETIF_F_FRAGLIST: u64 = 1 << 6;
const NETIF_F_HW_VLAN_CTAG_FILTER: u64 = 1 << 9;
const NETIF_F_LRO: u64 = 1 << 15;
const NETIF_F_RXHASH: u64 = 1 << 39;
const NETIF_F_HW_VLAN_STAG_FILTER: u64 = 1 << 47;
const NETIF_F_HW_MACSEC: u64 = 1 << 58;
/// `MACSEC_FEATURES`, the driver-owned part (the checksum / TSO / GRO
/// bits are the frame contract's, see [`netdev_update_features`]).
const MACSEC_FEATURES: u64 = NETIF_F_SG
    | NETIF_F_HIGHDMA
    | NETIF_F_FRAGLIST
    | NETIF_F_HW_VLAN_STAG_FILTER
    | NETIF_F_HW_VLAN_CTAG_FILTER;
/// `MACSEC_OFFLOAD_FEATURES`, the driver-owned part.
const MACSEC_OFFLOAD_FEATURES: u64 = MACSEC_FEATURES | NETIF_F_LRO | NETIF_F_RXHASH;

/// `real_dev->features & NETIF_F_HW_MACSEC`. A driver that makes the bit
/// toggleable (in its `hw_features`, [`crate::iface::set_hw_features`])
/// has it while it is active (`ethtool -K <dev> macsec-hw-offload`). One
/// that sets it in `features` only, fixed on (Atlantic's
/// `aq_macsec_init`), has it whenever its ops are registered: NARF's
/// feature set has no fixed-on driver bit, so [`set_macsec_offload`]
/// stands for it there.
fn netif_f_hw_macsec(real_dev: &str) -> bool {
    crate::iface::with_features(real_dev, |e| {
        hw_macsec_on(e.driver_hw_features, e.driver_features)
    })
    .unwrap_or(false)
}

/// [`netif_f_hw_macsec`] of the lower device's feature words
/// (`hw_features`, `features`).
fn hw_macsec_on(hw_features: u64, features: u64) -> bool {
    hw_features & NETIF_F_HW_MACSEC == 0 || features & NETIF_F_HW_MACSEC != 0
}

/// `macsec_check_offload`: MAC offload needs `NETIF_F_HW_MACSEC` and the
/// lower device's `macsec_ops`; PHY offload needs `phydev->macsec_ops`,
/// which NARF (no PHY layer) never has.
fn macsec_check_offload(offload: OffloadKind, real_dev: &str) -> bool {
    match offload {
        OffloadKind::Mac => netif_f_hw_macsec(real_dev) && macsec_offload(real_dev).is_some(),
        _ => false,
    }
}
/// `__macsec_get_ops`.
fn get_ops_for(offload: OffloadKind, real_dev: &str) -> Option<Arc<dyn MacsecOffload>> {
    match offload {
        OffloadKind::Mac => macsec_offload(real_dev),
        _ => None,
    }
}
/// `macsec_get_ops`.
fn macsec_get_ops(dev: &MacsecDev) -> Option<Arc<dyn MacsecOffload>> {
    let offload = dev.offload();
    if !macsec_check_offload(offload, &dev.real_dev) {
        return None;
    }
    get_ops_for(offload, &dev.real_dev)
}
/// [`macsec_get_ops`] while the lower device's NETDEV_UNREGISTER runs
/// (`gone`, its snapshot). Linux's `macsec_check_offload` reads
/// `macsec->real_dev->features` of the device being unregistered, which
/// `unlist_netdevice` already took off the lists; NARF's registry has
/// dropped its entry too, so the snapshot's feature words answer.
fn macsec_get_ops_in(
    dev: &MacsecDev,
    gone: Option<&crate::iface::NetIfaceSnapshot>,
) -> Option<Arc<dyn MacsecOffload>> {
    let Some(real) =
        gone.filter(|g| g.uid == dev.real_uid && g.name.as_str() == dev.real_dev.as_str())
    else {
        return macsec_get_ops(dev);
    };
    match dev.offload() {
        OffloadKind::Mac if hw_macsec_on(real.driver_hw_features, real.driver_features) => {
            macsec_offload(&dev.real_dev)
        }
        _ => None,
    }
}

/// Build the `struct macsec_context` of one op and run it
/// (`macsec_offload`; the PHY lock of a PHY offload does not exist here).
fn offload_call<R>(
    dev: &TcbArc<MacsecDev>,
    offload: OffloadKind,
    secy: &SecY,
    rx_sc: Option<&RxSc>,
    sa: SaContext<'_>,
    f: impl FnOnce(&MacsecContext<'_>) -> R,
) -> R {
    let handle = MacsecDev::handle(dev);
    let ctx = MacsecContext {
        iface: &dev.real_dev,
        offload,
        secy,
        rx_sc,
        sa,
        live: Some(&handle),
    };
    f(&ctx)
}

/// The SecY view an op is handed.
fn view(dev: &MacsecDev) -> SecY {
    dev.secy.lock().clone()
}

// ── device creation ─────────────────────────────────────────────────

/// What `macsec_newlink` needs from the rtnl request besides the
/// `IFLA_MACSEC_*` data.
pub(crate) struct NewLink<'a> {
    /// `IFLA_IFNAME`, or `None` for `"macsec%d"`.
    pub name: Option<&'a str>,
    /// `IFLA_LINK`.
    pub link: Option<u32>,
    /// `IFLA_ADDRESS`.
    pub address: Option<[u8; 6]>,
    /// The sender's network namespace, where `link` is.
    pub net_ns_id: u64,
}

/// The `IFLA_MACSEC_*` values of a request, already policy-checked.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LinkData {
    pub sci: Option<Sci>,
    pub port: Option<u16>,
    pub icv_len: Option<u8>,
    pub cipher_suite: Option<u64>,
    pub window: Option<u32>,
    pub encoding_sa: Option<u8>,
    pub encrypt: Option<bool>,
    pub protect: Option<bool>,
    pub inc_sci: Option<bool>,
    pub es: Option<bool>,
    pub scb: Option<bool>,
    pub replay_protect: Option<bool>,
    pub validation: Option<u8>,
    pub offload: Option<u8>,
}

/// `macsec_init_secy`.
fn macsec_init_secy(name: &str, mac: [u8; 6], sci: Sci, icv_len: u16) -> SecY {
    let mut secy = SecY::new(name, mac);
    secy.sci = sci;
    secy.icv_len = icv_len;
    secy
}

/// `macsec_changelink_common`.
fn macsec_changelink_common(secy: &mut SecY, data: &LinkData) -> Result<()> {
    if let Some(an) = data.encoding_sa {
        secy.tx_sc.encoding_sa = an;
        let tx_sa = secy.tx_sc.sa.get(usize::from(an)).and_then(Option::as_ref);
        secy.set_operational(tx_sa.is_some_and(TxSa::active));
    }
    if let Some(v) = data.encrypt {
        secy.tx_sc.encrypt = v;
    }
    if let Some(v) = data.protect {
        secy.protect_frames = v;
    }
    if let Some(v) = data.inc_sci {
        secy.tx_sc.send_sci = v;
    }
    if let Some(v) = data.es {
        secy.tx_sc.end_station = v;
    }
    if let Some(v) = data.scb {
        secy.tx_sc.scb = v;
    }
    if let Some(v) = data.replay_protect {
        secy.replay_protect = v;
    }
    if let Some(v) = data.validation.and_then(ValidationType::from_u8) {
        secy.validate_frames = v;
    }
    if let Some(cs) = data.cipher_suite {
        let (key_len, xpn) = match cs {
            MACSEC_CIPHER_ID_GCM_AES_128 | MACSEC_DEFAULT_CIPHER_ID => (MACSEC_KEY_LEN_128, false),
            MACSEC_CIPHER_ID_GCM_AES_256 => (MACSEC_KEY_LEN_256, false),
            MACSEC_CIPHER_ID_GCM_AES_XPN_128 => (MACSEC_KEY_LEN_128, true),
            MACSEC_CIPHER_ID_GCM_AES_XPN_256 => (MACSEC_KEY_LEN_256, true),
            _ => return Err(EINVAL),
        };
        secy.key_len = key_len;
        secy.xpn = xpn;
    }
    if let Some(window) = data.window {
        // IEEE 802.1AEbw-2013 10.7.8: the XPN maximum replay window.
        if secy.xpn && window > MACSEC_XPN_MAX_REPLAY_WINDOW {
            return Err(EINVAL);
        }
        secy.replay_window = window;
    }
    Ok(())
}

/// `macsec_validate_attr` (the policy itself is checked by the parser):
/// a non-default ICV length must be one `gcm(aes)` accepts, `send_sci`
/// excludes `end_station` / `scb` and they exclude each other, and
/// replay protection on needs a window.
pub(crate) fn macsec_validate_attr(data: Option<&LinkData>) -> Result<()> {
    let Some(data) = data else {
        return Ok(());
    };
    if let Some(icv_len) = data.icv_len {
        if u16::from(icv_len) != MACSEC_DEFAULT_ICV_LEN {
            super::icv_len_supported(u16::from(icv_len)).map_err(|_| EINVAL)?;
        }
    }
    let es = data.es.unwrap_or(false);
    let sci = data.inc_sci.unwrap_or(false);
    let scb = data.scb.unwrap_or(false);
    if (sci && (scb || es)) || (scb && es) {
        return Err(EINVAL);
    }
    if data.replay_protect == Some(true) && data.window.is_none() {
        return Err(EINVAL);
    }
    Ok(())
}

/// `macsec_newlink` (with `rtnl_newlink_create`'s naming and
/// `register_netdevice`). Returns the new device's name.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn macsec_newlink(req: &NewLink<'_>, data: Option<&LinkData>) -> Result<String> {
    macsec_newlink_at(req, data, 0, req.net_ns_id)
}

/// `macsec_newlink` for a device that must get ifindex `ifindex`
/// (`rtnl_newlink_create`'s `dev->ifindex = ifm->ifi_index`; 0: any) in the
/// network namespace `dev_net` (`dev_net(dev)`).
pub(crate) fn macsec_newlink_at(
    req: &NewLink<'_>,
    data: Option<&LinkData>,
    ifindex: u32,
    dev_net: u64,
) -> Result<String> {
    // `real_dev = __dev_get_by_index(link_net, ...)`.
    let link = req.link.ok_or(EINVAL)?;
    let real = crate::iface::by_index_in(req.net_ns_id, link).ok_or(ENODEV)?;
    let offload = data
        .and_then(|d| d.offload)
        .and_then(OffloadKind::from_u8)
        .unwrap_or(OffloadKind::Off);
    let _rtnl = rtnl_lock();
    newlink_locked(
        &real,
        req.name,
        req.address,
        data,
        None,
        offload,
        ifindex,
        dev_net,
    )
    .map(|d| String::from(d.name.as_str()))
}

/// [`super::OffloadedSecY::create`]: `macsec_newlink` for an in-kernel
/// caller that supplies the SecY configuration directly.
pub(crate) fn macsec_newlink_secy(
    real_dev: &str,
    secy: SecY,
    offload: OffloadKind,
) -> Result<SecYHandle> {
    let real = crate::iface::lookup(real_dev).ok_or(ENODEV)?;
    if !matches!(secy.key_len, MACSEC_KEY_LEN_128 | MACSEC_KEY_LEN_256) {
        return Err(EINVAL);
    }
    if usize::from(secy.tx_sc.encoding_sa) >= MACSEC_NUM_AN {
        return Err(EINVAL);
    }
    let name = secy.netdev.clone();
    let mac = secy.mac;
    let _rtnl = rtnl_lock();
    newlink_locked(
        &real,
        Some(&name),
        Some(mac),
        None,
        Some(secy),
        offload,
        0,
        real.net_ns_id,
    )
    .map(|d| MacsecDev::handle(&d))
}

#[allow(clippy::too_many_arguments)]
fn newlink_locked(
    real: &crate::iface::NetIfaceSnapshot,
    name: Option<&str>,
    address: Option<[u8; 6]>,
    data: Option<&LinkData>,
    preset: Option<SecY>,
    offload: OffloadKind,
    ifindex: u32,
    dev_net: u64,
) -> Result<TcbArc<MacsecDev>> {
    if real.hatype() != crate::raw_sock::ARPHRD_ETHER {
        return Err(EINVAL);
    }
    // "Check if the offloading mode is supported by the underlying layers".
    if offload != OffloadKind::Off && !macsec_check_offload(offload, &real.name) {
        return Err(EOPNOTSUPP);
    }
    // "send_sci must be set to true when transmit sci explicitly is set".
    if let Some(d) = data {
        if d.sci.is_some() && d.inc_sci == Some(false) {
            return Err(EINVAL);
        }
    }
    let icv_len = match &preset {
        Some(s) => s.icv_len,
        None => data
            .and_then(|d| d.icv_len)
            .map_or(MACSEC_DEFAULT_ICV_LEN, u16::from),
    };
    let mtu = real
        .mtu
        .saturating_sub(u32::from(icv_len) + macsec_extra_len(true) as u32);
    let handler = crate::iface::netdev_rx_handler(&real.name);
    if handler.is_some_and(|h| h as usize != macsec_handle_frame as usize) {
        return Err(EBUSY);
    }
    // `eth_hw_addr_inherit` when no IFLA_ADDRESS set one.
    let mac = address.filter(|a| *a != [0; 6]).unwrap_or(real.mac);
    let sci = match &preset {
        Some(s) => s.sci,
        None => match (data.and_then(|d| d.sci), data.and_then(|d| d.port)) {
            (Some(sci), _) => sci,
            (None, Some(port)) => make_sci(mac, port),
            (None, None) => MACSEC_UNDEF_SCI,
        },
    };
    let sci = if sci == MACSEC_UNDEF_SCI {
        make_sci(mac, MACSEC_PORT_ES)
    } else {
        sci
    };
    if handler.is_some()
        && secys_on(&real.name)
            .iter()
            .any(|d| d.secy.lock().sci == sci)
    {
        return Err(EBUSY);
    }
    let pattern = name.unwrap_or("macsec%d");
    let mut secy = match preset {
        Some(mut s) => {
            // The tree of an in-kernel caller's SecY is ignored: a new
            // device starts with none.
            s.tx_sc.sa = Default::default();
            s.rx_sc = Vec::new();
            s.n_rx_sc = 0;
            s.tx_sc.stats = Arc::default();
            s
        }
        None => macsec_init_secy(pattern, mac, sci, icv_len),
    };
    secy.mac = mac;
    secy.sci = sci;
    if let Some(d) = data {
        macsec_changelink_common(&mut secy, d)?;
    }

    ensure_notifier();
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    // register_netdevice.
    let name = crate::iface::try_register_with_context(
        dev_net,
        pattern,
        mac,
        token,
        macsec_xmit,
        ifindex,
    )?;
    crate::iface::set_send_info(&name, token, macsec_xmit_info);
    let uid = crate::iface::uid_of(&name).ok_or(ENOMEM)?;
    crate::iface::set_sw_netstats(&name, true);
    // `gro_cells_init`, and `register_netdevice`'s `NETIF_F_SOFT_FEATURES`
    // (`NETIF_F_GRO`), which `macsec_fix_features` keeps.
    crate::iface::set_software_gro(&name, true);
    crate::iface::set_mtu(&name, mtu);
    // `netdev_upper_dev_link(real_dev, dev)` right after
    // `register_netdevice`; a failure unregisters the device.
    let linked = crate::iface::lookup(&name)
        .ok_or(ENOMEM)
        .and_then(|me| crate::netdev_adj::netdev_upper_dev_link(real, &me));
    if let Err(e) = linked {
        crate::iface::unregister(&name);
        return Err(e);
    }
    secy.netdev = name.clone();
    secy.uid = uid;
    let dev = TcbArc::new(MacsecDev {
        uid,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        real_dev: narf_lib::tcb_arena::TcbString::copy_from_str(&real.name),
        real_uid: real.uid,
        offload: AtomicU8::new(offload as u8),
        running: AtomicBool::new(false),
        dead: AtomicBool::new(false),
        vids_released: AtomicBool::new(false),
        secy: IrqSafeSpinLock::new(secy),
        stats: SecyCounters::default(),
        rx_mode: IrqSafeSpinLock::new(RxMode {
            mtu,
            mac,
            ..RxMode::default()
        }),
    });
    narf_lib::sync::lock_with_spare(|| TOKENS.lock(), 1).push((token, uid));

    // "If h/w offloading is available, propagate to the device".
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops(&dev) {
            let secy = view(&dev);
            let r = offload_call(&dev, offload, &secy, None, SaContext::default(), |ctx| {
                ops.add_secy(ctx)
            });
            if let Err(e) = r {
                unregister_locked(&dev);
                return Err(e);
            }
        }
    }
    // register_macsec_dev.
    if let Err(e) = crate::iface::netdev_rx_handler_register(&real.name, macsec_handle_frame) {
        unregister_locked(&dev);
        return Err(e);
    }
    narf_lib::sync::lock_with_spare(|| DEVS.lock(), 1).push(dev.clone());
    netdev_update_features(&dev);
    crate::iface::set_ndo_open_stop(&name, macsec_open_stop);
    crate::iface::set_device_control(&name, TcbArc::new(MacsecControl { dev: dev.clone() }));
    // netif_stacked_transfer_operstate.
    crate::iface::starts_with_carrier(&name);
    crate::iface::set_link_metadata(&name, real.carrier, None, None);
    GENERATION.fetch_add(1, Ordering::AcqRel);
    Ok(dev)
}

/// The cookie of a device's transmit hook (its send path resolves the
/// device through it).
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);
static TOKENS: IrqSafeSpinLock<TcbVec<(u64, DevUid)>> = IrqSafeSpinLock::new(TcbVec::new());

/// `unregister_netdevice` of a device that never joined the list (after
/// `macsec_newlink`'s `unlink:` label).
fn unregister_locked(dev: &TcbArc<MacsecDev>) {
    dev.dead.store(true, Ordering::Release);
    TOKENS.lock().retain(|(_, d)| *d != dev.uid);
    macsec_unlink(dev, None);
    crate::iface::unregister(&dev.name);
}

/// `netdev_upper_dev_unlink(real_dev, dev)`. `gone` is the last snapshot of
/// a device `iface::unregister` already took out of the registry: the
/// lower device or this one.
fn macsec_unlink(dev: &MacsecDev, gone: Option<&crate::iface::NetIfaceSnapshot>) {
    let real = snapshot_of(dev.real_uid, gone);
    let me = snapshot_of(dev.uid, gone);
    if let (Some(real), Some(me)) = (real, me) {
        crate::netdev_adj::netdev_upper_dev_unlink(&real, &me);
    }
}

/// Device `uid` as it is, or as it was when it is `gone`. On the heap and
/// out of line: a snapshot is large, and [`macsec_unlink`] is on the kernel's
/// deepest call path.
#[inline(never)]
fn snapshot_of(
    uid: DevUid,
    gone: Option<&crate::iface::NetIfaceSnapshot>,
) -> Option<Box<crate::iface::NetIfaceSnapshot>> {
    match gone {
        Some(gone) if gone.uid == uid => Some(Box::new(gone.clone())),
        _ => crate::iface::lookup_uid(uid).map(Box::new),
    }
}

/// `macsec_inherit_tso_max` + `netdev_update_features` /
/// `macsec_fix_features`. The frame contract: an offloaded device takes
/// the lower device's checksum offloads and its TSO with the lower
/// `tso_max_size` (`netif_inherit_tso_max`; `MACSEC_OFFLOAD_FEATURES`
/// has `NETIF_F_CSUM_MASK`, `NETIF_F_RXCSUM` and `NETIF_F_GSO_SOFTWARE`
/// but no `NETIF_F_HW_VLAN_*_TX`, so no tag insertion); a software one has
/// none (no `NETIF_F_CSUM_MASK`, so `netdev_fix_features` drops its TSO
/// too, and the stack finishes every frame before it is encrypted). The
/// driver-owned bits: `hw_features = real_dev->hw_features &
/// MACSEC_OFFLOAD_FEATURES` (`macsec_dev_init`), `features &=
/// real_dev->features & (MACSEC_OFFLOAD_FEATURES or MACSEC_FEATURES)`.
fn netdev_update_features(dev: &MacsecDev) {
    let Some(real) = crate::iface::lookup(&dev.real_dev) else {
        return;
    };
    let offloaded = dev.is_offloaded();
    let offloads = if offloaded {
        crate::OffloadCapabilities {
            vlan_insert: false,
            ..real.offloads
        }
    } else {
        crate::OffloadCapabilities::default()
    };
    let (real_hw, real_active) =
        crate::iface::with_features(&dev.real_dev, |e| (e.driver_hw_features, e.driver_features))
            .unwrap_or((0, 0));
    let mask = if offloaded {
        MACSEC_OFFLOAD_FEATURES
    } else {
        MACSEC_FEATURES
    };
    crate::iface::set_offloads(&dev.name, offloads);
    let _ = crate::iface::set_hw_features(
        &dev.name,
        real_hw & MACSEC_OFFLOAD_FEATURES,
        real_active & mask,
    );
}

// ── changelink / dellink ────────────────────────────────────────────

/// `macsec_changelink`. `data` is `None` without `IFLA_INFO_DATA`.
pub(crate) fn macsec_changelink(dev: &TcbArc<MacsecDev>, data: Option<&LinkData>) -> Result<()> {
    let Some(data) = data else {
        return Ok(());
    };
    macsec_changelink_check_netns(dev, data, |_| false)?;
    if data.cipher_suite.is_some()
        || data.icv_len.is_some()
        || data.sci.is_some()
        || data.port.is_some()
    {
        return Err(EINVAL);
    }
    let _rtnl = rtnl_lock();
    changelink_locked(
        dev,
        |secy| macsec_changelink_common(secy, data),
        data.offload,
    )
}

/// `macsec_changelink_check_netns`: a change that reaches the real
/// device's driver (any change of an offloaded SecY, or one of the offload
/// state) needs CAP_NET_ADMIN over the real device's namespace when that is
/// not the MACsec device's (`rtnl_dev_link_net_capable`); `capable_in`
/// answers for a namespace. -EPERM otherwise.
fn macsec_changelink_check_netns(
    dev: &MacsecDev,
    data: &LinkData,
    capable_in: impl Fn(u64) -> bool,
) -> Result<()> {
    let reaches_real_dev = dev.is_offloaded()
        || data
            .offload
            .is_some_and(|o| OffloadKind::from_u8(o) != Some(dev.offload()));
    let ns = |uid: DevUid| crate::iface::lookup_uid(uid).map(|d| d.net_ns_id);
    let (mine, real) = (ns(dev.uid), ns(dev.real_uid));
    if !reaches_real_dev || mine == real || real.is_some_and(&capable_in) {
        return Ok(());
    }
    crate::netlink_route::link_ops::set_extack(
        "Changing a MACsec device whose real device is in another network namespace requires CAP_NET_ADMIN in that namespace",
    );
    Err(crate::netlink_route::EPERM)
}

/// [`super::OffloadedSecY::update_secy`]: `macsec_changelink` with the
/// configuration fields `macsec_changelink_common` may change taken from
/// `change` (the tree, the SCI, the cipher suite and the ICV length stay;
/// a change to one of the last three is -EINVAL as in Linux).
pub(crate) fn macsec_changelink_with(
    dev: &TcbArc<MacsecDev>,
    change: impl FnOnce(&mut SecY),
) -> Result<()> {
    let _rtnl = rtnl_lock();
    let old = view(dev);
    let mut new = old.clone();
    change(&mut new);
    if new.sci != old.sci
        || new.icv_len != old.icv_len
        || new.key_len != old.key_len
        || new.xpn != old.xpn
    {
        return Err(EINVAL);
    }
    let data = LinkData {
        encoding_sa: (new.tx_sc.encoding_sa != old.tx_sc.encoding_sa)
            .then_some(new.tx_sc.encoding_sa),
        encrypt: Some(new.tx_sc.encrypt),
        protect: Some(new.protect_frames),
        inc_sci: Some(new.tx_sc.send_sci),
        es: Some(new.tx_sc.end_station),
        scb: Some(new.tx_sc.scb),
        replay_protect: Some(new.replay_protect),
        validation: Some(new.validate_frames as u8),
        window: Some(new.replay_window),
        ..LinkData::default()
    };
    if usize::from(new.tx_sc.encoding_sa) >= MACSEC_NUM_AN {
        return Err(EINVAL);
    }
    changelink_locked(dev, |secy| macsec_changelink_common(secy, &data), None)
}

fn changelink_locked(
    dev: &TcbArc<MacsecDev>,
    common: impl FnOnce(&mut SecY) -> Result<()>,
    offload: Option<u8>,
) -> Result<()> {
    // "Keep a copy of unmodified secy and tx_sc, in case the offload
    // propagation fails".
    let saved = view(dev);
    let saved_oper = saved.operational();
    let restore = |dev: &MacsecDev| {
        let mut s = dev.secy.lock();
        let tree = core::mem::take(&mut s.rx_sc);
        let sas = core::mem::take(&mut s.tx_sc.sa);
        *s = saved.clone();
        s.rx_sc = tree;
        s.tx_sc.sa = sas;
        s.set_operational(saved_oper);
    };
    let r = {
        let mut s = dev.secy.lock();
        common(&mut s)
    };
    if let Err(e) = r {
        restore(dev);
        return Err(e);
    }
    let mut state_change = false;
    if let Some(offload) = offload.and_then(OffloadKind::from_u8) {
        if dev.offload() != offload {
            state_change = true;
            if let Err(e) = macsec_update_offload(dev, offload) {
                restore(dev);
                return Err(e);
            }
        }
    }
    if !state_change && dev.is_offloaded() {
        let Some(ops) = macsec_get_ops(dev) else {
            restore(dev);
            return Err(EOPNOTSUPP);
        };
        let secy = view(dev);
        let r = offload_call(
            dev,
            dev.offload(),
            &secy,
            None,
            SaContext::default(),
            |ctx| ops.upd_secy(ctx),
        );
        if let Err(e) = r {
            restore(dev);
            return Err(e);
        }
    }
    Ok(())
}

/// `macsec_dellink` (`macsec_common_dellink`, `macsec_del_dev`, the
/// queued `unregister_netdevice` and its `dev_close`).
pub(crate) fn macsec_dellink(dev: &TcbArc<MacsecDev>) {
    let _rtnl = rtnl_lock();
    common_dellink_locked(dev, None);
}

/// `macsec_common_dellink`; `gone` as for [`macsec_unlink`]. It and
/// [`crate::iface::unregister`] lead to each other for a device on top of this
/// one, so both are out of line and neither calls itself.
#[inline(never)]
fn common_dellink_locked(dev: &TcbArc<MacsecDev>, gone: Option<&crate::iface::NetIfaceSnapshot>) {
    if dev.dead.swap(true, Ordering::AcqRel) {
        return;
    }
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops_in(dev, gone) {
            let secy = view(dev);
            let _ = offload_call(
                dev,
                dev.offload(),
                &secy,
                None,
                SaContext::default(),
                |ctx| ops.del_secy(ctx),
            );
        }
    }
    DEVS.lock().retain(|d| !TcbArc::ptr_eq(d, dev));
    macsec_del_dev(dev);
    GENERATION.fetch_add(1, Ordering::AcqRel);
    // unregister_netdevice_many: `dev_close` (→ `macsec_dev_stop`) of a
    // running device, after `mdo_del_secy`.
    if dev.running.swap(false, Ordering::AcqRel) {
        macsec_dev_stop_locked(dev, gone);
    }
    // The VLAN devices on this one go with it (its NETDEV_UNREGISTER),
    // each releasing its VID, which an offloaded SecY releases on the
    // lower device (`macsec_vlan_rx_kill_vid`). NARF drops the device from
    // the registry before that notification, so the VIDs are released
    // here, once.
    release_vids(dev);
    TOKENS.lock().retain(|(_, d)| *d != dev.uid);
    macsec_unlink(dev, gone);
    crate::iface::unregister(&dev.name);
    if secys_on(&dev.real_dev).is_empty() {
        crate::iface::netdev_rx_handler_unregister(&dev.real_dev);
    }
}

/// The VLAN ids registered on a MACsec device leave its lower device
/// (`macsec_vlan_rx_kill_vid` for each, while still offloaded).
fn release_vids(dev: &MacsecDev) {
    if dev.is_offloaded() && !dev.vids_released.swap(true, Ordering::AcqRel) {
        for (proto, vid) in crate::iface::vlan_vids(&dev.name) {
            let bit = if proto == crate::iface::ETH_P_8021Q {
                NETIF_F_HW_VLAN_CTAG_FILTER
            } else {
                NETIF_F_HW_VLAN_STAG_FILTER
            };
            if crate::iface::active_features(&dev.name).is_some_and(|a| a & bit != 0) {
                let _ = crate::iface::vlan_vid_del(&dev.real_dev, proto, vid);
            }
        }
    }
}

/// `macsec_del_dev`: every RX SC and TX SA leaves the SecY, inactive.
fn macsec_del_dev(dev: &MacsecDev) {
    let mut s = dev.secy.lock();
    for sc in core::mem::take(&mut s.rx_sc) {
        free_rx_sc(&sc);
    }
    s.n_rx_sc = 0;
    for sa in s.tx_sc.sa.iter_mut() {
        if let Some(sa) = sa.take() {
            sa.set_active(false);
        }
    }
}

/// `free_rx_sc`: its SAs go inactive (`clear_rx_sa`).
fn free_rx_sc(sc: &RxSc) {
    for sa in sc.sa.iter().flatten() {
        sa.set_active(false);
    }
}

/// `macsec_notify(NETDEV_UNREGISTER)`, run by `iface::unregister` for
/// every interface: a lower device takes its MACsec devices with it; a
/// MACsec device unregistered directly leaves the core.
pub(crate) fn netdev_unregistered(gone: &crate::iface::NetIfaceSnapshot) {
    for dev in secys_on(&gone.name) {
        let _rtnl = rtnl_lock();
        common_dellink_locked(&dev, Some(gone));
    }
    if let Some(dev) = by_name(&gone.name) {
        let _rtnl = rtnl_lock();
        if !dev.dead.swap(true, Ordering::AcqRel) {
            DEVS.lock().retain(|d| !TcbArc::ptr_eq(d, &dev));
            macsec_del_dev(&dev);
            macsec_unlink(&dev, Some(gone));
            GENERATION.fetch_add(1, Ordering::AcqRel);
            if secys_on(&dev.real_dev).is_empty() {
                crate::iface::netdev_rx_handler_unregister(&dev.real_dev);
            }
        }
    }
}

/// `macsec_notifier`: `macsec_notify` on the netdev notifier chain.
static MACSEC_NOTIFIER: crate::netdev_notifier::NotifierBlock =
    crate::netdev_notifier::NotifierBlock {
        notifier_call: macsec_notify,
        priority: 0,
    };

/// `macsec_init`'s `register_netdevice_notifier(&macsec_notifier)`, on
/// the first device (idempotent).
fn ensure_notifier() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if !DONE.swap(true, Ordering::AcqRel) {
        let _ = crate::netdev_notifier::register_netdevice_notifier(&MACSEC_NOTIFIER);
    }
}

/// `is_macsec_master`.
fn is_macsec_master(name: &str) -> bool {
    crate::iface::netdev_rx_handler(name)
        .is_some_and(|h| h as usize == macsec_handle_frame as usize)
}

/// `macsec_notify` for a lower device: NETDEV_UP / DOWN / CHANGE
/// (`netif_stacked_transfer_operstate`: each MACsec device takes the
/// lower carrier), NETDEV_CHANGEMTU (a MACsec device above
/// `real_dev->mtu - (icv_len + macsec_extra_len(true))`, unsigned, is
/// lowered to it with `dev_set_mtu`) and NETDEV_FEAT_CHANGE
/// (`netdev_update_features`). NETDEV_UNREGISTER is
/// [`netdev_unregistered`], run by `iface::unregister` before the chain.
fn macsec_notify(event: u32, info: &crate::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    use crate::netdev_notifier as nn;
    let real = info.dev;
    if !is_macsec_master(&real.name) {
        return nn::NOTIFY_DONE;
    }
    match event {
        nn::NETDEV_DOWN | nn::NETDEV_UP | nn::NETDEV_CHANGE => {
            for d in secys_on(&real.name) {
                crate::iface::set_link_metadata(&d.name, real.carrier, None, None);
            }
        }
        // NETDEV_UNREGISTER of a lower device that is still registered:
        // `dev_change_net_namespace` moving it. macsec_notify has no
        // `reg_state` check, so its MACsec devices are deleted as for an
        // unregister (an unregister proper is [`netdev_unregistered`]).
        nn::NETDEV_UNREGISTER if crate::iface::lookup_uid(real.uid).is_some() => {
            for d in secys_on(&real.name) {
                let _rtnl = rtnl_lock();
                common_dellink_locked(&d, None);
            }
        }
        nn::NETDEV_CHANGEMTU => {
            for d in secys_on(&real.name) {
                let icv = u32::from(d.secy.lock().icv_len);
                let mtu = real.mtu.wrapping_sub(icv + macsec_extra_len(true) as u32);
                if crate::iface::lookup(&d.name).is_some_and(|m| m.mtu > mtu) {
                    let _ = crate::iface::try_set_mtu(&d.name, mtu);
                }
            }
        }
        // `macsec_inherit_tso_max` + `netdev_update_features`.
        nn::NETDEV_FEAT_CHANGE => {
            for d in secys_on(&real.name) {
                netdev_update_features(&d);
            }
        }
        _ => {}
    }
    nn::NOTIFY_OK
}

// ── open / stop and the device-control hooks ────────────────────────

/// The interface's `ndo_open` / `ndo_stop` hook
/// ([`crate::iface::set_ndo_open_stop`]): `__dev_open` runs it before
/// `IFF_UP` is set, so a failed `macsec_dev_open` is what `ip link set up`
/// returns.
fn macsec_open_stop(name: &str, up: bool) -> core::result::Result<(), i32> {
    match by_name(name) {
        Some(dev) => set_running(&dev, up),
        None => Ok(()),
    }
}

/// `__dev_open` / `__dev_close` of the MACsec device: `__LINK_STATE_START`
/// set before `ndo_open` (cleared on failure), cleared before `ndo_stop`.
/// Idempotent.
fn set_running(dev: &TcbArc<MacsecDev>, up: bool) -> Result<()> {
    let _rtnl = rtnl_lock();
    if dev.dead.load(Ordering::Acquire) {
        return Err(ENODEV);
    }
    if up {
        if dev.running.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let r = macsec_dev_open_locked(dev);
        if r.is_err() {
            dev.running.store(false, Ordering::Release);
        } else if crate::iface::netif_rx_mode_sync(dev.uid) == Err(EBUSY) {
            // `dev_set_rx_mode` of `__dev_open`: the address lists go down.
            crate::rx_mode::defer_busy(dev.uid);
        }
        r
    } else {
        if dev.running.swap(false, Ordering::AcqRel) {
            macsec_dev_stop_locked(dev, None);
        }
        Ok(())
    }
}

/// `dev_open` / `dev_close` of the MACsec device: the `IFF_UP` change, whose
/// open / stop is [`macsec_open_stop`]; the open's error is returned and
/// leaves the device down.
pub(crate) fn dev_change_up(dev: &TcbArc<MacsecDev>, up: bool) -> Result<()> {
    if dev.dead.load(Ordering::Acquire) {
        return Err(ENODEV);
    }
    crate::iface::try_set_link_state(&dev.name, up)
}

/// `macsec_dev_open`.
fn macsec_dev_open_locked(dev: &TcbArc<MacsecDev>) -> Result<()> {
    let (real_ns, real) = dev.real_index();
    let (mac, promisc, allmulti) = {
        let m = dev.rx_mode.lock();
        (m.mac, m.promisc, m.allmulti)
    };
    retry_busy(|| crate::iface::dev_hw_addr_add(real_ns, real, mac, true))?;
    let undo = |stage: u8| {
        if stage >= 2 && promisc {
            let _ = retry_busy(|| crate::iface::dev_set_promiscuity(real_ns, real, -1));
        }
        if stage >= 1 && allmulti {
            let _ = retry_busy(|| crate::iface::dev_set_allmulti(real_ns, real, -1));
        }
        let _ = retry_busy(|| crate::iface::dev_hw_addr_del(real_ns, real, mac, true));
        crate::iface::set_link_metadata(&dev.name, false, None, None);
    };
    if allmulti {
        if let Err(e) = retry_busy(|| crate::iface::dev_set_allmulti(real_ns, real, 1)) {
            undo(0);
            return Err(e);
        }
    }
    if promisc {
        if let Err(e) = retry_busy(|| crate::iface::dev_set_promiscuity(real_ns, real, 1)) {
            undo(1);
            return Err(e);
        }
    }
    if dev.is_offloaded() {
        let Some(ops) = macsec_get_ops(dev) else {
            undo(2);
            return Err(EOPNOTSUPP);
        };
        let secy = view(dev);
        let r = offload_call(
            dev,
            dev.offload(),
            &secy,
            None,
            SaContext::default(),
            |ctx| ops.dev_open(ctx),
        );
        if let Err(e) = r {
            undo(2);
            return Err(e);
        }
    }
    if crate::iface::lookup_uid(dev.real_uid).is_some_and(|r| r.carrier) {
        crate::iface::set_link_metadata(&dev.name, true, None, None);
    }
    Ok(())
}

/// `macsec_dev_stop`; `gone` is the lower device while its
/// NETDEV_UNREGISTER closes this one ([`macsec_get_ops_in`]).
fn macsec_dev_stop_locked(dev: &TcbArc<MacsecDev>, gone: Option<&crate::iface::NetIfaceSnapshot>) {
    crate::iface::set_link_metadata(&dev.name, false, None, None);
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops_in(dev, gone) {
            let secy = view(dev);
            let _ = offload_call(
                dev,
                dev.offload(),
                &secy,
                None,
                SaContext::default(),
                |ctx| ops.dev_stop(ctx),
            );
        }
    }
    let (real_ns, real) = dev.real_index();
    let (mac, promisc, allmulti, synced) = {
        let mut m = dev.rx_mode.lock();
        (m.mac, m.promisc, m.allmulti, core::mem::take(&mut m.synced))
    };
    // Nothing remembers these references after this, so a lower device in the
    // middle of another change is waited for.
    // dev_mc_unsync / dev_uc_unsync.
    for a in synced {
        for _ in 0..a.refcount {
            let _ = retry_busy(|| crate::iface::dev_hw_addr_del(real_ns, real, a.addr, a.unicast));
        }
    }
    if allmulti {
        let _ = retry_busy(|| crate::iface::dev_set_allmulti(real_ns, real, -1));
    }
    if promisc {
        let _ = retry_busy(|| crate::iface::dev_set_promiscuity(real_ns, real, -1));
    }
    let _ = retry_busy(|| crate::iface::dev_hw_addr_del(real_ns, real, mac, true));
}

/// The device-control hook: `macsec_change_mtu`,
/// `macsec_set_mac_address`, `macsec_dev_change_rx_flags` and
/// `macsec_dev_set_rx_mode`, by what changed; and the `net_device_ops`
/// the core calls through [`crate::nic::NicControl`]: `macsec_fix_features`,
/// `macsec_vlan_rx_add_vid` / `macsec_vlan_rx_kill_vid`. It holds the
/// device (`netdev_priv`), which outlives its place in the core's list
/// for as long as the netdev does.
#[derive(Debug)]
struct MacsecControl {
    dev: TcbArc<MacsecDev>,
}
impl crate::iface::DeviceControl for MacsecControl {
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }
    fn configures_under_rtnl(&self) -> bool {
        true
    }
    fn unicast_filter(&self) -> bool {
        true
    }
    fn configure(&self, c: &crate::iface::DeviceConfig) -> core::result::Result<(), i32> {
        if self.dev.dead.load(Ordering::Acquire) {
            return Err(ENODEV);
        }
        let dev = self.dev.clone();
        // The MTU and the address change with rtnl held since before `c` was
        // made; without it this is a receive mode, which does not wait here.
        let setter = crate::rtnl::rtnl_is_held();
        let Some(_rtnl) = crate::rtnl::rtnl_trylock() else {
            crate::rx_mode::defer(dev.uid, 1);
            return Ok(());
        };
        let (mtu, mac, promisc, allmulti) = {
            let m = dev.rx_mode.lock();
            (m.mtu, m.mac, m.promisc, m.allmulti)
        };
        if setter && c.mtu != mtu {
            macsec_change_mtu(&dev, c.mtu)?;
        }
        if setter && c.mac != mac {
            macsec_set_mac_address(&dev, c.mac)?;
        }
        let (real_ns, real) = dev.real_index();
        let up = dev.running();
        let mut result = Ok(());
        if c.all_multicast != allmulti {
            let inc = if c.all_multicast { 1 } else { -1 };
            let r = if up {
                crate::iface::dev_set_allmulti(real_ns, real, inc)
            } else {
                Ok(())
            };
            if r.is_ok() {
                dev.rx_mode.lock().allmulti = c.all_multicast;
            }
            note_result(&mut result, r);
        }
        if c.promiscuous != promisc {
            let inc = if c.promiscuous { 1 } else { -1 };
            let r = if up {
                crate::iface::dev_set_promiscuity(real_ns, real, inc)
            } else {
                Ok(())
            };
            if r.is_ok() {
                dev.rx_mode.lock().promisc = c.promiscuous;
            }
            note_result(&mut result, r);
        }
        if up {
            let r = macsec_dev_set_rx_mode(&dev, (real_ns, real), &c.addresses);
            note_result(&mut result, r);
        }
        // Linux's two operations return nothing. A lower device in the middle
        // of another change is told later.
        if result == Err(EBUSY) {
            crate::rx_mode::defer_busy(dev.uid);
        }
        Ok(())
    }
}

// Full `netdev_features_t` bits `macsec_fix_features` keeps besides the
// lower device's: `NETIF_F_GSO_SOFTWARE` (TSO, TSO_ECN, TSO_MANGLEID,
// TSO6, GSO_SCTP, GSO_UDP_L4, GSO_FRAGLIST, GSO_ACCECN) and
// `NETIF_F_SOFT_FEATURES` (GSO, GRO); and what `MACSEC_OFFLOAD_FEATURES`
// adds in the frame-contract bits (`NETIF_F_CSUM_MASK`, `NETIF_F_RXCSUM`).
const NETIF_F_GSO_SOFTWARE: u64 =
    (1 << 16) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 30) | (1 << 33) | (1 << 34) | (1 << 35);
const NETIF_F_SOFT_FEATURES: u64 = (1 << 11) | (1 << 14);
const NETIF_F_CSUM_MASK: u64 = (1 << 1) | (1 << 3) | (1 << 4);
const NETIF_F_RXCSUM: u64 = 1 << 40;

impl crate::nic::NicControl for MacsecControl {
    /// `macsec_fix_features`: `features &= (real_dev->features & mask) |
    /// NETIF_F_GSO_SOFTWARE | NETIF_F_SOFT_FEATURES`, `mask` being
    /// `MACSEC_OFFLOAD_FEATURES` for an offloaded SecY, else
    /// `MACSEC_FEATURES`.
    fn fix_features(&self, features: u64) -> u64 {
        let real = crate::iface::active_features(&self.dev.real_dev).unwrap_or(0);
        let mask = if self.dev.is_offloaded() {
            MACSEC_OFFLOAD_FEATURES
                | NETIF_F_GSO_SOFTWARE
                | NETIF_F_SOFT_FEATURES
                | NETIF_F_CSUM_MASK
                | NETIF_F_RXCSUM
        } else {
            MACSEC_FEATURES
        };
        features & ((real & mask) | NETIF_F_GSO_SOFTWARE | NETIF_F_SOFT_FEATURES)
    }
    /// `macsec_vlan_rx_add_vid`: an offloaded SecY registers the VID on
    /// the lower device (`vlan_vid_add(macsec->real_dev, ...)`); a
    /// software one has nothing to do.
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> Result<()> {
        if !self.dev.is_offloaded() {
            return Ok(());
        }
        if self.dev.dead.load(Ordering::Acquire) {
            return Err(ENODEV);
        }
        crate::iface::vlan_vid_add(&self.dev.real_dev, proto, vid)
    }
    /// `macsec_vlan_rx_kill_vid`.
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> Result<()> {
        if !self.dev.is_offloaded() || self.dev.vids_released.load(Ordering::Acquire) {
            return Ok(());
        }
        let _ = crate::iface::vlan_vid_del(&self.dev.real_dev, proto, vid);
        Ok(())
    }
}

/// `vlan_get_rx_{c,s}tag_filter_info(dev)` (`push`) /
/// `vlan_drop_rx_{c,s}tag_filter_info(dev)` on the MACsec device: the
/// NETDEV_{C,S}VLAN_FILTER_{PUSH,DROP}_INFO notification, whose
/// `vlan_filter_push_vids` / `vlan_filter_drop_vids` hand every VID
/// registered on `dev` through `vlan_add_rx_filter_info` /
/// `vlan_kill_rx_filter_info`, which do nothing while `dev` does not
/// filter `proto` (`vlan_hw_filter_capable`).
fn vlan_filter_info(dev: &MacsecDev, proto: u16, push: bool) -> Result<()> {
    let bit = if proto == crate::iface::ETH_P_8021Q {
        NETIF_F_HW_VLAN_CTAG_FILTER
    } else {
        NETIF_F_HW_VLAN_STAG_FILTER
    };
    if crate::iface::active_features(&dev.name).is_none_or(|a| a & bit == 0) {
        return Ok(());
    }
    crate::iface::vlan_filter_sync(&dev.name, proto, push)
}

/// `macsec_change_mtu`: -ERANGE past the lower MTU minus the ICV and the
/// longest SecTAG (unsigned, as in Linux).
fn macsec_change_mtu(dev: &MacsecDev, new_mtu: u32) -> Result<()> {
    let icv = u32::from(dev.secy.lock().icv_len);
    let extra = icv + macsec_extra_len(true) as u32;
    let real_mtu = crate::iface::lookup_uid(dev.real_uid).map_or(0, |r| r.mtu);
    if real_mtu.wrapping_sub(extra) < new_mtu {
        return Err(ERANGE);
    }
    dev.rx_mode.lock().mtu = new_mtu;
    Ok(())
}

/// `macsec_set_mac_address`: -EADDRNOTAVAIL for a multicast or zero
/// address; the lower device's unicast list follows a running device; an
/// offloaded SecY is told with `mdo_upd_secy` (failure restores the old
/// address).
fn macsec_set_mac_address(dev: &TcbArc<MacsecDev>, addr: [u8; 6]) -> Result<()> {
    if addr[0] & 1 != 0 || addr == [0; 6] {
        return Err(EADDRNOTAVAIL);
    }
    let (real_ns, real) = dev.real_index();
    let up = dev.running();
    if up {
        retry_busy(|| crate::iface::dev_hw_addr_add(real_ns, real, addr, true))?;
    }
    let old = {
        let mut m = dev.rx_mode.lock();
        core::mem::replace(&mut m.mac, addr)
    };
    dev.secy.lock().mac = addr;
    if dev.is_offloaded() {
        let r = match macsec_get_ops(dev) {
            None => Err(EOPNOTSUPP),
            Some(ops) => {
                let secy = view(dev);
                offload_call(
                    dev,
                    dev.offload(),
                    &secy,
                    None,
                    SaContext::default(),
                    |ctx| ops.upd_secy(ctx),
                )
            }
        };
        if let Err(e) = r {
            if up {
                let _ = retry_busy(|| crate::iface::dev_hw_addr_del(real_ns, real, addr, true));
            }
            dev.rx_mode.lock().mac = old;
            dev.secy.lock().mac = old;
            return Err(e);
        }
    }
    if up {
        let _ = retry_busy(|| crate::iface::dev_hw_addr_del(real_ns, real, old, true));
    }
    Ok(())
}

/// `macsec_dev_set_rx_mode`: `dev_mc_sync` / `dev_uc_sync` onto the
/// lower device. `synced` follows every step that worked; the result is
/// [`note_result`]'s of all of them.
fn macsec_dev_set_rx_mode(
    dev: &MacsecDev,
    (real_ns, real): (u64, u32),
    want: &[crate::iface::HwAddr],
) -> Result<()> {
    use crate::iface::HwAddr;
    let same = |a: &HwAddr, b: &HwAddr| a.addr == b.addr && a.unicast == b.unicast;
    let synced = core::mem::take(&mut dev.rx_mode.lock().synced);
    let mut result = Ok(());
    let mut now = TcbVec::new();
    for a in synced {
        if want.iter().any(|w| same(w, &a)) {
            now.push(a);
            continue;
        }
        match crate::iface::dev_hw_addr_del(real_ns, real, a.addr, a.unicast) {
            // -ENOENT: the lower device's lists were flushed.
            Ok(()) | Err(ENOENT) => {}
            r => {
                now.push(a);
                note_result(&mut result, r);
            }
        }
    }
    for w in want {
        if now.iter().any(|a| same(a, w)) {
            continue;
        }
        let r = crate::iface::dev_hw_addr_add(real_ns, real, w.addr, w.unicast);
        if r.is_ok() {
            now.push(HwAddr {
                addr: w.addr,
                unicast: w.unicast,
                refcount: 1,
            });
        }
        note_result(&mut result, r);
    }
    dev.rx_mode.lock().synced = now;
    result
}

/// `macsec_update_offload`.
fn macsec_update_offload(dev: &TcbArc<MacsecDev>, offload: OffloadKind) -> Result<()> {
    if offload != OffloadKind::Off && !macsec_check_offload(offload, &dev.real_dev) {
        return Err(EOPNOTSUPP);
    }
    if dev.running() {
        return Err(EBUSY);
    }
    // `macsec_is_configured`: no rules migration.
    {
        let s = dev.secy.lock();
        if !s.rx_sc.is_empty() || s.tx_sc.sa.iter().any(Option::is_some) {
            return Err(EBUSY);
        }
    }
    let prev = dev.offload();
    let target = if offload == OffloadKind::Off {
        prev
    } else {
        offload
    };
    let ops = get_ops_for(target, &dev.real_dev).ok_or(EOPNOTSUPP)?;
    let secy = view(dev);
    offload_call(dev, target, &secy, None, SaContext::default(), |ctx| {
        if offload == OffloadKind::Off {
            ops.del_secy(ctx)
        } else {
            ops.add_secy(ctx)
        }
    })?;
    // "Remove VLAN filters when disabling offload."
    if offload == OffloadKind::Off {
        let _ = vlan_filter_info(dev, crate::iface::ETH_P_8021Q, false);
        let _ = vlan_filter_info(dev, crate::iface::ETH_P_8021AD, false);
    }
    dev.offload.store(offload as u8, Ordering::Release);
    // "Add VLAN filters when enabling offload."
    if prev == OffloadKind::Off {
        let pushed = vlan_filter_info(dev, crate::iface::ETH_P_8021Q, true).and_then(|()| {
            vlan_filter_info(dev, crate::iface::ETH_P_8021AD, true).inspect_err(|_| {
                let _ = vlan_filter_info(dev, crate::iface::ETH_P_8021Q, false);
            })
        });
        if let Err(e) = pushed {
            // rollback_offload: `mdo_del_secy` with the new mode's ops.
            dev.offload.store(prev as u8, Ordering::Release);
            let _ = offload_call(dev, target, &secy, None, SaContext::default(), |ctx| {
                ops.del_secy(ctx)
            });
            return Err(e);
        }
    }
    // `macsec_inherit_tso_max` + `netdev_update_features`.
    netdev_update_features(dev);
    Ok(())
}

/// `macsec_upd_offload` (after the attribute checks).
pub(crate) fn macsec_upd_offload(dev: &TcbArc<MacsecDev>, offload: u8) -> Result<()> {
    let _rtnl = rtnl_lock();
    let offload = OffloadKind::from_u8(offload).ok_or(ERANGE)?;
    if dev.offload() != offload {
        macsec_update_offload(dev, offload)
    } else {
        Ok(())
    }
}

// ── SC / SA requests ────────────────────────────────────────────────

/// A `MACSEC_SA_ATTR_PN` value and its attribute length.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PnAttr {
    pub pn: u64,
    pub len: usize,
}
/// The `MACSEC_SA_ATTR_*` of an SA request, policy-checked.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SaRequest<'a> {
    pub pn: Option<PnAttr>,
    pub active: Option<bool>,
    pub key: Option<&'a [u8]>,
    pub key_id: Option<[u8; MACSEC_KEYID_LEN]>,
    pub ssci: Option<u32>,
    pub salt: Option<[u8; MACSEC_SALT_LEN]>,
}

fn pn_len(secy: &SecY) -> usize {
    if secy.xpn {
        MACSEC_XPN_PN_LEN
    } else {
        MACSEC_DEFAULT_PN_LEN
    }
}
fn check_an(an: u8) -> Result<usize> {
    if usize::from(an) >= MACSEC_NUM_AN {
        // NLA_POLICY_MAX(NLA_U8, MACSEC_NUM_AN - 1) → parse error.
        return Err(EINVAL);
    }
    Ok(usize::from(an))
}
fn is_dead(dev: &MacsecDev) -> Result<()> {
    if dev.dead.load(Ordering::Acquire) {
        Err(ENODEV)
    } else {
        Ok(())
    }
}

/// `macsec_add_rxsc` (from `rtnl_lock()`): -EEXIST for an SCI any SecY
/// of the lower device has (`create_rx_sc`); the new channel goes to the
/// head of the list, `mdo_add_rxsc` sees it, and an error takes it out.
pub(crate) fn macsec_add_rxsc(
    dev: &TcbArc<MacsecDev>,
    sci: Sci,
    active: Option<bool>,
) -> Result<()> {
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let active = active.unwrap_or(true);
    if secys_on(&dev.real_dev)
        .iter()
        .any(|d| d.secy.lock().rx_sc(sci).is_some())
    {
        return Err(EEXIST);
    }
    {
        let mut s = dev.secy.lock();
        s.rx_sc.insert(0, RxSc::new(sci, active));
        if active {
            s.n_rx_sc += 1;
        }
    }
    if dev.is_offloaded() {
        let r = match macsec_get_ops(dev) {
            None => Err(EOPNOTSUPP),
            Some(ops) => {
                let secy = view(dev);
                offload_call(
                    dev,
                    dev.offload(),
                    &secy,
                    secy.rx_sc(sci),
                    SaContext::default(),
                    |c| ops.add_rxsc(c),
                )
            }
        };
        if let Err(e) = r {
            del_rx_sc(dev, sci);
            return Err(e);
        }
    }
    Ok(())
}

/// `del_rx_sc` + `free_rx_sc`.
fn del_rx_sc(dev: &MacsecDev, sci: Sci) -> Option<RxSc> {
    let mut s = dev.secy.lock();
    let i = s.rx_sc.iter().position(|sc| sc.sci == sci)?;
    let sc = s.rx_sc.remove(i);
    if sc.active {
        s.n_rx_sc -= 1;
    }
    drop(s);
    free_rx_sc(&sc);
    Some(sc)
}

/// `macsec_upd_rxsc`: -ENODEV for an unknown SCI; restored on error.
pub(crate) fn macsec_upd_rxsc(
    dev: &TcbArc<MacsecDev>,
    sci: Sci,
    active: Option<bool>,
) -> Result<()> {
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let (was, prev_n) = {
        let mut s = dev.secy.lock();
        let n = s.n_rx_sc;
        let sc = s.rx_sc.iter_mut().find(|sc| sc.sci == sci).ok_or(ENODEV)?;
        let was = sc.active;
        if let Some(new) = active {
            sc.active = new;
            if was != new {
                s.n_rx_sc = if new { n + 1 } else { n - 1 };
            }
        }
        (was, n)
    };
    if dev.is_offloaded() {
        let r = match macsec_get_ops(dev) {
            None => Err(EOPNOTSUPP),
            Some(ops) => {
                let secy = view(dev);
                offload_call(
                    dev,
                    dev.offload(),
                    &secy,
                    secy.rx_sc(sci),
                    SaContext::default(),
                    |c| ops.upd_rxsc(c),
                )
            }
        };
        if let Err(e) = r {
            let mut s = dev.secy.lock();
            s.n_rx_sc = prev_n;
            if let Some(sc) = s.rx_sc.iter_mut().find(|sc| sc.sci == sci) {
                sc.active = was;
            }
            return Err(e);
        }
    }
    Ok(())
}

/// `macsec_del_rxsc`: the channel leaves the list first; `mdo_del_rxsc`
/// sees it gone (Linux does not put it back when the op fails).
pub(crate) fn macsec_del_rxsc(dev: &TcbArc<MacsecDev>, sci: Sci) -> Result<()> {
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let sc = {
        let mut s = dev.secy.lock();
        let i = s.rx_sc.iter().position(|sc| sc.sci == sci).ok_or(ENODEV)?;
        let sc = s.rx_sc.remove(i);
        if sc.active {
            s.n_rx_sc -= 1;
        }
        sc
    };
    if dev.is_offloaded() {
        let ops = macsec_get_ops(dev).ok_or(EOPNOTSUPP)?;
        let secy = view(dev);
        offload_call(
            dev,
            dev.offload(),
            &secy,
            Some(&sc),
            SaContext::default(),
            |c| ops.del_rxsc(c),
        )?;
    }
    free_rx_sc(&sc);
    Ok(())
}

/// The key, PN and XPN fields both add requests check, in Linux order.
fn check_sa_add(secy: &SecY, req: &SaRequest<'_>, pn_required: bool) -> Result<()> {
    let key = req.key.ok_or(EINVAL)?;
    if key.len() != usize::from(secy.key_len) {
        // "bad key length".
        return Err(EINVAL);
    }
    match req.pn {
        Some(pn) if pn.len != pn_len(secy) => return Err(EINVAL),
        None if pn_required => return Err(EINVAL),
        _ => {}
    }
    if secy.xpn && (req.ssci.is_none() || req.salt.is_none()) {
        return Err(EINVAL);
    }
    Ok(())
}

/// `macsec_add_rxsa`: -ENODEV for an unknown SCI, -EBUSY for an occupied
/// AN; `init_rx_sa` (next PN 1, inactive), the request's PN / active /
/// SSCI / salt, then `mdo_add_rxsa` with the key before the SA joins the
/// channel.
pub(crate) fn macsec_add_rxsa(
    dev: &TcbArc<MacsecDev>,
    sci: Sci,
    an: u8,
    req: SaRequest<'_>,
) -> Result<()> {
    let an_i = check_an(an)?;
    if req.key.is_none() || req.key_id.is_none() {
        return Err(EINVAL);
    }
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let secy = view(dev);
    let sc = secy.rx_sc(sci).ok_or(ENODEV)?;
    check_sa_add(&secy, &req, false)?;
    if sc.sa[an_i].is_some() {
        return Err(EBUSY);
    }
    let key = req.key.unwrap_or_default();
    let mut sa = RxSa::init(key, secy.icv_len)?;
    if let Some(pn) = req.pn {
        sa.set_next_pn(pn.pn);
    }
    if let Some(a) = req.active {
        sa.set_active(a);
    }
    if secy.xpn {
        sa.ssci = req.ssci.unwrap_or(MACSEC_UNDEF_SSCI);
        sa.key.salt = req.salt.unwrap_or_default();
    }
    if dev.is_offloaded() {
        let ops = macsec_get_ops(dev).ok_or(EOPNOTSUPP)?;
        let k = SaKey::new(key)?;
        offload_call(
            dev,
            dev.offload(),
            &secy,
            Some(sc),
            SaContext {
                assoc_num: an,
                key: Some(&k),
                rx_sa: Some(&sa),
                ..SaContext::default()
            },
            |c| ops.add_rxsa(c),
        )?;
    }
    sa.key.id = req.key_id.unwrap_or_default();
    let mut s = dev.secy.lock();
    if let Some(sc) = s.rx_sc.iter_mut().find(|sc| sc.sci == sci) {
        sc.sa[an_i] = Some(sa);
    }
    Ok(())
}

/// `macsec_add_txsa`: PN required; -EBUSY for an occupied AN; the active
/// encoding SA makes the SecY operational (restored on error).
pub(crate) fn macsec_add_txsa(dev: &TcbArc<MacsecDev>, an: u8, req: SaRequest<'_>) -> Result<()> {
    let an_i = check_an(an)?;
    if req.pn.is_none() || req.key.is_none() || req.key_id.is_none() {
        return Err(EINVAL);
    }
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let secy = view(dev);
    check_sa_add(&secy, &req, true)?;
    if secy.tx_sc.sa[an_i].is_some() {
        return Err(EBUSY);
    }
    let key = req.key.unwrap_or_default();
    let mut sa = TxSa::init(key, secy.icv_len)?;
    sa.set_next_pn(req.pn.map_or(0, |p| p.pn));
    if let Some(a) = req.active {
        sa.set_active(a);
    }
    let was_operational = secy.operational();
    if an == secy.tx_sc.encoding_sa && sa.active() {
        secy.set_operational(true);
    }
    if secy.xpn {
        sa.ssci = req.ssci.unwrap_or(MACSEC_UNDEF_SSCI);
        sa.key.salt = req.salt.unwrap_or_default();
    }
    if dev.is_offloaded() {
        let r = match macsec_get_ops(dev) {
            None => Err(EOPNOTSUPP),
            Some(ops) => {
                let k = SaKey::new(key)?;
                offload_call(
                    dev,
                    dev.offload(),
                    &secy,
                    None,
                    SaContext {
                        assoc_num: an,
                        key: Some(&k),
                        tx_sa: Some(&sa),
                        ..SaContext::default()
                    },
                    |c| ops.add_txsa(c),
                )
            }
        };
        if let Err(e) = r {
            secy.set_operational(was_operational);
            return Err(e);
        }
    }
    sa.key.id = req.key_id.unwrap_or_default();
    dev.secy.lock().tx_sc.sa[an_i] = Some(sa);
    Ok(())
}

/// `macsec_del_rxsa`: -EBUSY while the SA is active.
pub(crate) fn macsec_del_rxsa(dev: &TcbArc<MacsecDev>, sci: Sci, an: u8) -> Result<()> {
    let an_i = check_an(an)?;
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let secy = view(dev);
    let sc = secy.rx_sc(sci).ok_or(ENODEV)?;
    let sa = sc.sa[an_i].as_ref().ok_or(ENODEV)?;
    if sa.active() {
        return Err(EBUSY);
    }
    if dev.is_offloaded() {
        let ops = macsec_get_ops(dev).ok_or(EOPNOTSUPP)?;
        offload_call(
            dev,
            dev.offload(),
            &secy,
            Some(sc),
            SaContext {
                assoc_num: an,
                rx_sa: Some(sa),
                ..SaContext::default()
            },
            |c| ops.del_rxsa(c),
        )?;
    }
    let mut s = dev.secy.lock();
    if let Some(sc) = s.rx_sc.iter_mut().find(|sc| sc.sci == sci) {
        if let Some(sa) = sc.sa[an_i].take() {
            sa.set_active(false);
        }
    }
    Ok(())
}

/// `macsec_del_txsa`: -EBUSY while the SA is active.
pub(crate) fn macsec_del_txsa(dev: &TcbArc<MacsecDev>, an: u8) -> Result<()> {
    let an_i = check_an(an)?;
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let secy = view(dev);
    let sa = secy.tx_sc.sa[an_i].as_ref().ok_or(ENODEV)?;
    if sa.active() {
        return Err(EBUSY);
    }
    if dev.is_offloaded() {
        let ops = macsec_get_ops(dev).ok_or(EOPNOTSUPP)?;
        offload_call(
            dev,
            dev.offload(),
            &secy,
            None,
            SaContext {
                assoc_num: an,
                tx_sa: Some(sa),
                ..SaContext::default()
            },
            |c| ops.del_txsa(c),
        )?;
    }
    let taken_sa = dev.secy.lock().tx_sc.sa[an_i].take();
    if let Some(sa) = taken_sa {
        sa.set_active(false);
    }
    Ok(())
}

/// `validate_upd_sa`: an update carries the AN and none of KEY / KEYID /
/// SSCI / SALT.
fn validate_upd_sa(req: &SaRequest<'_>) -> Result<()> {
    if req.key.is_some() || req.key_id.is_some() || req.ssci.is_some() || req.salt.is_some() {
        return Err(EINVAL);
    }
    Ok(())
}

/// `macsec_upd_txsa`: PN / active, the encoding SA drives `operational`,
/// then `mdo_upd_txsa` (`update_pn` = the previous PN was nonzero); all
/// restored on error.
pub(crate) fn macsec_upd_txsa(dev: &TcbArc<MacsecDev>, an: u8, req: SaRequest<'_>) -> Result<()> {
    let an_i = check_an(an)?;
    validate_upd_sa(&req)?;
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let secy = view(dev);
    let sa = secy.tx_sc.sa[an_i].clone().ok_or(ENODEV)?;
    let mut prev_pn = 0;
    if let Some(pn) = req.pn {
        if pn.len != pn_len(&secy) {
            return Err(EINVAL);
        }
        let mut g = sa.pn_lock();
        prev_pn = *g;
        *g = pn.pn;
    }
    let was_active = sa.active();
    if let Some(a) = req.active {
        sa.set_active(a);
    }
    let was_operational = secy.operational();
    if an == secy.tx_sc.encoding_sa {
        secy.set_operational(sa.active());
    }
    if dev.is_offloaded() {
        let r = match macsec_get_ops(dev) {
            None => Err(EOPNOTSUPP),
            Some(ops) => offload_call(
                dev,
                dev.offload(),
                &secy,
                None,
                SaContext {
                    assoc_num: an,
                    tx_sa: Some(&sa),
                    update_pn: prev_pn != 0,
                    ..SaContext::default()
                },
                |c| ops.upd_txsa(c),
            ),
        };
        if let Err(e) = r {
            if req.pn.is_some() {
                *sa.pn_lock() = prev_pn;
            }
            sa.set_active(was_active);
            secy.set_operational(was_operational);
            return Err(e);
        }
    }
    Ok(())
}

/// `macsec_upd_rxsa`.
pub(crate) fn macsec_upd_rxsa(
    dev: &TcbArc<MacsecDev>,
    sci: Sci,
    an: u8,
    req: SaRequest<'_>,
) -> Result<()> {
    let an_i = check_an(an)?;
    validate_upd_sa(&req)?;
    let _rtnl = rtnl_lock();
    is_dead(dev)?;
    let secy = view(dev);
    let sc = secy.rx_sc(sci).ok_or(ENODEV)?;
    let sa = sc.sa[an_i].clone().ok_or(ENODEV)?;
    let mut prev_pn = 0;
    if let Some(pn) = req.pn {
        if pn.len != pn_len(&secy) {
            return Err(EINVAL);
        }
        let mut g = sa.pn_lock();
        prev_pn = *g;
        *g = pn.pn;
    }
    let was_active = sa.active();
    if let Some(a) = req.active {
        sa.set_active(a);
    }
    if dev.is_offloaded() {
        let r = match macsec_get_ops(dev) {
            None => Err(EOPNOTSUPP),
            Some(ops) => offload_call(
                dev,
                dev.offload(),
                &secy,
                Some(sc),
                SaContext {
                    assoc_num: an,
                    rx_sa: Some(&sa),
                    update_pn: prev_pn != 0,
                    ..SaContext::default()
                },
                |c| ops.upd_rxsa(c),
            ),
        };
        if let Err(e) = r {
            if req.pn.is_some() {
                *sa.pn_lock() = prev_pn;
            }
            sa.set_active(was_active);
            return Err(e);
        }
    }
    Ok(())
}

// ── statistics ──────────────────────────────────────────────────────

/// `get_tx_sa_stats`: the offload's (error dropped) or the software sum.
pub(crate) fn get_tx_sa_stats(
    dev: &TcbArc<MacsecDev>,
    secy: &SecY,
    an: u8,
    sa: &TxSa,
) -> TxSaStats {
    let mut sum = TxSaStats::default();
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops(dev) {
            let sa_ctx = SaContext {
                assoc_num: an,
                tx_sa: Some(sa),
                ..SaContext::default()
            };
            let _ = offload_call(dev, dev.offload(), secy, None, sa_ctx, |c| {
                ops.get_tx_sa_stats(c, &mut sum)
            });
        }
        return sum;
    }
    sum.out_pkts_protected = sa.stats.out_pkts_protected.load(Ordering::Relaxed);
    sum.out_pkts_encrypted = sa.stats.out_pkts_encrypted.load(Ordering::Relaxed);
    sum
}

/// `get_rx_sa_stats`.
pub(crate) fn get_rx_sa_stats(
    dev: &TcbArc<MacsecDev>,
    secy: &SecY,
    sc: &RxSc,
    an: u8,
    sa: &RxSa,
) -> RxSaStats {
    let mut sum = RxSaStats::default();
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops(dev) {
            let sa_ctx = SaContext {
                assoc_num: an,
                rx_sa: Some(sa),
                ..SaContext::default()
            };
            let _ = offload_call(dev, dev.offload(), secy, Some(sc), sa_ctx, |c| {
                ops.get_rx_sa_stats(c, &mut sum)
            });
        }
        return sum;
    }
    let s = &sa.stats;
    sum.in_pkts_ok = s.in_pkts_ok.load(Ordering::Relaxed);
    sum.in_pkts_invalid = s.in_pkts_invalid.load(Ordering::Relaxed);
    sum.in_pkts_not_valid = s.in_pkts_not_valid.load(Ordering::Relaxed);
    sum.in_pkts_not_using_sa = s.in_pkts_not_using_sa.load(Ordering::Relaxed);
    sum.in_pkts_unused_sa = s.in_pkts_unused_sa.load(Ordering::Relaxed);
    sum
}

/// `get_rx_sc_stats`.
pub(crate) fn get_rx_sc_stats(dev: &TcbArc<MacsecDev>, secy: &SecY, sc: &RxSc) -> RxScStats {
    let mut sum = RxScStats::default();
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops(dev) {
            let _ = offload_call(
                dev,
                dev.offload(),
                secy,
                Some(sc),
                SaContext::default(),
                |c| ops.get_rx_sc_stats(c, &mut sum),
            );
        }
        return sum;
    }
    let s = &sc.stats;
    let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
    RxScStats {
        in_octets_validated: l(&s.in_octets_validated),
        in_octets_decrypted: l(&s.in_octets_decrypted),
        in_pkts_unchecked: l(&s.in_pkts_unchecked),
        in_pkts_delayed: l(&s.in_pkts_delayed),
        in_pkts_ok: l(&s.in_pkts_ok),
        in_pkts_invalid: l(&s.in_pkts_invalid),
        in_pkts_late: l(&s.in_pkts_late),
        in_pkts_not_valid: l(&s.in_pkts_not_valid),
        in_pkts_not_using_sa: l(&s.in_pkts_not_using_sa),
        in_pkts_unused_sa: l(&s.in_pkts_unused_sa),
    }
}

/// `get_tx_sc_stats`.
pub(crate) fn get_tx_sc_stats(dev: &TcbArc<MacsecDev>) -> TxScStats {
    let secy = view(dev);
    let mut sum = TxScStats::default();
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops(dev) {
            let _ = offload_call(dev, dev.offload(), &secy, None, SaContext::default(), |c| {
                ops.get_tx_sc_stats(c, &mut sum)
            });
        }
        return sum;
    }
    let s = &secy.tx_sc.stats;
    let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
    TxScStats {
        out_pkts_protected: l(&s.out_pkts_protected),
        out_pkts_encrypted: l(&s.out_pkts_encrypted),
        out_octets_protected: l(&s.out_octets_protected),
        out_octets_encrypted: l(&s.out_octets_encrypted),
    }
}

/// `get_secy_stats`.
pub(crate) fn get_secy_stats(dev: &TcbArc<MacsecDev>) -> DevStats {
    let mut sum = DevStats::default();
    if dev.is_offloaded() {
        if let Some(ops) = macsec_get_ops(dev) {
            let secy = view(dev);
            let _ = offload_call(dev, dev.offload(), &secy, None, SaContext::default(), |c| {
                ops.get_dev_stats(c, &mut sum)
            });
        }
        return sum;
    }
    let s = &dev.stats;
    let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
    DevStats {
        out_pkts_untagged: l(&s.out_pkts_untagged),
        in_pkts_untagged: l(&s.in_pkts_untagged),
        out_pkts_too_long: l(&s.out_pkts_too_long),
        in_pkts_no_tag: l(&s.in_pkts_no_tag),
        in_pkts_bad_tag: l(&s.in_pkts_bad_tag),
        in_pkts_unknown_sci: l(&s.in_pkts_unknown_sci),
        in_pkts_no_sci: l(&s.in_pkts_no_sci),
        in_pkts_overrun: l(&s.in_pkts_overrun),
    }
}

// ── transmit ────────────────────────────────────────────────────────

/// The registration-time context hook, for a send that carries no skb
/// fields ([`macsec_xmit_info`] replaces it at once).
fn macsec_xmit(token: u64, frame: &[u8], meta: crate::TxMeta) -> core::result::Result<(), ()> {
    macsec_xmit_info(token, frame, meta, crate::iface::TxSkbInfo::default())
}

/// The interface's send hook with the skb fields
/// ([`crate::iface::set_send_info`]): `ndo_start_xmit` =
/// `macsec_start_xmit`.
fn macsec_xmit_info(
    token: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
) -> core::result::Result<(), ()> {
    let uid = TOKENS
        .lock()
        .iter()
        .find(|(t, _)| *t == token)
        .map(|(_, d)| *d);
    let Some(dev) = uid.and_then(by_uid) else {
        return Err(());
    };
    macsec_start_xmit_info(&dev, frame, meta, info)
}

/// `dev_queue_xmit` on the lower device; `skb->priority` and the recorded
/// queue stay on the skb (`skb->dev = macsec->real_dev`).
fn xmit_real(
    dev: &MacsecDev,
    frame: &[u8],
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
) -> core::result::Result<(), ()> {
    match crate::iface::lookup_uid(dev.real_uid) {
        Some(real) => real.xmit_meta_info(frame, meta, info),
        None => Err(()),
    }
}

/// `count_tx`: a frame the lower device took counts its pre-SecTAG length.
fn count_tx(dev: &MacsecDev, ok: bool, len: usize) {
    if ok {
        crate::iface::dev_sw_netstats_tx_add(&dev.name, 1, len);
    }
}

/// [`macsec_start_xmit_info`] of a frame with no skb fields (tests).
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn macsec_start_xmit(
    dev: &TcbArc<MacsecDev>,
    frame: &[u8],
    meta: crate::TxMeta,
) -> core::result::Result<(), ()> {
    macsec_start_xmit_info(dev, frame, meta, crate::iface::TxSkbInfo::default())
}

/// `macsec_start_xmit`. A frame MACsec itself drops is
/// `NETDEV_TX_OK` with `tx_dropped` counted. `info` (`skb->priority`,
/// `skb_get_rx_queue`) goes on to the lower device with the frame.
pub(crate) fn macsec_start_xmit_info(
    dev: &TcbArc<MacsecDev>,
    frame: &[u8],
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
) -> core::result::Result<(), ()> {
    if dev.is_offloaded() {
        // LINUX-GAP: the METADATA_MACSEC dst (`secy->tx_sc.md_dst`) has no
        // NARF carrier that survives the lower device's qdisc, and PHY tag
        // insertion no PHY layer; the device classifies by the SecY's
        // address.
        return xmit_real(dev, frame, meta, info);
    }
    let (protect, operational) = {
        let s = dev.secy.lock();
        (s.protect_frames, s.operational())
    };
    // 10.5
    if !protect {
        add64(&dev.stats.out_pkts_untagged, 1);
        let r = xmit_real(dev, frame, meta, info);
        count_tx(dev, r.is_ok(), frame.len());
        return r;
    }
    if !operational {
        crate::iface::note_tx_dropped(&dev.name, 1);
        return Ok(());
    }
    let len = frame.len();
    let out = match macsec_encrypt(dev, frame) {
        Ok(out) => out,
        Err(_) => {
            crate::iface::note_tx_dropped(&dev.name, 1);
            return Ok(());
        }
    };
    // macsec_encrypt_finish → dev_queue_xmit; the stack already finished
    // checksums and segmentation for a device with no offloads.
    let r = xmit_real(
        dev,
        &out,
        crate::TxMeta {
            more: meta.more,
            ..crate::TxMeta::plain()
        },
        info,
    );
    count_tx(dev, r.is_ok(), len);
    r
}

/// `tx_sa_update_pn`: the PN to send (0 = none left), advancing the SA
/// and wrapping it (`__macsec_pn_wrapped`) under `tx_sa->lock`.
fn tx_sa_update_pn(tx_sa: &TxSa, secy: &SecY) -> u64 {
    let mut g = tx_sa.pn_lock();
    let pn = *g;
    if pn == 0 {
        return 0;
    }
    *g = if secy.xpn {
        pn.wrapping_add(1)
    } else {
        (pn & !0xFFFF_FFFF) | u64::from((pn as u32).wrapping_add(1))
    };
    if *g == 0 {
        __macsec_pn_wrapped(secy, tx_sa);
    }
    pn
}

/// `macsec_fill_iv_xpn`: `(ssci ^ salt.ssci) || (be64(pn) ^ salt.pn)`.
fn fill_iv_xpn(ssci: u32, pn: u64, salt: &[u8; MACSEC_SALT_LEN]) -> [u8; 12] {
    let mut iv = [0u8; 12];
    // ssci_t travels in network order (`nla_get_ssci` is a raw u32).
    let s = ssci.to_be_bytes();
    let p = pn.to_be_bytes();
    for i in 0..4 {
        iv[i] = s[i] ^ salt[i];
    }
    for i in 0..8 {
        iv[4 + i] = p[i] ^ salt[4 + i];
    }
    iv
}
/// `macsec_fill_iv`: `sci || be32(pn)`.
fn fill_iv(sci: Sci, pn: u32) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[..8].copy_from_slice(&sci.to_be_bytes());
    iv[8..].copy_from_slice(&pn.to_be_bytes());
    iv
}

/// The SecTAG fields `macsec_encrypt` needs, read under the SecY lock:
/// the active encoding SA (`macsec_txsa_get`) and the configuration.
struct TxView {
    tx_sa: Option<TxSa>,
    secy: SecY,
}
impl TxView {
    fn take(dev: &MacsecDev) -> Self {
        let s = dev.secy.lock();
        let tx_sa = s.tx_sc.sa[usize::from(s.tx_sc.encoding_sa) % MACSEC_NUM_AN]
            .clone()
            .filter(TxSa::active);
        Self {
            tx_sa,
            secy: s.clone_config(),
        }
    }
}
impl SecY {
    /// The SecY without its RX tree or TX SAs.
    fn clone_config(&self) -> SecY {
        SecY {
            netdev: String::new(),
            uid: self.uid,
            mac: self.mac,
            n_rx_sc: self.n_rx_sc,
            sci: self.sci,
            key_len: self.key_len,
            icv_len: self.icv_len,
            validate_frames: self.validate_frames,
            xpn: self.xpn,
            operational: self.operational.clone(),
            protect_frames: self.protect_frames,
            replay_protect: self.replay_protect,
            replay_window: self.replay_window,
            tx_sc: TxSc {
                active: self.tx_sc.active,
                encoding_sa: self.tx_sc.encoding_sa,
                encrypt: self.tx_sc.encrypt,
                send_sci: self.tx_sc.send_sci,
                end_station: self.tx_sc.end_station,
                scb: self.tx_sc.scb,
                sa: Default::default(),
                stats: self.tx_sc.stats.clone(),
            },
            rx_sc: Vec::new(),
        }
    }
}

/// `macsec_fill_sectag` (IEEE 802.1AE-2006 10.5.3) into `h`, the
/// `macsec_sectag_len(sci_present)` bytes after the MACsec EtherType.
fn fill_sectag(h: &mut [u8], secy: &SecY, pn: u32, sci_present: bool) {
    h.fill(0);
    let tx_sc = &secy.tx_sc;
    let mut tci = 0u8;
    if sci_present {
        tci |= MACSEC_TCI_SC;
        h[6..14].copy_from_slice(&secy.sci.to_be_bytes());
    } else {
        if tx_sc.end_station {
            tci |= MACSEC_TCI_ES;
        }
        if tx_sc.scb {
            tci |= MACSEC_TCI_SCB;
        }
    }
    h[2..6].copy_from_slice(&pn.to_be_bytes());
    // "with GCM, C/E clear for !encrypt, both set for encrypt".
    if tx_sc.encrypt {
        tci |= MACSEC_TCI_CONFID;
    } else if secy.icv_len != MACSEC_DEFAULT_ICV_LEN {
        tci |= MACSEC_TCI_C;
    }
    tci |= tx_sc.encoding_sa;
    h[0] = tci;
}

/// `macsec_encrypt` + `macsec_count_tx`: the protected frame, or the
/// errno Linux drops with (`-EINVAL` no active encoding SA — the SecY
/// goes non-operational — or too long, `-ENOLINK` PN exhausted).
pub(crate) fn macsec_encrypt(dev: &MacsecDev, frame: &[u8]) -> Result<Vec<u8>> {
    if frame.len() < ETH_HLEN {
        return Err(EINVAL);
    }
    let TxView { tx_sa, secy } = TxView::take(dev);
    // 10.5.1 TX SA assignment.
    let Some(tx_sa) = tx_sa else {
        secy.set_operational(false);
        return Err(EINVAL);
    };
    let unprotected_len = frame.len();
    let sci_present = secy.send_sci();
    let extra = macsec_extra_len(sci_present);
    let icv_len = usize::from(secy.icv_len);
    let mut out = Vec::with_capacity(unprotected_len + extra + icv_len);
    out.extend_from_slice(&frame[..2 * ETH_ALEN]);
    out.extend_from_slice(&ETH_P_MACSEC.to_be_bytes());
    out.resize(2 * ETH_ALEN + extra, 0);
    out.extend_from_slice(&frame[2 * ETH_ALEN..]);
    let pn = tx_sa_update_pn(&tx_sa, &secy);
    if pn == 0 {
        return Err(ENOLINK);
    }
    let tag_end = ETH_HLEN + macsec_sectag_len(sci_present);
    fill_sectag(&mut out[ETH_HLEN..tag_end], &secy, pn as u32, sci_present);
    // macsec_set_shortlen.
    let data_len = unprotected_len - 2 * ETH_ALEN;
    if data_len < MIN_NON_SHORT_LEN {
        out[ETH_HLEN + 1] = data_len as u8;
    }
    out.resize(out.len() + icv_len, 0);
    let real_mtu = crate::iface::lookup_uid(dev.real_uid).map_or(0, |r| r.mtu);
    if out.len() - ETH_HLEN > real_mtu as usize {
        add64(&dev.stats.out_pkts_too_long, 1);
        return Err(EINVAL);
    }
    let iv = if secy.xpn {
        fill_iv_xpn(tx_sa.ssci, pn, &tx_sa.key.salt)
    } else {
        fill_iv(secy.sci, pn as u32)
    };
    let hdr_len = macsec_hdr_len(sci_present);
    let total = out.len();
    let (head, icv) = out.split_at_mut(total - icv_len);
    let r = if secy.tx_sc.encrypt {
        let (aad, body) = head.split_at_mut(hdr_len);
        tx_sa.tfm().seal(&iv, aad, body, icv)
    } else {
        tx_sa.tfm().seal(&iv, head, &mut [], icv)
    };
    r.map_err(|_| EINVAL)?;
    // macsec_count_tx.
    let msdu_len = (total - hdr_len - icv_len) as u64;
    let st = &secy.tx_sc.stats;
    if secy.tx_sc.encrypt {
        add64(&st.out_octets_encrypted, msdu_len);
        add64(&st.out_pkts_encrypted, 1);
        inc32(&tx_sa.stats.out_pkts_encrypted);
    } else {
        add64(&st.out_octets_protected, msdu_len);
        add64(&st.out_pkts_protected, 1);
        inc32(&tx_sa.stats.out_pkts_protected);
    }
    Ok(out)
}

// ── receive ─────────────────────────────────────────────────────────

/// `macsec_validate_skb` (IEEE 802.1AE-2018 9.12) on the whole frame.
fn macsec_validate_skb(frame: &[u8], icv_len: u16, xpn: bool) -> bool {
    let tci = frame[ETH_HLEN];
    let len = frame.len() as isize - 2 * ETH_ALEN as isize;
    let extra_len = (macsec_extra_len(tci & MACSEC_TCI_SC != 0) + usize::from(icv_len)) as isize;
    // a) at least 17 octets, leaving a complete Ethernet header.
    if (frame.len() as isize) < ETH_HLEN as isize + extra_len {
        return false;
    }
    // c) V bit clear.
    if tci & MACSEC_TCI_VERSION != 0 {
        return false;
    }
    // d) ES or SCB => !SC.
    if tci & (MACSEC_TCI_ES | MACSEC_TCI_SCB) != 0 && tci & MACSEC_TCI_SC != 0 {
        return false;
    }
    let sl = frame[ETH_HLEN + 1];
    // e) bits 7 and 8 of octet 4 clear.
    if sl >> 6 != 0 {
        return false;
    }
    let pn = u32::from_be_bytes([
        frame[ETH_HLEN + 2],
        frame[ETH_HLEN + 3],
        frame[ETH_HLEN + 4],
        frame[ETH_HLEN + 5],
    ]);
    if pn == 0 && !xpn {
        return false;
    }
    let short_length = isize::from(sl & 0x3F);
    if short_length != 0 {
        return len == extra_len + short_length;
    }
    len >= extra_len + MIN_NON_SHORT_LEN as isize
}

/// `macsec_finalize_skb`: the frame without its SecTAG and ICV, as the
/// window `hdr_len .. len - icv_len` (the addresses move up).
fn finalize(frame: &mut [u8], icv_len: usize, hdr_len: usize) -> (usize, usize) {
    frame.copy_within(0..2 * ETH_ALEN, hdr_len);
    (hdr_len, frame.len() - icv_len)
}

/// `macsec_active_sci`.
fn macsec_active_sci(secy: &SecY) -> Sci {
    match secy.rx_sc.as_slice() {
        [sc] if sc.active => sc.sci,
        _ => 0,
    }
}

/// `macsec_frame_sci`.
fn macsec_frame_sci(frame: &[u8], sci_present: bool, secys: &[TcbArc<MacsecDev>]) -> Sci {
    let tci = frame[ETH_HLEN];
    if sci_present {
        let mut b = [0u8; 8];
        b.copy_from_slice(&frame[ETH_HLEN + 6..ETH_HLEN + 14]);
        u64::from_be_bytes(b)
    } else if tci & (MACSEC_TCI_ES | MACSEC_TCI_SC) == 0 && secys.len() == 1 {
        macsec_active_sci(&secys[0].secy.lock())
    } else {
        let mut src = [0u8; 6];
        src.copy_from_slice(&frame[ETH_ALEN..2 * ETH_ALEN]);
        make_sci(src, MACSEC_PORT_ES)
    }
}

/// How a frame reaches the MACsec device's own receive path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Deliver {
    /// `gro_cells_receive`: a decrypted frame, through the device's GRO.
    GroCells,
    /// `__netif_rx` of a clone (the backlog, no GRO), or
    /// `RX_HANDLER_ANOTHER` (another round of the receive core).
    NetifRx,
}

/// Deliver `frame` on the MACsec device `dev` with the skb fields it keeps
/// (`meta`: hash, timestamp, checksum state; `queue`:
/// `skb_record_rx_queue`). Dropped while the device is down
/// (`gro_cells_receive`'s `IFF_UP`, `enqueue_to_backlog`'s
/// `netif_running`). [`Deliver::GroCells`] runs the device's GRO unless
/// it is off (`netif_elide_gro`); the cell's NAPI completes (flushing
/// what it held) at the end of the lower device's poll, which the lower
/// driver's `gro_flush` is when it polls with GRO, and right away when it
/// does not.
fn deliver_on(
    dev: &MacsecDev,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
    how: Deliver,
) -> bool {
    let Some(mut ndev) = crate::iface::lookup_uid(dev.uid) else {
        return false;
    };
    if !ndev.link_up || !dev.running() {
        return false;
    }
    let gro = how == Deliver::GroCells && ndev.software_gro;
    if !gro {
        ndev.software_gro = false;
    }
    let name = ndev.name.clone();
    crate::tcp_stack::rx_handler_meta(Some(&ndev), &name, frame, meta, queue, false);
    if gro && !crate::iface::lookup_uid(dev.real_uid).is_some_and(|r| r.software_gro) {
        crate::tcp_stack::gro_flush();
    }
    true
}

/// The skb fields of a frame `macsec_finalize_skb` leaves: the checksum
/// state is reset (`CHECKSUM_NONE`), the hash and timestamp stay. A tag
/// the lower device stripped belonged to the protected frame.
fn decrypted_meta(meta: &crate::RxMeta) -> crate::RxMeta {
    crate::RxMeta {
        timestamp_ns: meta.timestamp_ns,
        rx_hash: meta.rx_hash,
        rx_hash_type: meta.rx_hash_type,
        ..crate::RxMeta::default()
    }
}

/// The lower device's `rx_handler`: `macsec_handle_frame`.
pub(crate) fn macsec_handle_frame(
    real: &crate::iface::NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> crate::iface::RxHandlerResult {
    use crate::iface::RxHandlerResult::{Consumed, Pass};
    if frame.len() < ETH_HLEN {
        return Consumed;
    }
    let secys = secys_on(&real.name);
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_MACSEC {
        return handle_not_macsec(&secys, frame, meta, queue);
    }
    let payload = frame.len() - ETH_HLEN;
    let pulled_sci = payload >= macsec_extra_len(true);
    if !pulled_sci && payload < macsec_extra_len(false) {
        return Consumed;
    }
    let tci = frame[ETH_HLEN];
    // E without C: not for the Controlled Port.
    if tci & (MACSEC_TCI_C | MACSEC_TCI_E) == MACSEC_TCI_E {
        return Pass(None);
    }
    if tci & MACSEC_TCI_SC != 0 && !pulled_sci {
        return Consumed;
    }
    let has_sci = tci & MACSEC_TCI_SC != 0;
    let an = usize::from(tci & MACSEC_AN_MASK);
    let sci = macsec_frame_sci(frame, has_sci, &secys);
    if sci == 0 {
        return Consumed;
    }
    let mut found = None;
    for d in &secys {
        let s = d.secy.lock();
        if let Some(sc) = s.rx_sc(sci) {
            found = Some((d.clone(), sc.clone(), s.clone_config()));
            break;
        }
    }
    let Some((dev, rx_sc, secy)) = found else {
        return nosci(&secys, frame, has_sci, meta, queue);
    };
    let rxsc_stats = &rx_sc.stats;
    if !macsec_validate_skb(frame, secy.icv_len, secy.xpn) {
        add64(&dev.stats.in_pkts_bad_tag, 1);
        crate::iface::note_rx_errors(&dev.name, 1);
        return Consumed;
    }
    let rx_sa = rx_sc.sa[an].clone().filter(RxSa::active);
    let hdr_pn = u32::from_be_bytes([
        frame[ETH_HLEN + 2],
        frame[ETH_HLEN + 3],
        frame[ETH_HLEN + 4],
        frame[ETH_HLEN + 5],
    ]);
    if let Some(rx_sa) = rx_sa.as_ref() {
        // "PN check to avoid decrypting obviously wrong packets".
        if secy.replay_protect {
            let lower = rx_sa.next_pn_halves().0;
            let mut late = lower >= secy.replay_window && hdr_pn < lower - secy.replay_window;
            if secy.xpn {
                late = late && pn_same_half(lower, hdr_pn);
            }
            if late {
                add64(&rxsc_stats.in_pkts_late, 1);
                crate::iface::note_rx_drop(&dev.name, 1);
                return Consumed;
            }
        }
        let mut valid = false;
        // "Disabled && !changed text => skip validation".
        if tci & MACSEC_TCI_C != 0 || secy.validate_frames != ValidationType::Disabled {
            match macsec_decrypt(frame, rx_sa, sci, &secy, has_sci) {
                Ok(v) => valid = v,
                Err(_) => return Consumed,
            }
        }
        if !macsec_post_decrypt(frame, &secy, rx_sa, &rx_sc, hdr_pn, valid, has_sci, &dev) {
            return Consumed;
        }
    } else {
        // 10.6.1 the SA is not in use.
        if tci & MACSEC_TCI_C != 0 || secy.validate_frames == ValidationType::Strict {
            add64(&rxsc_stats.in_pkts_not_using_sa, 1);
            crate::iface::note_rx_errors(&dev.name, 1);
            return Consumed;
        }
        add64(&rxsc_stats.in_pkts_unused_sa, 1);
    }
    // deliver:
    let (start, end) = finalize(frame, usize::from(secy.icv_len), macsec_extra_len(has_sci));
    let inner = &mut frame[start..end];
    let len = inner.len();
    if deliver_on(&dev, inner, &decrypted_meta(meta), queue, Deliver::GroCells) {
        crate::iface::dev_sw_netstats_rx_add(&dev.name, len);
    } else {
        crate::iface::note_rx_drop(&dev.name, 1);
    }
    Consumed
}

/// The `nosci` branch of `macsec_handle_frame` (10.6.1 the SC is not
/// found): the frame goes on to the lower device, stripped of its SecTAG
/// and default ICV unless it carries changed text.
fn nosci(
    secys: &[TcbArc<MacsecDev>],
    frame: &mut [u8],
    has_sci: bool,
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> crate::iface::RxHandlerResult {
    use crate::iface::RxHandlerResult::{Consumed, Pass};
    let cbit = frame[ETH_HLEN] & MACSEC_TCI_C != 0;
    let mut window = (0, frame.len());
    if !cbit {
        let len = macsec_extra_len(has_sci);
        if frame.len() < ETH_HLEN + len + usize::from(MACSEC_DEFAULT_ICV_LEN) {
            return Consumed;
        }
        window = finalize(frame, usize::from(MACSEC_DEFAULT_ICV_LEN), len);
    }
    for d in secys {
        let strict = d.secy.lock().validate_frames == ValidationType::Strict;
        if cbit || strict {
            add64(&d.stats.in_pkts_no_sci, 1);
            crate::iface::note_rx_errors(&d.name, 1);
            continue;
        }
        let mut copy = frame[window.0..window.1].to_vec();
        if deliver_on(d, &mut copy, meta, queue, Deliver::NetifRx) {
            add64(&d.stats.in_pkts_unknown_sci, 1);
        } else {
            crate::iface::note_rx_drop(&d.name, 1);
        }
    }
    Pass((window != (0, frame.len())).then_some(window))
}

/// `handle_not_macsec`: untagged frames reach the uncontrolled port; an
/// offloaded, running SecY takes frames for its address (and multicast,
/// and everything when promiscuous); a non-strict software SecY gets a
/// copy.
fn handle_not_macsec(
    secys: &[TcbArc<MacsecDev>],
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> crate::iface::RxHandlerResult {
    use crate::iface::RxHandlerResult::{Consumed, Pass};
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&frame[..ETH_ALEN]);
    // `skb_metadata_dst(skb)`, `md_dst->type == METADATA_MACSEC`.
    let md_dst = super::rx_md_dst();
    for d in secys {
        if d.is_offloaded() && d.running() {
            let Some(ops) = macsec_get_ops(d) else {
                continue;
            };
            if ops.rx_uses_md_dst() && md_dst.is_none() {
                continue;
            }
            if let Some(sci) = md_dst {
                // "device indicated macsec offload occurred": to the SecY
                // with an RX SC for that SCI (`find_rx_sc`), as
                // RX_HANDLER_ANOTHER (`eth_skb_pkt_type` on the MACsec
                // device).
                if d.secy.lock().rx_sc(sci).is_none() {
                    continue;
                }
                let _ = deliver_on(d, frame, meta, queue, Deliver::NetifRx);
                return Consumed;
            }
            let mac = d.rx_mode.lock().mac;
            let promisc = crate::iface::lookup_uid(d.uid).is_some_and(|s| s.promisc);
            if dst == mac || (dst[0] & 1 == 0 && promisc) {
                // RX_HANDLER_ANOTHER on the MACsec device.
                let _ = deliver_on(d, frame, meta, queue, Deliver::NetifRx);
                return Consumed;
            }
            if dst[0] & 1 != 0 {
                let mut copy = frame.to_vec();
                let _ = deliver_on(d, &mut copy, meta, queue, Deliver::NetifRx);
            }
            continue;
        }
        if d.secy.lock().validate_frames == ValidationType::Strict {
            add64(&d.stats.in_pkts_no_tag, 1);
            crate::iface::note_rx_drop(&d.name, 1);
            continue;
        }
        let mut copy = frame.to_vec();
        if deliver_on(d, &mut copy, meta, queue, Deliver::NetifRx) {
            add64(&d.stats.in_pkts_untagged, 1);
        }
    }
    Pass(None)
}

/// `macsec_decrypt`: `Ok(valid)` (`-EBADMSG` is `Ok(false)`: the caller
/// applies 10.6.5; an encrypted frame has C set and is dropped there, so
/// its payload is left as received), `Err` for the other failures, which
/// drop it.
fn macsec_decrypt(
    frame: &mut [u8],
    rx_sa: &RxSa,
    sci: Sci,
    secy: &SecY,
    has_sci: bool,
) -> Result<bool> {
    let icv_len = usize::from(secy.icv_len);
    let tci = frame[ETH_HLEN];
    let hdr_pn = u32::from_be_bytes([
        frame[ETH_HLEN + 2],
        frame[ETH_HLEN + 3],
        frame[ETH_HLEN + 4],
        frame[ETH_HLEN + 5],
    ]);
    let iv = if secy.xpn {
        let (lower, upper) = rx_sa.next_pn_halves();
        let mut upper = upper;
        if hdr_pn < lower && !pn_same_half(hdr_pn, lower) {
            upper = upper.wrapping_add(1);
        }
        let recovered = (u64::from(upper) << 32) | u64::from(hdr_pn);
        fill_iv_xpn(rx_sa.ssci, recovered, &rx_sa.key.salt)
    } else {
        fill_iv(sci, hdr_pn)
    };
    let total = frame.len();
    let (head, icv) = frame.split_at_mut(total - icv_len);
    let tfm = rx_sa.tfm();
    let r = if tci & MACSEC_TCI_E != 0 {
        // Confidentiality: Ethernet + SecTAG authenticated, payload
        // encrypted.
        let (aad, body) = head.split_at_mut(macsec_hdr_len(has_sci));
        tfm.open(&iv, aad, body, icv)
    } else {
        // Integrity only: all headers + data authenticated.
        tfm.open(&iv, head, &mut [], icv)
    };
    match r {
        Ok(()) => Ok(true),
        // -EBADMSG: invalid, validated by the caller (10.6.5).
        Err(narf_crypto::api::CryptoError::Auth) => Ok(false),
        Err(_) => Err(EINVAL),
    }
}

/// `macsec_post_decrypt`: the second replay check, the octet counters,
/// validation (10.6.5) and the next-PN update. `false` drops the frame.
#[allow(clippy::too_many_arguments)]
fn macsec_post_decrypt(
    frame: &[u8],
    secy: &SecY,
    rx_sa: &RxSa,
    rx_sc: &RxSc,
    pn: u32,
    valid: bool,
    has_sci: bool,
    dev: &MacsecDev,
) -> bool {
    let st = &rx_sc.stats;
    let tci = frame[ETH_HLEN];
    let mut g = rx_sa.pn_lock();
    let lower = *g as u32;
    // `lower >= replay_window ? lower - replay_window : 0`.
    let lowest_pn = lower.saturating_sub(secy.replay_window);
    // Replay check again (IEEE 802.1AE-2006 figure 10-5).
    if secy.replay_protect && pn < lowest_pn && (!secy.xpn || pn_same_half(pn, lowest_pn)) {
        drop(g);
        add64(&st.in_pkts_late, 1);
        crate::iface::note_rx_drop(&dev.name, 1);
        return false;
    }
    if secy.validate_frames != ValidationType::Disabled {
        let msdu_len = (frame.len() - macsec_hdr_len(has_sci) - usize::from(secy.icv_len)) as u64;
        if tci & MACSEC_TCI_E != 0 {
            add64(&st.in_octets_decrypted, msdu_len);
        } else {
            add64(&st.in_octets_validated, msdu_len);
        }
    }
    if !valid {
        drop(g);
        // 10.6.5
        if tci & MACSEC_TCI_C != 0 || secy.validate_frames == ValidationType::Strict {
            add64(&st.in_pkts_not_valid, 1);
            inc32(&rx_sa.stats.in_pkts_not_valid);
            crate::iface::note_rx_errors(&dev.name, 1);
            return false;
        }
        if secy.validate_frames == ValidationType::Check {
            add64(&st.in_pkts_invalid, 1);
            inc32(&rx_sa.stats.in_pkts_invalid);
        } else if pn < lowest_pn {
            add64(&st.in_pkts_delayed, 1);
        } else {
            add64(&st.in_pkts_unchecked, 1);
        }
        return true;
    }
    if pn < lowest_pn {
        add64(&st.in_pkts_delayed, 1);
    } else {
        add64(&st.in_pkts_ok, 1);
        inc32(&rx_sa.stats.in_pkts_ok);
    }
    // "Instead of pn >= - to support pn overflow in xpn".
    let next = pn.wrapping_add(1);
    let upper = (*g >> 32) as u32;
    if next > lower {
        *g = (u64::from(upper) << 32) | u64::from(next);
    } else if secy.xpn && (next == 0 || !pn_same_half(pn, lower)) {
        *g = (u64::from(upper.wrapping_add(1)) << 32) | u64::from(next);
    }
    true
}

// ── rtnl link kind ──────────────────────────────────────────────────

/// `macsec_link_ops`.
pub(crate) static MACSEC_LINK_OPS: crate::netlink_route::link_ops::RtnlLinkOps =
    crate::netlink_route::link_ops::RtnlLinkOps {
        kind: "macsec",
        validate: link_validate,
        newlink: link_newlink,
        changelink: Some(link_changelink),
        dellink: Some(link_dellink),
        owns: netif_is_macsec,
        fill_info: link_fill_info,
        get_iflink: link_get_iflink,
        get_link_net: |name| crate::netlink_route::link_ops::net_of_link(link_real_dev(name)),
    };

fn link_data(data: Option<&[u8]>) -> Result<Option<LinkData>> {
    data.map(super::genl::parse_link_data).transpose()
}
/// The policy parse of `IFLA_INFO_DATA` and `macsec_validate_attr`.
fn link_validate(
    _: &crate::netlink_route::link_ops::LinkReq<'_>,
    data: Option<&[u8]>,
) -> Result<()> {
    macsec_validate_attr(link_data(data)?.as_ref())
}
fn link_newlink(
    req: &crate::netlink_route::link_ops::LinkReq<'_>,
    data: Option<&[u8]>,
) -> Result<String> {
    let data = link_data(data)?;
    macsec_newlink_at(
        &NewLink {
            name: req.ifname,
            link: req.link,
            address: req.address,
            net_ns_id: req.net_ns_id,
        },
        data.as_ref(),
        req.ifindex,
        req.dev_net(),
    )
}
fn link_changelink(name: &str, data: Option<&[u8]>) -> Result<()> {
    let dev = by_name(name).ok_or(ENODEV)?;
    let data = link_data(data)?;
    macsec_changelink(&dev, data.as_ref())
}
fn link_dellink(name: &str) -> Result<()> {
    let dev = by_name(name).ok_or(ENODEV)?;
    macsec_dellink(&dev);
    Ok(())
}
fn link_fill_info(name: &str) -> Option<Vec<u8>> {
    by_name(name).and_then(|d| super::genl::macsec_fill_info(&d))
}
fn link_real_dev(name: &str) -> Option<DevUid> {
    by_name(name).map(|d| d.real_uid)
}
/// `macsec_get_iflink`.
fn link_get_iflink(name: &str) -> Option<u32> {
    crate::netlink_route::link_ops::iflink_of(link_real_dev(name))
}
