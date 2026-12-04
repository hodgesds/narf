// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! `narf_net::macsec` for the module build: the MACsec offload of
//! `aq_macsec.c` (`macsec/`, the same files as built in) behind the
//! kernel's MACsec core (`modules/src/kabi_macsec.rs`).
//!
//! The kernel's SecY objects stay in the kernel. Each `mdo_*` call carries
//! its `macsec_context` encoded (`modules/src/kabi_macsec_abi.rs`); the
//! module rebuilds a [`macsec::SecY`] view from it, as the built-in core
//! hands the op a view of the SecY. What the driver keeps and acts on
//! later is named, not copied:
//!
//! - the live SecY (`ctx.live`, Atlantic's `sw_secy`) is a
//!   [`macsec::SecYHandle`] holding the kernel's handle id:
//!   `netif_running` / `is_dead` (`narf_macsec_secy_state`) and `secy()` /
//!   `with()` (`narf_macsec_secy_get`, a fresh view) ask the kernel;
//! - an SA of a view knows its `(handle, direction, SCI, AN)`:
//!   `set_next_pn` (the `get_{tx,rx}_sa_stats` write-back) is
//!   `narf_macsec_sa_set_next_pn` on the live SA, and
//!   [`macsec::macsec_pn_wrapped`] is `narf_macsec_pn_wrapped`.

use super::ctl::abi;

/// The MACsec records, compiled from the kernel's source.
#[path = "../../../../../../modules/src/kabi_macsec_abi.rs"]
pub(crate) mod macsec_abi;

/// `narf_net::macsec`.
pub mod macsec {
    #![allow(dead_code)]

    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use narf_module_rt::sync::SpinLock;

    use super::super::ctl::{abi, finish, next_cookie, req_bytes};
    use super::super::ffi;

    pub type Result<T> = core::result::Result<T, i32>;

    /// `sci_t`.
    pub type Sci = u64;

    pub const MACSEC_NUM_AN: usize = 4;
    pub const MACSEC_KEYID_LEN: usize = 16;
    pub const MACSEC_MAX_KEY_LEN: usize = 128;
    pub const MACSEC_SALT_LEN: usize = 12;
    pub const MACSEC_UNDEF_SSCI: u32 = u32::MAX;

    /// `enum macsec_validation_type`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(u8)]
    pub enum ValidationType {
        Disabled = 0,
        Check = 1,
        #[default]
        Strict = 2,
    }
    impl ValidationType {
        pub const fn from_u8(v: u8) -> Option<Self> {
            match v {
                0 => Some(Self::Disabled),
                1 => Some(Self::Check),
                2 => Some(Self::Strict),
                _ => None,
            }
        }
    }

    /// `enum macsec_offload`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(u8)]
    pub enum OffloadKind {
        #[default]
        Off = 0,
        Phy = 1,
        Mac = 2,
    }
    impl OffloadKind {
        pub const fn from_u8(v: u8) -> Option<Self> {
            match v {
                0 => Some(Self::Off),
                1 => Some(Self::Phy),
                2 => Some(Self::Mac),
                _ => None,
            }
        }
    }

    /// SA key bytes, zeroed on drop; `Debug` shows only the length.
    #[derive(Clone)]
    pub struct SaKey {
        bytes: [u8; MACSEC_MAX_KEY_LEN],
        len: usize,
    }
    impl SaKey {
        /// -EINVAL past `MACSEC_MAX_KEY_LEN`.
        pub fn new(key: &[u8]) -> Result<Self> {
            if key.len() > MACSEC_MAX_KEY_LEN {
                return Err(22);
            }
            let mut bytes = [0u8; MACSEC_MAX_KEY_LEN];
            bytes[..key.len()].copy_from_slice(key);
            Ok(Self {
                bytes,
                len: key.len(),
            })
        }
        pub fn as_bytes(&self) -> &[u8] {
            &self.bytes[..self.len]
        }
        pub fn len(&self) -> usize {
            self.len
        }
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }
    }
    impl Drop for SaKey {
        fn drop(&mut self) {
            for b in self.bytes.iter_mut() {
                // SAFETY: a plain byte of this key.
                unsafe { core::ptr::write_volatile(b, 0) };
            }
        }
    }
    impl core::fmt::Debug for SaKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("SaKey")
                .field("len", &self.len)
                .finish_non_exhaustive()
        }
    }

    /// `struct macsec_key` minus the transform.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct MacsecKeyId {
        pub id: [u8; MACSEC_KEYID_LEN],
        pub salt: [u8; MACSEC_SALT_LEN],
    }

    /// Where a view's SA lives: SecY handle, RX or TX, SCI, AN.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct SaAt {
        pub(crate) dev: u64,
        pub(crate) handle: u64,
        pub(crate) rx: bool,
        pub(crate) sci: Sci,
        pub(crate) an: u8,
    }

    macro_rules! sa_common {
        ($t:ident) => {
            impl $t {
                /// The next PN when the view was taken.
                pub fn next_pn(&self) -> u64 {
                    self.next_pn
                }
                /// `(lower, upper)`.
                pub fn next_pn_halves(&self) -> (u32, u32) {
                    (self.next_pn as u32, (self.next_pn >> 32) as u32)
                }
                /// `sa->next_pn = next_pn` on the live SA, when it is still
                /// the object this view was taken of
                /// (`narf_macsec_sa_set_next_pn`).
                pub fn set_next_pn(&self, next_pn: u64) {
                    if let Some(at) = self.at {
                        // SAFETY: plain values; the KABI validates the
                        // device and handle.
                        let _ = unsafe {
                            ffi::narf_macsec_sa_set_next_pn(
                                at.dev,
                                at.handle,
                                u32::from(at.rx),
                                at.sci,
                                u32::from(at.an),
                                next_pn,
                                self.sa_id,
                            )
                        };
                    }
                }
                /// `sa->active` when the view was taken.
                pub fn active(&self) -> bool {
                    self.active
                }
                /// Both are views of the same SA object (Linux pointer
                /// equality): the kernel SA's identity, so an SA deleted and
                /// re-added at the same AN is another SA.
                pub fn same_sa(&self, other: &Self) -> bool {
                    self.sa_id != 0 && self.sa_id == other.sa_id
                }
            }
        };
    }

    /// `struct macsec_rx_sa` (a view).
    #[derive(Clone, Debug)]
    pub struct RxSa {
        pub key: MacsecKeyId,
        pub ssci: u32,
        next_pn: u64,
        active: bool,
        at: Option<SaAt>,
        /// The kernel SA object's identity (`CSa::sa_id`).
        sa_id: u64,
    }
    sa_common!(RxSa);

    /// `struct macsec_tx_sa` (a view).
    #[derive(Clone, Debug)]
    pub struct TxSa {
        pub key: MacsecKeyId,
        pub ssci: u32,
        next_pn: u64,
        active: bool,
        at: Option<SaAt>,
        /// The kernel SA object's identity (`CSa::sa_id`).
        sa_id: u64,
    }
    sa_common!(TxSa);

    /// `struct macsec_rx_sc`.
    #[derive(Clone, Debug)]
    pub struct RxSc {
        pub sci: Sci,
        pub active: bool,
        pub sa: [Option<RxSa>; MACSEC_NUM_AN],
    }

    /// `struct macsec_tx_sc`.
    #[derive(Clone, Debug, Default)]
    pub struct TxSc {
        pub active: bool,
        pub encoding_sa: u8,
        pub encrypt: bool,
        pub send_sci: bool,
        pub end_station: bool,
        pub scb: bool,
        pub sa: [Option<TxSa>; MACSEC_NUM_AN],
    }

    /// `struct macsec_secy` (a view; `operational` as it was).
    #[derive(Clone, Debug)]
    pub struct SecY {
        pub netdev: String,
        pub ifindex: u32,
        pub mac: [u8; 6],
        pub n_rx_sc: u32,
        pub sci: Sci,
        pub key_len: u16,
        pub icv_len: u16,
        pub validate_frames: ValidationType,
        pub xpn: bool,
        operational: bool,
        pub protect_frames: bool,
        pub replay_protect: bool,
        pub replay_window: u32,
        pub tx_sc: TxSc,
        pub rx_sc: Vec<RxSc>,
        /// `(dev, handle)` of the live SecY, when known.
        at: Option<(u64, u64)>,
    }
    impl SecY {
        /// `secy->operational`.
        pub fn operational(&self) -> bool {
            self.operational
        }
        pub fn rx_sc(&self, sci: Sci) -> Option<&RxSc> {
            self.rx_sc.iter().find(|sc| sc.sci == sci)
        }
        /// Linux `macsec_send_sci`.
        pub fn send_sci(&self) -> bool {
            self.tx_sc.send_sci || (self.n_rx_sc > 1 && !self.tx_sc.end_station && !self.tx_sc.scb)
        }
    }

    /// `ctx->sa`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct SaContext<'a> {
        pub update_pn: bool,
        pub assoc_num: u8,
        pub key: Option<&'a SaKey>,
        pub rx_sa: Option<&'a RxSa>,
        pub tx_sa: Option<&'a TxSa>,
    }

    /// `struct macsec_context`.
    #[derive(Clone, Copy, Debug)]
    pub struct MacsecContext<'a> {
        pub iface: &'a str,
        pub offload: OffloadKind,
        pub secy: &'a SecY,
        pub rx_sc: Option<&'a RxSc>,
        pub sa: SaContext<'a>,
        pub live: Option<&'a SecYHandle>,
    }

    /// `struct macsec_dev_stats`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct DevStats {
        pub out_pkts_untagged: u64,
        pub in_pkts_untagged: u64,
        pub out_pkts_too_long: u64,
        pub in_pkts_no_tag: u64,
        pub in_pkts_bad_tag: u64,
        pub in_pkts_unknown_sci: u64,
        pub in_pkts_no_sci: u64,
        pub in_pkts_overrun: u64,
    }
    /// `struct macsec_tx_sc_stats`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TxScStats {
        pub out_pkts_protected: u64,
        pub out_pkts_encrypted: u64,
        pub out_octets_protected: u64,
        pub out_octets_encrypted: u64,
    }
    /// `struct macsec_tx_sa_stats`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TxSaStats {
        pub out_pkts_protected: u32,
        pub out_pkts_encrypted: u32,
    }
    /// `struct macsec_rx_sc_stats`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RxScStats {
        pub in_octets_validated: u64,
        pub in_octets_decrypted: u64,
        pub in_pkts_unchecked: u64,
        pub in_pkts_delayed: u64,
        pub in_pkts_ok: u64,
        pub in_pkts_invalid: u64,
        pub in_pkts_late: u64,
        pub in_pkts_not_valid: u64,
        pub in_pkts_not_using_sa: u64,
        pub in_pkts_unused_sa: u64,
    }
    /// `struct macsec_rx_sa_stats`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RxSaStats {
        pub in_pkts_ok: u32,
        pub in_pkts_invalid: u32,
        pub in_pkts_not_valid: u32,
        pub in_pkts_not_using_sa: u32,
        pub in_pkts_unused_sa: u32,
    }

    /// Linux `struct macsec_ops` (the kernel trait's text and defaults).
    pub trait MacsecOffload: core::fmt::Debug + Send + Sync {
        fn dev_open(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn dev_stop(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn add_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn upd_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn del_secy(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn add_rxsc(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn upd_rxsc(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn del_rxsc(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn add_rxsa(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn upd_rxsa(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn del_rxsa(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn add_txsa(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn upd_txsa(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn del_txsa(&self, _: &MacsecContext<'_>) -> Result<()> {
            Err(95)
        }
        fn get_dev_stats(&self, _: &MacsecContext<'_>, _: &mut DevStats) -> Result<()> {
            Err(95)
        }
        fn get_tx_sc_stats(&self, _: &MacsecContext<'_>, _: &mut TxScStats) -> Result<()> {
            Err(95)
        }
        fn get_tx_sa_stats(&self, _: &MacsecContext<'_>, _: &mut TxSaStats) -> Result<()> {
            Err(95)
        }
        fn get_rx_sc_stats(&self, _: &MacsecContext<'_>, _: &mut RxScStats) -> Result<()> {
            Err(95)
        }
        fn get_rx_sa_stats(&self, _: &MacsecContext<'_>, _: &mut RxSaStats) -> Result<()> {
            Err(95)
        }
        fn rx_uses_md_dst(&self) -> bool {
            false
        }
    }

    /// The live SecY of one MACsec device, by the kernel's handle id.
    /// Equality is identity (the kernel gives one SecY one id).
    #[derive(Clone, Debug)]
    pub struct SecYHandle {
        dev: u64,
        id: u64,
        ifindex: u32,
        name: String,
    }
    impl SecYHandle {
        pub fn ifindex(&self) -> u32 {
            self.ifindex
        }
        pub fn name(&self) -> String {
            self.name.clone()
        }
        fn state(&self) -> u32 {
            let mut flags = super::macsec_abi::SECY_DEAD;
            // SAFETY: a live output; the KABI validates the device.
            let _ = unsafe { ffi::narf_macsec_secy_state(self.dev, self.id, &mut flags) };
            flags
        }
        /// `netif_running(secy->netdev)`.
        pub fn netif_running(&self) -> bool {
            self.state() & super::macsec_abi::SECY_RUNNING != 0
        }
        /// A view of the SecY now (`narf_macsec_secy_get`); a deleted
        /// SecY's view is empty and not operational.
        pub fn secy(&self) -> SecY {
            let mut buf = alloc::vec![0u8; 1024];
            loop {
                let mut len = 0usize;
                // SAFETY: a live buffer and output.
                let r = unsafe {
                    ffi::narf_macsec_secy_get(
                        self.dev,
                        self.id,
                        buf.as_mut_ptr(),
                        buf.len(),
                        &mut len,
                    )
                };
                match r {
                    0 => {
                        buf.truncate(len);
                        break;
                    }
                    -105 if len > buf.len() && len <= abi::CTL_REPLY_MAX => buf.resize(len, 0),
                    _ => return empty_secy(&self.name, self.ifindex),
                }
            }
            decode_secy(&mut abi::Reader::new(&buf), Some((self.dev, self.id)))
                .unwrap_or_else(|| empty_secy(&self.name, self.ifindex))
        }
        /// Run `f` on a view of the SecY now.
        pub fn with<R>(&self, f: impl FnOnce(&SecY) -> R) -> R {
            f(&self.secy())
        }
        /// The device was deleted.
        pub fn is_dead(&self) -> bool {
            self.state() & super::macsec_abi::SECY_DEAD != 0
        }
    }
    impl PartialEq for SecYHandle {
        fn eq(&self, other: &Self) -> bool {
            self.dev == other.dev && self.id == other.id
        }
    }
    impl Eq for SecYHandle {}

    fn empty_secy(name: &str, ifindex: u32) -> SecY {
        SecY {
            netdev: String::from(name),
            ifindex,
            mac: [0; 6],
            n_rx_sc: 0,
            sci: 0,
            key_len: 0,
            icv_len: 0,
            validate_frames: ValidationType::Strict,
            xpn: false,
            operational: false,
            protect_frames: false,
            replay_protect: false,
            replay_window: 0,
            tx_sc: TxSc::default(),
            rx_sc: Vec::new(),
            at: None,
        }
    }

    /// `__macsec_pn_wrapped` on the live SecY (`narf_macsec_pn_wrapped`).
    pub fn macsec_pn_wrapped(secy: &SecY, tx_sa: &TxSa) {
        let Some((dev, handle)) = secy.at.or(tx_sa.at.map(|a| (a.dev, a.handle))) else {
            return;
        };
        let an = tx_sa.at.map_or(secy.tx_sc.encoding_sa, |a| a.an);
        // SAFETY: plain values; the KABI validates the device and handle.
        let _ = unsafe { ffi::narf_macsec_pn_wrapped(dev, handle, u32::from(an)) };
    }

    // ── decoding ────────────────────────────────────────────────────

    fn rx_sa_from(c: &super::macsec_abi::CSa, at: Option<SaAt>) -> Option<RxSa> {
        (c.present != 0).then(|| RxSa {
            key: MacsecKeyId {
                id: c.key_id,
                salt: c.salt,
            },
            ssci: c.ssci,
            next_pn: c.next_pn,
            active: c.active != 0,
            at,
            sa_id: c.sa_id,
        })
    }

    fn tx_sa_from(c: &super::macsec_abi::CSa, at: Option<SaAt>) -> Option<TxSa> {
        (c.present != 0).then(|| TxSa {
            key: MacsecKeyId {
                id: c.key_id,
                salt: c.salt,
            },
            ssci: c.ssci,
            next_pn: c.next_pn,
            active: c.active != 0,
            at,
            sa_id: c.sa_id,
        })
    }

    fn at(live: Option<(u64, u64)>, rx: bool, sci: Sci, an: usize) -> Option<SaAt> {
        live.map(|(dev, handle)| SaAt {
            dev,
            handle,
            rx,
            sci,
            an: an as u8,
        })
    }

    fn decode_rx_sc(r: &mut abi::Reader<'_>, live: Option<(u64, u64)>) -> Option<RxSc> {
        let c: super::macsec_abi::CRxScRec = r.pod()?;
        let mut sa: [Option<RxSa>; MACSEC_NUM_AN] = Default::default();
        for (an, slot) in sa.iter_mut().enumerate() {
            *slot = rx_sa_from(
                &r.pod::<super::macsec_abi::CSa>()?,
                at(live, true, c.sci, an),
            );
        }
        Some(RxSc {
            sci: c.sci,
            active: c.active != 0,
            sa,
        })
    }

    fn decode_secy(r: &mut abi::Reader<'_>, live: Option<(u64, u64)>) -> Option<SecY> {
        let c: super::macsec_abi::CSecYRec = r.pod()?;
        let netdev = core::str::from_utf8(r.bytes(c.netdev_len as usize)?).ok()?;
        let mut tx: [Option<TxSa>; MACSEC_NUM_AN] = Default::default();
        for (an, slot) in tx.iter_mut().enumerate() {
            *slot = tx_sa_from(
                &r.pod::<super::macsec_abi::CSa>()?,
                at(live, false, c.sci, an),
            );
        }
        let mut rx_sc = Vec::with_capacity(c.n_rx as usize);
        for _ in 0..c.n_rx {
            rx_sc.push(decode_rx_sc(r, live)?);
        }
        Some(SecY {
            netdev: String::from(netdev),
            ifindex: c.ifindex,
            mac: c.mac,
            n_rx_sc: c.n_rx_sc,
            sci: c.sci,
            key_len: c.key_len,
            icv_len: c.icv_len,
            validate_frames: ValidationType::from_u8(c.validate)?,
            xpn: c.xpn != 0,
            operational: c.operational != 0,
            protect_frames: c.protect_frames != 0,
            replay_protect: c.replay_protect != 0,
            replay_window: c.replay_window,
            tx_sc: TxSc {
                active: c.tx_active != 0,
                encoding_sa: c.tx_encoding_sa,
                encrypt: c.tx_encrypt != 0,
                send_sci: c.tx_send_sci != 0,
                end_station: c.tx_end_station != 0,
                scb: c.tx_scb != 0,
                sa: tx,
            },
            rx_sc,
            at: live,
        })
    }

    /// A decoded `mdo_*` request: everything a [`MacsecContext`] borrows.
    struct Ctx {
        iface: String,
        offload: OffloadKind,
        update_pn: bool,
        assoc_num: u8,
        key: Option<SaKey>,
        rx_sc: Option<RxSc>,
        rx_sa: Option<RxSa>,
        tx_sa: Option<TxSa>,
        secy: SecY,
        live: Option<SecYHandle>,
    }

    fn decode_ctx(dev: u64, b: &[u8]) -> Option<Ctx> {
        let mut r = abi::Reader::new(b);
        let c: super::macsec_abi::CMacsecCtx = r.pod()?;
        let iface = core::str::from_utf8(r.bytes(c.iface_len as usize)?).ok()?;
        let key = r.bytes(c.key_len as usize)?;
        let live = (c.live != 0).then_some((dev, c.live));
        let rx_sc = if c.has_rx_sc != 0 {
            Some(decode_rx_sc(&mut r, live)?)
        } else {
            None
        };
        // The op's own SA (an added one is not in its channel yet): named
        // by the context's SC and AN.
        let an = usize::from(c.assoc_num);
        let rx_sa = if c.has_rx_sa != 0 {
            let sci = rx_sc.as_ref().map_or(0, |sc| sc.sci);
            rx_sa_from(&r.pod::<super::macsec_abi::CSa>()?, at(live, true, sci, an))
        } else {
            None
        };
        let tx_sa_rec = if c.has_tx_sa != 0 {
            Some(r.pod::<super::macsec_abi::CSa>()?)
        } else {
            None
        };
        let secy = decode_secy(&mut r, live)?;
        let tx_sa = tx_sa_rec.and_then(|s| tx_sa_from(&s, at(live, false, secy.sci, an)));
        let live = live.map(|(dev, id)| SecYHandle {
            dev,
            id,
            ifindex: secy.ifindex,
            name: secy.netdev.clone(),
        });
        Some(Ctx {
            iface: String::from(iface),
            offload: OffloadKind::from_u8(c.offload)?,
            update_pn: c.update_pn != 0,
            assoc_num: c.assoc_num,
            key: if c.has_key != 0 {
                Some(SaKey::new(key).ok()?)
            } else {
                None
            },
            rx_sc,
            rx_sa,
            tx_sa,
            secy,
            live,
        })
    }

    // ── the op channel ──────────────────────────────────────────────

    struct Reg {
        cookie: u64,
        dev: u64,
        ifindex: u32,
        name: String,
        ops: Arc<dyn MacsecOffload>,
    }

    static OFFLOADS: SpinLock<Vec<Reg>> = SpinLock::new(Vec::new());

    /// `netdev->macsec_ops = ops` (`narf_macsec_set_offload`).
    pub fn set_macsec_offload(iface: &str, ops: Arc<dyn MacsecOffload>) -> bool {
        let Some((dev, ifindex)) = super::super::net::narf_net::iface::netif_of(iface) else {
            return false;
        };
        let cookie = next_cookie();
        {
            let mut g = OFFLOADS.lock();
            g.retain(|r| r.name != iface);
            g.push(Reg {
                cookie,
                dev,
                ifindex,
                name: String::from(iface),
                ops,
            });
        }
        // SAFETY: `macsec_upcall` is a `CtlFn` in module text, withdrawn with
        // the device context.
        let r = unsafe {
            ffi::narf_macsec_set_offload(
                dev,
                ifindex,
                abi::CTL_ABI_VERSION,
                macsec_upcall as usize,
                cookie,
            )
        };
        if r != 0 {
            OFFLOADS.lock().retain(|r| r.cookie != cookie);
        }
        r == 0
    }

    /// Withdraw the offload (`narf_macsec_clear_offload`).
    pub fn clear_macsec_offload(iface: &str) -> bool {
        let reg = {
            let mut g = OFFLOADS.lock();
            let Some(i) = g.iter().position(|r| r.name == iface) else {
                return false;
            };
            g.swap_remove(i)
        };
        // SAFETY: plain values; the KABI validates the device.
        unsafe { ffi::narf_macsec_clear_offload(reg.dev, reg.ifindex) == 0 }
    }

    fn stats_reply<C: abi::Pod>(rc: Result<()>, s: &C) -> core::result::Result<Vec<u8>, i32> {
        let mut w = abi::Writer::new();
        w.pod(&super::macsec_abi::CStatsRc {
            rc: match rc {
                Ok(()) => 0,
                Err(e) => -e.abs(),
            },
            _pad: 0,
        })
        .pod(s);
        Ok(w.finish())
    }

    /// The MACsec op channel's callback: one `mdo_*` on the decoded
    /// context.
    extern "C" fn macsec_upcall(
        cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        let Some((dev, ops)) = OFFLOADS
            .lock()
            .iter()
            .find(|r| r.cookie == cookie)
            .map(|r| (r.dev, r.ops.clone()))
        else {
            return -19;
        };
        if op == super::macsec_abi::MACSEC_OP_RX_USES_MD_DST {
            let v = u32::from(ops.rx_uses_md_dst());
            return finish(
                Ok(abi::bytes_of(&abi::CU32 { v }).to_vec()),
                out,
                cap,
                out_len,
            );
        }
        // SAFETY: the kernel lends `req_len` bytes for the call.
        let req = unsafe { req_bytes(req, req_len) };
        let Some(c) = decode_ctx(dev, req) else {
            return abi::EINVAL;
        };
        let ctx = MacsecContext {
            iface: &c.iface,
            offload: c.offload,
            secy: &c.secy,
            rx_sc: c.rx_sc.as_ref(),
            sa: SaContext {
                update_pn: c.update_pn,
                assoc_num: c.assoc_num,
                key: c.key.as_ref(),
                rx_sa: c.rx_sa.as_ref(),
                tx_sa: c.tx_sa.as_ref(),
            },
            live: c.live.as_ref(),
        };
        let unit = |r: Result<()>| r.map(|()| Vec::new());
        let r = match op {
            super::macsec_abi::MACSEC_OP_DEV_OPEN => unit(ops.dev_open(&ctx)),
            super::macsec_abi::MACSEC_OP_DEV_STOP => unit(ops.dev_stop(&ctx)),
            super::macsec_abi::MACSEC_OP_ADD_SECY => unit(ops.add_secy(&ctx)),
            super::macsec_abi::MACSEC_OP_UPD_SECY => unit(ops.upd_secy(&ctx)),
            super::macsec_abi::MACSEC_OP_DEL_SECY => unit(ops.del_secy(&ctx)),
            super::macsec_abi::MACSEC_OP_ADD_RXSC => unit(ops.add_rxsc(&ctx)),
            super::macsec_abi::MACSEC_OP_UPD_RXSC => unit(ops.upd_rxsc(&ctx)),
            super::macsec_abi::MACSEC_OP_DEL_RXSC => unit(ops.del_rxsc(&ctx)),
            super::macsec_abi::MACSEC_OP_ADD_RXSA => unit(ops.add_rxsa(&ctx)),
            super::macsec_abi::MACSEC_OP_UPD_RXSA => unit(ops.upd_rxsa(&ctx)),
            super::macsec_abi::MACSEC_OP_DEL_RXSA => unit(ops.del_rxsa(&ctx)),
            super::macsec_abi::MACSEC_OP_ADD_TXSA => unit(ops.add_txsa(&ctx)),
            super::macsec_abi::MACSEC_OP_UPD_TXSA => unit(ops.upd_txsa(&ctx)),
            super::macsec_abi::MACSEC_OP_DEL_TXSA => unit(ops.del_txsa(&ctx)),
            super::macsec_abi::MACSEC_OP_GET_DEV_STATS => {
                let mut s = DevStats::default();
                let rc = ops.get_dev_stats(&ctx, &mut s);
                stats_reply(rc, &super::macsec_abi::CMacsecDevStats::from_nic(&s))
            }
            super::macsec_abi::MACSEC_OP_GET_TX_SC_STATS => {
                let mut s = TxScStats::default();
                let rc = ops.get_tx_sc_stats(&ctx, &mut s);
                stats_reply(rc, &super::macsec_abi::CMacsecTxScStats::from_nic(&s))
            }
            super::macsec_abi::MACSEC_OP_GET_TX_SA_STATS => {
                let mut s = TxSaStats::default();
                let rc = ops.get_tx_sa_stats(&ctx, &mut s);
                stats_reply(rc, &super::macsec_abi::CMacsecTxSaStats::from_nic(&s))
            }
            super::macsec_abi::MACSEC_OP_GET_RX_SC_STATS => {
                let mut s = RxScStats::default();
                let rc = ops.get_rx_sc_stats(&ctx, &mut s);
                stats_reply(rc, &super::macsec_abi::CMacsecRxScStats::from_nic(&s))
            }
            super::macsec_abi::MACSEC_OP_GET_RX_SA_STATS => {
                let mut s = RxSaStats::default();
                let rc = ops.get_rx_sa_stats(&ctx, &mut s);
                stats_reply(rc, &super::macsec_abi::CMacsecRxSaStats::from_nic(&s))
            }
            _ => Err(95),
        };
        finish(r, out, cap, out_len)
    }
}
