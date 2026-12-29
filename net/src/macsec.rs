// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IEEE 802.1AE MACsec: Linux `drivers/net/macsec.c` and the offload
//! contract of `include/net/macsec.h` (`struct macsec_ops`,
//! `struct macsec_context`, the SecY / SC / SA objects and statistics).
//!
//! * [`dev`] (`macsec_dev.rs`) is the MACsec net device: the rtnl link
//!   kind `macsec` (`macsec_newlink` / `macsec_changelink` /
//!   `macsec_dellink`, `IFLA_MACSEC_*`), `ndo_open` / `ndo_stop`, the
//!   software datapath (`macsec_start_xmit` / `macsec_encrypt`,
//!   `macsec_handle_frame` / `macsec_decrypt`, replay protection,
//!   validation, PN wrap, the per-SA / SC / SecY counters) and the offload
//!   binding (`macsec_get_ops`, `macsec_offload`, `macsec_update_offload`).
//! * [`genl`] (`macsec_genl.rs`) is the `macsec` generic-netlink family
//!   (`ip macsec add/set/del/show`).
//!
//! A SecY is the [`SecY`] tree of its MACsec device, named by the device's
//! ifindex. Every view of it ([`SecY`] values handed to an offload in a
//! [`MacsecContext`], [`SecYHandle::secy`] snapshots) shares the live
//! state Linux drivers write through `ctx->secy`: an SA's next PN and
//! `active` flag (`tx_sa->lock`) and the SecY's `operational` flag. So
//! [`TxSa::set_next_pn`] / [`RxSa::set_next_pn`] (`mdo_get_*_sa_stats`) and
//! [`macsec_pn_wrapped`] take effect at once, on the device itself.
//!
//! A NIC driver registers its [`MacsecOffload`] for an interface with
//! [`set_macsec_offload`] (Linux `netdev->macsec_ops` with
//! `NETIF_F_HW_MACSEC`). [`OffloadedSecY`] is the in-kernel caller's way to
//! create and drive such a device (`offload mac`) without netlink.
//!
//! Keys are [`SaKey`]s: zeroed on drop, never printed by `Debug`.
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_lib::tcb_arena::{TcbArc, TcbVec};
use zeroize::Zeroize;

use crate::iface::DevUid;

#[path = "macsec_dev.rs"]
pub mod dev;
#[path = "macsec_genl.rs"]
pub mod genl;
#[cfg(any(test, feature = "kernel-test"))]
#[path = "macsec_tests.rs"]
mod tests;
#[cfg(any(test, feature = "kernel-test"))]
#[path = "macsec_w5_tests.rs"]
mod w5_tests;

pub type Result<T> = core::result::Result<T, i32>;

/// `MACSEC_NUM_AN`: association numbers per secure channel.
pub const MACSEC_NUM_AN: usize = 4;
/// `MACSEC_KEYID_LEN`.
pub const MACSEC_KEYID_LEN: usize = 16;
/// `MACSEC_MAX_KEY_LEN`.
pub const MACSEC_MAX_KEY_LEN: usize = 128;
/// `MACSEC_SALT_LEN` (XPN).
pub const MACSEC_SALT_LEN: usize = 12;
/// `MACSEC_DEFAULT_ICV_LEN`.
pub const MACSEC_DEFAULT_ICV_LEN: u16 = 16;
/// `MACSEC_MIN_ICV_LEN` / `MACSEC_STD_ICV_LEN`.
pub const MACSEC_MIN_ICV_LEN: u16 = 8;
pub const MACSEC_STD_ICV_LEN: u16 = 16;
/// `MACSEC_GCM_AES_128_SAK_LEN` / `MACSEC_GCM_AES_256_SAK_LEN`.
pub const MACSEC_KEY_LEN_128: u16 = 16;
pub const MACSEC_KEY_LEN_256: u16 = 32;
/// `MACSEC_DEFAULT_PN_LEN` / `MACSEC_XPN_PN_LEN`.
pub const MACSEC_DEFAULT_PN_LEN: usize = 4;
pub const MACSEC_XPN_PN_LEN: usize = 8;
/// `MACSEC_SCI_LEN`.
pub const MACSEC_SCI_LEN: usize = 8;
/// `MACSEC_PORT_ES` (host order).
pub const MACSEC_PORT_ES: u16 = 1;
/// `MACSEC_PORT_SCB`.
pub const MACSEC_PORT_SCB: u16 = 0;
/// `MACSEC_UNDEF_SCI`.
pub const MACSEC_UNDEF_SCI: Sci = u64::MAX;
/// `MACSEC_UNDEF_SSCI`.
pub const MACSEC_UNDEF_SSCI: u32 = u32::MAX;
/// `MACSEC_XPN_MAX_REPLAY_WINDOW`.
pub const MACSEC_XPN_MAX_REPLAY_WINDOW: u32 = (1 << 30) - 1;

/// `ETH_P_MACSEC`.
pub const ETH_P_MACSEC: u16 = 0x88E5;
/// SecTAG TCI bits (`MACSEC_TCI_*`) and `MACSEC_AN_MASK`.
pub const MACSEC_TCI_VERSION: u8 = 0x80;
pub const MACSEC_TCI_ES: u8 = 0x40;
pub const MACSEC_TCI_SC: u8 = 0x20;
pub const MACSEC_TCI_SCB: u8 = 0x10;
pub const MACSEC_TCI_E: u8 = 0x08;
pub const MACSEC_TCI_C: u8 = 0x04;
pub const MACSEC_AN_MASK: u8 = 0x03;
pub const MACSEC_TCI_CONFID: u8 = MACSEC_TCI_E | MACSEC_TCI_C;

/// Cipher suite ids (`if_macsec.h`, IEEE 802.1AE-2018 Table 14-1).
pub const MACSEC_CIPHER_ID_GCM_AES_128: u64 = 0x0080_C200_0100_0001;
pub const MACSEC_CIPHER_ID_GCM_AES_256: u64 = 0x0080_C200_0100_0002;
pub const MACSEC_CIPHER_ID_GCM_AES_XPN_128: u64 = 0x0080_C200_0100_0003;
pub const MACSEC_CIPHER_ID_GCM_AES_XPN_256: u64 = 0x0080_C200_0100_0004;
/// The deprecated GCM-AES-128 id Linux still reports
/// (`MACSEC_DEFAULT_CIPHER_ID`).
pub const MACSEC_DEFAULT_CIPHER_ID: u64 = 0x0080_0200_0100_0001;

/// A secure channel identifier (`sci_t`): the 8 SCI bytes (MAC address +
/// port, network order) read as a big-endian integer, so
/// `sci.to_be_bytes()` is the on-wire SCI and the bytes of a netlink
/// `sci_t` attribute.
pub type Sci = u64;

/// Linux `make_sci(addr, port)`.
pub const fn make_sci(mac: [u8; 6], port: u16) -> Sci {
    let p = port.to_be_bytes();
    u64::from_be_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], p[0], p[1]])
}

/// `enum macsec_validation_type` (`MACSEC_VALIDATE_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ValidationType {
    Disabled = 0,
    Check = 1,
    #[default]
    Strict = 2,
}
impl ValidationType {
    /// `MACSEC_VALIDATE_MAX` bounds the netlink value.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Disabled),
            1 => Some(Self::Check),
            2 => Some(Self::Strict),
            _ => None,
        }
    }
}

/// `enum macsec_offload` (`MACSEC_OFFLOAD_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum OffloadKind {
    #[default]
    Off = 0,
    Phy = 1,
    Mac = 2,
}
impl OffloadKind {
    /// `MACSEC_OFFLOAD_MAX` bounds the netlink value.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Phy),
            2 => Some(Self::Mac),
            _ => None,
        }
    }
}

/// SA key bytes (`ctx->sa.key`, `secy->key_len` long). Zeroed on drop;
/// `Debug` shows only the length.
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
        self.bytes.zeroize();
    }
}
impl core::fmt::Debug for SaKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SaKey")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// `struct macsec_key` minus the crypto transform: the user key id and
/// the XPN salt (`salt_t`, 12 bytes: SSCI half, then PN half).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacsecKeyId {
    pub id: [u8; MACSEC_KEYID_LEN],
    pub salt: [u8; MACSEC_SALT_LEN],
}

/// `tx_sa->lock` / `rx_sa->lock` and what it guards: the 64-bit
/// `next_pn` (`next_pn_halves`) and, for `__macsec_pn_wrapped`,
/// `active`. Shared by every view of the SA.
#[derive(Debug)]
struct SaState {
    next_pn: IrqSafeSpinLock<u64>,
    active: AtomicBool,
    /// The SA object's identity ([`RxSa::object_id`]), never reused.
    id: u64,
}
/// Identities handed to SA objects (0 is never one).
static NEXT_SA_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
impl SaState {
    fn new(next_pn: u64) -> Arc<Self> {
        Arc::new(Self {
            next_pn: IrqSafeSpinLock::new(next_pn),
            active: AtomicBool::new(false),
            id: NEXT_SA_ID.fetch_add(1, Ordering::Relaxed),
        })
    }
}

/// `sa->key.tfm`: the `gcm(aes)` AEAD `macsec_alloc_tfm` allocates from
/// the crypto API, keyed with the SAK, with `secy->icv_len` as the tag
/// length. Allocated once per SA (never per frame) and shared by every
/// view of the SA.
///
/// The transform is a synchronous implementation: the API's `gcm(aes)`
/// with offload engines masked out (`alloc_aead_sync`, Linux
/// `crypto_alloc_aead("gcm(aes)", 0, CRYPTO_ALG_ASYNC)` as `mac80211`
/// allocates), so CPU instructions where the machine has them and the
/// generic code otherwise. Linux `macsec.c` takes any implementation
/// and parks the skb on `-EINPROGRESS`; NARF's MACsec datapath runs
/// each frame to completion inside `ndo_start_xmit` / the lower
/// device's `rx_handler`, which must not wait for an engine, so every
/// request here completes on its first poll. No lock is held across a
/// request (the PN is taken under `tx_sa->lock` first). The NIC's own
/// MACsec offload ([`MacsecOffload`], the AQC1xx SecY engine) is the
/// asynchronous path and does not use this transform.
pub(crate) struct SaTfm(narf_crypto::api::AeadTfm);
impl core::fmt::Debug for SaTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}
impl SaTfm {
    /// The implementation in use (`/proc/crypto` driver name).
    #[cfg_attr(not(any(test, feature = "kernel-test")), allow(dead_code))]
    pub(crate) fn info(&self) -> &narf_crypto::api::AlgInfo {
        self.0.info()
    }

    /// Seal: encrypt `body` in place and write the ICV into `icv`
    /// (`body` empty: integrity only, `aad` is the whole frame).
    pub(crate) fn seal(
        &self,
        iv: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
        icv: &mut [u8],
    ) -> core::result::Result<(), narf_crypto::api::CryptoError> {
        // Room for the tag, so the implementation's append does not
        // reallocate.
        let mut data = Vec::with_capacity(body.len() + icv.len());
        data.extend_from_slice(body);
        let out = narf_crypto::api::run_sync(self.0.seal(iv, aad.to_vec(), data))?;
        if out.len() != body.len() + icv.len() {
            return Err(narf_crypto::api::CryptoError::Hardware);
        }
        let (ct, tag) = out.split_at(body.len());
        body.copy_from_slice(ct);
        icv.copy_from_slice(tag);
        Ok(())
    }

    /// Open: verify `icv` and decrypt `body` in place. On
    /// [`CryptoError::Auth`](narf_crypto::api::CryptoError::Auth) `body`
    /// is left as received (Linux decrypts in place first; the frame is
    /// dropped either way, since a frame with E set has C set).
    pub(crate) fn open(
        &self,
        iv: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
        icv: &[u8],
    ) -> core::result::Result<(), narf_crypto::api::CryptoError> {
        let mut sealed = Vec::with_capacity(body.len() + icv.len());
        sealed.extend_from_slice(body);
        sealed.extend_from_slice(icv);
        let out = narf_crypto::api::run_sync(self.0.open(iv, aad.to_vec(), sealed))?;
        if out.len() != body.len() {
            return Err(narf_crypto::api::CryptoError::Hardware);
        }
        body.copy_from_slice(&out);
        Ok(())
    }
}
/// `macsec_alloc_tfm`: `crypto_alloc_aead("gcm(aes)")` (synchronous
/// implementations, see [`SaTfm`]), `crypto_aead_setkey`,
/// `crypto_aead_setauthsize`. -EINVAL for a key or an ICV length
/// `gcm(aes)` refuses, -ENOENT when no implementation is registered.
fn alloc_tfm(key: &[u8], icv_len: u16) -> Result<Arc<SaTfm>> {
    let mut tfm = narf_crypto::api::alloc_aead_sync("gcm(aes)").map_err(|_| 2)?;
    tfm.setkey(key).map_err(|_| 22)?;
    tfm.set_tag_len(usize::from(icv_len)).map_err(|_| 22)?;
    Ok(Arc::new(SaTfm(tfm)))
}
/// `macsec_validate_attr`'s dummy transform: whether `gcm(aes)` takes an
/// ICV of `icv_len` bytes (allocated with a zero GCM-AES-128 key, then
/// freed).
pub(crate) fn icv_len_supported(icv_len: u16) -> Result<()> {
    alloc_tfm(&[0; MACSEC_KEY_LEN_128 as usize], icv_len).map(drop)
}

/// Per-SA software counters (`struct macsec_tx_sa_stats`, per CPU in
/// Linux; summed here).
#[derive(Debug, Default)]
pub(crate) struct TxSaCounters {
    pub(crate) out_pkts_protected: AtomicU32,
    pub(crate) out_pkts_encrypted: AtomicU32,
}
/// `struct macsec_rx_sa_stats` counters.
#[derive(Debug, Default)]
pub(crate) struct RxSaCounters {
    pub(crate) in_pkts_ok: AtomicU32,
    pub(crate) in_pkts_invalid: AtomicU32,
    pub(crate) in_pkts_not_valid: AtomicU32,
    pub(crate) in_pkts_not_using_sa: AtomicU32,
    pub(crate) in_pkts_unused_sa: AtomicU32,
}
/// `struct pcpu_tx_sc_stats` counters.
#[derive(Debug, Default)]
pub(crate) struct TxScCounters {
    pub(crate) out_pkts_protected: AtomicU64,
    pub(crate) out_pkts_encrypted: AtomicU64,
    pub(crate) out_octets_protected: AtomicU64,
    pub(crate) out_octets_encrypted: AtomicU64,
}
/// `struct pcpu_rx_sc_stats` counters.
#[derive(Debug, Default)]
pub(crate) struct RxScCounters {
    pub(crate) in_octets_validated: AtomicU64,
    pub(crate) in_octets_decrypted: AtomicU64,
    pub(crate) in_pkts_unchecked: AtomicU64,
    pub(crate) in_pkts_delayed: AtomicU64,
    pub(crate) in_pkts_ok: AtomicU64,
    pub(crate) in_pkts_invalid: AtomicU64,
    pub(crate) in_pkts_late: AtomicU64,
    pub(crate) in_pkts_not_valid: AtomicU64,
    pub(crate) in_pkts_not_using_sa: AtomicU64,
    pub(crate) in_pkts_unused_sa: AtomicU64,
}
pub(crate) fn inc32(c: &AtomicU32) {
    c.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn add64(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

macro_rules! sa_common {
    ($t:ident) => {
        impl $t {
            /// The 64-bit next PN (`sa->next_pn`, under `sa->lock`).
            pub fn next_pn(&self) -> u64 {
                *self.state.next_pn.lock()
            }
            /// `sa->next_pn_halves`: `(lower, upper)`.
            pub fn next_pn_halves(&self) -> (u32, u32) {
                let pn = self.next_pn();
                (pn as u32, (pn >> 32) as u32)
            }
            /// `sa->next_pn = next_pn` under `sa->lock`: the write-back an
            /// offload's `mdo_get_*_sa_stats` makes (Atlantic
            /// `aq_mdo_get_tx_sa_stats` / `aq_mdo_get_rx_sa_stats`). It is
            /// the live SA's PN from then on.
            pub fn set_next_pn(&self, next_pn: u64) {
                *self.state.next_pn.lock() = next_pn;
            }
            /// `sa->active`.
            pub fn active(&self) -> bool {
                self.state.active.load(Ordering::Acquire)
            }
            pub(crate) fn set_active(&self, active: bool) {
                self.state.active.store(active, Ordering::Release);
            }
            /// Both values are the same SA (Linux pointer equality).
            pub fn same_sa(&self, other: &Self) -> bool {
                Arc::ptr_eq(&self.state, &other.state)
            }
            /// The SA object's identity: equal for clones of one SA, never
            /// equal for two SAs (also an SA deleted and re-added at the
            /// same AN), and never 0. What crosses a C ABI in place of the
            /// pointer [`Self::same_sa`] compares.
            pub fn object_id(&self) -> u64 {
                self.state.id
            }
        }
    };
}

/// `struct macsec_rx_sa`. Clones share the SA (PN, `active`, transform,
/// counters).
#[derive(Clone, Debug)]
pub struct RxSa {
    pub key: MacsecKeyId,
    /// XPN short SCI (`MACSEC_UNDEF_SSCI` without XPN), as a number:
    /// `ssci.to_be_bytes()` are the IV / netlink bytes (iproute2 sends
    /// `htonl(ssci)`).
    pub ssci: u32,
    state: Arc<SaState>,
    tfm: Arc<SaTfm>,
    pub(crate) stats: Arc<RxSaCounters>,
}
sa_common!(RxSa);
impl RxSa {
    /// `init_rx_sa`: the transform for `sak` with `icv_len`, SSCI
    /// undefined, inactive, next PN 1.
    pub(crate) fn init(sak: &[u8], icv_len: u16) -> Result<Self> {
        Ok(Self {
            key: MacsecKeyId::default(),
            ssci: MACSEC_UNDEF_SSCI,
            state: SaState::new(1),
            tfm: alloc_tfm(sak, icv_len)?,
            stats: Arc::default(),
        })
    }
    /// A stand-alone RX SA (for drivers' fixtures).
    pub fn new(sak: &[u8], icv_len: u16, next_pn: u64, active: bool) -> Result<Self> {
        let sa = Self::init(sak, icv_len)?;
        sa.set_next_pn(next_pn);
        sa.set_active(active);
        Ok(sa)
    }
    pub(crate) fn tfm(&self) -> &SaTfm {
        &self.tfm
    }
    pub(crate) fn pn_lock(&self) -> narf_lib::sync::IrqSafeSpinLockGuard<'_, u64> {
        self.state.next_pn.lock()
    }
}

/// `struct macsec_tx_sa`. Clones share the SA.
#[derive(Clone, Debug)]
pub struct TxSa {
    pub key: MacsecKeyId,
    pub ssci: u32,
    state: Arc<SaState>,
    tfm: Arc<SaTfm>,
    pub(crate) stats: Arc<TxSaCounters>,
}
sa_common!(TxSa);
impl TxSa {
    /// `init_tx_sa`: the transform, SSCI undefined, inactive.
    pub(crate) fn init(sak: &[u8], icv_len: u16) -> Result<Self> {
        Ok(Self {
            key: MacsecKeyId::default(),
            ssci: MACSEC_UNDEF_SSCI,
            state: SaState::new(0),
            tfm: alloc_tfm(sak, icv_len)?,
            stats: Arc::default(),
        })
    }
    /// A stand-alone TX SA (for drivers' fixtures).
    pub fn new(sak: &[u8], icv_len: u16, next_pn: u64, active: bool) -> Result<Self> {
        let sa = Self::init(sak, icv_len)?;
        sa.set_next_pn(next_pn);
        sa.set_active(active);
        Ok(sa)
    }
    pub(crate) fn tfm(&self) -> &SaTfm {
        &self.tfm
    }
    pub(crate) fn pn_lock(&self) -> narf_lib::sync::IrqSafeSpinLockGuard<'_, u64> {
        self.state.next_pn.lock()
    }
}

/// `struct macsec_rx_sc`.
#[derive(Clone, Debug)]
pub struct RxSc {
    pub sci: Sci,
    pub active: bool,
    pub sa: [Option<RxSa>; MACSEC_NUM_AN],
    pub(crate) stats: Arc<RxScCounters>,
}
impl RxSc {
    pub(crate) fn new(sci: Sci, active: bool) -> Self {
        Self {
            sci,
            active,
            sa: Default::default(),
            stats: Arc::default(),
        }
    }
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
    pub(crate) stats: Arc<TxScCounters>,
}
/// `struct macsec_secy`. `netdev` / `uid` name the MACsec device
/// (Linux `secy->netdev`), `mac` is its address
/// (`secy->netdev->dev_addr`). `rx_sc` is in Linux list order (newest
/// first). Clones share `operational` and every SA's live state.
#[derive(Clone, Debug)]
pub struct SecY {
    pub netdev: String,
    /// `netdev->ifindex` without its namespace: the kernel's own number.
    pub uid: DevUid,
    pub mac: [u8; 6],
    pub n_rx_sc: u32,
    pub sci: Sci,
    pub key_len: u16,
    pub icv_len: u16,
    pub validate_frames: ValidationType,
    pub xpn: bool,
    operational: Arc<AtomicBool>,
    pub protect_frames: bool,
    pub replay_protect: bool,
    pub replay_window: u32,
    pub tx_sc: TxSc,
    pub rx_sc: Vec<RxSc>,
}
impl SecY {
    /// A SecY with the defaults of Linux `macsec_init_secy`: operational,
    /// GCM-AES-128, 16-byte ICV, strict validation, protect on, replay
    /// protection off, TX SC active with encoding SA 0, `encrypt` off,
    /// `send_sci` on, SCI from `mac` and port 1 (`MACSEC_PORT_ES`).
    pub fn new(netdev: &str, mac: [u8; 6]) -> Self {
        Self {
            netdev: String::from(netdev),
            uid: DevUid::NONE,
            mac,
            n_rx_sc: 0,
            sci: make_sci(mac, MACSEC_PORT_ES),
            key_len: MACSEC_KEY_LEN_128,
            icv_len: MACSEC_DEFAULT_ICV_LEN,
            validate_frames: ValidationType::Strict,
            xpn: false,
            operational: Arc::new(AtomicBool::new(true)),
            protect_frames: true,
            replay_protect: false,
            replay_window: 0,
            tx_sc: TxSc {
                active: true,
                send_sci: true,
                ..TxSc::default()
            },
            rx_sc: Vec::new(),
        }
    }
    /// `secy->operational`.
    pub fn operational(&self) -> bool {
        self.operational.load(Ordering::Acquire)
    }
    pub(crate) fn set_operational(&self, v: bool) {
        self.operational.store(v, Ordering::Release);
    }
    pub fn rx_sc(&self, sci: Sci) -> Option<&RxSc> {
        self.rx_sc.iter().find(|sc| sc.sci == sci)
    }
    /// Linux `macsec_send_sci`.
    pub fn send_sci(&self) -> bool {
        self.tx_sc.send_sci || (self.n_rx_sc > 1 && !self.tx_sc.end_station && !self.tx_sc.scb)
    }
    /// The cipher suite `nla_put_secy` / `macsec_fill_info` report;
    /// `None` for a key length neither suite has.
    pub fn cipher_suite(&self) -> Option<u64> {
        match (self.key_len, self.xpn) {
            (MACSEC_KEY_LEN_128, false) => Some(MACSEC_DEFAULT_CIPHER_ID),
            (MACSEC_KEY_LEN_128, true) => Some(MACSEC_CIPHER_ID_GCM_AES_XPN_128),
            (MACSEC_KEY_LEN_256, false) => Some(MACSEC_CIPHER_ID_GCM_AES_256),
            (MACSEC_KEY_LEN_256, true) => Some(MACSEC_CIPHER_ID_GCM_AES_XPN_256),
            _ => None,
        }
    }
}

/// `ctx->sa`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SaContext<'a> {
    /// `ctx->sa.update_pn`: the update carries a new next PN.
    pub update_pn: bool,
    pub assoc_num: u8,
    /// `ctx->sa.key`: present for add_rxsa / add_txsa only.
    pub key: Option<&'a SaKey>,
    pub rx_sa: Option<&'a RxSa>,
    pub tx_sa: Option<&'a TxSa>,
}

/// `struct macsec_context` (stats travel as an out-parameter of the op).
#[derive(Clone, Copy, Debug)]
pub struct MacsecContext<'a> {
    /// The offloading interface (`ctx->netdev` for MAC offload).
    pub iface: &'a str,
    pub offload: OffloadKind,
    /// The SecY as the op sees it. Its SAs and `operational` are the live
    /// ones.
    pub secy: &'a SecY,
    /// `ctx->rx_sc`; for RX SA ops the SA's channel (`rx_sa->sc`).
    pub rx_sc: Option<&'a RxSc>,
    pub sa: SaContext<'a>,
    /// The SecY's MACsec device, to keep as Linux drivers keep the
    /// `ctx->secy` pointer (Atlantic `sw_secy`). `None` only in a context
    /// built by hand.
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

/// Linux `struct macsec_ops` (Atlantic `aq_macsec_ops`). Every op defaults
/// to -EOPNOTSUPP; note Linux `macsec_offload()` treats a *missing* op as
/// success, so a driver that wants that returns `Ok(())` explicitly. Ops
/// run under the MACsec configuration lock (Linux `rtnl_lock`), never
/// under a SecY lock: an op may read the live SecY through
/// [`MacsecContext::live`]. The driver serializes against itself
/// (Atlantic `aq_locked_mdo_*` take `macsec_mutex`). The stats ops fill
/// the zeroed `ctx->stats.*` struct they are handed and may leave it
/// partly filled when they fail; the core shows it either way (Linux
/// `get_*_stats` ignore `macsec_offload()`'s return).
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
    /// `ops->rx_uses_md_dst`: the device marks the frames it decrypted
    /// with the SCI they matched ([`netif_receive_with_md_dst`]); the MACsec
    /// core then diverts only marked frames, to the SecY with that RX SC.
    fn rx_uses_md_dst(&self) -> bool {
        false
    }
}

/// The `METADATA_MACSEC` dst (`md_dst->u.macsec_info.sci`) of the frame
/// this CPU's driver is delivering now, 0 for none (an SCI is never 0).
static RX_MD_DST: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

fn md_dst_slot() -> &'static AtomicU64 {
    &RX_MD_DST[narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)]
}

/// `skb_dst_set(skb, &md_dst->dst)` with a `METADATA_MACSEC` dst on the
/// frame a driver hands the stack in `receive` (its receive call for that
/// one frame): the SCI of the RX SC the hardware decrypted it for, which
/// `handle_not_macsec` reads (`skb_metadata_dst`). A driver whose
/// [`MacsecOffload::rx_uses_md_dst`] is true marks every frame it
/// decrypted this way.
/// LINUX-GAP: the mark rides beside the frame on the receiving CPU for the
/// synchronous call, so a frame RPS steers to another CPU's backlog loses
/// it.
pub fn netif_receive_with_md_dst<R>(sci: Sci, receive: impl FnOnce() -> R) -> R {
    let slot = md_dst_slot();
    let prev = slot.swap(sci, Ordering::AcqRel);
    let r = receive();
    md_dst_slot().store(prev, Ordering::Release);
    r
}

/// `skb_metadata_dst(skb)` of type `METADATA_MACSEC` for the frame being
/// received on this CPU.
pub(crate) fn rx_md_dst() -> Option<Sci> {
    Some(md_dst_slot().load(Ordering::Acquire)).filter(|s| *s != 0)
}

type Registry = TcbVec<(String, Arc<dyn MacsecOffload>)>;
static OFFLOADS: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(TcbVec::new());

/// Install `ops` as interface `iface`'s MAC-level MACsec offload (Linux
/// `netdev->macsec_ops`). `NETIF_F_HW_MACSEC` is the driver's feature bit:
/// toggleable when the driver lists it in its `hw_features`
/// ([`crate::iface::set_hw_features`]), else fixed on while the ops are
/// registered (`macsec_check_offload` checks both). Replaces an earlier one;
/// `false` when `iface` is not registered. Unregistering the interface
/// drops it.
pub fn set_macsec_offload(iface: &str, ops: Arc<dyn MacsecOffload>) -> bool {
    let _stack = crate::crossing::into_stack();
    narf_memory::debug_assert_shared(&*ops);
    if crate::iface::lookup(iface).is_none() {
        return false;
    }
    let mut reg = lock_with_spare(|| OFFLOADS.lock(), 1);
    reg.retain(|(n, _)| n != iface);
    reg.push((String::from(iface), ops));
    true
}
/// The offload registered for `iface`.
pub fn macsec_offload(iface: &str) -> Option<Arc<dyn MacsecOffload>> {
    OFFLOADS
        .lock()
        .iter()
        .find(|(n, _)| n == iface)
        .map(|(_, o)| o.clone())
}
/// Withdraw `iface`'s offload (driver removal, Atlantic `aq_macsec_free`:
/// `nic->macsec_cfg = NULL`). MACsec devices on `iface` stay; their
/// offload calls find no ops from then on. Runs no op, so a driver may
/// call it under its own lock.
pub fn clear_macsec_offload(iface: &str) -> bool {
    let mut reg = OFFLOADS.lock();
    let before = reg.len();
    reg.retain(|(n, _)| n != iface);
    reg.len() != before
}

/// `iface::unregister` of `name`: the MACsec core's `NETDEV_UNREGISTER`
/// (`macsec_notify`: the MACsec devices on `name` are deleted, calling
/// their offload's `mdo_del_secy`; a MACsec device itself leaves the
/// core), then the offload registered on `name` goes.
pub(crate) fn netdev_unregister(gone: &crate::iface::NetIfaceSnapshot) {
    dev::netdev_unregistered(gone);
    clear_macsec_offload(&gone.name);
}

/// The live SecY of one MACsec device (Linux `struct macsec_secy *`
/// inside `struct macsec_dev`). Equality is identity.
#[derive(Clone)]
pub struct SecYHandle(pub(crate) TcbArc<dev::MacsecDev>);
impl SecYHandle {
    /// The MACsec device's ifindex in its network namespace
    /// (`secy->netdev->ifindex`).
    pub fn ifindex(&self) -> u32 {
        self.0.ifindex()
    }
    /// The MACsec device's name.
    pub fn name(&self) -> String {
        String::from(&self.0.name)
    }
    /// `netif_running(secy->netdev)`.
    pub fn netif_running(&self) -> bool {
        self.0.running()
    }
    /// A view of the SecY now (its SAs and `operational` stay live).
    pub fn secy(&self) -> SecY {
        self.0.secy.lock().clone()
    }
    /// Run `f` on the SecY under its lock. `f` must not call into the
    /// MACsec core or take another lock that an op may hold.
    pub fn with<R>(&self, f: impl FnOnce(&SecY) -> R) -> R {
        f(&self.0.secy.lock())
    }
    /// The device was deleted (its SecY is gone from the core).
    pub fn is_dead(&self) -> bool {
        self.0.dead.load(Ordering::Acquire)
    }
}
impl PartialEq for SecYHandle {
    fn eq(&self, other: &Self) -> bool {
        TcbArc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for SecYHandle {}
impl core::fmt::Debug for SecYHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecYHandle")
            .field("uid", &self.0.uid)
            .field("name", &self.0.name)
            .finish_non_exhaustive()
    }
}

/// The MACsec device `ifindex` of a network namespace (`get_dev_from_nl`).
pub fn secy_by_ifindex(net_ns_id: u64, ifindex: u32) -> Option<SecYHandle> {
    let netdev = crate::iface::by_index_in(net_ns_id, ifindex)?;
    dev::by_uid(netdev.uid).map(SecYHandle)
}

/// `__macsec_pn_wrapped`: the SA goes inactive and, while the SecY
/// protects frames, the SecY non-operational. Called with `tx_sa->lock`.
pub(crate) fn __macsec_pn_wrapped(secy: &SecY, tx_sa: &TxSa) {
    tx_sa.set_active(false);
    if secy.protect_frames {
        secy.set_operational(false);
    }
}

/// Linux `macsec_pn_wrapped(secy, tx_sa)` (Atlantic
/// `aq_check_txsa_expiration`): under `tx_sa->lock`, TX SA `tx_sa` stops
/// being active and, while `secy` protects frames, the SecY stops being
/// operational. `secy` is any view of the live SecY.
pub fn macsec_pn_wrapped(secy: &SecY, tx_sa: &TxSa) {
    let _stack = crate::crossing::into_stack();
    let _lock = tx_sa.pn_lock();
    __macsec_pn_wrapped(secy, tx_sa);
}

/// What an in-kernel caller supplies for a new or updated SA (the
/// `MACSEC_SA_ATTR_*` of a netlink request). `ssci` and `salt` are
/// required with XPN and refused without.
#[derive(Clone, Copy, Debug, Default)]
pub struct SaParams {
    pub pn: Option<u64>,
    pub active: Option<bool>,
    pub key_id: [u8; MACSEC_KEYID_LEN],
    pub ssci: Option<u32>,
    pub salt: Option<[u8; MACSEC_SALT_LEN]>,
}

/// A MACsec device offloaded to a NIC, created and driven in-kernel: the
/// `ip link add link <iface> <secy.netdev> type macsec ... offload mac` /
/// `ip macsec ...` of an in-kernel caller. Each method is the matching
/// `drivers/net/macsec.c` request on the live device (validation, `mdo_*`
/// call order, rollback on a driver error); dropping the handle deletes
/// the device (`macsec_dellink`).
#[derive(Debug)]
pub struct OffloadedSecY {
    handle: SecYHandle,
    live: bool,
}

impl OffloadedSecY {
    /// `macsec_newlink` with `IFLA_MACSEC_OFFLOAD = MACSEC_OFFLOAD_MAC`
    /// on `iface`, the device named `secy.netdev` with `secy.mac` and the
    /// SecY configuration of `secy` (no netlink policy is applied; its SC
    /// / SA tree is ignored). -EOPNOTSUPP without a registered offload,
    /// -EINVAL for a key length other than 16/32, -EEXIST for a taken name,
    /// -EBUSY for an SCI another SecY on `iface` uses; `mdo_add_secy`'s
    /// error otherwise.
    pub fn create(iface: &str, secy: SecY) -> Result<Self> {
        let handle = dev::macsec_newlink_secy(iface, secy, OffloadKind::Mac)?;
        Ok(Self { handle, live: true })
    }
    /// The live device.
    pub fn handle(&self) -> &SecYHandle {
        &self.handle
    }
    /// A view of the live SecY.
    pub fn secy(&self) -> SecY {
        self.handle.secy()
    }
    /// `dev_open` on the MACsec device (`macsec_dev_open`: `mdo_dev_open`).
    pub fn open(&mut self) -> Result<()> {
        dev::dev_change_up(&self.handle.0, true)
    }
    /// `dev_close` (`macsec_dev_stop`: `mdo_dev_stop`, errors ignored).
    pub fn stop(&mut self) {
        let _ = dev::dev_change_up(&self.handle.0, false);
    }
    /// `macsec_changelink`: change the SecY's configuration (its SC/SA
    /// tree, `n_rx_sc` and identity are kept), then `mdo_upd_secy`; a
    /// driver error restores the old configuration.
    pub fn update_secy(&mut self, change: impl FnOnce(&mut SecY)) -> Result<()> {
        dev::macsec_changelink_with(&self.handle.0, change)
    }
    /// `macsec_add_rxsc` (`active` defaults to on).
    pub fn add_rxsc(&mut self, sci: Sci, active: Option<bool>) -> Result<()> {
        dev::macsec_add_rxsc(&self.handle.0, sci, active)
    }
    /// `macsec_upd_rxsc`.
    pub fn upd_rxsc(&mut self, sci: Sci, active: Option<bool>) -> Result<()> {
        dev::macsec_upd_rxsc(&self.handle.0, sci, active)
    }
    /// `macsec_del_rxsc`.
    pub fn del_rxsc(&mut self, sci: Sci) -> Result<()> {
        dev::macsec_del_rxsc(&self.handle.0, sci)
    }
    /// The PN attribute an in-kernel PN stands for: 8 bytes for an XPN
    /// SecY or a value past 32 bits, 4 otherwise.
    fn pn_attr(&self, pn: Option<u64>) -> Option<dev::PnAttr> {
        let xpn = self.handle.with(|s| s.xpn);
        pn.map(|pn| dev::PnAttr {
            pn,
            len: if xpn || pn > u64::from(u32::MAX) {
                MACSEC_XPN_PN_LEN
            } else {
                MACSEC_DEFAULT_PN_LEN
            },
        })
    }
    fn sa_req<'k>(&self, key: Option<&'k [u8]>, p: &SaParams) -> dev::SaRequest<'k> {
        dev::SaRequest {
            pn: self.pn_attr(p.pn),
            active: p.active,
            key,
            key_id: key.map(|_| p.key_id),
            ssci: p.ssci,
            salt: p.salt,
        }
    }
    /// `macsec_add_rxsa`.
    pub fn add_rxsa(&mut self, sci: Sci, an: u8, key: &[u8], p: SaParams) -> Result<()> {
        let req = self.sa_req(Some(key), &p);
        dev::macsec_add_rxsa(&self.handle.0, sci, an, req)
    }
    /// `macsec_upd_rxsa`.
    pub fn upd_rxsa(
        &mut self,
        sci: Sci,
        an: u8,
        pn: Option<u64>,
        active: Option<bool>,
    ) -> Result<()> {
        let req = self.sa_req(
            None,
            &SaParams {
                pn,
                active,
                ..SaParams::default()
            },
        );
        dev::macsec_upd_rxsa(&self.handle.0, sci, an, req)
    }
    /// `macsec_del_rxsa`.
    pub fn del_rxsa(&mut self, sci: Sci, an: u8) -> Result<()> {
        dev::macsec_del_rxsa(&self.handle.0, sci, an)
    }
    /// `macsec_add_txsa` (the PN is required).
    pub fn add_txsa(&mut self, an: u8, key: &[u8], p: SaParams) -> Result<()> {
        let req = self.sa_req(Some(key), &p);
        dev::macsec_add_txsa(&self.handle.0, an, req)
    }
    /// `macsec_upd_txsa`.
    pub fn upd_txsa(&mut self, an: u8, pn: Option<u64>, active: Option<bool>) -> Result<()> {
        let req = self.sa_req(
            None,
            &SaParams {
                pn,
                active,
                ..SaParams::default()
            },
        );
        dev::macsec_upd_txsa(&self.handle.0, an, req)
    }
    /// `macsec_del_txsa`.
    pub fn del_txsa(&mut self, an: u8) -> Result<()> {
        dev::macsec_del_txsa(&self.handle.0, an)
    }
    /// `get_secy_stats`.
    pub fn dev_stats(&mut self) -> DevStats {
        dev::get_secy_stats(&self.handle.0)
    }
    /// `get_tx_sc_stats`.
    pub fn tx_sc_stats(&mut self) -> TxScStats {
        dev::get_tx_sc_stats(&self.handle.0)
    }
    /// `get_tx_sa_stats` for an existing SA (-ENODEV otherwise). A next PN
    /// the op reports is the SA's from then on.
    pub fn tx_sa_stats(&mut self, an: u8) -> Result<TxSaStats> {
        let secy = self.handle.secy();
        let sa = secy
            .tx_sc
            .sa
            .get(usize::from(an))
            .ok_or(22)?
            .clone()
            .ok_or(19)?;
        Ok(dev::get_tx_sa_stats(&self.handle.0, &secy, an, &sa))
    }
    /// `get_rx_sc_stats` for a known SCI (-ENODEV otherwise).
    pub fn rx_sc_stats(&mut self, sci: Sci) -> Result<RxScStats> {
        let secy = self.handle.secy();
        let sc = secy.rx_sc(sci).ok_or(19)?;
        Ok(dev::get_rx_sc_stats(&self.handle.0, &secy, sc))
    }
    /// `get_rx_sa_stats` for an existing SA (-ENODEV otherwise).
    pub fn rx_sa_stats(&mut self, sci: Sci, an: u8) -> Result<RxSaStats> {
        let secy = self.handle.secy();
        let sc = secy.rx_sc(sci).ok_or(19)?;
        let sa = sc.sa.get(usize::from(an)).ok_or(22)?.as_ref().ok_or(19)?;
        Ok(dev::get_rx_sa_stats(&self.handle.0, &secy, sc, an, sa))
    }
    /// `macsec_dellink` (`mdo_del_secy`, errors ignored, as
    /// `macsec_common_dellink`). Dropping the handle does the same.
    pub fn destroy(mut self) {
        self.release();
    }
    fn release(&mut self) {
        if core::mem::replace(&mut self.live, false) {
            dev::macsec_dellink(&self.handle.0);
        }
    }
}
impl Drop for OffloadedSecY {
    fn drop(&mut self) {
        self.release();
    }
}
