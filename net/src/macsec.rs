//! IEEE 802.1AE MACsec hardware-offload contract (Linux
//! `include/net/macsec.h`: `struct macsec_ops`, `struct macsec_context`,
//! the SecY / SC / SA objects and the offload statistics).
//!
//! NARF has no software MACsec netdev and no `ip macsec` (generic netlink
//! `macsec` family / `IFLA_MACSEC_*`) yet. A NIC driver registers its
//! [`MacsecOffload`] for an interface with [`set_macsec_offload`];
//! [`OffloadedSecY`] is the thin in-kernel entry point a future MACsec
//! device would drive. It keeps the SecY tree (TX SC + SAs, RX SCs + SAs)
//! and calls the `mdo_*` ops in the order `drivers/net/macsec.c` does,
//! with the same request validation, so the offload is reachable from
//! in-kernel callers and tests today.
//!
//! An offload reports into a live SecY the way Linux drivers write into
//! `struct macsec_secy`: [`macsec_tx_sa_set_next_pn`] /
//! [`macsec_rx_sa_set_next_pn`] (`tx_sa->next_pn = ...` from
//! `mdo_get_{tx,rx}_sa_stats`) and [`macsec_pn_wrapped`]. The SecY is named
//! by its offloading interface and MACsec device name; the next
//! [`OffloadedSecY`] call applies what was reported (its SecY is lent to
//! the ops, so a report made during an op lands right after it returns).
//!
//! Keys are [`SaKey`]s: zeroed on drop, never printed by `Debug`.
use alloc::{string::String, sync::Arc, vec::Vec};
use narf_lib::sync::IrqSafeSpinLock;
use zeroize::Zeroize;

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
/// GCM-AES-128 / GCM-AES-256 key lengths.
pub const MACSEC_KEY_LEN_128: u16 = 16;
pub const MACSEC_KEY_LEN_256: u16 = 32;

/// A secure channel identifier (`sci_t`): the 8 SCI bytes (MAC address +
/// port, network order) read as a big-endian integer, so
/// `sci.to_be_bytes()` is the on-wire SCI.
pub type Sci = u64;

/// Linux `make_sci(addr, port)`.
pub const fn make_sci(mac: [u8; 6], port: u16) -> Sci {
    let p = port.to_be_bytes();
    u64::from_be_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], p[0], p[1]])
}

/// `enum macsec_validation_type`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ValidationType {
    Disabled,
    Check,
    #[default]
    Strict,
}

/// `enum macsec_offload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OffloadKind {
    #[default]
    Off,
    Phy,
    Mac,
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
/// the XPN salt (`salt_t`, 12 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacsecKeyId {
    pub id: [u8; MACSEC_KEYID_LEN],
    pub salt: [u8; MACSEC_SALT_LEN],
}

/// `struct macsec_rx_sa`.
#[derive(Clone, Debug)]
pub struct RxSa {
    pub key: MacsecKeyId,
    /// The SA key, kept for drivers that re-program it after a reset.
    pub key_bytes: SaKey,
    /// XPN short SCI.
    pub ssci: u32,
    /// Next expected packet number (32-bit unless XPN).
    pub next_pn: u64,
    pub active: bool,
}
/// `struct macsec_tx_sa`.
#[derive(Clone, Debug)]
pub struct TxSa {
    pub key: MacsecKeyId,
    pub key_bytes: SaKey,
    pub ssci: u32,
    /// Next packet number to send.
    pub next_pn: u64,
    pub active: bool,
}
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
/// `struct macsec_secy`. `netdev` names the MACsec device (Linux
/// `secy->netdev`), `mac` is its address (`secy->netdev->dev_addr`).
#[derive(Clone, Debug)]
pub struct SecY {
    pub netdev: String,
    pub mac: [u8; 6],
    pub n_rx_sc: u32,
    pub sci: Sci,
    pub key_len: u16,
    pub icv_len: u16,
    pub validate_frames: ValidationType,
    pub xpn: bool,
    pub operational: bool,
    pub protect_frames: bool,
    pub replay_protect: bool,
    pub replay_window: u32,
    pub tx_sc: TxSc,
    pub rx_sc: Vec<RxSc>,
}
impl SecY {
    /// A SecY with Linux `macsec_newlink` defaults: GCM-AES-128, 16-byte
    /// ICV, strict validation, protect + encrypt on, SCI from `mac` port 1.
    pub fn new(netdev: &str, mac: [u8; 6]) -> Self {
        Self {
            netdev: String::from(netdev),
            mac,
            n_rx_sc: 0,
            sci: make_sci(mac, 1),
            key_len: MACSEC_KEY_LEN_128,
            icv_len: MACSEC_DEFAULT_ICV_LEN,
            validate_frames: ValidationType::Strict,
            xpn: false,
            operational: false,
            protect_frames: true,
            replay_protect: false,
            replay_window: 0,
            tx_sc: TxSc {
                active: true,
                encrypt: true,
                ..TxSc::default()
            },
            rx_sc: Vec::new(),
        }
    }
    pub fn rx_sc(&self, sci: Sci) -> Option<&RxSc> {
        self.rx_sc.iter().find(|sc| sc.sci == sci)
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

/// `struct macsec_context` (stats travel as the op's return value).
#[derive(Clone, Copy, Debug)]
pub struct MacsecContext<'a> {
    /// The offloading interface (`ctx->netdev` for MAC offload).
    pub iface: &'a str,
    pub offload: OffloadKind,
    pub secy: &'a SecY,
    /// `ctx->rx_sc`; for RX SA ops the SA's channel (`rx_sa->sc`).
    pub rx_sc: Option<&'a RxSc>,
    pub sa: SaContext<'a>,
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
/// run without NARF locks held; the driver serializes against itself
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
}

type Registry = Vec<(String, Arc<dyn MacsecOffload>)>;
static OFFLOADS: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Vec::new());

/// Install `ops` as interface `iface`'s MAC-level MACsec offload (Linux
/// `netdev->macsec_ops` + `NETIF_F_HW_MACSEC`). Replaces an earlier one;
/// `false` when `iface` is not registered. Unregistering the interface
/// drops it.
pub fn set_macsec_offload(iface: &str, ops: Arc<dyn MacsecOffload>) -> bool {
    if crate::iface::lookup(iface).is_none() {
        return false;
    }
    let mut reg = OFFLOADS.lock();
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
/// Withdraw `iface`'s offload (driver removal). Existing
/// [`OffloadedSecY`]s keep their reference until destroyed.
pub fn clear_macsec_offload(iface: &str) -> bool {
    let mut reg = OFFLOADS.lock();
    let before = reg.len();
    reg.retain(|(n, _)| n != iface);
    reg.len() != before
}

/// What offloads reported into one live SecY since its last
/// [`OffloadedSecY`] call (coalesced per SA; applied in this order: next
/// PNs, then PN wraps).
#[derive(Debug, Default)]
struct WriteBack {
    tx_next_pn: [Option<u64>; MACSEC_NUM_AN],
    rx_next_pn: Vec<(Sci, u8, u64)>,
    /// Bit `an`: `macsec_pn_wrapped` on TX SA `an`.
    tx_pn_wrapped: u8,
}
/// A live offloaded SecY's identity and its pending write-backs.
#[derive(Debug)]
struct LiveSecY {
    iface: String,
    secy: String,
    pending: IrqSafeSpinLock<WriteBack>,
}
static LIVE: IrqSafeSpinLock<Vec<Arc<LiveSecY>>> = IrqSafeSpinLock::new(Vec::new());

fn with_live(iface: &str, secy: &str, an: u8, f: impl FnOnce(&mut WriteBack)) -> bool {
    if usize::from(an) >= MACSEC_NUM_AN {
        return false;
    }
    let live = LIVE
        .lock()
        .iter()
        .find(|l| l.iface == iface && l.secy == secy)
        .cloned();
    match live {
        Some(l) => {
            f(&mut l.pending.lock());
            true
        }
        None => false,
    }
}

/// Linux `tx_sa->next_pn = next_pn` (under `tx_sa->lock`), as an offload's
/// `mdo_get_tx_sa_stats` does (Atlantic `aq_mdo_get_tx_sa_stats`): the
/// next PN of TX SA `an` of SecY `secy` (its MACsec device name,
/// `SecY::netdev`) offloaded on `iface`. `false` when no such live SecY
/// exists or `an` is out of range; an absent SA ignores it.
pub fn macsec_tx_sa_set_next_pn(iface: &str, secy: &str, an: u8, next_pn: u64) -> bool {
    with_live(iface, secy, an, |w| {
        w.tx_next_pn[usize::from(an)] = Some(next_pn)
    })
}

/// Linux `rx_sa->next_pn = next_pn` from `mdo_get_rx_sa_stats` (Atlantic
/// `aq_mdo_get_rx_sa_stats`) for RX SA `an` of RX SC `sci`.
pub fn macsec_rx_sa_set_next_pn(iface: &str, secy: &str, sci: Sci, an: u8, next_pn: u64) -> bool {
    with_live(iface, secy, an, |w| {
        w.rx_next_pn.retain(|(s, a, _)| !(*s == sci && *a == an));
        w.rx_next_pn.push((sci, an, next_pn));
    })
}

/// Linux `macsec_pn_wrapped(secy, tx_sa)` (Atlantic
/// `aq_check_txsa_expiration`): TX SA `an` stops being active and, while
/// the SecY protects frames, the SecY stops being operational
/// (`__macsec_pn_wrapped`).
pub fn macsec_pn_wrapped(iface: &str, secy: &str, an: u8) -> bool {
    with_live(iface, secy, an, |w| w.tx_pn_wrapped |= 1 << an)
}

/// The software half of an offloaded MACsec device: the SecY tree plus the
/// offload it was created on. Each method ports the matching
/// `drivers/net/macsec.c` request (validation, `mdo_*` call order,
/// rollback on a driver error).
#[derive(Debug)]
pub struct OffloadedSecY {
    iface: String,
    ops: Arc<dyn MacsecOffload>,
    secy: SecY,
    live: bool,
    /// This SecY's entry in the write-back registry.
    reports: Arc<LiveSecY>,
}

/// Packet-number width: 32 bits without XPN (`MACSEC_DEFAULT_PN_LEN`).
fn check_pn(secy: &SecY, pn: Option<u64>) -> Result<()> {
    match pn {
        Some(0) => Err(22),
        Some(pn) if !secy.xpn && pn > u64::from(u32::MAX) => Err(22),
        _ => Ok(()),
    }
}
fn check_an(an: u8) -> Result<usize> {
    let an = usize::from(an);
    if an >= MACSEC_NUM_AN {
        return Err(22);
    }
    Ok(an)
}

/// `ssci` and `salt` are required with XPN and ignored without.
#[derive(Clone, Copy, Debug, Default)]
pub struct SaParams {
    pub pn: Option<u64>,
    pub active: Option<bool>,
    pub key_id: [u8; MACSEC_KEYID_LEN],
    pub ssci: Option<u32>,
    pub salt: Option<[u8; MACSEC_SALT_LEN]>,
}

impl OffloadedSecY {
    /// Linux `macsec_update_offload(MACSEC_OFFLOAD_MAC)` / `macsec_newlink`
    /// with offload: `mdo_add_secy` on `iface`'s registered offload.
    /// -EOPNOTSUPP without one; -EINVAL for a key length other than 16/32.
    pub fn create(iface: &str, secy: SecY) -> Result<Self> {
        let ops = macsec_offload(iface).ok_or(95)?;
        if !matches!(secy.key_len, MACSEC_KEY_LEN_128 | MACSEC_KEY_LEN_256)
            || usize::from(secy.tx_sc.encoding_sa) >= MACSEC_NUM_AN
        {
            return Err(22);
        }
        let reports = Arc::new(LiveSecY {
            iface: String::from(iface),
            secy: secy.netdev.clone(),
            pending: IrqSafeSpinLock::new(WriteBack::default()),
        });
        let mut this = Self {
            iface: String::from(iface),
            ops,
            secy,
            live: false,
            reports,
        };
        this.ops.add_secy(&this.ctx(None, SaContext::default()))?;
        this.live = true;
        LIVE.lock().push(this.reports.clone());
        Ok(this)
    }
    /// Apply what offloads reported since the last call (the live SecY
    /// Linux drivers write into directly).
    fn absorb(&mut self) {
        let w = core::mem::take(&mut *self.reports.pending.lock());
        for (an, pn) in w.tx_next_pn.iter().enumerate() {
            if let (Some(pn), Some(sa)) = (pn, self.secy.tx_sc.sa[an].as_mut()) {
                sa.next_pn = *pn;
            }
        }
        for (sci, an, pn) in w.rx_next_pn {
            if let Some(sa) = self
                .secy
                .rx_sc
                .iter_mut()
                .find(|sc| sc.sci == sci)
                .and_then(|sc| sc.sa[usize::from(an)].as_mut())
            {
                sa.next_pn = pn;
            }
        }
        for an in 0..MACSEC_NUM_AN {
            if w.tx_pn_wrapped & (1 << an) == 0 {
                continue;
            }
            // `__macsec_pn_wrapped`.
            if let Some(sa) = self.secy.tx_sc.sa[an].as_mut() {
                sa.active = false;
                if self.secy.protect_frames {
                    self.secy.operational = false;
                }
            }
        }
    }
    fn ctx<'a>(&'a self, rx_sc: Option<&'a RxSc>, sa: SaContext<'a>) -> MacsecContext<'a> {
        MacsecContext {
            iface: &self.iface,
            offload: OffloadKind::Mac,
            secy: &self.secy,
            rx_sc,
            sa,
        }
    }
    /// The SecY with every reported write-back applied.
    pub fn secy(&mut self) -> &SecY {
        self.absorb();
        &self.secy
    }
    /// `macsec_dev_open`: `mdo_dev_open`.
    pub fn open(&mut self) -> Result<()> {
        self.absorb();
        let r = self.ops.dev_open(&self.ctx(None, SaContext::default()));
        self.absorb();
        r
    }
    /// `macsec_dev_stop`: `mdo_dev_stop`, errors ignored.
    pub fn stop(&mut self) {
        self.absorb();
        let _ = self.ops.dev_stop(&self.ctx(None, SaContext::default()));
        self.absorb();
    }
    /// `macsec_changelink` / `macsec_set_mac_address`: change the SecY's
    /// configuration (its SC/SA tree, `n_rx_sc` and `operational` are
    /// kept), then `mdo_upd_secy`; a driver error restores the old SecY.
    pub fn update_secy(&mut self, change: impl FnOnce(&mut SecY)) -> Result<()> {
        self.absorb();
        let old = self.secy.clone();
        change(&mut self.secy);
        self.secy.tx_sc.sa = old.tx_sc.sa.clone();
        self.secy.rx_sc = old.rx_sc.clone();
        self.secy.n_rx_sc = old.n_rx_sc;
        self.secy.operational = old.operational;
        if usize::from(self.secy.tx_sc.encoding_sa) >= MACSEC_NUM_AN {
            self.secy = old;
            return Err(22);
        }
        if let Err(e) = self.ops.upd_secy(&self.ctx(None, SaContext::default())) {
            self.secy = old;
            return Err(e);
        }
        Ok(())
    }
    /// `macsec_add_rxsc`: -EEXIST for a known SCI; the new channel (active
    /// unless `active == Some(false)`) is offered to `mdo_add_rxsc` and
    /// removed again on error.
    pub fn add_rxsc(&mut self, sci: Sci, active: Option<bool>) -> Result<()> {
        self.absorb();
        if self.secy.rx_sc(sci).is_some() {
            return Err(17);
        }
        let active = active.unwrap_or(true);
        self.secy.rx_sc.push(RxSc {
            sci,
            active,
            sa: Default::default(),
        });
        if active {
            self.secy.n_rx_sc += 1;
        }
        let i = self.secy.rx_sc.len() - 1;
        let result = self
            .ops
            .add_rxsc(&self.ctx(Some(&self.secy.rx_sc[i]), SaContext::default()));
        if result.is_err() {
            self.secy.rx_sc.pop();
            if active {
                self.secy.n_rx_sc -= 1;
            }
        }
        result
    }
    fn rx_index(&self, sci: Sci) -> Result<usize> {
        self.secy
            .rx_sc
            .iter()
            .position(|sc| sc.sci == sci)
            .ok_or(19)
    }
    /// `macsec_upd_rxsc`: change `active`, then `mdo_upd_rxsc`, restoring
    /// on error. -ENODEV for an unknown SCI.
    pub fn upd_rxsc(&mut self, sci: Sci, active: Option<bool>) -> Result<()> {
        self.absorb();
        let i = self.rx_index(sci)?;
        let was = self.secy.rx_sc[i].active;
        let n = self.secy.n_rx_sc;
        if let Some(a) = active {
            if a != was {
                self.secy.n_rx_sc = if a { n + 1 } else { n - 1 };
            }
            self.secy.rx_sc[i].active = a;
        }
        let result = self
            .ops
            .upd_rxsc(&self.ctx(Some(&self.secy.rx_sc[i]), SaContext::default()));
        if result.is_err() {
            self.secy.rx_sc[i].active = was;
            self.secy.n_rx_sc = n;
        }
        result
    }
    /// `macsec_del_rxsc`: `mdo_del_rxsc`, then the channel and its SAs go.
    pub fn del_rxsc(&mut self, sci: Sci) -> Result<()> {
        self.absorb();
        let i = self.rx_index(sci)?;
        self.ops
            .del_rxsc(&self.ctx(Some(&self.secy.rx_sc[i]), SaContext::default()))?;
        let sc = self.secy.rx_sc.remove(i);
        if sc.active {
            self.secy.n_rx_sc -= 1;
        }
        Ok(())
    }
    /// The SA's key and XPN fields from a request (`init_rx_sa` /
    /// `init_tx_sa` plus the SSCI/SALT copy): -EINVAL for a key of the
    /// wrong length or a missing XPN SSCI/salt.
    fn sa_key(&self, key: &[u8], p: &SaParams) -> Result<(MacsecKeyId, SaKey, u32)> {
        if key.len() != usize::from(self.secy.key_len) {
            return Err(22);
        }
        check_pn(&self.secy, p.pn)?;
        let mut id = MacsecKeyId {
            id: p.key_id,
            ..MacsecKeyId::default()
        };
        let mut ssci = 0;
        if self.secy.xpn {
            ssci = p.ssci.ok_or(22)?;
            id.salt = p.salt.ok_or(22)?;
        }
        Ok((id, SaKey::new(key)?, ssci))
    }
    /// `macsec_add_rxsa`: -ENODEV unknown SCI, -EBUSY for an occupied AN;
    /// next PN defaults to 1 and the SA starts inactive (`init_rx_sa`).
    /// `mdo_add_rxsa` sees the SA and key before it joins the channel.
    pub fn add_rxsa(&mut self, sci: Sci, an: u8, key: &[u8], p: SaParams) -> Result<()> {
        self.absorb();
        let an_i = check_an(an)?;
        let i = self.rx_index(sci)?;
        let (id, key_bytes, ssci) = self.sa_key(key, &p)?;
        if self.secy.rx_sc[i].sa[an_i].is_some() {
            return Err(16);
        }
        let sa = RxSa {
            key: id,
            key_bytes,
            ssci,
            next_pn: p.pn.unwrap_or(1),
            active: p.active.unwrap_or(false),
        };
        self.ops.add_rxsa(&self.ctx(
            Some(&self.secy.rx_sc[i]),
            SaContext {
                assoc_num: an,
                key: Some(&sa.key_bytes),
                rx_sa: Some(&sa),
                ..SaContext::default()
            },
        ))?;
        self.secy.rx_sc[i].sa[an_i] = Some(sa);
        Ok(())
    }
    /// `macsec_upd_rxsa`: optional new PN (`update_pn`) and active flag,
    /// then `mdo_upd_rxsa`; restored on error. -ENODEV for a missing SA.
    pub fn upd_rxsa(
        &mut self,
        sci: Sci,
        an: u8,
        pn: Option<u64>,
        active: Option<bool>,
    ) -> Result<()> {
        self.absorb();
        let an_i = check_an(an)?;
        let i = self.rx_index(sci)?;
        check_pn(&self.secy, pn)?;
        let old = self.secy.rx_sc[i].sa[an_i].clone().ok_or(19)?;
        {
            let sa = self.secy.rx_sc[i].sa[an_i].as_mut().unwrap();
            if let Some(pn) = pn {
                sa.next_pn = pn;
            }
            if let Some(a) = active {
                sa.active = a;
            }
        }
        let sc = &self.secy.rx_sc[i];
        let result = self.ops.upd_rxsa(&self.ctx(
            Some(sc),
            SaContext {
                assoc_num: an,
                update_pn: pn.is_some(),
                rx_sa: sc.sa[an_i].as_ref(),
                ..SaContext::default()
            },
        ));
        if result.is_err() {
            self.secy.rx_sc[i].sa[an_i] = Some(old);
        }
        result
    }
    /// `macsec_del_rxsa`: -EBUSY while the SA is active.
    pub fn del_rxsa(&mut self, sci: Sci, an: u8) -> Result<()> {
        self.absorb();
        let an_i = check_an(an)?;
        let i = self.rx_index(sci)?;
        let sc = &self.secy.rx_sc[i];
        let sa = sc.sa[an_i].as_ref().ok_or(19)?;
        if sa.active {
            return Err(16);
        }
        self.ops.del_rxsa(&self.ctx(
            Some(sc),
            SaContext {
                assoc_num: an,
                rx_sa: Some(sa),
                ..SaContext::default()
            },
        ))?;
        self.secy.rx_sc[i].sa[an_i] = None;
        Ok(())
    }
    /// `macsec_add_txsa`: the PN is required; -EBUSY for an occupied AN.
    /// After `mdo_add_txsa` the SecY becomes operational when this is the
    /// active encoding SA.
    pub fn add_txsa(&mut self, an: u8, key: &[u8], p: SaParams) -> Result<()> {
        self.absorb();
        let an_i = check_an(an)?;
        if p.pn.is_none() {
            return Err(22);
        }
        let (id, key_bytes, ssci) = self.sa_key(key, &p)?;
        if self.secy.tx_sc.sa[an_i].is_some() {
            return Err(16);
        }
        let sa = TxSa {
            key: id,
            key_bytes,
            ssci,
            next_pn: p.pn.unwrap_or(1),
            active: p.active.unwrap_or(false),
        };
        self.ops.add_txsa(&self.ctx(
            None,
            SaContext {
                assoc_num: an,
                key: Some(&sa.key_bytes),
                tx_sa: Some(&sa),
                ..SaContext::default()
            },
        ))?;
        if an == self.secy.tx_sc.encoding_sa && sa.active {
            self.secy.operational = true;
        }
        self.secy.tx_sc.sa[an_i] = Some(sa);
        Ok(())
    }
    /// `macsec_upd_txsa`: PN / active, the encoding SA drives
    /// `operational`, then `mdo_upd_txsa`; all restored on error.
    pub fn upd_txsa(&mut self, an: u8, pn: Option<u64>, active: Option<bool>) -> Result<()> {
        self.absorb();
        let an_i = check_an(an)?;
        check_pn(&self.secy, pn)?;
        let old = self.secy.tx_sc.sa[an_i].clone().ok_or(19)?;
        let was_operational = self.secy.operational;
        {
            let sa = self.secy.tx_sc.sa[an_i].as_mut().unwrap();
            if let Some(pn) = pn {
                sa.next_pn = pn;
            }
            if let Some(a) = active {
                sa.active = a;
            }
        }
        if an == self.secy.tx_sc.encoding_sa {
            self.secy.operational = self.secy.tx_sc.sa[an_i].as_ref().unwrap().active;
        }
        let result = self.ops.upd_txsa(&self.ctx(
            None,
            SaContext {
                assoc_num: an,
                update_pn: pn.is_some(),
                tx_sa: self.secy.tx_sc.sa[an_i].as_ref(),
                ..SaContext::default()
            },
        ));
        if result.is_err() {
            self.secy.tx_sc.sa[an_i] = Some(old);
            self.secy.operational = was_operational;
        }
        result
    }
    /// `macsec_del_txsa`: -EBUSY while the SA is active.
    pub fn del_txsa(&mut self, an: u8) -> Result<()> {
        self.absorb();
        let an_i = check_an(an)?;
        let sa = self.secy.tx_sc.sa[an_i].as_ref().ok_or(19)?;
        if sa.active {
            return Err(16);
        }
        self.ops.del_txsa(&self.ctx(
            None,
            SaContext {
                assoc_num: an,
                tx_sa: Some(sa),
                ..SaContext::default()
            },
        ))?;
        self.secy.tx_sc.sa[an_i] = None;
        Ok(())
    }
    /// `get_secy_stats`: the zeroed stats as the driver left them; the
    /// op's error is dropped, as `macsec_offload()`'s return is in Linux.
    pub fn dev_stats(&mut self) -> DevStats {
        self.absorb();
        let mut sum = DevStats::default();
        let _ = self
            .ops
            .get_dev_stats(&self.ctx(None, SaContext::default()), &mut sum);
        self.absorb();
        sum
    }
    /// `get_tx_sc_stats` (driver error dropped, see [`Self::dev_stats`]).
    pub fn tx_sc_stats(&mut self) -> TxScStats {
        self.absorb();
        let mut sum = TxScStats::default();
        let _ = self
            .ops
            .get_tx_sc_stats(&self.ctx(None, SaContext::default()), &mut sum);
        self.absorb();
        sum
    }
    /// `get_tx_sa_stats` for an existing SA (-ENODEV otherwise); driver
    /// error dropped. A next PN the op reports is in the SA afterwards.
    pub fn tx_sa_stats(&mut self, an: u8) -> Result<TxSaStats> {
        self.absorb();
        let sa = self.secy.tx_sc.sa[check_an(an)?].as_ref().ok_or(19)?;
        let mut sum = TxSaStats::default();
        let _ = self.ops.get_tx_sa_stats(
            &self.ctx(
                None,
                SaContext {
                    assoc_num: an,
                    tx_sa: Some(sa),
                    ..SaContext::default()
                },
            ),
            &mut sum,
        );
        self.absorb();
        Ok(sum)
    }
    /// `get_rx_sc_stats` for a known SCI (-ENODEV otherwise); driver
    /// error dropped.
    pub fn rx_sc_stats(&mut self, sci: Sci) -> Result<RxScStats> {
        self.absorb();
        let sc = &self.secy.rx_sc[self.rx_index(sci)?];
        let mut sum = RxScStats::default();
        let _ = self
            .ops
            .get_rx_sc_stats(&self.ctx(Some(sc), SaContext::default()), &mut sum);
        self.absorb();
        Ok(sum)
    }
    /// `get_rx_sa_stats` for an existing SA (-ENODEV otherwise); driver
    /// error dropped. A next PN the op reports is in the SA afterwards.
    pub fn rx_sa_stats(&mut self, sci: Sci, an: u8) -> Result<RxSaStats> {
        self.absorb();
        let sc = &self.secy.rx_sc[self.rx_index(sci)?];
        let sa = sc.sa[check_an(an)?].as_ref().ok_or(19)?;
        let mut sum = RxSaStats::default();
        let _ = self.ops.get_rx_sa_stats(
            &self.ctx(
                Some(sc),
                SaContext {
                    assoc_num: an,
                    rx_sa: Some(sa),
                    ..SaContext::default()
                },
            ),
            &mut sum,
        );
        self.absorb();
        Ok(sum)
    }
    /// `macsec_dellink` / offload off: `mdo_del_secy` (errors ignored, as
    /// `macsec_del_dev` does). Dropping the handle does the same.
    pub fn destroy(mut self) {
        self.release();
    }
    fn release(&mut self) {
        if core::mem::replace(&mut self.live, false) {
            LIVE.lock().retain(|l| !Arc::ptr_eq(l, &self.reports));
            let _ = self.ops.del_secy(&self.ctx(None, SaContext::default()));
        }
    }
}
impl Drop for OffloadedSecY {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// One recorded op: `(name, assoc_num, key length, rx SCI)`.
    type OpRecord = (&'static str, u8, usize, Option<Sci>);

    /// Records each op as an [`OpRecord`].
    #[derive(Debug)]
    struct Recorder {
        calls: IrqSafeSpinLock<Vec<OpRecord>>,
        fail: core::sync::atomic::AtomicBool,
    }
    impl Recorder {
        fn log(&self, op: &'static str, ctx: &MacsecContext<'_>) -> Result<()> {
            self.calls.lock().push((
                op,
                ctx.sa.assoc_num,
                ctx.sa.key.map_or(0, |k| k.len()),
                ctx.rx_sc.map(|sc| sc.sci),
            ));
            if self.fail.load(core::sync::atomic::Ordering::Relaxed) {
                Err(5)
            } else {
                Ok(())
            }
        }
        fn last(&self) -> Option<(&'static str, u8, usize, Option<Sci>)> {
            self.calls.lock().last().copied()
        }
    }
    impl MacsecOffload for Recorder {
        fn dev_open(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("dev_open", c)
        }
        fn add_secy(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("add_secy", c)
        }
        fn upd_secy(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("upd_secy", c)
        }
        fn del_secy(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("del_secy", c)
        }
        fn add_rxsc(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("add_rxsc", c)
        }
        fn add_rxsa(&self, c: &MacsecContext<'_>) -> Result<()> {
            if c.sa.rx_sa.is_none() || c.secy.rx_sc(c.rx_sc.unwrap().sci).is_none() {
                return Err(22);
            }
            self.log("add_rxsa", c)
        }
        fn del_rxsa(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("del_rxsa", c)
        }
        fn add_txsa(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("add_txsa", c)
        }
        fn del_txsa(&self, c: &MacsecContext<'_>) -> Result<()> {
            self.log("del_txsa", c)
        }
        fn upd_txsa(&self, c: &MacsecContext<'_>) -> Result<()> {
            if !c.sa.update_pn && c.sa.tx_sa.map(|s| s.next_pn) != Some(1) {
                return Err(22);
            }
            self.log("upd_txsa", c)
        }
        /// Reports the SA's PN as a counter, then (like
        /// `aq_mdo_get_tx_sa_stats`) a hardware next PN of PN + 10 and
        /// fails afterwards when `fail` is set (partial stats + error).
        fn get_tx_sa_stats(&self, c: &MacsecContext<'_>, out: &mut TxSaStats) -> Result<()> {
            let pn = c.sa.tx_sa.map_or(0, |s| s.next_pn);
            out.out_pkts_protected = pn as u32;
            macsec_tx_sa_set_next_pn(c.iface, &c.secy.netdev, c.sa.assoc_num, pn + 10);
            if self.fail.load(core::sync::atomic::Ordering::Relaxed) {
                return Err(5);
            }
            Ok(())
        }
    }
    fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
        Ok(())
    }
    fn smoke_macsec_offload_ops_follow_linux_order() -> TestResult {
        let name = crate::iface::register("macsec%d", [2, 9, 9, 9, 9, 8], send);
        let rec = Arc::new(Recorder {
            calls: IrqSafeSpinLock::new(Vec::new()),
            fail: core::sync::atomic::AtomicBool::new(false),
        });
        let result = (|| {
            if OffloadedSecY::create(&name, SecY::new("macsec0", [2, 9, 9, 9, 9, 8])).err()
                != Some(95)
            {
                return Err("SecY created without a registered offload");
            }
            if !set_macsec_offload(&name, rec.clone())
                || set_macsec_offload("no-such-if", rec.clone())
            {
                return Err("offload registry bound wrong");
            }
            let mut secy = SecY::new("macsec0", [2, 9, 9, 9, 9, 8]);
            secy.key_len = 24;
            if OffloadedSecY::create(&name, secy).err() != Some(22) {
                return Err("bad key length accepted");
            }
            let mut s = OffloadedSecY::create(&name, SecY::new("macsec0", [2, 9, 9, 9, 9, 8]))
                .map_err(|_| "create failed")?;
            if rec.last().map(|c| c.0) != Some("add_secy") {
                return Err("mdo_add_secy not called");
            }
            let peer = make_sci([2, 0, 0, 0, 0, 1], 1);
            if s.add_rxsc(peer, None).is_err()
                || s.add_rxsc(peer, None) != Err(17)
                || s.secy().n_rx_sc != 1
                || rec.last() != Some(("add_rxsc", 0, 0, Some(peer)))
            {
                return Err("add_rxsc wrong");
            }
            let key = [0x42u8; 16];
            let p = SaParams {
                active: Some(true),
                ..SaParams::default()
            };
            if s.add_rxsa(peer, 4, &key, p) != Err(22)
                || s.add_rxsa(peer, 0, &key[..8], p) != Err(22)
                || s.add_rxsa(peer, 0, &key, SaParams { pn: Some(0), ..p }) != Err(22)
                || s.add_rxsa(
                    peer,
                    0,
                    &key,
                    SaParams {
                        pn: Some(1 << 33),
                        ..p
                    },
                ) != Err(22)
                || s.add_rxsa(peer, 1, &key, p).is_err()
                || s.add_rxsa(peer, 1, &key, p) != Err(16)
                || rec.last() != Some(("add_rxsa", 1, 16, Some(peer)))
            {
                return Err("add_rxsa validation / context wrong");
            }
            if s.del_rxsa(peer, 1) != Err(16) {
                return Err("active RX SA deleted");
            }
            // TX: PN required; the active encoding SA makes the SecY
            // operational; a driver error rolls the update back.
            if s.add_txsa(0, &key, SaParams::default()) != Err(22)
                || s.add_txsa(0, &key, SaParams { pn: Some(1), ..p }).is_err()
                || !s.secy().operational
            {
                return Err("add_txsa wrong");
            }
            rec.fail.store(true, core::sync::atomic::Ordering::Relaxed);
            if s.upd_txsa(0, Some(100), Some(false)).is_ok()
                || !s.secy().operational
                || s.secy().tx_sc.sa[0].as_ref().map(|t| t.next_pn) != Some(1)
            {
                return Err("upd_txsa not rolled back");
            }
            rec.fail.store(false, core::sync::atomic::Ordering::Relaxed);
            if s.upd_txsa(0, Some(100), Some(false)).is_err()
                || s.secy().operational
                || s.tx_sa_stats(0).map(|st| st.out_pkts_protected) != Ok(100)
                || s.secy().tx_sc.sa[0].as_ref().map(|t| t.next_pn) != Some(110)
            {
                return Err("upd_txsa / stats / next PN write-back wrong");
            }
            // A failing op still shows its partial stats and its next PN.
            rec.fail.store(true, core::sync::atomic::Ordering::Relaxed);
            let partial = s.tx_sa_stats(0).map(|st| st.out_pkts_protected);
            rec.fail.store(false, core::sync::atomic::Ordering::Relaxed);
            if partial != Ok(110) || s.secy().tx_sc.sa[0].as_ref().map(|t| t.next_pn) != Some(120) {
                return Err("partial stats / write-back lost on a driver error");
            }
            // `get_secy_stats`: a missing / failing op leaves the zeroed
            // stats, which Linux reports (macsec_offload's return dropped).
            if s.dev_stats() != DevStats::default() || s.open().is_err() || s.del_txsa(0).is_err() {
                return Err("default op / open / del_txsa wrong");
            }
            // XPN SAs need SSCI and salt.
            if s.update_secy(|y| y.xpn = true).is_err()
                || s.add_txsa(
                    1,
                    &key,
                    SaParams {
                        pn: Some(1 << 40),
                        ..p
                    },
                ) != Err(22)
                || s.add_txsa(
                    1,
                    &key,
                    SaParams {
                        pn: Some(1 << 40),
                        ssci: Some(7),
                        salt: Some([1; MACSEC_SALT_LEN]),
                        ..p
                    },
                )
                .is_err()
            {
                return Err("XPN SA rules wrong");
            }
            s.destroy();
            if rec.last().map(|c| c.0) != Some("del_secy") {
                return Err("mdo_del_secy not called on destroy");
            }
            Ok(())
        })();
        crate::iface::unregister(&name);
        let gone = macsec_offload(&name).is_none();
        let redacted = !alloc::format!("{:?}", SaKey::new(&[0x5a; 16]).unwrap()).contains("90");
        match result {
            Ok(()) if gone && redacted => TestResult::Pass,
            Ok(()) => TestResult::Fail("offload outlived its interface / key printed"),
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net", smoke_macsec_offload_ops_follow_linux_order);

    /// What an offload writes back into the live SecY: Linux
    /// `tx_sa->next_pn` / `rx_sa->next_pn` (`mdo_get_*_sa_stats`) and
    /// `macsec_pn_wrapped` (`__macsec_pn_wrapped`: the SA goes inactive,
    /// the SecY non-operational while it protects frames). Reports for an
    /// unknown or destroyed SecY are refused.
    fn smoke_macsec_offload_write_back() -> TestResult {
        let name = crate::iface::register("macsec-wb%d", [2, 9, 9, 9, 9, 7], send);
        let rec = Arc::new(Recorder {
            calls: IrqSafeSpinLock::new(Vec::new()),
            fail: core::sync::atomic::AtomicBool::new(false),
        });
        let result = (|| {
            if !set_macsec_offload(&name, rec.clone()) {
                return Err("offload not registered");
            }
            let mut s = OffloadedSecY::create(&name, SecY::new("macsec9", [2, 9, 9, 9, 9, 7]))
                .map_err(|_| "create failed")?;
            let key = [0x24u8; 16];
            let p = SaParams {
                pn: Some(5),
                active: Some(true),
                ..SaParams::default()
            };
            let peer = make_sci([2, 0, 0, 0, 0, 2], 1);
            if s.add_txsa(0, &key, p).is_err()
                || s.add_rxsc(peer, None).is_err()
                || s.add_rxsa(peer, 1, &key, p).is_err()
                || !s.secy().operational
            {
                return Err("setup failed");
            }
            if !macsec_tx_sa_set_next_pn(&name, "macsec9", 0, 40)
                || !macsec_rx_sa_set_next_pn(&name, "macsec9", peer, 1, 77)
                || macsec_tx_sa_set_next_pn(&name, "macsec8", 0, 1)
                || macsec_tx_sa_set_next_pn(&name, "macsec9", 4, 1)
            {
                return Err("write-back registry wrong");
            }
            let y = s.secy();
            if y.tx_sc.sa[0].as_ref().map(|t| t.next_pn) != Some(40)
                || y.rx_sc(peer)
                    .and_then(|sc| sc.sa[1].as_ref())
                    .map(|a| a.next_pn)
                    != Some(77)
            {
                return Err("next PN not written back");
            }
            // protect_frames (macsec_newlink default): !oper.
            if !macsec_pn_wrapped(&name, "macsec9", 0) {
                return Err("pn_wrapped refused");
            }
            let y = s.secy();
            if y.tx_sc.sa[0].as_ref().map(|t| t.active) != Some(false) || y.operational {
                return Err("macsec_pn_wrapped did not deactivate / clear operational");
            }
            // Without protect_frames the SecY stays operational.
            if s.upd_txsa(0, Some(1), Some(true)).is_err()
                || s.update_secy(|y| y.protect_frames = false).is_err()
                || !s.secy().operational
                || !macsec_pn_wrapped(&name, "macsec9", 0)
            {
                return Err("re-activate failed");
            }
            let y = s.secy();
            if y.tx_sc.sa[0].as_ref().map(|t| t.active) != Some(false) || !y.operational {
                return Err("pn_wrapped cleared operational without protect_frames");
            }
            s.destroy();
            if macsec_pn_wrapped(&name, "macsec9", 0) {
                return Err("write-back accepted for a destroyed SecY");
            }
            Ok(())
        })();
        crate::iface::unregister(&name);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net", smoke_macsec_offload_write_back);
}
