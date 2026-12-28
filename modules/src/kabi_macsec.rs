// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the MACsec offload exports (`kabi.rs`):
//! `narf_macsec_set_offload` / `_clear_offload` (`netdev->macsec_ops`) and
//! the live-SecY queries an offload makes (`narf_macsec_secy_get`,
//! `_secy_state`, `_sa_set_next_pn`, `_pn_wrapped`).
//!
//! The offload is `narf_net::macsec::MacsecOffload` over an [`OpChannel`]:
//! each `mdo_*` encodes its `MacsecContext` (`kabi_macsec_abi.rs`) for the module, which rebuilds its own view of the SecY. The
//! kernel's live objects never cross: the SecY a context names
//! (`ctx.live`, Atlantic's `sw_secy`) is a handle the kernel resolves per
//! module, and an SA is `(handle, direction, SCI, AN)`. The PN write-back
//! of the SA stats ops (`aq_mdo_get_{tx,rx}_sa_stats`) and
//! `macsec_pn_wrapped` (`aq_check_txsa_expiration`) act on the live SA
//! through those names, as the built-in driver acts on its clones.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_net::macsec;
use narf_net::macsec as m;

use crate::kabi_ctl::{abi, OpChannel};

/// The MACsec records (`modules/src/kabi_macsec_abi.rs`).
#[path = "kabi_macsec_abi.rs"]
pub mod macsec_abi;

const ENODEV: i32 = -19;
const ENOENT: i32 = -2;
const EINVAL: i32 = -22;
const EIO: i32 = 5;

// ── SecY handles ────────────────────────────────────────────────────

struct Handle {
    owner: u64,
    dev: u64,
    id: u64,
    secy: m::SecYHandle,
}

static HANDLES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Handle>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// The id `(owner, dev)` knows `secy` by (the same id for the same SecY,
/// `SecYHandle`'s identity). Deleted SecYs are forgotten; an unknown id
/// answers as a deleted SecY.
fn handle_id(owner: u64, dev: u64, secy: &m::SecYHandle) -> u64 {
    let mut g = HANDLES.lock();
    g.retain(|h| !h.secy.is_dead() || h.secy == *secy);
    if let Some(h) = g
        .iter()
        .find(|h| h.owner == owner && h.dev == dev && h.secy == *secy)
    {
        return h.id;
    }
    let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    g.push(Handle {
        owner,
        dev,
        id,
        secy: secy.clone(),
    });
    id
}

fn handle(owner: u64, dev: u64, id: u64) -> Option<m::SecYHandle> {
    HANDLES
        .lock()
        .iter()
        .find(|h| h.owner == owner && h.dev == dev && h.id == id)
        .map(|h| h.secy.clone())
}

// ── encoding ────────────────────────────────────────────────────────

fn rx_sa_rec(sa: Option<&m::RxSa>) -> macsec_abi::CSa {
    match sa {
        Some(s) => macsec_abi::CSa {
            next_pn: s.next_pn(),
            ssci: s.ssci,
            present: 1,
            active: u8::from(s.active()),
            key_id: s.key.id,
            salt: s.key.salt,
            sa_id: s.object_id(),
            ..macsec_abi::CSa::default()
        },
        None => macsec_abi::CSa::default(),
    }
}

fn tx_sa_rec(sa: Option<&m::TxSa>) -> macsec_abi::CSa {
    match sa {
        Some(s) => macsec_abi::CSa {
            next_pn: s.next_pn(),
            ssci: s.ssci,
            present: 1,
            active: u8::from(s.active()),
            key_id: s.key.id,
            salt: s.key.salt,
            sa_id: s.object_id(),
            ..macsec_abi::CSa::default()
        },
        None => macsec_abi::CSa::default(),
    }
}

fn encode_rx_sc(w: &mut abi::Writer, sc: &m::RxSc) {
    w.pod(&macsec_abi::CRxScRec {
        sci: sc.sci,
        active: u8::from(sc.active),
        _pad: [0; 7],
    });
    for sa in &sc.sa {
        w.pod(&rx_sa_rec(sa.as_ref()));
    }
}

fn encode_secy(w: &mut abi::Writer, y: &m::SecY) {
    w.pod(&macsec_abi::CSecYRec {
        sci: y.sci,
        ifindex: narf_net::iface::lookup_uid(y.uid).map_or(0, |dev| dev.ifindex),
        n_rx_sc: y.n_rx_sc,
        replay_window: y.replay_window,
        netdev_len: y.netdev.len() as u32,
        n_rx: y.rx_sc.len() as u32,
        key_len: y.key_len,
        icv_len: y.icv_len,
        mac: y.mac,
        validate: y.validate_frames as u8,
        xpn: u8::from(y.xpn),
        operational: u8::from(y.operational()),
        protect_frames: u8::from(y.protect_frames),
        replay_protect: u8::from(y.replay_protect),
        tx_active: u8::from(y.tx_sc.active),
        tx_encoding_sa: y.tx_sc.encoding_sa,
        tx_encrypt: u8::from(y.tx_sc.encrypt),
        tx_send_sci: u8::from(y.tx_sc.send_sci),
        tx_end_station: u8::from(y.tx_sc.end_station),
        tx_scb: u8::from(y.tx_sc.scb),
        _pad: [0; 7],
    })
    .bytes(y.netdev.as_bytes());
    for sa in &y.tx_sc.sa {
        w.pod(&tx_sa_rec(sa.as_ref()));
    }
    for sc in &y.rx_sc {
        encode_rx_sc(w, sc);
    }
}

/// One `mdo_*`'s request.
fn encode_ctx(owner: u64, dev: u64, ctx: &m::MacsecContext<'_>) -> Vec<u8> {
    let key = ctx.sa.key.map_or(&[][..], |k| k.as_bytes());
    let mut w = abi::Writer::new();
    w.pod(&macsec_abi::CMacsecCtx {
        live: ctx.live.map_or(0, |h| handle_id(owner, dev, h)),
        key_len: key.len() as u32,
        iface_len: ctx.iface.len() as u32,
        offload: ctx.offload as u8,
        has_rx_sc: u8::from(ctx.rx_sc.is_some()),
        update_pn: u8::from(ctx.sa.update_pn),
        assoc_num: ctx.sa.assoc_num,
        has_key: u8::from(ctx.sa.key.is_some()),
        has_rx_sa: u8::from(ctx.sa.rx_sa.is_some()),
        has_tx_sa: u8::from(ctx.sa.tx_sa.is_some()),
        _pad: 0,
    })
    .bytes(ctx.iface.as_bytes())
    .bytes(key);
    if let Some(sc) = ctx.rx_sc {
        encode_rx_sc(&mut w, sc);
    }
    if let Some(sa) = ctx.sa.rx_sa {
        w.pod(&rx_sa_rec(Some(sa)));
    }
    if let Some(sa) = ctx.sa.tx_sa {
        w.pod(&tx_sa_rec(Some(sa)));
    }
    encode_secy(&mut w, ctx.secy);
    w.finish()
}

// ── the offload ─────────────────────────────────────────────────────

/// A module interface's `macsec_ops`.
#[derive(Debug)]
struct ModuleMacsec {
    ch: OpChannel,
    owner: u64,
    dev: u64,
}

impl ModuleMacsec {
    fn op(&self, op: u32, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.ch
            .call(op, &encode_ctx(self.owner, self.dev, ctx))
            .map(|_| ())
    }

    /// A stats op: the stats the module filled (even on failure), then its
    /// result.
    fn stats<C: abi::Pod>(
        &self,
        op: u32,
        ctx: &m::MacsecContext<'_>,
    ) -> (Option<C>, m::Result<()>) {
        let r = match self.ch.call(op, &encode_ctx(self.owner, self.dev, ctx)) {
            Ok(r) => r,
            Err(e) => return (None, Err(e)),
        };
        let mut rd = abi::Reader::new(&r);
        let (Some(rc), Some(s)) = (rd.pod::<macsec_abi::CStatsRc>(), rd.pod::<C>()) else {
            return (None, Err(EIO));
        };
        (Some(s), if rc.rc == 0 { Ok(()) } else { Err(-rc.rc) })
    }
}

impl m::MacsecOffload for ModuleMacsec {
    fn dev_open(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_DEV_OPEN, ctx)
    }
    fn dev_stop(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_DEV_STOP, ctx)
    }
    fn add_secy(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_ADD_SECY, ctx)
    }
    fn upd_secy(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_UPD_SECY, ctx)
    }
    fn del_secy(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_DEL_SECY, ctx)
    }
    fn add_rxsc(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_ADD_RXSC, ctx)
    }
    fn upd_rxsc(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_UPD_RXSC, ctx)
    }
    fn del_rxsc(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_DEL_RXSC, ctx)
    }
    fn add_rxsa(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_ADD_RXSA, ctx)
    }
    fn upd_rxsa(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_UPD_RXSA, ctx)
    }
    fn del_rxsa(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_DEL_RXSA, ctx)
    }
    fn add_txsa(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_ADD_TXSA, ctx)
    }
    fn upd_txsa(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_UPD_TXSA, ctx)
    }
    fn del_txsa(&self, ctx: &m::MacsecContext<'_>) -> m::Result<()> {
        self.op(macsec_abi::MACSEC_OP_DEL_TXSA, ctx)
    }
    fn get_dev_stats(&self, ctx: &m::MacsecContext<'_>, out: &mut m::DevStats) -> m::Result<()> {
        let (s, r) =
            self.stats::<macsec_abi::CMacsecDevStats>(macsec_abi::MACSEC_OP_GET_DEV_STATS, ctx);
        if let Some(s) = s {
            *out = s.to_nic();
        }
        r
    }
    fn get_tx_sc_stats(&self, ctx: &m::MacsecContext<'_>, out: &mut m::TxScStats) -> m::Result<()> {
        let (s, r) =
            self.stats::<macsec_abi::CMacsecTxScStats>(macsec_abi::MACSEC_OP_GET_TX_SC_STATS, ctx);
        if let Some(s) = s {
            *out = s.to_nic();
        }
        r
    }
    fn get_tx_sa_stats(&self, ctx: &m::MacsecContext<'_>, out: &mut m::TxSaStats) -> m::Result<()> {
        let (s, r) =
            self.stats::<macsec_abi::CMacsecTxSaStats>(macsec_abi::MACSEC_OP_GET_TX_SA_STATS, ctx);
        if let Some(s) = s {
            *out = s.to_nic();
        }
        r
    }
    fn get_rx_sc_stats(&self, ctx: &m::MacsecContext<'_>, out: &mut m::RxScStats) -> m::Result<()> {
        let (s, r) =
            self.stats::<macsec_abi::CMacsecRxScStats>(macsec_abi::MACSEC_OP_GET_RX_SC_STATS, ctx);
        if let Some(s) = s {
            *out = s.to_nic();
        }
        r
    }
    fn get_rx_sa_stats(&self, ctx: &m::MacsecContext<'_>, out: &mut m::RxSaStats) -> m::Result<()> {
        let (s, r) =
            self.stats::<macsec_abi::CMacsecRxSaStats>(macsec_abi::MACSEC_OP_GET_RX_SA_STATS, ctx);
        if let Some(s) = s {
            *out = s.to_nic();
        }
        r
    }
    fn rx_uses_md_dst(&self) -> bool {
        self.ch
            .get::<abi::CU32>(macsec_abi::MACSEC_OP_RX_USES_MD_DST, &[])
            .is_ok_and(|c| c.v != 0)
    }
}

struct OffloadReg {
    owner: u64,
    dev: u64,
    name: narf_lib::tcb_arena::TcbString,
    ops: Arc<ModuleMacsec>,
}

static OFFLOADS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<OffloadReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `ndev->macsec_ops = ops` for interface `ifindex`.
pub(crate) fn set_offload(
    owner: u64,
    dev: u64,
    ifindex: u32,
    version: u32,
    callback: abi::CtlFn,
    cookie: u64,
) -> i32 {
    if version != abi::CTL_ABI_VERSION {
        return abi::EPROTO;
    }
    let name = match crate::kabi_net::netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let ops = Arc::new(ModuleMacsec {
        ch: OpChannel::new(owner, dev, callback, cookie),
        owner,
        dev,
    });
    if !m::set_macsec_offload(&name, ops.clone()) {
        return ENODEV;
    }
    let mut g = OFFLOADS.lock();
    for old in g.iter().filter(|r| r.name.as_str() == name.as_str()) {
        old.ops.ch.retire();
    }
    g.retain(|r| r.name.as_str() != name.as_str());
    g.push(OffloadReg {
        owner,
        dev,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        ops,
    });
    0
}

/// Withdraw interface `ifindex`'s offload.
pub(crate) fn clear_offload(owner: u64, dev: u64, ifindex: u32) -> i32 {
    let name = match crate::kabi_net::netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let regs: narf_lib::tcb_arena::TcbVec<OffloadReg> = {
        let mut g = OFFLOADS.lock();
        let (gone, keep) = core::mem::take(&mut *g)
            .into_iter()
            .partition(|r| r.owner == owner && r.dev == dev && r.name.as_str() == name.as_str());
        *g = keep;
        gone
    };
    if regs.is_empty() {
        return ENOENT;
    }
    for r in regs {
        r.ops.ch.retire();
    }
    m::clear_macsec_offload(&name);
    0
}

// ── live-SecY queries ───────────────────────────────────────────────

/// The live SecY behind handle `id` now (`secy()`), encoded as a context's
/// SecY part.
pub(crate) fn secy_get(owner: u64, dev: u64, id: u64) -> Result<Vec<u8>, i32> {
    let h = handle(owner, dev, id).ok_or(ENOENT)?;
    if h.is_dead() {
        return Err(ENOENT);
    }
    let mut w = abi::Writer::new();
    encode_secy(&mut w, &h.secy());
    Ok(w.finish())
}

/// [`macsec_abi::SECY_RUNNING`] (`netif_running(secy->netdev)`) and
/// [`macsec_abi::SECY_DEAD`] for handle `id`; an unknown handle is dead.
pub(crate) fn secy_state(owner: u64, dev: u64, id: u64) -> u32 {
    match handle(owner, dev, id) {
        Some(h) if !h.is_dead() => {
            if h.netif_running() {
                macsec_abi::SECY_RUNNING
            } else {
                0
            }
        }
        _ => macsec_abi::SECY_DEAD,
    }
}

/// `sa->next_pn = pn` on the live SA `(id, rx, sci, an)` (the SA stats
/// ops' write-back). `-ENOENT` for no such SA.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sa_set_next_pn(
    owner: u64,
    dev: u64,
    id: u64,
    rx: bool,
    sci: u64,
    an: u32,
    pn: u64,
    sa_id: u64,
) -> i32 {
    let Some(h) = handle(owner, dev, id) else {
        return ENOENT;
    };
    let an = an as usize;
    if an >= m::MACSEC_NUM_AN {
        return EINVAL;
    }
    // The SA object the view named (Linux writes through its `sa`
    // pointer): another SA now at that AN is not it.
    if rx {
        let sa = h.with(|y| y.rx_sc(sci).and_then(|sc| sc.sa[an].clone()));
        match sa {
            Some(sa) if sa.object_id() == sa_id => sa.set_next_pn(pn),
            _ => return ENOENT,
        }
    } else {
        let sa = h.with(|y| y.tx_sc.sa[an].clone());
        match sa {
            Some(sa) if sa.object_id() == sa_id => sa.set_next_pn(pn),
            _ => return ENOENT,
        }
    }
    0
}

/// `macsec_pn_wrapped(secy, secy->tx_sc.sa[an])` on the live SecY.
pub(crate) fn pn_wrapped(owner: u64, dev: u64, id: u64, an: u32) -> i32 {
    let Some(h) = handle(owner, dev, id) else {
        return ENOENT;
    };
    let view = h.secy();
    match view.tx_sc.sa.get(an as usize).and_then(Option::as_ref) {
        Some(sa) => {
            m::macsec_pn_wrapped(&view, sa);
            0
        }
        None => ENOENT,
    }
}

/// A retired device context: its offloads and SecY handles go.
pub(crate) fn retire_token(owner: u64, token: u64) {
    let regs: narf_lib::tcb_arena::TcbVec<OffloadReg> = {
        let mut g = OFFLOADS.lock();
        let (gone, keep) = core::mem::take(&mut *g)
            .into_iter()
            .partition(|r| r.owner == owner && r.dev == token);
        *g = keep;
        gone
    };
    for r in regs {
        r.ops.ch.retire();
        m::clear_macsec_offload(&r.name);
    }
    HANDLES
        .lock()
        .retain(|h| !(h.owner == owner && h.dev == token));
}

// ── In-kernel smokes ────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// `(op, live handle, SecY SCI, key length, TX SA count)` of the last op.
static MACSEC_SEEN: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, u64, u64, u32)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `narf_macsec_set_offload`: `ip link add .. type macsec offload mac` on
/// the module's interface runs the module's `mdo_*` with the encoded
/// context; the SA stats reply, the PN write-back and `macsec_pn_wrapped`
/// act on the live SecY through its handle; deleting the SecY makes the
/// handle dead.
fn smoke_kabi_macsec_offload_through_channel() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff54;
    extern "C" fn mdo(
        _cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: the kernel lends `req_len` bytes.
        let req = unsafe { crate::kabi_ctl::arg_bytes(req, req_len) }.unwrap_or(&[]);
        let mut r = abi::Reader::new(req);
        let Some(c) = r.pod::<macsec_abi::CMacsecCtx>() else {
            return EINVAL;
        };
        let _ = r.bytes(c.iface_len as usize);
        let _ = r.bytes(c.key_len as usize);
        if c.has_rx_sc != 0 {
            let _ = r.pod::<macsec_abi::CRxScRec>();
            for _ in 0..4 {
                let _ = r.pod::<macsec_abi::CSa>();
            }
        }
        for _ in 0..(u32::from(c.has_rx_sa) + u32::from(c.has_tx_sa)) {
            let _ = r.pod::<macsec_abi::CSa>();
        }
        let sci = r.pod::<macsec_abi::CSecYRec>().map_or(0, |y| y.sci);
        MACSEC_SEEN.lock().push((op, c.live, sci, c.key_len));
        let reply = match op {
            macsec_abi::MACSEC_OP_GET_TX_SA_STATS => {
                let mut w = abi::Writer::new();
                w.pod(&macsec_abi::CStatsRc::default())
                    .pod(&macsec_abi::CMacsecTxSaStats {
                        out_pkts_protected: 5,
                        out_pkts_encrypted: 6,
                    });
                w.finish()
            }
            o if o <= macsec_abi::MACSEC_OP_DEL_TXSA => Vec::new(),
            _ => return abi::EOPNOTSUPP,
        };
        crate::kabi_ctl::test_reply(&reply, out, cap, out_len)
    }
    let mac = [2, 0, 0, 0, 0x54, 1];
    let Some((name, ifindex)) =
        narf_bus::driver_match::__install_module_netif_for_test(OWNER, TOKEN, mac)
    else {
        return TestResult::Fail("netif fixture unavailable");
    };
    MACSEC_SEEN.lock().clear();
    let set = [
        set_offload(OWNER, TOKEN, ifindex, abi::CTL_ABI_VERSION + 1, mdo, 1) == abi::EPROTO,
        set_offload(OWNER, TOKEN, ifindex, abi::CTL_ABI_VERSION, mdo, 1) == 0,
    ];
    let secy = m::SecY::new("macsec-kt54", mac);
    let sci = secy.sci;
    let Ok(mut dev) = m::OffloadedSecY::create(&name, secy) else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        retire_token(OWNER, TOKEN);
        return TestResult::Fail("offloaded SecY creation failed");
    };
    let live = MACSEC_SEEN
        .lock()
        .iter()
        .find(|s| s.0 == macsec_abi::MACSEC_OP_ADD_SECY)
        .map_or(0, |s| s.1);
    let added = dev
        .add_txsa(
            0,
            &[0x11; 16],
            m::SaParams {
                pn: Some(1),
                active: Some(true),
                ..m::SaParams::default()
            },
        )
        .is_ok();
    let stats = dev.tx_sa_stats(0);
    let sa_id = dev.secy().tx_sc.sa[0]
        .as_ref()
        .map_or(0, |sa| sa.object_id());
    // Each `MACSEC_SEEN` read is its own statement: a guard taken inside the
    // `checks` initializer would live to the end of that `let` and the next
    // `MACSEC_SEEN.lock()` in it would spin forever.
    let saw_add_secy = MACSEC_SEEN
        .lock()
        .iter()
        .any(|s| s.0 == macsec_abi::MACSEC_OP_ADD_SECY && s.2 == sci);
    let saw_add_txsa = MACSEC_SEEN
        .lock()
        .iter()
        .any(|s| s.0 == macsec_abi::MACSEC_OP_ADD_TXSA && s.3 == 16 && s.1 == live);
    let checks = [
        set[0],
        set[1],
        live != 0,
        saw_add_secy,
        added,
        saw_add_txsa,
        stats.is_ok_and(|s| s.out_pkts_protected == 5 && s.out_pkts_encrypted == 6),
        secy_state(OWNER, TOKEN, live) & macsec_abi::SECY_DEAD == 0,
        secy_state(OWNER + 1, TOKEN, live) == macsec_abi::SECY_DEAD,
        secy_get(OWNER, TOKEN, live).is_ok_and(|b| {
            abi::read_pod::<macsec_abi::CSecYRec>(&b)
                .is_some_and(|y| y.sci == sci && y.operational != 0)
        }),
        sa_id != 0,
        sa_set_next_pn(OWNER, TOKEN, live, false, 0, 0, 77, sa_id + 1) == ENOENT,
        sa_set_next_pn(OWNER, TOKEN, live, false, 0, 0, 77, sa_id) == 0,
        dev.secy().tx_sc.sa[0]
            .as_ref()
            .is_some_and(|sa| sa.next_pn() == 77),
        sa_set_next_pn(OWNER, TOKEN, live, false, 0, 1, 77, sa_id) == ENOENT,
        sa_set_next_pn(OWNER, TOKEN, live, true, sci, 0, 77, sa_id) == ENOENT,
        pn_wrapped(OWNER, TOKEN, live, 0) == 0,
        dev.secy().tx_sc.sa[0]
            .as_ref()
            .is_some_and(|sa| !sa.active()),
    ];
    // A deleted and re-added SA at AN 0 is another object: the old
    // identity's write-back finds nothing, the new one's lands.
    let readded = dev
        .del_txsa(0)
        .and_then(|()| {
            dev.add_txsa(
                0,
                &[0x22; 16],
                m::SaParams {
                    pn: Some(1),
                    ..m::SaParams::default()
                },
            )
        })
        .ok()
        .and_then(|()| dev.secy().tx_sc.sa[0].as_ref().map(|sa| sa.object_id()));
    let reuse = readded.is_some_and(|n| {
        n != sa_id
            && sa_set_next_pn(OWNER, TOKEN, live, false, 0, 0, 9, sa_id) == ENOENT
            && sa_set_next_pn(OWNER, TOKEN, live, false, 0, 0, 9, n) == 0
    });
    drop(dev);
    let saw_del_secy = MACSEC_SEEN
        .lock()
        .iter()
        .any(|s| s.0 == macsec_abi::MACSEC_OP_DEL_SECY);
    let dead = secy_state(OWNER, TOKEN, live) == macsec_abi::SECY_DEAD && saw_del_secy;
    let cleared =
        clear_offload(OWNER, TOKEN, ifindex) == 0 && clear_offload(OWNER, TOKEN, ifindex) == ENOENT;
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-macsec: check {i} failed\n"));
        return TestResult::Fail("module MACsec offload did not cross the KABI");
    }
    if !dead || !cleared {
        return TestResult::Fail("MACsec SecY deletion or offload withdrawal misbehaved");
    }
    if !reuse {
        return TestResult::Fail("a re-added SA kept the deleted SA's identity");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_macsec_offload_through_channel);
