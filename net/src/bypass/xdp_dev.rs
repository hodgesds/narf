// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! XDP attach and native-XDP devices — Linux `net/core/dev.c`
//! (`dev_xdp_attach`, `dev_xdp_install`, `dev_xdp_uninstall`,
//! `dev_change_xdp_fd`, the `bpf_xdp_link` ops, `generic_xdp_install`),
//! `kernel/bpf/devmap.c` (`__xdp_enqueue`, `dev_map_enqueue_multi`,
//! `bq_xmit_all`) and `net/core/filter.c` (`xdp_do_redirect`,
//! `xdp_do_generic_redirect`, `xdp_ok_fwd_dev`).
//!
//! Every interface has Linux's three XDP slots (`dev->xdp_state[mode]`):
//! generic (`XDP_MODE_SKB`, run by the stack — [`super::classifier::classify`]),
//! native (`XDP_MODE_DRV`, run by a driver that registered an [`XdpDevice`],
//! Linux `ndo_bpf`) and offload (`XDP_MODE_HW`, `ndo_bpf(XDP_SETUP_PROG_HW)`).
//! A slot holds a program attached by `dev_change_xdp_fd` (netlink
//! `IFLA_XDP`, `BPF_PROG_ATTACH`) or a BPF link; [`dev_xdp_attach`] enforces
//! Linux's flag rules and mode conflicts with Linux's errnos. All attach /
//! detach / device (un)registration runs under one rtnl-like lock
//! ([`xdp_rtnl_lock`]), held across the driver's `ndo_bpf` — never an
//! IRQ-masking spinlock, so a driver may reopen its rings there.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_scheduler::device_lock::{SleepingGuard, SleepingLock};

use super::classifier::{count_xdp_tx_drop, ClassifyError, XdpProgram};
use super::xdp_buff::XdpFrame;
use super::xdp_frame::{XdpFrameBuf, XdpFrameSeg, XdpMemType};
use crate::iface::DevUid;
use crate::pkt::ETH_HDR_LEN;

// ── uapi ────────────────────────────────────────────────────────────

/// `XDP_FLAGS_UPDATE_IF_NOEXIST`.
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
/// `XDP_FLAGS_SKB_MODE`.
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
/// `XDP_FLAGS_DRV_MODE`.
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
/// `XDP_FLAGS_HW_MODE`.
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;
/// `XDP_FLAGS_REPLACE`.
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;
/// `XDP_FLAGS_MODES`.
pub const XDP_FLAGS_MODES: u32 = XDP_FLAGS_SKB_MODE | XDP_FLAGS_DRV_MODE | XDP_FLAGS_HW_MODE;
/// `XDP_FLAGS_MASK`.
pub const XDP_FLAGS_MASK: u32 = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_MODES | XDP_FLAGS_REPLACE;

/// `XDP_ATTACHED_NONE` .. `XDP_ATTACHED_MULTI` (`IFLA_XDP_ATTACHED`).
pub const XDP_ATTACHED_NONE: u8 = 0;
pub const XDP_ATTACHED_DRV: u8 = 1;
pub const XDP_ATTACHED_SKB: u8 = 2;
pub const XDP_ATTACHED_HW: u8 = 3;
pub const XDP_ATTACHED_MULTI: u8 = 4;

/// `enum netdev_xdp_act` (`include/uapi/linux/netdev.h`).
pub const NETDEV_XDP_ACT_BASIC: u64 = 1;
pub const NETDEV_XDP_ACT_REDIRECT: u64 = 2;
pub const NETDEV_XDP_ACT_NDO_XMIT: u64 = 4;
pub const NETDEV_XDP_ACT_XSK_ZEROCOPY: u64 = 8;
pub const NETDEV_XDP_ACT_HW_OFFLOAD: u64 = 16;
pub const NETDEV_XDP_ACT_RX_SG: u64 = 32;
pub const NETDEV_XDP_ACT_NDO_XMIT_SG: u64 = 64;
/// `NETDEV_XDP_ACT_MASK`.
pub const NETDEV_XDP_ACT_MASK: u64 = 127;

/// `XDP_XMIT_FLUSH`: the transmit is the last of a bulk (`xdp_do_flush`).
pub const XDP_XMIT_FLUSH: u32 = 1;

const EINVAL: i32 = 22;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const ENOLINK: i32 = 67;
const EOPNOTSUPP: i32 = 95;
const ENETDOWN: i32 = 100;
const EMSGSIZE: i32 = 90;

/// `enum bpf_xdp_mode`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum XdpMode {
    /// `XDP_MODE_SKB`: generic XDP, run by the stack.
    Skb,
    /// `XDP_MODE_DRV`: native XDP, run by the driver (`ndo_bpf`).
    Drv,
    /// `XDP_MODE_HW`: offloaded (`ndo_bpf(XDP_SETUP_PROG_HW)`).
    Hw,
}

impl XdpMode {
    const ALL: [XdpMode; 3] = [XdpMode::Skb, XdpMode::Drv, XdpMode::Hw];

    fn idx(self) -> usize {
        match self {
            XdpMode::Skb => 0,
            XdpMode::Drv => 1,
            XdpMode::Hw => 2,
        }
    }
}

// ── the driver seam ─────────────────────────────────────────────────

/// What `ndo_bpf(XDP_SETUP_PROG)` hands a driver (`struct netdev_bpf`): the
/// program about to take effect (`xdp->prog`, which the driver keeps — rings
/// hold it until they are reallocated, as Linux's `rx_ring->xdp_prog`), its
/// `prog->aux->xdp_has_frags`, and the attach flags (`xdp->flags`).
#[derive(Clone)]
pub struct XdpProgInfo {
    pub prog: Arc<dyn XdpProgram>,
    pub has_frags: bool,
    pub flags: u32,
}

impl core::fmt::Debug for XdpProgInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XdpProgInfo")
            .field("prog", &self.prog.name())
            .field("has_frags", &self.has_frags)
            .field("flags", &self.flags)
            .finish()
    }
}

/// A driver that runs XDP itself (Linux: `ndo_bpf` and `ndo_xdp_xmit` in its
/// `net_device_ops`, `dev->xdp_features`). Registered per interface with
/// [`register_xdp_device`]; its frames reach the stack after the driver ran
/// its native program, and the stack only runs a generic (`XDP_MODE_SKB`)
/// program, never the native one.
pub trait XdpDevice: Send + Sync {
    /// `ndo_bpf(XDP_SETUP_PROG)`: `prog` is the program about to take effect
    /// on the interface (`None`: detach). `Err(errno)` refuses the change and
    /// the slot keeps the previous program (`dev_xdp_install` returns the
    /// driver's error). Called under [`xdp_rtnl_lock`] with no classifier
    /// spinlock held.
    fn xdp_setup(&self, prog: Option<XdpProgInfo>) -> Result<(), i32>;
    /// `ndo_bpf(XDP_SETUP_PROG_HW)`. The default is a driver without offload,
    /// whose `ndo_bpf` answers any other command `-EINVAL` (`aq_xdp`).
    fn xdp_setup_hw(&self, prog: Option<XdpProgInfo>) -> Result<(), i32> {
        let _ = prog;
        Err(EINVAL)
    }
    /// `ndo_xdp_xmit(dev, n, frames, flags)`: transmit frames a program
    /// redirected into this device; `flags` carries [`XDP_XMIT_FLUSH`].
    /// Returns how many frames the driver took (the caller drops the rest),
    /// or an errno for none. The default has no `ndo_xdp_xmit`.
    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
        let _ = (frames, flags);
        Err(EOPNOTSUPP)
    }
    /// `ndo_xdp_xmit(dev, n, frames, flags)` with the frames handed over
    /// (`struct xdp_frame **`): a driver that maps them in place keeps each
    /// frame it took until its TX clean returns it (`xdp_return_frame`);
    /// frames it did not take are dropped, which returns them
    /// (`bq_xmit_all`'s `xdp_return_frame_rx_napi`). Returns how many it
    /// took, or an errno for none. The default lends them to
    /// [`Self::xdp_xmit`], which copies, and returns them all afterwards.
    fn xdp_xmit_frames(&self, frames: Vec<XdpFrameBuf>, flags: u32) -> Result<u32, i32> {
        let views: Vec<XdpFrame<'_>> = frames.iter().map(XdpFrameBuf::view).collect();
        let r = self.xdp_xmit(&views, flags);
        drop(views);
        drop(frames);
        r
    }
    /// `dev->xdp_features` (`NETDEV_XDP_ACT_*`); a redirect needs
    /// [`NETDEV_XDP_ACT_NDO_XMIT`] (and `_NDO_XMIT_SG` for a multi-buffer
    /// frame) here, whatever [`Self::xdp_xmit`] does.
    fn xdp_features(&self) -> u64 {
        0
    }
    /// `dev->xdp_metadata_ops` as `netdev_nl_dev_fill` reports it
    /// (`NETDEV_XDP_RX_METADATA_*`): which `bpf_xdp_metadata_rx_*` kfuncs the
    /// driver answers. None by default.
    fn xdp_rx_metadata_features(&self) -> u64 {
        0
    }
    /// `dev->xdp_zc_max_segs`: the most buffers an AF_XDP zero-copy frame may
    /// span; 1 unless the driver sets it (`alloc_netdev_mqs`).
    fn xdp_zc_max_segs(&self) -> u32 {
        1
    }
}

// ── state ───────────────────────────────────────────────────────────

/// One `xdp_state[mode]`: a program, or a link's program (`link`).
#[derive(Clone)]
struct XdpSlot {
    prog: Arc<dyn XdpProgram>,
    link: Option<u64>,
    /// The link's `XDP_FLAGS_*` (mode recomputed on detach / update).
    link_flags: u32,
}

/// An interface's XDP state: its `ndo_bpf` driver and three slots.
struct DevXdp {
    iface: String,
    dev: Option<Arc<dyn XdpDevice>>,
    slots: [Option<XdpSlot>; 3],
}

static DEVS: IrqSafeSpinLock<TcbVec<DevXdp>> = IrqSafeSpinLock::new(TcbVec::new());
/// Whether any generic (`XDP_MODE_SKB`) program is attached anywhere, so the
/// stack's RX path skips the lookup entirely when none is.
static SKB_ANY: AtomicBool = AtomicBool::new(false);

/// `rtnl_mutex` for the XDP control paths.
static RTNL: SleepingLock<()> = SleepingLock::new(());

/// [`xdp_rtnl_lock`]'s guard.
pub type XdpRtnlGuard = SleepingGuard<'static, ()>;

/// `rtnl_lock()` for XDP attach / detach / device registration: a sleeping
/// lock, as in Linux (it is held across a driver's `ndo_bpf`, which may close
/// and reopen the device). Not re-entrant: a driver's `ndo_bpf` must not attach
/// programs itself.
pub fn xdp_rtnl_lock() -> XdpRtnlGuard {
    RTNL.lock()
}

fn refresh_skb_any(devs: &[DevXdp]) {
    let any = devs.iter().any(|d| d.slots[XdpMode::Skb.idx()].is_some());
    SKB_ANY.store(any, Ordering::Release);
}

fn with_dev<R>(iface: &str, f: impl FnOnce(&mut DevXdp) -> R) -> R {
    let mut g = lock_with_spare(|| DEVS.lock(), 1);
    let pos = match g.iter().position(|d| d.iface == iface) {
        Some(p) => p,
        None => {
            g.push(DevXdp {
                iface: String::from(iface),
                dev: None,
                slots: [None, None, None],
            });
            g.len() - 1
        }
    };
    let r = f(&mut g[pos]);
    // Drop an entry that holds nothing.
    if g[pos].dev.is_none() && g[pos].slots.iter().all(Option::is_none) {
        g.swap_remove(pos);
    }
    refresh_skb_any(&g);
    r
}

fn snapshot(iface: &str) -> (Option<Arc<dyn XdpDevice>>, [Option<XdpSlot>; 3]) {
    DEVS.lock()
        .iter()
        .find(|d| d.iface == iface)
        .map_or((None, [None, None, None]), |d| {
            (d.dev.clone(), d.slots.clone())
        })
}

/// The same program: by `prog->aux->id` when both have one, else the object.
pub fn same_prog(a: &Arc<dyn XdpProgram>, b: &Arc<dyn XdpProgram>) -> bool {
    match (a.id(), b.id()) {
        (x, y) if x != 0 && y != 0 => x == y,
        _ => Arc::as_ptr(a) as *const () == Arc::as_ptr(b) as *const (),
    }
}

fn same_opt(a: Option<&Arc<dyn XdpProgram>>, b: Option<&Arc<dyn XdpProgram>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => same_prog(a, b),
        _ => false,
    }
}

/// The generic (`XDP_MODE_SKB`) program on `iface` — `dev->xdp_prog`, what
/// `do_xdp_generic` runs. Lock-free while none is attached anywhere.
pub fn generic_prog(iface: &str) -> Option<Arc<dyn XdpProgram>> {
    if !SKB_ANY.load(Ordering::Acquire) {
        return None;
    }
    DEVS.lock()
        .iter()
        .find(|d| d.iface == iface)
        .and_then(|d| d.slots[XdpMode::Skb.idx()].as_ref())
        .map(|s| s.prog.clone())
}

/// `dev_xdp_prog(dev, mode)`.
pub fn dev_xdp_prog(iface: &str, mode: XdpMode) -> Option<Arc<dyn XdpProgram>> {
    snapshot(iface).1[mode.idx()]
        .as_ref()
        .map(|s| s.prog.clone())
}

/// `dev_xdp_prog_id(dev, mode)`: `prog->aux->id`, 0 for none.
pub fn dev_xdp_prog_id(iface: &str, mode: XdpMode) -> u32 {
    dev_xdp_prog(iface, mode).map_or(0, |p| p.id())
}

/// `dev_xdp_prog_count(dev)`.
pub fn dev_xdp_prog_count(iface: &str) -> u8 {
    snapshot(iface).1.iter().filter(|s| s.is_some()).count() as u8
}

/// What `rtnl_xdp_fill` reports for `IFLA_XDP`: `IFLA_XDP_ATTACHED` and the
/// per-mode program ids (SKB, DRV, HW).
pub fn rtnl_xdp_attached(iface: &str) -> (u8, [u32; 3]) {
    let slots = snapshot(iface).1;
    let mut ids = [0u32; 3];
    let mut mode = XDP_ATTACHED_NONE;
    for (m, att) in [
        (XdpMode::Skb, XDP_ATTACHED_SKB),
        (XdpMode::Drv, XDP_ATTACHED_DRV),
        (XdpMode::Hw, XDP_ATTACHED_HW),
    ] {
        let Some(s) = slots[m.idx()].as_ref() else {
            continue;
        };
        ids[m.idx()] = s.prog.id();
        // rtnl_xdp_report_one.
        mode = if mode == XDP_ATTACHED_NONE {
            att
        } else {
            XDP_ATTACHED_MULTI
        };
    }
    (mode, ids)
}

/// `dev->netdev_ops->ndo_bpf`: the interface's registered native driver.
pub fn xdp_device(iface: &str) -> Option<Arc<dyn XdpDevice>> {
    snapshot(iface).0
}

/// `dev->xdp_features` of `iface` (0 without a native driver).
pub fn xdp_features(iface: &str) -> u64 {
    xdp_device(iface).map_or(0, |d| d.xdp_features() & NETDEV_XDP_ACT_MASK)
}

/// `dev->xdp_metadata_ops` of `iface` as `NETDEV_XDP_RX_METADATA_*` (0
/// without a native driver).
pub fn xdp_rx_metadata_features(iface: &str) -> u64 {
    xdp_device(iface).map_or(0, |d| d.xdp_rx_metadata_features())
}

/// `dev->xdp_zc_max_segs` of `iface` (1 without a native driver, the
/// `alloc_netdev_mqs` default).
pub fn xdp_zc_max_segs(iface: &str) -> u32 {
    xdp_device(iface).map_or(1, |d| d.xdp_zc_max_segs())
}

// ── registration ────────────────────────────────────────────────────

/// Register `iface`'s native XDP driver (`register_netdevice` of a netdev
/// whose ops have `ndo_bpf`), replacing an earlier one. A native or offload
/// program still recorded for the name is handed to the new driver
/// (`ndo_bpf(XDP_SETUP_PROG)`) and its result returned.
pub fn register_xdp_device(iface: &str, dev: Arc<dyn XdpDevice>) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    narf_memory::debug_assert_shared(&*dev);
    let _rtnl = xdp_rtnl_lock();
    let slots = with_dev(iface, |d| {
        d.dev = Some(dev.clone());
        d.slots.clone()
    });
    let mut r = Ok(());
    if let Some(s) = &slots[XdpMode::Drv.idx()] {
        r = dev.xdp_setup(Some(info(&s.prog, s.link_flags)));
    }
    // The device's xdp_features became visible: NETDEV_XDP_FEAT_CHANGE →
    // netdev_genl_dev_notify(NETDEV_CMD_DEV_CHANGE_NTF).
    if dev.xdp_features() != 0 {
        crate::netdev_genl::notify_xdp_feat_change(iface);
    }
    r
}

/// Forget `iface`'s native XDP driver: `unregister_netdevice` →
/// `dev_xdp_uninstall`. Every mode's program is taken off (`ndo_bpf(NULL)`
/// for native / offload), a link is auto-detached (`link->dev = NULL`) and a
/// plain program released; the interface keeps no XDP state.
pub fn unregister_xdp_device(iface: &str) {
    let _rtnl = xdp_rtnl_lock();
    let (dev, slots) = snapshot(iface);
    for mode in XdpMode::ALL {
        if slots[mode.idx()].is_none() {
            continue;
        }
        // WARN_ON(dev_xdp_install(dev, mode, bpf_op, NULL, 0, NULL)).
        match (mode, dev.as_ref()) {
            (XdpMode::Skb, _) | (_, None) => {}
            (XdpMode::Drv, Some(d)) => {
                let _ = d.xdp_setup(None);
            }
            (XdpMode::Hw, Some(d)) => {
                let _ = d.xdp_setup_hw(None);
            }
        }
    }
    with_dev(iface, |d| {
        d.dev = None;
        d.slots = [None, None, None];
    });
}

/// `unregister_netdevice_many_notify` → `dev_xdp_uninstall(dev)` for every
/// device, also one without an `ndo_bpf` driver (its generic slot): the
/// interface keeps no XDP state past its unregistration. A namespace move
/// raises `NETDEV_UNREGISTER` too but keeps the device (and, as
/// `__dev_change_net_namespace`, its programs): only a device that is gone
/// is uninstalled. Registered with the first attach.
fn xdp_netdevice_event(event: u32, info: &crate::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    if event == crate::netdev_notifier::NETDEV_UNREGISTER
        && crate::iface::lookup(&info.dev.name).is_none()
        && DEVS.lock().iter().any(|d| d.iface == info.dev.name)
    {
        unregister_xdp_device(&info.dev.name);
    }
    crate::netdev_notifier::NOTIFY_DONE
}

static XDP_NB: crate::netdev_notifier::NotifierBlock = crate::netdev_notifier::NotifierBlock {
    notifier_call: xdp_netdevice_event,
    priority: 0,
};
static XDP_NB_REGISTERED: AtomicBool = AtomicBool::new(false);

fn ensure_uninstall_notifier() {
    if !XDP_NB_REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = crate::netdev_notifier::register_netdevice_notifier(&XDP_NB);
    }
}

fn info(prog: &Arc<dyn XdpProgram>, flags: u32) -> XdpProgInfo {
    XdpProgInfo {
        prog: prog.clone(),
        has_frags: prog.xdp_has_frags(),
        flags,
    }
}

// ── dev_xdp_attach ──────────────────────────────────────────────────

/// One `dev_xdp_attach` request: a program (`new_prog`, `None` to detach)
/// with an expected current one (`old_prog`, `XDP_FLAGS_REPLACE`), or a link
/// (its id and program).
#[derive(Clone, Default)]
pub struct XdpAttachReq {
    pub prog: Option<Arc<dyn XdpProgram>>,
    pub old: Option<Arc<dyn XdpProgram>>,
    pub flags: u32,
    pub link: Option<u64>,
}

impl core::fmt::Debug for XdpAttachReq {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XdpAttachReq")
            .field("prog", &self.prog.as_ref().map(|p| p.id()))
            .field("old", &self.old.as_ref().map(|p| p.id()))
            .field("flags", &self.flags)
            .field("link", &self.link)
            .finish()
    }
}

fn attach_err(errno: i32, msg: &'static str) -> ClassifyError {
    ClassifyError::Attach { errno, msg }
}

/// `dev_xdp_mode(dev, flags)`.
pub fn dev_xdp_mode(iface: &str, flags: u32) -> XdpMode {
    if flags & XDP_FLAGS_HW_MODE != 0 {
        return XdpMode::Hw;
    }
    if flags & XDP_FLAGS_DRV_MODE != 0 {
        return XdpMode::Drv;
    }
    if flags & XDP_FLAGS_SKB_MODE != 0 {
        return XdpMode::Skb;
    }
    if xdp_device(iface).is_some() {
        XdpMode::Drv
    } else {
        XdpMode::Skb
    }
}

/// `dev_xdp_install(dev, mode, bpf_op, extack, flags, prog)`: the mode
/// conflict check, then the mode's install op — `generic_xdp_install` for
/// SKB, the driver's `ndo_bpf` for DRV / HW (`-EOPNOTSUPP` without one,
/// `dev_xdp_bpf_op` returning NULL). Updates nothing on failure.
fn dev_xdp_install(
    iface: &str,
    mode: XdpMode,
    flags: u32,
    prog: Option<&Arc<dyn XdpProgram>>,
) -> Result<(), ClassifyError> {
    let (dev, slots) = snapshot(iface);
    if prog.is_some() {
        let other = if mode == XdpMode::Skb {
            XdpMode::Drv
        } else {
            XdpMode::Skb
        };
        let offload = mode == XdpMode::Hw;
        if !offload && slots[other.idx()].is_some() {
            return Err(attach_err(
                EEXIST,
                "Native and generic XDP can't be active at the same time",
            ));
        }
        let bound = prog.map_or(0, |p| p.dev_bound_uid());
        if bound != 0 && crate::iface::uid_of(iface).map(DevUid::raw) != Some(bound) {
            return Err(attach_err(EINVAL, "Program bound to different device"));
        }
        if bound != 0 && mode == XdpMode::Skb {
            return Err(attach_err(
                EINVAL,
                "Can't attach device-bound programs in generic mode",
            ));
        }
    }
    let info = prog.map(|p| info(p, flags));
    match mode {
        // generic_xdp_install: `dev->xdp_prog` swaps; nothing can fail.
        XdpMode::Skb => Ok(()),
        XdpMode::Drv | XdpMode::Hw => {
            let Some(d) = dev else {
                return Err(attach_err(
                    EOPNOTSUPP,
                    "Underlying driver does not support XDP in native mode",
                ));
            };
            let r = if mode == XdpMode::Hw {
                d.xdp_setup_hw(info)
            } else {
                d.xdp_setup(info)
            };
            r.map_err(ClassifyError::Device)
        }
    }
}

/// `dev_xdp_attach(dev, extack, link, new_prog, old_prog, flags)`, under the
/// caller's [`xdp_rtnl_lock`]: Linux's checks in Linux's order —
/// link-vs-program, link flags, one mode bit, ambiguous unset mode,
/// `old_prog` without `XDP_FLAGS_REPLACE` (`-EINVAL`); a link already in the
/// mode (`-EBUSY`); a link over a program (`-EBUSY`); `XDP_FLAGS_REPLACE`
/// against another program (`-EEXIST`); `XDP_FLAGS_UPDATE_IF_NOEXIST` over a
/// program (`-EBUSY`); then, when the effective program changes, the mode's
/// install (`-EOPNOTSUPP` without a driver for DRV / HW, `-EEXIST` while the
/// other of SKB / DRV holds a program, the driver's errno).
fn dev_xdp_attach_locked(iface: &str, req: XdpAttachReq) -> Result<(), ClassifyError> {
    ensure_uninstall_notifier();
    let flags = req.flags;
    let num_modes = (flags & XDP_FLAGS_MODES).count_ones();
    // Either link or prog attachment, never both.
    if req.link.is_some() && req.old.is_some() {
        return Err(attach_err(EINVAL, ""));
    }
    // Link supports only XDP mode flags.
    if req.link.is_some() && flags & !XDP_FLAGS_MODES != 0 {
        return Err(attach_err(
            EINVAL,
            "Invalid XDP flags for BPF link attachment",
        ));
    }
    // Just one XDP mode bit should be set, zero defaults to drv/skb mode.
    if num_modes > 1 {
        return Err(attach_err(EINVAL, "Only one XDP mode flag can be set"));
    }
    // Avoid ambiguity if offload + drv/skb mode progs are both loaded.
    if num_modes == 0 && dev_xdp_prog_count(iface) > 1 {
        return Err(attach_err(
            EINVAL,
            "More than one program loaded, unset mode is ambiguous",
        ));
    }
    // old_prog != NULL implies XDP_FLAGS_REPLACE is set.
    if req.old.is_some() && flags & XDP_FLAGS_REPLACE == 0 {
        return Err(attach_err(EINVAL, "XDP_FLAGS_REPLACE is not specified"));
    }
    let mode = dev_xdp_mode(iface, flags);
    let slots = snapshot(iface).1;
    let cur = slots[mode.idx()].clone();
    // Can't replace attached link.
    if cur.as_ref().is_some_and(|s| s.link.is_some()) {
        return Err(attach_err(EBUSY, "Can't replace active BPF XDP link"));
    }
    // Don't allow if an upper device already has a program
    // (`netdev_for_each_upper_dev_rcu`).
    let uppers = crate::iface::uid_of(iface)
        .map(crate::netdev_adj::netdev_upper_devs)
        .unwrap_or_default();
    for upper in uppers {
        let Some(upper) = crate::iface::lookup_uid(upper) else {
            continue;
        };
        if dev_xdp_prog_count(&upper.name) > 0 {
            return Err(attach_err(
                EEXIST,
                "Cannot attach when an upper device already has a program",
            ));
        }
    }
    let cur_prog = cur.as_ref().map(|s| s.prog.clone());
    // Can't replace attached prog with link.
    if req.link.is_some() && cur_prog.is_some() {
        return Err(attach_err(
            EBUSY,
            "Can't replace active XDP program with BPF link",
        ));
    }
    if flags & XDP_FLAGS_REPLACE != 0 && !same_opt(cur_prog.as_ref(), req.old.as_ref()) {
        return Err(attach_err(EEXIST, "Active program does not match expected"));
    }
    if req.prog.is_some() && flags & XDP_FLAGS_UPDATE_IF_NOEXIST != 0 && cur_prog.is_some() {
        return Err(attach_err(EBUSY, "XDP program already attached"));
    }
    // Don't call drivers if the effective program didn't change.
    if !same_opt(req.prog.as_ref(), cur_prog.as_ref()) {
        dev_xdp_install(iface, mode, flags, req.prog.as_ref())?;
    }
    let slot = req.prog.map(|prog| XdpSlot {
        prog,
        link: req.link,
        link_flags: if req.link.is_some() { flags } else { 0 },
    });
    with_dev(iface, |d| d.slots[mode.idx()] = slot);
    Ok(())
}

/// `dev_change_xdp_fd(dev, extack, fd, expected_fd, flags)` (netlink
/// `IFLA_XDP`, `BPF_PROG_ATTACH`): attach `prog` (`None`: detach) with
/// `expected` as `old_prog`, under the rtnl lock.
pub fn dev_change_xdp_fd(
    iface: &str,
    prog: Option<Arc<dyn XdpProgram>>,
    expected: Option<Arc<dyn XdpProgram>>,
    flags: u32,
) -> Result<(), ClassifyError> {
    let _rtnl = xdp_rtnl_lock();
    dev_xdp_attach_locked(
        iface,
        XdpAttachReq {
            prog,
            old: expected,
            flags,
            link: None,
        },
    )
}

/// `bpf_xdp_link_attach` → `dev_xdp_attach_link`: a BPF link (`link_id`)
/// takes the mode slot `flags` names.
pub fn dev_xdp_attach_link(
    iface: &str,
    link_id: u64,
    prog: Arc<dyn XdpProgram>,
    flags: u32,
) -> Result<(), ClassifyError> {
    let _rtnl = xdp_rtnl_lock();
    dev_xdp_attach_locked(
        iface,
        XdpAttachReq {
            prog: Some(prog),
            old: None,
            flags,
            link: Some(link_id),
        },
    )
}

/// `bpf_xdp_link_release` → `dev_xdp_detach_link`: the link must hold its
/// mode's slot (`-EINVAL`); the program comes off (`ndo_bpf(NULL)`). A link
/// whose device already went away (`xdp_link->dev == NULL`) has nothing to
/// detach.
pub fn dev_xdp_detach_link(iface: &str, link_id: u64, flags: u32) -> Result<(), ClassifyError> {
    let _rtnl = xdp_rtnl_lock();
    let slots = snapshot(iface).1;
    if slots
        .iter()
        .all(|s| s.as_ref().is_none_or(|s| s.link != Some(link_id)))
    {
        // Auto-detached by dev_xdp_uninstall, or never attached.
        return Ok(());
    }
    let mode = dev_xdp_mode(iface, flags);
    if slots[mode.idx()].as_ref().and_then(|s| s.link) != Some(link_id) {
        return Err(attach_err(EINVAL, ""));
    }
    // WARN_ON(dev_xdp_install(dev, mode, bpf_op, NULL, 0, NULL)).
    let _ = dev_xdp_install(iface, mode, 0, None);
    with_dev(iface, |d| d.slots[mode.idx()] = None);
    Ok(())
}

/// `bpf_xdp_link_update`: `-ENOLINK` once the link was auto-detached; the
/// same program is a no-op; else the mode's install with the link's flags
/// (the driver sees a replacement) and the slot takes `new`.
pub fn bpf_xdp_link_update(
    iface: &str,
    link_id: u64,
    new: Arc<dyn XdpProgram>,
) -> Result<(), ClassifyError> {
    let _rtnl = xdp_rtnl_lock();
    let slots = snapshot(iface).1;
    let Some((idx, cur)) = slots.iter().enumerate().find_map(|(i, s)| {
        s.as_ref()
            .filter(|s| s.link == Some(link_id))
            .map(|s| (i, s.clone()))
    }) else {
        return Err(attach_err(ENOLINK, ""));
    };
    if same_prog(&cur.prog, &new) {
        // No-op, don't disturb drivers.
        return Ok(());
    }
    let mode = dev_xdp_mode(iface, cur.link_flags);
    dev_xdp_install(iface, mode, cur.link_flags, Some(&new))?;
    with_dev(iface, |d| {
        if let Some(s) = d.slots[idx].as_mut() {
            s.prog = new;
        }
    });
    Ok(())
}

// ── program fds (`bpf_prog_get_type_dev`) ───────────────────────────

/// Resolves a BPF program fd of the calling task to an XDP program
/// (`bpf_prog_get_type_dev(fd, BPF_PROG_TYPE_XDP, attach_drv)`): `-EBADF`
/// for no file, `-EINVAL` for a file that is not an XDP program. Installed
/// by the syscall layer, which owns the fd table.
pub type XdpProgFdResolver = fn(fd: i32) -> Result<Arc<dyn XdpProgram>, i32>;

static FD_RESOLVER: IrqSafeSpinLock<Option<XdpProgFdResolver>> = IrqSafeSpinLock::new(None);

/// Install the [`XdpProgFdResolver`] (idempotent).
pub fn install_prog_fd_resolver(f: XdpProgFdResolver) {
    *FD_RESOLVER.lock() = Some(f);
}

/// `bpf_prog_get_type_dev(fd, BPF_PROG_TYPE_XDP, ..)` through the installed
/// resolver; `-EBADF` without one.
pub fn resolve_prog_fd(fd: i32) -> Result<Arc<dyn XdpProgram>, i32> {
    let f = *FD_RESOLVER.lock();
    match f {
        Some(f) => f(fd),
        None => Err(-9),
    }
}

// ── redirect ────────────────────────────────────────────────────────

/// `VLAN_HLEN`: with `hard_header_len` `xdp_ok_fwd_dev`'s allowance over the MTU.
const VLAN_HLEN: usize = 4;

/// The length of the header that `frame` has in the stack and not on the device
/// `iface`, which is of the type `ARPHRD_NONE`. 0 for any other device.
pub(super) fn own_header(iface: &str, frame: &[u8]) -> usize {
    if crate::iface::flags::is_headerless(iface) {
        ETH_HDR_LEN.min(frame.len())
    } else {
        0
    }
}

/// `xdp_ok_fwd_dev(fwd, pktlen)`: `-ENETDOWN` without `IFF_UP`, `-EMSGSIZE`
/// past `mtu + hard_header_len + VLAN_HLEN`.
pub fn xdp_ok_fwd_dev(target: &crate::iface::NetIfaceSnapshot, pktlen: usize) -> Result<(), i32> {
    if !target.link_up {
        return Err(-ENETDOWN);
    }
    let hard_header_len = if target.is_headerless() {
        0
    } else {
        ETH_HDR_LEN
    };
    if pktlen > target.mtu as usize + hard_header_len + VLAN_HLEN {
        return Err(-EMSGSIZE);
    }
    Ok(())
}

/// A redirect `xdp_do_redirect` queued (`bq_enqueue`) for `xdp_do_flush`.
#[derive(Clone)]
pub struct XdpRedirectTarget {
    pub dev: Arc<dyn XdpDevice>,
    /// The device, as [`crate::iface::lookup_port`] takes it.
    pub ifindex: u32,
}

impl core::fmt::Debug for XdpRedirectTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XdpRedirectTarget")
            .field("ifindex", &self.ifindex)
            .finish_non_exhaustive()
    }
}

/// `__xdp_enqueue(dev, xdpf, ..)` for a frame of `len` bytes: the target
/// needs `NETDEV_XDP_ACT_NDO_XMIT` (`-EOPNOTSUPP`; a device without a native
/// XDP driver has no XDP features), `_NDO_XMIT_SG` for a multi-buffer frame
/// (`-EOPNOTSUPP`), then `xdp_ok_fwd_dev`.
fn xdp_enqueue_check(
    target: &crate::iface::NetIfaceSnapshot,
    len: usize,
    has_frags: bool,
) -> Result<Arc<dyn XdpDevice>, i32> {
    let dev = xdp_device(&target.name);
    let features = dev.as_ref().map_or(0, |d| d.xdp_features());
    if features & NETDEV_XDP_ACT_NDO_XMIT == 0 {
        return Err(-EOPNOTSUPP);
    }
    if features & NETDEV_XDP_ACT_NDO_XMIT_SG == 0 && has_frags {
        return Err(-EOPNOTSUPP);
    }
    xdp_ok_fwd_dev(target, len)?;
    dev.ok_or(-EOPNOTSUPP)
}

/// `xdp_do_redirect` for a `bpf_redirect(ifindex)` (`BPF_MAP_TYPE_UNSPEC`,
/// `dev_xdp_enqueue`) of a frame of `len` bytes: `-EINVAL` for an unknown
/// ifindex, else [`xdp_enqueue_check`]'s errno. `ifindex` is the target as
/// [`crate::iface::lookup_port`] takes it. `Ok` is the queued target;
/// the redirect has succeeded from here on (the driver counts
/// `xdp_redirect`) and [`xdp_do_flush`] sends it.
pub fn xdp_do_redirect(
    ifindex: u32,
    len: usize,
    has_frags: bool,
) -> Result<XdpRedirectTarget, i32> {
    let Some(target) = crate::iface::lookup_port(ifindex) else {
        return Err(-EINVAL);
    };
    let dev = xdp_enqueue_check(&target, len, has_frags)?;
    Ok(XdpRedirectTarget { dev, ifindex })
}

/// `dev_map_enqueue_multi(xdpf, dev_rx, map, exclude_ingress)`: the devmap
/// ports that pass `is_valid_dst` (native XDP transmit, SG for a
/// multi-buffer frame, `xdp_ok_fwd_dev`) and are not the excluded ingress;
/// the others are skipped. Always succeeds.
pub fn xdp_do_redirect_multi(
    ports: &[u32],
    exclude: Option<u32>,
    len: usize,
    has_frags: bool,
) -> Vec<XdpRedirectTarget> {
    let _stack = crate::crossing::into_stack();
    ports
        .iter()
        .filter(|&&p| Some(p) != exclude)
        .filter_map(|&p| xdp_do_redirect(p, len, has_frags).ok())
        .collect()
}

/// `xdp_do_flush` → `bq_xmit_all`: `ndo_xdp_xmit(.., XDP_XMIT_FLUSH)`; frames
/// the driver did not take are dropped (`xdp_return_frame_rx_napi`) and
/// counted as XDP send drops.
pub fn xdp_do_flush(target: &XdpRedirectTarget, frames: &[XdpFrame<'_>]) {
    let sent = match target.dev.xdp_xmit(frames, XDP_XMIT_FLUSH) {
        Ok(n) => (n as usize).min(frames.len()),
        Err(_) => 0,
    };
    for _ in sent..frames.len() {
        count_xdp_tx_drop();
    }
}

/// Another device or CPU frees a frame that a driver hands over, in whichever
/// domain that is, so what it holds has to be shared memory.
pub(super) fn debug_assert_frame_shared(frame: &XdpFrameBuf) {
    narf_memory::debug_assert_shared(frame.frag_segs());
    if let Some(owner) = frame.owner() {
        narf_memory::debug_assert_shared(owner);
    }
}

/// `xdp_do_flush` → `bq_xmit_all` for frames handed over: the target's
/// `ndo_xdp_xmit(.., XDP_XMIT_FLUSH)` takes them; those it did not take are
/// returned (`xdp_return_frame_rx_napi`) and counted as XDP send drops.
pub fn xdp_do_flush_frames(target: &XdpRedirectTarget, frames: Vec<XdpFrameBuf>) {
    let _stack = crate::crossing::into_stack();
    let n = frames.len();
    if n == 0 {
        return;
    }
    frames.iter().for_each(debug_assert_frame_shared);
    let sent = match target.dev.xdp_xmit_frames(frames, XDP_XMIT_FLUSH) {
        Ok(s) => (s as usize).min(n),
        Err(_) => 0,
    };
    for _ in sent..n {
        count_xdp_tx_drop();
    }
}

/// `SKB_WITH_OVERHEAD(PAGE_SIZE)` (64-bit): what `xdpf_clone` fits in its
/// page.
const SKB_WITH_OVERHEAD_PAGE: usize = 4096 - super::xdp_buff::XDP_SKB_SHARED_INFO_SIZE;

/// `xdpf_clone`: a copy in a fresh order-0 page (`dev_alloc_page`) of the
/// headroom (the `xdp_frame` and the metadata) and the linear data —
/// `SKB_WITH_OVERHEAD(PAGE_SIZE)` at most, else `NULL` — with `frame_sz =
/// PAGE_SIZE` and `MEM_TYPE_PAGE_ORDER0`. Frags are not copied
/// (`dev_map_enqueue_clone` refuses a frame that has them).
pub fn xdpf_clone(xdpf: &XdpFrameBuf) -> Option<XdpFrameBuf> {
    let _stack = crate::crossing::into_stack();
    let src = xdpf.hard_start_and_data();
    let totalsize = src.len();
    if totalsize > SKB_WITH_OVERHEAD_PAGE {
        return None;
    }
    let page = narf_io::alloc_staging(4096, narf_lib::id::DomainId::DRIVER_0).ok()?;
    let base = page.cpu_mut_ptr_at::<u8>(0);
    // SAFETY: the fresh page holds 4096 >= totalsize bytes and does not
    // overlap the frame's memory.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), base, totalsize) };
    let headroom = totalsize - xdpf.data_seg().len as usize;
    let data = XdpFrameSeg {
        cpu: base as usize + headroom,
        dma: 0,
        len: xdpf.data_seg().len,
    };
    // SAFETY: `data` and the headroom in front of it are inside `page`,
    // which the frame owns from here on.
    Some(unsafe {
        XdpFrameBuf::from_clone(
            data,
            xdpf.headroom,
            xdpf.metasize,
            4096,
            XdpMemType::PageOrder0,
            xdpf.dev_rx,
            alloc::boxed::Box::new(page),
        )
    })
}

/// An owned `xdp_frame` holding a copy of a frame a driver lent
/// (`xdp_convert_zc_to_xdp_frame`'s shape: a fresh order-0 page, the data
/// after `XDP_PACKET_HEADROOM`, frags linearised), for a driver whose receive
/// buffer cannot become an `xdp_frame` in place. `None` when the frame does
/// not fit the page or no page is free.
pub fn xdp_frame_copy(frame: &XdpFrame<'_>, dev_rx: u32) -> Option<XdpFrameBuf> {
    let _stack = crate::crossing::into_stack();
    const HEADROOM: usize = 256;
    let len = frame.len();
    if HEADROOM + len > SKB_WITH_OVERHEAD_PAGE {
        return None;
    }
    let page = narf_io::alloc_staging(4096, narf_lib::id::DomainId::DRIVER_0).ok()?;
    let base = page.cpu_mut_ptr_at::<u8>(0);
    let mut at = HEADROOM;
    for part in core::iter::once(frame.data).chain(frame.frags().iter().copied()) {
        // SAFETY: `HEADROOM + len` bytes fit the fresh page, which nothing
        // else references.
        unsafe { core::ptr::copy_nonoverlapping(part.as_ptr(), base.add(at), part.len()) };
        at += part.len();
    }
    let data = XdpFrameSeg {
        cpu: base as usize + HEADROOM,
        dma: 0,
        len: len as u32,
    };
    // SAFETY: the data and its headroom lie in `page`, which the frame owns.
    Some(unsafe {
        XdpFrameBuf::from_clone(
            data,
            (HEADROOM - super::xdp_buff::XDP_FRAME_SIZE) as u32,
            0,
            4096,
            XdpMemType::PageOrder0,
            dev_rx,
            alloc::boxed::Box::new(page),
        )
    })
}

/// `dev_map_enqueue_multi`'s frame hand-out over the targets
/// [`xdp_do_redirect_multi`] kept: every target but the last gets a clone
/// (`dev_map_enqueue_clone`: `-EOPNOTSUPP` for a frame with frags, which
/// "cannot be cloned safely", `-ENOMEM` when `xdpf_clone` fails), the last
/// one the frame itself; with no target the frame is returned. On an error
/// the clones queued so far stay queued, as Linux's `bq` entries do, and
/// the frame is returned.
pub fn xdp_enqueue_multi_frames(
    targets: Vec<XdpRedirectTarget>,
    frame: XdpFrameBuf,
) -> (Vec<(XdpRedirectTarget, XdpFrameBuf)>, Result<(), i32>) {
    let _stack = crate::crossing::into_stack();
    debug_assert_frame_shared(&frame);
    let mut out = Vec::with_capacity(targets.len());
    let mut it = targets.into_iter().peekable();
    while let Some(t) = it.next() {
        if it.peek().is_none() {
            // consume the last copy of the frame
            out.push((t, frame));
            return (out, Ok(()));
        }
        // Frags live outside the linear frame and cannot be cloned safely.
        if frame.has_frags() {
            return (out, Err(-EOPNOTSUPP));
        }
        let Some(c) = xdpf_clone(&frame) else {
            return (out, Err(-12));
        };
        out.push((t, c));
    }
    // dtab is empty: xdp_return_frame_rx_napi.
    (out, Ok(()))
}

/// `xdp_do_redirect` + `xdp_do_flush` for one frame a native driver's
/// program redirected to `ifindex`.
pub fn xdp_redirect_frame(ifindex: u32, frame: &XdpFrame<'_>) -> Result<(), i32> {
    let t = xdp_do_redirect(ifindex, frame.len(), frame.has_frags())?;
    xdp_do_flush(&t, core::slice::from_ref(frame));
    Ok(())
}

/// [`xdp_redirect_frame`] for a linear frame.
pub fn xdp_redirect(ifindex: u32, frame: &[u8]) -> Result<(), i32> {
    xdp_redirect_frame(ifindex, &XdpFrame::linear(frame))
}

/// Send `data` as it is on the device `name`. Before that of a device without a link-layer
/// header the stack has one, with `skb->protocol`.
fn send_data(net_ns_id: u64, name: &str, protocol: u16, data: &[u8]) -> Result<(), ()> {
    if !crate::iface::flags::is_headerless(name) {
        return crate::iface::send_on_in(net_ns_id, name, data);
    }
    let framed = [&[0; 12][..], &protocol.to_be_bytes()[..], data].concat();
    crate::iface::send_on_in(net_ns_id, name, &framed)
}

/// `xsk_generic_xmit`: a frame of an AF_XDP socket goes to the device as the program has
/// it, without a protocol.
pub fn xsk_generic_xmit(net_ns_id: u64, name: &str, data: &[u8]) -> Result<(), ()> {
    send_data(net_ns_id, name, 0, data)
}

/// `xdp_do_generic_redirect` for a `bpf_redirect(ifindex)` of the stack's
/// (generic XDP) frame: `-EINVAL` for an unknown ifindex, `xdp_ok_fwd_dev`,
/// then `generic_xdp_tx` — the target's ordinary transmit (a refused send is
/// a drop, counted). Linux needs no XDP features here. `from` is the device that `frame`
/// arrived on. The target gets what the program had, whichever of the two devices has a
/// link-layer header.
pub fn xdp_do_generic_redirect(ifindex: u32, from: &str, frame: &[u8]) -> Result<(), i32> {
    let Some(target) = crate::iface::lookup_port(ifindex) else {
        return Err(-EINVAL);
    };
    let data = &frame[own_header(from, frame)..];
    xdp_ok_fwd_dev(&target, data.len())?;
    let protocol = crate::raw_sock::tx_protocol(frame);
    if send_data(target.net_ns_id, &target.name, protocol, data).is_err() {
        count_xdp_tx_drop();
    }
    Ok(())
}

/// `dev_map_redirect_multi` (generic XDP `BPF_F_BROADCAST`): every port but
/// the excluded ingress that passes `xdp_ok_fwd_dev` gets the frame through
/// `generic_xdp_tx`.
pub fn xdp_do_generic_redirect_multi(
    ports: &[u32],
    exclude: Option<u32>,
    from: &str,
    frame: &[u8],
) {
    for &p in ports {
        if Some(p) == exclude {
            continue;
        }
        let _ = xdp_do_generic_redirect(p, from, frame);
    }
}

/// Test-only: forget every interface's XDP state.
#[doc(hidden)]
pub fn __reset_for_test() {
    let _rtnl = xdp_rtnl_lock();
    let mut g = DEVS.lock();
    g.clear();
    refresh_skb_any(&g);
}
