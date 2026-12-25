// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module build's native XDP: `narf_net::bypass` over the module XDP
//! exports (kernel side `modules/src/kabi_data_xdp.rs`).
//!
//! The driver's `AqXdpDev` (`ndo_bpf`, `ndo_xdp_xmit`, `xdp_features`) is
//! registered for its interface (`narf_netif_set_xdp`) and reached through
//! [`xdp_upcall`]: an attach hands `aq_xdp_setup` a [`ModuleXdpProg`] naming
//! the kernel program, which the NIC and its rings keep as built in. The RX
//! clean's `bpf_prog_run_xdp` runs that program on the RX page in place
//! (`narf_xdp_run`: the `xdp_buff` with its frags and `rxq->frag_size`, the
//! resulting window and verdict written back), `xdp_do_redirect` /
//! `xdp_do_flush` resolve and feed the target's `ndo_xdp_xmit`, and a
//! devmap broadcast reads the CPU's staged ports. `xdp_buff` / `xdp_frame`
//! are the kernel's own source (`net/src/bypass/xdp_buff.rs`).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_module_rt::sync::SpinLock;

use super::data_ffi as ffi;

/// `narf_net::bypass`.
pub mod bypass {
    pub(crate) use super::super::net_xdp_buff as xdp_buff;
    pub(crate) use super::super::net_xdp_frame as xdp_frame;

    /// `narf_net::bypass::classifier`.
    pub mod classifier {
        use alloc::sync::Arc;
        use alloc::vec::Vec;

        use super::xdp_buff::XDP_MAX_FRAGS;
        pub(crate) use super::xdp_buff::{XdpBuff, XdpFrame};
        pub(crate) use super::xdp_frame::{XdpFrameBuf, XdpFrameInfo, XdpFrameSeg, XdpMemType};

        use super::super::super::data_ffi as ffi;

        /// `struct net_device_xdp_features` bits (`NETDEV_XDP_ACT_*`).
        pub const NETDEV_XDP_ACT_BASIC: u64 = 1;
        pub const NETDEV_XDP_ACT_REDIRECT: u64 = 2;
        pub const NETDEV_XDP_ACT_NDO_XMIT: u64 = 4;
        pub const NETDEV_XDP_ACT_XSK_ZEROCOPY: u64 = 8;
        pub const NETDEV_XDP_ACT_HW_OFFLOAD: u64 = 16;
        pub const NETDEV_XDP_ACT_RX_SG: u64 = 32;
        pub const NETDEV_XDP_ACT_NDO_XMIT_SG: u64 = 64;
        /// `XDP_XMIT_FLUSH`.
        pub const XDP_XMIT_FLUSH: u32 = 1;
        pub const MAX_XDP_BROADCAST_PORTS: usize = 16;

        /// `XdpAction`. A redirect's `ifindex` is the kernel's name for the target,
        /// which [`xdp_do_redirect`] takes.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum XdpAction {
            Pass,
            Drop,
            Aborted,
            Tx,
            Redirect {
                ifindex: u32,
            },
            RedirectCpu {
                cpu: u32,
            },
            /// An XSK map redirect the kernel completed inside
            /// `narf_xdp_run` (`id` is its positive errno, 0: received).
            RedirectXsk {
                id: u32,
            },
            Broadcast,
        }

        /// `struct bpf_prog`: [`super::super::ModuleXdpProg`] (a kernel
        /// program by handle) is the one implementation.
        pub trait XdpProgram: Send + Sync + 'static {
            fn name(&self) -> &str;
            fn run(&self, iface: &str, frame: &mut [u8]) -> (XdpAction, usize);
            fn xdp_has_frags(&self) -> bool {
                false
            }
            fn id(&self) -> u32 {
                0
            }
            fn run_buff(&self, iface: &str, xdp: &mut XdpBuff<'_>) -> XdpAction {
                let (act, len) = self.run(iface, xdp.linear_mut());
                xdp.data_end = xdp.data + len.min(xdp.linear_len());
                act
            }
        }

        /// `XdpProgInfo`.
        pub struct XdpProgInfo {
            pub prog: Arc<dyn XdpProgram>,
            pub has_frags: bool,
            pub flags: u32,
        }

        /// `ndo_bpf` / `ndo_xdp_xmit`.
        pub trait XdpDevice: Send + Sync {
            fn xdp_setup(&self, prog: Option<XdpProgInfo>) -> Result<(), i32>;
            fn xdp_setup_hw(&self, prog: Option<XdpProgInfo>) -> Result<(), i32> {
                let _ = prog;
                Err(22)
            }
            fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
                let _ = (frames, flags);
                Err(95)
            }
            /// The kernel lends frames to a module device (`XDP_OP_XMIT`),
            /// so this is reached only through the driver's own type; it
            /// lends them on to [`Self::xdp_xmit`].
            fn xdp_xmit_frames(&self, frames: Vec<XdpFrameBuf>, flags: u32) -> Result<u32, i32> {
                let views: Vec<XdpFrame<'_>> = frames.iter().map(XdpFrameBuf::view).collect();
                self.xdp_xmit(&views, flags)
            }
            fn xdp_features(&self) -> u64 {
                0
            }
        }

        /// A redirect's resolved target (`xdp_do_redirect`), held as a
        /// kernel handle until `xdp_do_flush` has fed it.
        pub struct XdpRedirectTarget {
            handle: u64,
            pub ifindex: u32,
        }

        impl core::fmt::Debug for XdpRedirectTarget {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct("XdpRedirectTarget")
                    .field("ifindex", &self.ifindex)
                    .finish_non_exhaustive()
            }
        }

        impl Drop for XdpRedirectTarget {
            fn drop(&mut self) {
                // SAFETY: the target's own handle, released once.
                let _ = unsafe { ffi::narf_xdp_target_release(self.handle) };
            }
        }

        /// `register_netdev`'s `netdev_ops->ndo_bpf` / `ndo_xdp_xmit`
        /// (`narf_netif_set_xdp`). A program already attached to the name
        /// reaches `dev` before this returns.
        pub fn register_xdp_device(iface: &str, dev: Arc<dyn XdpDevice>) -> Result<(), i32> {
            super::super::register(iface, dev)
        }
        /// `dev_xdp_uninstall` at `unregister_netdev`.
        pub fn unregister_xdp_device(iface: &str) {
            super::super::unregister(iface)
        }
        /// `bpf_prog_run_xdp` (in the kernel, on the buffer in place).
        pub fn bpf_prog_run_xdp(
            prog: &Arc<dyn XdpProgram>,
            iface: &str,
            xdp: &mut XdpBuff<'_>,
        ) -> XdpAction {
            prog.run_buff(iface, xdp)
        }
        /// The kernel's `xdp_do_flush` counts the frames a target refused.
        pub fn count_xdp_tx_drop() {}
        /// `xdp_do_redirect(ifindex)` for a `len`-byte frame.
        pub fn xdp_do_redirect(
            ifindex: u32,
            len: usize,
            has_frags: bool,
        ) -> Result<XdpRedirectTarget, i32> {
            let mut handle = 0u64;
            // SAFETY: a live output.
            let r =
                unsafe { ffi::narf_xdp_redirect(ifindex, len, u32::from(has_frags), &mut handle) };
            if r != 0 {
                return Err(r);
            }
            Ok(XdpRedirectTarget { handle, ifindex })
        }
        /// `dev_map_enqueue_multi`: the ports that pass `xdp_do_redirect`,
        /// less the excluded ingress.
        pub fn xdp_do_redirect_multi(
            ports: &[u32],
            exclude: Option<u32>,
            len: usize,
            has_frags: bool,
        ) -> Vec<XdpRedirectTarget> {
            ports
                .iter()
                .filter(|&&p| Some(p) != exclude)
                .filter_map(|&p| xdp_do_redirect(p, len, has_frags).ok())
                .collect()
        }
        /// `xdp_do_flush`: the target's `ndo_xdp_xmit(.., XDP_XMIT_FLUSH)`
        /// over the frames, borrowed for the call.
        pub fn xdp_do_flush(target: &XdpRedirectTarget, frames: &[XdpFrame<'_>]) {
            let rec = super::super::encode_frames(frames);
            // SAFETY: `rec` and the frames it names are live for the call.
            let _ = unsafe { ffi::narf_xdp_flush(target.handle, rec.as_ptr(), rec.len()) };
        }
        /// `xdp_do_flush` for frames the driver handed over: the module
        /// lends them to the kernel (`narf_xdp_flush`, the target copies)
        /// and returns them afterwards — the module's RX pages never leave
        /// the module.
        pub fn xdp_do_flush_frames(target: &XdpRedirectTarget, frames: Vec<XdpFrameBuf>) {
            let views: Vec<XdpFrame<'_>> = frames.iter().map(XdpFrameBuf::view).collect();
            xdp_do_flush(target, &views);
        }
        /// `dev_map_enqueue_multi`'s hand-out, as the kernel's: n - 1
        /// `xdpf_clone`s (`-EOPNOTSUPP` with frags, `-ENOMEM`), the frame
        /// last. A module clone is a heap copy: frames leave the module only
        /// lent.
        pub fn xdp_enqueue_multi_frames(
            targets: Vec<XdpRedirectTarget>,
            frame: XdpFrameBuf,
        ) -> (Vec<(XdpRedirectTarget, XdpFrameBuf)>, Result<(), i32>) {
            let mut out = Vec::with_capacity(targets.len());
            let mut it = targets.into_iter().peekable();
            while let Some(t) = it.next() {
                if it.peek().is_none() {
                    out.push((t, frame));
                    return (out, Ok(()));
                }
                if frame.has_frags() {
                    return (out, Err(-95));
                }
                let Some(c) = clone(&frame) else {
                    return (out, Err(-12));
                };
                out.push((t, c));
            }
            (out, Ok(()))
        }
        /// `xdpf_clone` into a module page (`SKB_WITH_OVERHEAD(PAGE_SIZE)`
        /// at most).
        fn clone(f: &XdpFrameBuf) -> Option<XdpFrameBuf> {
            let src = f.hard_start_and_data();
            if src.len() > 4096 - super::xdp_buff::XDP_SKB_SHARED_INFO_SIZE {
                return None;
            }
            let mut page = alloc::vec![0u8; 4096].into_boxed_slice();
            page[..src.len()].copy_from_slice(src);
            let headroom = src.len() - f.data_seg().len as usize;
            let data = XdpFrameSeg {
                cpu: page.as_ptr() as usize + headroom,
                dma: 0,
                len: f.data_seg().len,
            };
            // SAFETY: `data` and its headroom lie in `page`, which moves
            // (its heap block staying put) into the frame.
            Some(unsafe {
                XdpFrameBuf::from_clone(
                    data,
                    f.headroom,
                    f.metasize,
                    4096,
                    XdpMemType::PageOrder0,
                    f.dev_rx,
                    alloc::boxed::Box::new(page),
                )
            })
        }
        /// `cpu_map_enqueue`: the kernel already queued a copy of the frame
        /// inside `narf_xdp_run` (verdict 8, `cpu` its result); the module's
        /// own frame goes back here.
        pub fn cpu_map_enqueue(cpu: u32, xdpf: XdpFrameBuf) -> Result<(), i32> {
            drop(xdpf);
            if cpu == 0 {
                Ok(())
            } else {
                Err(-(cpu as i32))
            }
        }
        /// `__xsk_map_redirect` → `xsk_rcv`: the kernel already ran it on
        /// the module's buffer inside `narf_xdp_run` (the frame is copied
        /// while the module lends it); this reports that result.
        pub fn xsk_rcv(id: u32, _iface: &str, _queue: u32, _data: &[u8]) -> Result<(), i32> {
            if id == 0 {
                Ok(())
            } else {
                Err(-(id as i32))
            }
        }
        /// `take_xdp_broadcast`: the ports the last program staged on this
        /// CPU and its exclude-ingress flag.
        pub fn take_xdp_broadcast(ports: &mut [u32]) -> (usize, bool) {
            let mut exclude = 0u32;
            // SAFETY: `ports` and the flag are live outputs.
            let n = unsafe {
                ffi::narf_xdp_take_broadcast(ports.as_mut_ptr(), ports.len(), &mut exclude)
            };
            (usize::try_from(n).unwrap_or(0), exclude != 0)
        }

        /// The verdict `narf_xdp_run` returned.
        pub(crate) fn decode_action(r: i64) -> XdpAction {
            let target = (r >> 32) as u32;
            match r & 0xFF {
                ffi::ACT_PASS => XdpAction::Pass,
                ffi::ACT_DROP => XdpAction::Drop,
                ffi::ACT_TX => XdpAction::Tx,
                ffi::ACT_REDIRECT => XdpAction::Redirect { ifindex: target },
                ffi::ACT_REDIRECT_CPU => XdpAction::RedirectCpu { cpu: target },
                ffi::ACT_BROADCAST => XdpAction::Broadcast,
                ffi::ACT_REDIRECT_XSK => XdpAction::RedirectXsk { id: target },
                // `cpu` carries the result of the enqueue the kernel made.
                ffi::ACT_REDIRECT_CPU_DONE => XdpAction::RedirectCpu { cpu: target },
                _ => XdpAction::Aborted,
            }
        }

        /// Frags an `xdp_buff` may carry.
        pub(crate) const MAX_FRAGS: usize = XDP_MAX_FRAGS;
    }
}

use bypass::classifier::{
    decode_action, XdpAction, XdpBuff, XdpDevice, XdpFrame, XdpProgInfo, XdpProgram, MAX_FRAGS,
};

/// A kernel XDP program attached to a module interface, by handle. The
/// module's references are Linux's `bpf_prog` references (the NIC's
/// `xdp_prog`, each ring's); the last one releases the handle.
#[derive(Debug)]
pub struct ModuleXdpProg {
    handle: u64,
    has_frags: bool,
}

impl Drop for ModuleXdpProg {
    fn drop(&mut self) {
        // SAFETY: the program's own handle, released once.
        let _ = unsafe { ffi::narf_xdp_prog_release(self.handle) };
    }
}

impl XdpProgram for ModuleXdpProg {
    fn name(&self) -> &str {
        "xdp"
    }
    fn xdp_has_frags(&self) -> bool {
        self.has_frags
    }
    /// A linear frame with no headroom (`bpf_xdp_adjust_head` cannot grow
    /// it), through [`Self::run_buff`].
    fn run(&self, iface: &str, frame: &mut [u8]) -> (XdpAction, usize) {
        let len = frame.len();
        let mut xb = XdpBuff::new(frame, 0, len);
        let act = self.run_buff(iface, &mut xb);
        (act, xb.data_end.saturating_sub(xb.data))
    }
    /// `bpf_prog_run_xdp` in the kernel on `xdp` in place (`narf_xdp_run`);
    /// the window, frags flag and frag sizes come back. A refused run (a bad
    /// record) is `XDP_ABORTED`.
    fn run_buff(&self, _iface: &str, xdp: &mut XdpBuff<'_>) -> XdpAction {
        let nr = xdp.frags.frags.len().min(MAX_FRAGS);
        let mut rec = [0u64; ffi::RUN_HDR_WORDS + MAX_FRAGS * ffi::RUN_FRAG_WORDS];
        rec[0] = xdp.data as u64;
        rec[1] = xdp.data_end as u64;
        rec[2] = u64::from(xdp.queue_index);
        rec[3] = u64::from(xdp.frags.has_frags) | (u64::from(xdp.frags.frag_size) << 32);
        rec[4] = nr as u64;
        rec[5] = xdp.data_meta as u64;
        for (i, f) in xdp.frags.frags.iter_mut().take(nr).enumerate() {
            let w = ffi::RUN_HDR_WORDS + i * ffi::RUN_FRAG_WORDS;
            rec[w] = f.buf.as_mut_ptr() as u64;
            rec[w + 1] = f.buf.len() as u64;
            rec[w + 2] = u64::from(f.size);
        }
        let words = ffi::RUN_HDR_WORDS + nr * ffi::RUN_FRAG_WORDS;
        // SAFETY: `hard`, each frag buffer and `rec` are live, distinct and
        // writable for the call (the `xdp_buff` borrows them exclusively).
        let r = unsafe {
            ffi::narf_xdp_run(
                self.handle,
                xdp.hard.as_mut_ptr(),
                xdp.hard.len(),
                rec.as_mut_ptr(),
                words,
            )
        };
        // An errno. A verdict whose target has its top bit set is negative too.
        if (-4095..0).contains(&r) {
            return XdpAction::Aborted;
        }
        xdp.data = (rec[0] as usize).min(xdp.hard.len());
        xdp.data_end = (rec[1] as usize).clamp(xdp.data, xdp.hard.len());
        xdp.data_meta = (rec[5] as usize).min(xdp.data + 1);
        xdp.frags.has_frags = rec[3] & 1 != 0;
        let left = (rec[4] as usize).min(nr);
        xdp.frags.frags.truncate(left);
        for (i, f) in xdp.frags.frags.iter_mut().enumerate() {
            let size = rec[ffi::RUN_HDR_WORDS + i * ffi::RUN_FRAG_WORDS + 2] as usize;
            f.size = size.min(f.buf.len()) as u32;
        }
        decode_action(r)
    }
}

/// `xdp_frame`s as the kernel's flat list (`kabi_data_xdp::encode_frames`).
pub(crate) fn encode_frames(frames: &[XdpFrame<'_>]) -> Vec<u64> {
    let mut v = Vec::with_capacity(1 + frames.len() * 3);
    v.push(frames.len() as u64);
    for f in frames {
        v.push(f.data.as_ptr() as u64);
        v.push(f.data.len() as u64);
        v.push(f.frags().len() as u64);
        for fr in f.frags() {
            v.push(fr.as_ptr() as u64);
            v.push(fr.len() as u64);
        }
    }
    v
}

/// The frames of a flat list the kernel lends for an `ndo_xdp_xmit`.
///
/// # Safety
/// Every address names readable memory of its length for `'a`.
unsafe fn decode_frames<'a>(rec: &[u64]) -> Option<Vec<XdpFrame<'a>>> {
    let n = *rec.first()? as usize;
    if n > 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    let mut i = 1usize;
    for _ in 0..n {
        let (ptr, len, nr) = (*rec.get(i)?, *rec.get(i + 1)? as usize, *rec.get(i + 2)?);
        i += 3;
        if ptr == 0 || nr as usize > MAX_FRAGS {
            return None;
        }
        // SAFETY: the caller promises the range.
        let data = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
        let mut f = XdpFrame::linear(data);
        for k in 0..nr as usize {
            let (fp, fl) = (*rec.get(i)?, *rec.get(i + 1)? as usize);
            i += 2;
            if fp == 0 && fl != 0 {
                return None;
            }
            // SAFETY: as above.
            f.frags[k] = unsafe { core::slice::from_raw_parts(fp as *const u8, fl) };
        }
        f.nr_frags = nr as usize;
        out.push(f);
    }
    Some(out)
}

/// The interfaces' `ndo_bpf` / `ndo_xdp_xmit` by device.
static XDP_DEVS: SpinLock<Vec<(u64, Arc<dyn XdpDevice>)>> = SpinLock::new(Vec::new());

fn xdp_dev(dev: u64) -> Option<Arc<dyn XdpDevice>> {
    XDP_DEVS
        .lock()
        .iter()
        .find(|(d, _)| *d == dev)
        .map(|(_, x)| x.clone())
}

fn register(iface: &str, xdp: Arc<dyn XdpDevice>) -> Result<(), i32> {
    let Some((dev, ifindex)) = super::data::netif_of(iface) else {
        return Err(19);
    };
    let features = xdp.xdp_features();
    {
        let mut g = XDP_DEVS.lock();
        g.retain(|(d, _)| *d != dev);
        g.push((dev, xdp));
    }
    // SAFETY: `xdp_upcall` is module text, dropped with the device context.
    let r = unsafe { ffi::narf_netif_set_xdp(dev, ifindex, xdp_upcall as usize, features) };
    if r == 0 {
        Ok(())
    } else {
        Err(r.saturating_neg())
    }
}

fn unregister(iface: &str) {
    let Some((dev, ifindex)) = super::data::netif_of(iface) else {
        return;
    };
    // The kernel takes an attached program off first (`ndo_bpf(NULL)`
    // reaches the driver), so the device stays known until it returns.
    // SAFETY: plain values.
    let _ = unsafe { ffi::narf_netif_set_xdp(dev, ifindex, 0, 0) };
    XDP_DEVS.lock().retain(|(d, _)| *d != dev);
}

/// `ndo_bpf` / `ndo_xdp_xmit` (`kabi_data_xdp::ModuleXdpFn`).
extern "C" fn xdp_upcall(dev: u64, op: u32, a: u64, b: u64, c: u64) -> i64 {
    let Some(xdp) = xdp_dev(dev) else {
        return -19;
    };
    match op {
        ffi::XDP_OP_SETUP => {
            let has_frags = b & 1 != 0;
            let prog = (a != 0).then(|| XdpProgInfo {
                prog: Arc::new(ModuleXdpProg {
                    handle: a,
                    has_frags,
                }) as Arc<dyn XdpProgram>,
                has_frags,
                flags: (b >> 32) as u32,
            });
            match xdp.xdp_setup(prog) {
                Ok(()) => 0,
                Err(e) => i64::from(e.unsigned_abs()).saturating_neg(),
            }
        }
        ffi::XDP_OP_XMIT => {
            if a == 0 || b == 0 || b > 1 + 1024 * (3 + 2 * MAX_FRAGS as u64) {
                return -22;
            }
            // SAFETY: the kernel lends the list for the call.
            let rec = unsafe { core::slice::from_raw_parts(a as *const u64, b as usize) };
            // SAFETY: the kernel lends the frames it names for the call.
            let Some(frames) = (unsafe { decode_frames(rec) }) else {
                return -22;
            };
            match xdp.xdp_xmit(&frames, c as u32) {
                Ok(n) => i64::from(n),
                Err(e) => i64::from(e.unsigned_abs()).saturating_neg(),
            }
        }
        _ => -22,
    }
}
