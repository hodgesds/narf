// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! XDP framework tests (group `net/xdp`): `dev_xdp_attach`'s flags, modes
//! and errnos, the BPF-link slots, `xdp_buff` multi-buffer helpers, generic
//! redirect checks, the `netdev` genl family's `dev-get` and rtnetlink
//! `IFLA_XDP`. Expected values come from Linux 7.4-rc5 `net/core/dev.c`,
//! `net/core/filter.c`, `net/core/netdev-genl.c` and `net/core/rtnetlink.c`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use crate::bypass::classifier::{
    self, ClassifyError, Verdict, XdpAction, XdpDevice, XdpFrame, XdpMode, XdpProgInfo, XdpProgram,
    XDP_FLAGS_DRV_MODE, XDP_FLAGS_REPLACE, XDP_FLAGS_SKB_MODE, XDP_FLAGS_UPDATE_IF_NOEXIST,
};
use crate::bypass::xdp_buff::XdpBuff;
use crate::iface;

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x79, 0x01];

static SENT: SharedRegistryLock<Vec<Vec<u8>>> = SharedRegistryLock::new(Vec::new());

fn capture(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// A program with an id (`prog->aux->id`) and a fixed verdict.
struct IdProg(u32, XdpAction);

impl XdpProgram for IdProg {
    fn name(&self) -> &str {
        "xdp-test"
    }
    fn run(&self, _iface: &str, frame: &mut [u8]) -> (XdpAction, usize) {
        (self.1, frame.len())
    }
    fn id(&self) -> u32 {
        self.0
    }
}

fn prog(id: u32, act: XdpAction) -> Arc<dyn XdpProgram> {
    Arc::new(IdProg(id, act))
}

/// A native driver recording `ndo_bpf` program ids (0: detach).
struct ModeDev {
    setups: SharedRegistryLock<Vec<u32>>,
    features: u64,
}

impl XdpDevice for ModeDev {
    fn xdp_setup(&self, prog: Option<XdpProgInfo>) -> Result<(), i32> {
        self.setups.lock().push(prog.map_or(0, |p| p.prog.id()));
        Ok(())
    }
    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], _flags: u32) -> Result<u32, i32> {
        Ok(frames.len() as u32)
    }
    fn xdp_features(&self) -> u64 {
        self.features
    }
}

fn errno_of(r: Result<(), ClassifyError>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(ClassifyError::Attach { errno, .. }) | Err(ClassifyError::Device(errno)) => errno,
        Err(_) => -1,
    }
}

/// `dev_xdp_attach` / `dev_xdp_install`, in Linux's order: one mode bit
/// (`-EINVAL`), native mode without `ndo_bpf` (`-EOPNOTSUPP`),
/// `XDP_FLAGS_UPDATE_IF_NOEXIST` over a program (`-EBUSY`),
/// `XDP_FLAGS_REPLACE` against another program (`-EEXIST`), `old_prog`
/// without `XDP_FLAGS_REPLACE` (`-EINVAL`), a link over a program and a
/// program over a link (`-EBUSY`), non-mode flags on a link (`-EINVAL`),
/// `bpf_xdp_link_update` of a detached link (`-ENOLINK`), native next to
/// generic (`-EEXIST`); the default mode is native with `ndo_bpf`, else
/// generic; only a generic program runs in the stack; `dev_xdp_uninstall`
/// takes the native one off the driver.
fn smoke_xdp_attach_flags_and_modes() -> TestResult {
    const IF: &str = "xdpmode0";
    iface::register(IF, MAC, capture);
    iface::set_link_state(IF, true);
    let p1 = prog(101, XdpAction::Drop);
    let p2 = prog(102, XdpAction::Drop);
    let p3 = prog(103, XdpAction::Pass);
    let frame = || alloc::vec![0u8; 64];
    let mut r = TestResult::Pass;
    let mut check = |ok: bool, why: &'static str| {
        if ok || r != TestResult::Pass {
            return;
        }
        r = TestResult::Fail(why);
    };
    check(
        classifier::dev_xdp_mode(IF, 0) == XdpMode::Skb,
        "no ndo_bpf did not default to generic mode",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p1.clone()),
            None,
            XDP_FLAGS_DRV_MODE,
        )) == 95,
        "native mode without ndo_bpf was not -EOPNOTSUPP",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p1.clone()),
            None,
            XDP_FLAGS_SKB_MODE | XDP_FLAGS_DRV_MODE,
        )) == 22,
        "two mode bits were not -EINVAL",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(IF, Some(p1.clone()), None, 0)) == 0,
        "a generic attach failed",
    );
    check(
        classifier::classify(IF, &mut frame()).0 == Verdict::Dropped,
        "the stack did not run the generic program",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p2.clone()),
            None,
            XDP_FLAGS_UPDATE_IF_NOEXIST,
        )) == 16,
        "UPDATE_IF_NOEXIST over a program was not -EBUSY",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p3.clone()),
            Some(p2.clone()),
            XDP_FLAGS_REPLACE,
        )) == 17,
        "REPLACE against another program was not -EEXIST",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p3.clone()),
            Some(p1.clone()),
            0,
        )) == 22,
        "old_prog without REPLACE was not -EINVAL",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p2.clone()),
            Some(p1.clone()),
            XDP_FLAGS_REPLACE,
        )) == 0
            && classifier::dev_xdp_prog_id(IF, XdpMode::Skb) == 102,
        "REPLACE with the right program did not swap",
    );
    check(
        errno_of(classifier::dev_xdp_attach_link(IF, 7, p3.clone(), 0)) == 16,
        "a link over a program was not -EBUSY",
    );
    let _ = classifier::dev_change_xdp_fd(IF, None, None, 0);
    check(
        errno_of(classifier::dev_xdp_attach_link(
            IF,
            7,
            p3.clone(),
            XDP_FLAGS_UPDATE_IF_NOEXIST,
        )) == 22,
        "a link with non-mode flags was not -EINVAL",
    );
    check(
        errno_of(classifier::dev_xdp_attach_link(
            IF,
            7,
            p1.clone(),
            XDP_FLAGS_SKB_MODE,
        )) == 0,
        "a generic link attach failed",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(IF, Some(p2.clone()), None, 0)) == 16,
        "a program over a link was not -EBUSY",
    );
    check(
        classifier::rtnl_xdp_attached(IF) == (classifier::XDP_ATTACHED_SKB, [101, 0, 0]),
        "IFLA_XDP did not report the generic link",
    );
    check(
        errno_of(crate::bypass::xdp_dev::bpf_xdp_link_update(
            IF,
            7,
            p3.clone(),
        )) == 0
            && classifier::dev_xdp_prog_id(IF, XdpMode::Skb) == 103,
        "bpf_xdp_link_update did not swap the link's program",
    );
    check(
        errno_of(crate::bypass::xdp_dev::bpf_xdp_link_update(
            IF,
            8,
            p3.clone(),
        )) == 67,
        "updating a link that holds nothing was not -ENOLINK",
    );
    check(
        errno_of(classifier::dev_xdp_detach_link(IF, 7, XDP_FLAGS_SKB_MODE)) == 0
            && classifier::dev_xdp_prog_count(IF) == 0,
        "dev_xdp_detach_link left the program",
    );
    // A native driver: default mode DRV, the stack no longer runs it.
    let dev = Arc::new(ModeDev {
        setups: SharedRegistryLock::new(Vec::new()),
        features: classifier::NETDEV_XDP_ACT_BASIC,
    });
    let _ = classifier::register_xdp_device(IF, dev.clone());
    check(
        classifier::dev_xdp_mode(IF, 0) == XdpMode::Drv,
        "ndo_bpf did not default to native mode",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(IF, Some(p1.clone()), None, 0)) == 0
            && *dev.setups.lock() == [101],
        "a native attach did not reach ndo_bpf",
    );
    check(
        classifier::classify(IF, &mut frame()).0 == Verdict::PassThrough,
        "the stack ran a native program",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(
            IF,
            Some(p2.clone()),
            None,
            XDP_FLAGS_SKB_MODE,
        )) == 17,
        "generic next to native was not -EEXIST",
    );
    check(
        errno_of(classifier::dev_change_xdp_fd(IF, Some(p1.clone()), None, 0)) == 0
            && dev.setups.lock().len() == 1,
        "re-attaching the same program called the driver",
    );
    classifier::unregister_xdp_device(IF);
    check(
        *dev.setups.lock() == [101, 0] && classifier::dev_xdp_prog_count(IF) == 0,
        "dev_xdp_uninstall did not take the native program off",
    );
    iface::set_link_state(IF, false);
    let _ = iface::unregister(IF);
    r
}
kernel_test_in!("net/xdp", smoke_xdp_attach_flags_and_modes);

/// The `xdp_buff` helpers of `net/core/filter.c` on a 100-byte head
/// (256 headroom, 320 tailroom) with frags of 30 and 20 bytes:
/// `bpf_xdp_adjust_head` keeps `sizeof(struct xdp_frame)` of headroom and
/// `ETH_HLEN` of packet (`-EINVAL`); `bpf_xdp_adjust_tail` stays within
/// `xdp_data_hard_end`; `xdp_get_buff_len` counts the frags;
/// `bpf_xdp_load_bytes` / `_store_bytes` cross into them (`-EFAULT` past
/// 0xffff, `-EINVAL` past the length); the frags shrink from the tail,
/// freeing emptied ones, and grow only within `rxq->frag_size`
/// (`-EOPNOTSUPP` without one).
fn smoke_xdp_buff_helpers() -> TestResult {
    let mut hard = alloc::vec![0u8; 256 + 100 + 320];
    let mut f0: Vec<u8> = (1..=30).collect();
    let mut f1: Vec<u8> = (31..=50).collect();
    for (i, b) in hard[256..356].iter_mut().enumerate() {
        *b = 0x80 | i as u8;
    }
    let mut xb = XdpBuff::new(&mut hard, 256, 100);
    if xb.adjust_head(-217) != -22 || xb.adjust_head(87) != -22 || xb.data != 256 {
        return TestResult::Fail("adjust_head bounds wrong");
    }
    if xb.adjust_head(-216) != 0 || xb.data != 40 || xb.adjust_head(216) != 0 {
        return TestResult::Fail("adjust_head to sizeof(xdp_frame) failed");
    }
    if xb.adjust_tail(1) != -22 || xb.adjust_tail(-87) != -22 || xb.data_end != 356 {
        return TestResult::Fail("linear adjust_tail bounds wrong");
    }
    xb.frags.push(&mut f0, 30);
    xb.frags.push(&mut f1, 20);
    if !xb.has_frags() || xb.buff_len() != 150 {
        return TestResult::Fail("xdp_get_buff_len did not count the frags");
    }
    let mut four = [0u8; 4];
    if xb.load_bytes(98, &mut four) != 0 || four != [0x80 | 98, 0x80 | 99, 1, 2] {
        return TestResult::Fail("load_bytes across the head / frag boundary wrong");
    }
    if xb.store_bytes(128, &[0xEE, 0xEF, 0xF0, 0xF1]) != 0 {
        return TestResult::Fail("store_bytes across frags failed");
    }
    if xb.load_bytes(0x1_0000, &mut four) != -14 || xb.load_bytes(147, &mut four) != -22 {
        return TestResult::Fail("load_bytes range checks wrong");
    }
    if xb.adjust_tail(1) != -95 {
        return TestResult::Fail("frag growth without rxq->frag_size was not -EOPNOTSUPP");
    }
    xb.frags.frag_size = 64;
    if xb.adjust_tail(1) != -22 {
        return TestResult::Fail("frag growth past the tailroom was not -EINVAL");
    }
    if xb.adjust_tail(-25) != 0 || xb.nr_frags() != 1 || xb.buff_len() != 125 {
        return TestResult::Fail("shrinking 25 did not free the last frag and trim the first");
    }
    if xb.adjust_tail(-112) != -22 {
        return TestResult::Fail("shrinking below ETH_HLEN was not -EINVAL");
    }
    if xb.adjust_tail(-35) != 0 || xb.has_frags() || xb.buff_len() != 90 || xb.data_end != 346 {
        return TestResult::Fail("shrinking past the frags did not fall back to the head");
    }
    if xb.check_convert_to_frame().is_err() {
        return TestResult::Fail("xdp_convert_buff_to_frame refused a valid buffer");
    }
    drop(xb);
    if f0[28..30] != [0xEE, 0xEF] {
        return TestResult::Fail("store_bytes did not reach the first frag");
    }
    if f1[0..2] != [0xF0, 0xF1] {
        return TestResult::Fail("store_bytes did not reach the second frag");
    }
    TestResult::Pass
}
kernel_test_in!("net/xdp", smoke_xdp_buff_helpers);

/// `xdp_do_generic_redirect`: an unknown ifindex is `-EINVAL`, then
/// `xdp_ok_fwd_dev` (`-ENETDOWN`, `-EMSGSIZE` past MTU + 18), then
/// `generic_xdp_tx` through the target's ordinary transmit — no XDP
/// features needed.
fn smoke_xdp_generic_redirect_checks() -> TestResult {
    const IF: &str = "xdpgr0";
    iface::register(IF, MAC, capture);
    iface::set_link_state(IF, true);
    SENT.lock().clear();
    let Some(ifindex) = iface::ifindex_of(IF) else {
        return TestResult::Fail("no ifindex");
    };
    let mtu = iface::lookup(IF).map_or(1500, |e| e.mtu) as usize;
    let unknown = classifier::xdp_do_generic_redirect(0x7fff_fff2, &[0u8; 64]);
    let too_long = classifier::xdp_do_generic_redirect(ifindex, &alloc::vec![0u8; mtu + 19]);
    let ok = classifier::xdp_do_generic_redirect(ifindex, &[0x5Au8; 64]);
    iface::set_link_state(IF, false);
    let down = classifier::xdp_do_generic_redirect(ifindex, &[0u8; 64]);
    let _ = iface::unregister(IF);
    if unknown != Err(-22) || too_long != Err(-90) || down != Err(-100) {
        return TestResult::Fail("xdp_do_generic_redirect errnos differ from Linux");
    }
    if ok.is_err() || !SENT.lock().iter().any(|f| f.len() == 64 && f[0] == 0x5A) {
        return TestResult::Fail("a generic redirect did not use the target's transmit");
    }
    TestResult::Pass
}
kernel_test_in!("net/xdp", smoke_xdp_generic_redirect_checks);

fn nla_u64(attrs: &[u8], kind: u16) -> Option<u64> {
    let mut off = 0;
    while off + 4 <= attrs.len() {
        let len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let t = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]);
        if len < 4 {
            return None;
        }
        if t == kind {
            let p = &attrs[off + 4..off + len];
            return Some(match p.len() {
                1 => u64::from(p[0]),
                4 => u64::from(u32::from_ne_bytes(p.try_into().ok()?)),
                8 => u64::from_ne_bytes(p.try_into().ok()?),
                _ => return None,
            });
        }
        off += (len + 3) & !3;
    }
    None
}

/// `netdev_nl_dev_get_doit` / `_dumpit`: ifindex, `xdp_features` (the
/// native driver's), zero XDP RX-metadata and XSK features, no
/// `xdp_zc_max_segs` without `NETDEV_XDP_ACT_XSK_ZEROCOPY`; a missing
/// ifindex is `-EINVAL`, 0 `-ERANGE` (`NLA_POLICY_MIN(NLA_U32, 1)`), an
/// unknown one `-ENODEV`; the dump lists the loopback and the devices.
fn smoke_netdev_genl_dev_get() -> TestResult {
    use crate::netdev_genl::{
        handle, GENL_ID_NETDEV, NETDEV_A_DEV_IFINDEX, NETDEV_A_DEV_XDP_FEATURES,
        NETDEV_A_DEV_XDP_RX_METADATA_FEATURES, NETDEV_A_DEV_XDP_ZC_MAX_SEGS,
        NETDEV_A_DEV_XSK_FEATURES, NETDEV_CMD_DEV_GET,
    };
    const IF: &str = "xdpgenl0";
    crate::netdev_genl::ensure_registered();
    iface::register(IF, MAC, capture);
    let _ = classifier::register_xdp_device(
        IF,
        Arc::new(ModeDev {
            setups: SharedRegistryLock::new(Vec::new()),
            features: 0x67,
        }),
    );
    let Some(ifindex) = iface::ifindex_of(IF) else {
        return TestResult::Fail("no ifindex");
    };
    let attr = |v: u32| {
        let mut a = Vec::new();
        a.extend_from_slice(&8u16.to_ne_bytes());
        a.extend_from_slice(&NETDEV_A_DEV_IFINDEX.to_ne_bytes());
        a.extend_from_slice(&v.to_ne_bytes());
        a
    };
    let ctx = crate::netlink_generic::RequestContext::default();
    let got = handle(NETDEV_CMD_DEV_GET, &attr(ifindex), false, ctx);
    let missing = handle(NETDEV_CMD_DEV_GET, &[], false, ctx).err();
    let zero = handle(NETDEV_CMD_DEV_GET, &attr(0), false, ctx).err();
    let unknown = handle(NETDEV_CMD_DEV_GET, &attr(0x7fff_fff3), false, ctx).err();
    let dump = crate::netlink_generic::__dump(GENL_ID_NETDEV, NETDEV_CMD_DEV_GET, &[], ctx)
        .unwrap_or_default();
    classifier::unregister_xdp_device(IF);
    let _ = iface::unregister(IF);
    let Ok(got) = got else {
        return TestResult::Fail("dev-get failed");
    };
    let Some(m) = got.first() else {
        return TestResult::Fail("dev-get replied nothing");
    };
    let a = &m.attrs;
    if m.command != NETDEV_CMD_DEV_GET
        || nla_u64(a, NETDEV_A_DEV_IFINDEX) != Some(u64::from(ifindex))
        || nla_u64(a, NETDEV_A_DEV_XDP_FEATURES) != Some(0x67)
        || nla_u64(a, NETDEV_A_DEV_XDP_RX_METADATA_FEATURES) != Some(0)
        || nla_u64(a, NETDEV_A_DEV_XSK_FEATURES) != Some(0)
        || nla_u64(a, NETDEV_A_DEV_XDP_ZC_MAX_SEGS).is_some()
    {
        return TestResult::Fail("netdev_nl_dev_fill attributes wrong");
    }
    if missing != Some(22) || zero != Some(34) || unknown != Some(19) {
        return TestResult::Fail("dev-get errnos differ from Linux");
    }
    let ifindexes: Vec<u64> = dump
        .iter()
        .filter_map(|m| nla_u64(&m.attrs, NETDEV_A_DEV_IFINDEX))
        .collect();
    if ifindexes.first() != Some(&1) || !ifindexes.contains(&u64::from(ifindex)) {
        return TestResult::Fail("the dump did not list the loopback and the device");
    }
    TestResult::Pass
}
kernel_test_in!("net/xdp", smoke_netdev_genl_dev_get);

fn xdp_fd_resolver(fd: i32) -> Result<Arc<dyn XdpProgram>, i32> {
    match fd {
        5 => Ok(prog(55, XdpAction::Pass)),
        6 => Ok(prog(66, XdpAction::Pass)),
        _ => Err(-9),
    }
}

fn nest(attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for (t, p) in attrs {
        v.extend_from_slice(&((4 + p.len()) as u16).to_ne_bytes());
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(p);
        v.resize((v.len() + 3) & !3, 0);
    }
    v
}

/// rtnetlink `IFLA_XDP`: `rtnl_xdp_fill` reports `IFLA_XDP_ATTACHED` and,
/// for one mode, its program id twice (per-mode and `IFLA_XDP_PROG_ID`);
/// `do_setlink` refuses the read-only attributes, flags outside
/// `XDP_FLAGS_MASK` or with two modes, and `XDP_FLAGS_REPLACE` without
/// `IFLA_XDP_EXPECTED_FD` (`-EINVAL`), and `dev_change_xdp_fd` attaches the
/// fd's program (`-EBADF` for an fd naming none) or detaches with fd -1.
fn smoke_rtnl_ifla_xdp() -> TestResult {
    use crate::netlink_route::{
        rtnl_xdp_fill, setlink_xdp, IFLA_XDP_ATTACHED, IFLA_XDP_EXPECTED_FD, IFLA_XDP_FD,
        IFLA_XDP_FLAGS, IFLA_XDP_PROG_ID, IFLA_XDP_SKB_PROG_ID,
    };
    const IF: &str = "xdprtnl0";
    iface::register(IF, MAC, capture);
    crate::bypass::xdp_dev::install_prog_fd_resolver(xdp_fd_resolver);
    let none = rtnl_xdp_fill(IF);
    let skb = XDP_FLAGS_SKB_MODE.to_ne_bytes();
    let fd5 = 5i32.to_ne_bytes();
    let ro = setlink_xdp(IF, &nest(&[(IFLA_XDP_ATTACHED, &[1])]));
    let bad_flags = setlink_xdp(IF, &nest(&[(IFLA_XDP_FLAGS, &0x40u32.to_ne_bytes())]));
    let two_modes = setlink_xdp(
        IF,
        &nest(&[(
            IFLA_XDP_FLAGS,
            &(XDP_FLAGS_SKB_MODE | XDP_FLAGS_DRV_MODE).to_ne_bytes(),
        )]),
    );
    let replace_no_expected = setlink_xdp(
        IF,
        &nest(&[
            (IFLA_XDP_FD, &fd5),
            (
                IFLA_XDP_FLAGS,
                &(XDP_FLAGS_REPLACE | XDP_FLAGS_SKB_MODE).to_ne_bytes(),
            ),
        ]),
    );
    let bad_fd = setlink_xdp(IF, &nest(&[(IFLA_XDP_FD, &9i32.to_ne_bytes())]));
    let attach = setlink_xdp(IF, &nest(&[(IFLA_XDP_FD, &fd5), (IFLA_XDP_FLAGS, &skb)]));
    let one = rtnl_xdp_fill(IF);
    let replace = setlink_xdp(
        IF,
        &nest(&[
            (IFLA_XDP_FD, &6i32.to_ne_bytes()),
            (IFLA_XDP_EXPECTED_FD, &fd5),
            (
                IFLA_XDP_FLAGS,
                &(XDP_FLAGS_REPLACE | XDP_FLAGS_SKB_MODE).to_ne_bytes(),
            ),
        ]),
    );
    let replaced = classifier::dev_xdp_prog_id(IF, XdpMode::Skb);
    let detach = setlink_xdp(
        IF,
        &nest(&[
            (IFLA_XDP_FD, &(-1i32).to_ne_bytes()),
            (IFLA_XDP_FLAGS, &skb),
        ]),
    );
    let left = classifier::dev_xdp_prog_count(IF);
    let _ = iface::unregister(IF);
    if nla_u64(&none, IFLA_XDP_ATTACHED) != Some(0) || nla_u64(&none, IFLA_XDP_PROG_ID).is_some() {
        return TestResult::Fail("IFLA_XDP without a program wrong");
    }
    if ro != Err(22)
        || bad_flags != Err(22)
        || two_modes != Err(22)
        || replace_no_expected != Err(22)
    {
        return TestResult::Fail("do_setlink IFLA_XDP validation differs from Linux");
    }
    if bad_fd != Err(9) || attach.is_err() {
        return TestResult::Fail("IFLA_XDP_FD did not resolve the program fd");
    }
    if nla_u64(&one, IFLA_XDP_ATTACHED) != Some(2)
        || nla_u64(&one, IFLA_XDP_SKB_PROG_ID) != Some(55)
        || nla_u64(&one, IFLA_XDP_PROG_ID) != Some(55)
    {
        return TestResult::Fail("rtnl_xdp_fill for a generic program wrong");
    }
    if replace.is_err() || replaced != 66 || detach.is_err() || left != 0 {
        return TestResult::Fail("IFLA_XDP replace / detach failed");
    }
    TestResult::Pass
}
kernel_test_in!("net/xdp", smoke_rtnl_ifla_xdp);

/// `NETDEV_CMD_NAPI_GET` / `NAPI_SET` / `QUEUE_GET` / `QSTATS_GET` and the
/// page-pool ones (net/core/netdev-genl.c): a registered NAPI instance of an
/// up device fills id, ifindex, threaded, defer-hard-irqs and the two
/// timeouts (no IRQ until `netif_napi_set_irq`); `NAPI_SET` stores its
/// config (threaded past 2 `-EINVAL`, an unknown id `-ENOENT`); a queue
/// reports id / type / ifindex and the NAPI `netif_queue_set_napi` gave it,
/// a queue past the device's count is `-EINVAL`; `QSTATS_GET` with an
/// unknown scope bit is `-EINVAL` and otherwise empty (no `stat_ops`); a
/// page pool id is `-ENOENT`.
fn smoke_netdev_genl_napi_queue() -> TestResult {
    use crate::netdev_genl::*;
    const IF: &str = "xdpgenl1";
    ensure_registered();
    iface::register(IF, MAC, capture);
    iface::set_link_state(IF, true);
    let Some(ifindex) = iface::ifindex_of(IF) else {
        return TestResult::Fail("no ifindex");
    };
    let napi = napi_add(IF);
    netif_napi_set_irq(napi, Some(42));
    netif_queue_set_napi(IF, 0, NETDEV_QUEUE_TYPE_RX, Some(napi));
    let a32 = |t: u16, v: u32| {
        let mut a = Vec::new();
        a.extend_from_slice(&8u16.to_ne_bytes());
        a.extend_from_slice(&t.to_ne_bytes());
        a.extend_from_slice(&v.to_ne_bytes());
        a
    };
    let ctx = crate::netlink_generic::RequestContext::default();
    let got = handle(
        NETDEV_CMD_NAPI_GET,
        &a32(NETDEV_A_NAPI_ID, napi),
        false,
        ctx,
    );
    let unknown = handle(NETDEV_CMD_NAPI_GET, &a32(NETDEV_A_NAPI_ID, 1), false, ctx).err();
    let mut set = a32(NETDEV_A_NAPI_ID, napi);
    set.extend_from_slice(&a32(NETDEV_A_NAPI_GRO_FLUSH_TIMEOUT, 20_000));
    let set_ok = handle(NETDEV_CMD_NAPI_SET, &set, false, ctx);
    let mut bad = a32(NETDEV_A_NAPI_ID, napi);
    bad.extend_from_slice(&a32(NETDEV_A_NAPI_THREADED, 3));
    let set_bad = handle(NETDEV_CMD_NAPI_SET, &bad, false, ctx).err();
    let after = napi_by_id(napi).map(|n| n.gro_flush_timeout);
    let mut q = a32(NETDEV_A_QUEUE_ID, 0);
    q.extend_from_slice(&a32(NETDEV_A_QUEUE_TYPE, NETDEV_QUEUE_TYPE_RX));
    q.extend_from_slice(&a32(NETDEV_A_QUEUE_IFINDEX, ifindex));
    let queue = handle(NETDEV_CMD_QUEUE_GET, &q, false, ctx);
    let mut q9 = a32(NETDEV_A_QUEUE_ID, 9);
    q9.extend_from_slice(&a32(NETDEV_A_QUEUE_TYPE, NETDEV_QUEUE_TYPE_RX));
    q9.extend_from_slice(&a32(NETDEV_A_QUEUE_IFINDEX, ifindex));
    let past = handle(NETDEV_CMD_QUEUE_GET, &q9, false, ctx).err();
    let dump =
        |command, attrs: &[u8]| crate::netlink_generic::__dump(GENL_ID_NETDEV, command, attrs, ctx);
    let qstats_bad = dump(NETDEV_CMD_QSTATS_GET, &a32(NETDEV_A_QSTATS_SCOPE, 2)).err();
    let qstats = dump(NETDEV_CMD_QSTATS_GET, &[]).map(|v| v.len());
    // One queue or NAPI instance to a datagram.
    let second = napi_add(IF);
    let of_device = |attr| a32(attr, ifindex);
    crate::netlink_generic::__dump_test_knobs(Some(96), None);
    let napis = dump(NETDEV_CMD_NAPI_GET, &of_device(NETDEV_A_NAPI_IFINDEX));
    let queues = dump(NETDEV_CMD_QUEUE_GET, &of_device(NETDEV_A_QUEUE_IFINDEX));
    crate::netlink_generic::__dump_test_knobs(None, None);
    let no_device = dump(
        NETDEV_CMD_NAPI_GET,
        &a32(NETDEV_A_NAPI_IFINDEX, 0x7fff_fff3),
    )
    .err();
    napi_del(second);
    let pool = handle(
        NETDEV_CMD_PAGE_POOL_GET,
        &a32(NETDEV_A_PAGE_POOL_ID, 1),
        false,
        ctx,
    )
    .err();
    napi_del(napi);
    iface::set_link_state(IF, false);
    let _ = iface::unregister(IF);
    let Ok(got) = got else {
        return TestResult::Fail("napi-get failed");
    };
    let Some(m) = got.first() else {
        return TestResult::Fail("napi-get filled nothing for an up device");
    };
    let a = &m.attrs;
    if nla_u64(a, NETDEV_A_NAPI_ID) != Some(u64::from(napi))
        || nla_u64(a, NETDEV_A_NAPI_IFINDEX) != Some(u64::from(ifindex))
        || nla_u64(a, NETDEV_A_NAPI_IRQ) != Some(42)
        || nla_u64(a, NETDEV_A_NAPI_THREADED) != Some(0)
        || nla_u64(a, NETDEV_A_NAPI_GRO_FLUSH_TIMEOUT) != Some(0)
        || nla_u64(a, NETDEV_A_NAPI_PID).is_some()
    {
        return TestResult::Fail("netdev_nl_napi_fill_one attributes wrong");
    }
    if unknown != Some(2) || set_ok.is_err() || set_bad != Some(22) || after != Some(20_000) {
        return TestResult::Fail("napi-get / napi-set errnos or config differ from Linux");
    }
    let Ok(queue) = queue else {
        return TestResult::Fail("queue-get failed");
    };
    let qa = queue.first().map(|m| m.attrs.clone()).unwrap_or_default();
    if nla_u64(&qa, NETDEV_A_QUEUE_ID) != Some(0)
        || nla_u64(&qa, NETDEV_A_QUEUE_TYPE) != Some(0)
        || nla_u64(&qa, NETDEV_A_QUEUE_IFINDEX) != Some(u64::from(ifindex))
        || nla_u64(&qa, NETDEV_A_QUEUE_NAPI_ID) != Some(u64::from(napi))
    {
        return TestResult::Fail("netdev_nl_queue_fill_one attributes wrong");
    }
    if past != Some(22) || qstats_bad != Some(22) || qstats != Ok(0) || pool != Some(2) {
        return TestResult::Fail("queue / qstats / page-pool answers differ from Linux");
    }
    let ids = |list: Result<Vec<_>, i32>, of: u16| -> Vec<u64> {
        let list: Vec<crate::netlink_generic::GenlReply> = list.unwrap_or_default();
        list.iter().filter_map(|m| nla_u64(&m.attrs, of)).collect()
    };
    if ids(napis, NETDEV_A_NAPI_ID) != [u64::from(second), u64::from(napi)] {
        return TestResult::Fail("a dump lists the instances of the device, newest first");
    }
    let types = ids(queues, NETDEV_A_QUEUE_TYPE);
    if types.len() < 2 || types[0] != 0 || types.last() != Some(&1) || !types.is_sorted() {
        return TestResult::Fail("a dump lists the RX and then the TX queues");
    }
    if no_device != Some(19) {
        return TestResult::Fail("a dump of a device that is not there ends with ENODEV");
    }
    TestResult::Pass
}
kernel_test_in!("net/xdp", smoke_netdev_genl_napi_queue);
