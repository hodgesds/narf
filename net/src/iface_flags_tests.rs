// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `do_setlink` and `__dev_change_flags`: which flags a request changes, in what
//! order, and what it tells of them.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{NetIfaceSnapshot, IFF_ALLMULTI, IFF_PROMISC};
use crate::netlink_route::link_event_tests::heard;
use crate::netlink_route::{
    build_replies_with_options, ReplyOptions, IFF_BROADCAST, IFF_LOOPBACK, IFF_LOWER_UP,
    IFF_MULTICAST, IFF_NOARP, IFF_RUNNING, IFF_UP,
};
use crate::{arp_cache, iface};

const DEV: &str = "lflags0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x1f, 0x01];
const IFF_DEBUG: u32 = 0x4;

fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// Run `f` with the device [`DEV`], which is down.
fn with_device(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    iface::register(DEV, MAC, discard);
    iface::set_link_metadata(DEV, true, None, None);
    let result = f();
    iface::unregister(DEV);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn dev() -> Result<NetIfaceSnapshot, &'static str> {
    iface::lookup(DEV).ok_or("the device is gone")
}

/// The errno, and the `ifi_flags` and `ifi_change` of each link message.
type Answer = (i32, Vec<(u32, u32)>);

/// `RTM_SETLINK` for [`DEV`] with `ifi_flags` and `ifi_change`: its errno, and the
/// `ifi_flags` and `ifi_change` of what the listeners of `RTNLGRP_LINK` get.
fn setlink(flags: u32, change: u32) -> Result<Answer, &'static str> {
    const RTM_SETLINK: u16 = 19;
    /// `NLM_F_REQUEST | NLM_F_ACK`.
    const REQUEST: u16 = 5;
    let mut message = Vec::new();
    message.extend_from_slice(&32u32.to_ne_bytes());
    message.extend_from_slice(&RTM_SETLINK.to_ne_bytes());
    message.extend_from_slice(&REQUEST.to_ne_bytes());
    message.extend_from_slice(&[0; 12]);
    message.extend_from_slice(&dev()?.ifindex.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&change.to_ne_bytes());
    let options = ReplyOptions {
        net_admin: true,
        ..ReplyOptions::default()
    };
    let answer = || build_replies_with_options(&message, None, options);
    let (replies, notes) = heard(DEV, answer);
    let replies = replies.map_err(|()| "no reply")?;
    let word = |message: &[u8], at: usize| {
        let raw = message.get(at..at + 4).and_then(|raw| raw.try_into().ok());
        raw.map(u32::from_ne_bytes).ok_or("a short message")
    };
    let ack = word(replies.first().ok_or("no answer")?, 16)?;
    let mut told = Vec::new();
    for note in &notes {
        told.push((word(note, 24)?, word(note, 28)?));
    }
    Ok((ack as i32, told))
}

/// `rtnl_dev_combine_flags`: without a mask the flags are all the device is to
/// have, unless there are none either. `__dev_change_flags` takes over those
/// that a program may set, and `__dev_notify_flags` names those that changed.
fn smoke_link_flags_of_a_request() -> TestResult {
    const RUNS: u32 = IFF_BROADCAST | IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    let fixed = IFF_BROADCAST | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP;
    with_device(|| {
        if dev()?.flags() != IFF_BROADCAST | IFF_MULTICAST {
            return Err("a new device has other flags than an Ethernet device");
        }
        for (flags, change, told) in [
            (0, 0, None),
            (IFF_UP, 0, Some((RUNS, IFF_UP | IFF_MULTICAST))),
            (
                IFF_MULTICAST,
                IFF_MULTICAST,
                Some((RUNS | IFF_MULTICAST, IFF_MULTICAST)),
            ),
            // It has it already.
            (IFF_MULTICAST, IFF_MULTICAST, None),
            // These are not a program's to change.
            (IFF_LOOPBACK, fixed, None),
            (
                IFF_PROMISC,
                IFF_PROMISC,
                Some((RUNS | IFF_MULTICAST | IFF_PROMISC, IFF_PROMISC)),
            ),
            (
                IFF_DEBUG,
                0,
                Some((
                    IFF_BROADCAST | IFF_DEBUG,
                    IFF_UP | IFF_MULTICAST | IFF_PROMISC | IFF_DEBUG,
                )),
            ),
        ] {
            let (errno, notes) = setlink(flags, change)?;
            if errno != 0 {
                return Err("RTM_SETLINK with flags failed");
            }
            if notes.as_slice() != told.as_slice() {
                return Err("RTM_SETLINK changed or told of other flags than it asked for");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/iface_flags", smoke_link_flags_of_a_request);

/// `dev->gflags`: `IFF_PROMISC` and `IFF_ALLMULTI` of a program are one reference
/// each, whatever others hold, and what `netif_get_flags` reports.
fn smoke_link_flags_receive_mode_is_one_reference() -> TestResult {
    let both = IFF_PROMISC | IFF_ALLMULTI;
    with_device(|| {
        let index = dev()?.ifindex;
        iface::dev_set_promiscuity(0, index, 1).map_err(|_| "dev_set_promiscuity")?;
        if dev()?.get_flags() & both != 0 || dev()?.flags() & both != IFF_PROMISC {
            return Err("another's reference is reported as a program's flag");
        }
        for _ in 0..2 {
            setlink(both, both)?;
            if iface::dev_promisc_counts(0, index) != Some((2, 1)) {
                return Err("a program's flags are not one reference each");
            }
        }
        if dev()?.get_flags() & both != both {
            return Err("a program's flags are not reported");
        }
        setlink(0, both)?;
        if iface::dev_promisc_counts(0, index) != Some((1, 0)) || dev()?.get_flags() & both != 0 {
            return Err("a program's references did not go with its flags");
        }
        iface::dev_set_promiscuity(0, index, -1).map_err(|_| "dev_set_promiscuity")
    })
}
kernel_test_in!(
    "net/iface_flags",
    smoke_link_flags_receive_mode_is_one_reference
);

/// `__dev_open` that fails is the answer to the request: the flags before
/// `IFF_UP` stay, and nobody is told.
fn smoke_link_flags_of_a_device_that_does_not_open() -> TestResult {
    const EIO: i32 = 5;
    with_device(|| {
        iface::set_ndo_open_stop(DEV, |_, up| if up { Err(EIO) } else { Ok(()) });
        let asked = IFF_UP | IFF_DEBUG;
        if setlink(asked, asked)? != (-EIO, Vec::new()) {
            return Err("the errno of ndo_open is not the answer, or there was a message");
        }
        if dev()?.flags() != IFF_BROADCAST | IFF_MULTICAST | IFF_DEBUG {
            return Err("the flags of a device that did not open are wrong");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/iface_flags",
    smoke_link_flags_of_a_device_that_does_not_open
);

/// `IFF_NOARP`: every neighbour is the device's own address, but one that is set
/// by hand. A change of the flag forgets them all (`neigh_changeaddr`).
fn smoke_link_flags_noarp() -> TestResult {
    const KNOWN: [u8; 4] = [192, 0, 2, 9];
    const OTHER: [u8; 4] = [192, 0, 2, 10];
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0x1f, 0x02];
    let both = || (arp_cache::lookup(DEV, KNOWN), arp_cache::lookup(DEV, OTHER));
    with_device(|| {
        arp_cache::insert(DEV, KNOWN, PEER);
        setlink(IFF_NOARP, IFF_NOARP)?;
        let learned = both();
        arp_cache::insert(DEV, KNOWN, PEER);
        let by_hand = both();
        setlink(0, IFF_NOARP)?;
        if learned != (Some(MAC), Some(MAC)) || by_hand != (Some(PEER), Some(MAC)) {
            return Err("a device with IFF_NOARP does not know its neighbours");
        }
        if both() != (None, None) {
            return Err("a device without IFF_NOARP knows a neighbour that did not answer");
        }
        Ok(())
    })
}
kernel_test_in!("net/iface_flags", smoke_link_flags_noarp);
