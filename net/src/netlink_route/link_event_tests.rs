// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `RTNLGRP_LINK` hears: one message for each change of a device, whoever makes
//! it.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    build_replies_with_options, clear_event_sink, find_attr, frame_message, install_event_sink,
    link_ops, parse_hdr, push_rtattr, ReplyOptions, IFF_LOWER_UP, IFF_RUNNING, IFF_UP, IFLA_EVENT,
    IFLA_GROUP, IFLA_IFNAME, IFLA_MASTER, IFLA_MTU, IFLA_TXQLEN, NLMSG_ERROR, NLM_F_ACK,
    NLM_F_CREATE, NLM_F_ECHO, NLM_F_EXCL, NLM_F_REQUEST, RTM_DELLINK, RTM_GETLINK, RTM_NEWLINK,
    RTM_SETLINK,
};
use crate::iface;

const DEV: &str = "lnevent0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x4c, 0x45];
const ALL: u32 = u32::MAX;
const OPEN: u32 = IFF_UP | IFF_RUNNING;

/// The message's type, whether the device is up in it, and `ifi_change`.
type Told = (u16, bool, u32);

static HEARD: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn hear(net_ns_id: u64, group_mask: u32, message: &[u8]) {
    if net_ns_id == 0 && group_mask == 1 {
        HEARD.lock().push(message.to_vec());
    }
}

/// Run `f`, and what the listeners of `RTNLGRP_LINK` hear of the device `name`
/// meanwhile.
pub(crate) fn heard<R>(name: &str, f: impl FnOnce() -> R) -> (R, Vec<Vec<u8>>) {
    let (result, mut messages) = heard_all(f);
    messages.retain(|message| is_about(message, name));
    (result, messages)
}

fn is_about(message: &[u8], name: &str) -> bool {
    let shown = find_attr(message, 16, IFLA_IFNAME).unwrap_or_default();
    shown.strip_suffix(&[0]) == Some(name.as_bytes())
}

/// [`heard`] of all devices.
pub(crate) fn heard_all<R>(f: impl FnOnce() -> R) -> (R, Vec<Vec<u8>>) {
    HEARD.lock().clear();
    let prior = install_event_sink(hear);
    let result = f();
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    let messages = core::mem::take(&mut *HEARD.lock());
    (result, messages)
}

fn word(message: &[u8], at: usize) -> u32 {
    let raw = message.get(at..at + 4).and_then(|raw| raw.try_into().ok());
    raw.map_or(0, u32::from_ne_bytes)
}

fn told(f: impl FnOnce()) -> Vec<Told> {
    let ((), messages) = heard(DEV, f);
    let about = |message: &Vec<u8>| {
        let kind = u16::from_ne_bytes([message[4], message[5]]);
        (kind, word(message, 24) & IFF_UP != 0, word(message, 28))
    };
    messages.iter().map(about).collect()
}

fn send(msg_type: u16, flags: u16, ifindex: u32, up: bool, attrs: &[(u16, &[u8])]) {
    let _ = ask(msg_type, flags, ifindex, up, attrs);
}

/// [`send`], with the answers. A request about a device that is there names `IFF_UP` in
/// `ifi_change` also where it clears it: without both words it says nothing of the flags
/// (`do_setlink`).
fn ask(msg_type: u16, flags: u16, ifindex: u32, up: bool, attrs: &[(u16, &[u8])]) -> Vec<Vec<u8>> {
    let mut body = alloc::vec![0u8; 4];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    let up = if up { IFF_UP } else { 0 };
    let change = if msg_type == RTM_SETLINK { IFF_UP } else { up };
    body.extend_from_slice(&up.to_ne_bytes());
    body.extend_from_slice(&change.to_ne_bytes());
    for (kind, payload) in attrs {
        push_rtattr(&mut body, *kind, payload);
    }
    let request = frame_message(msg_type, NLM_F_REQUEST | NLM_F_ACK | flags, 5, 0, &body);
    let options = ReplyOptions {
        net_admin: true,
        portid: PORT,
        ..ReplyOptions::default()
    };
    build_replies_with_options(&request, None, options).unwrap_or_default()
}

/// The port of whoever sends the requests.
const PORT: u32 = 0x4c45;

/// `rtnl_configure_link` and `rtnl_delete_link` with NLM_F_ECHO: the sender is told of
/// the new device and of its end by one answer before the ACK, with its port and the
/// number of the request. Without the flag there is the ACK alone.
fn smoke_link_events_answer_a_sender_that_asks() -> TestResult {
    const NAME: &str = "lnevecho0";
    let about = |flags: u16, msg_type: u16| -> Vec<(u16, u32, u32)> {
        let index = if msg_type == RTM_DELLINK {
            iface::ifindex_of(NAME).unwrap_or(0)
        } else {
            0
        };
        let mut info = Vec::new();
        push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, b"dummy\0");
        let attrs = [
            (IFLA_IFNAME, NAME.as_bytes()),
            (link_ops::IFLA_LINKINFO, &info[..]),
        ];
        let attrs = if index == 0 { &attrs[..] } else { &[] };
        let (answers, _) = heard_all(|| ask(msg_type, flags, index, false, attrs));
        let heads = answers.iter().filter_map(|message| parse_hdr(message));
        let heads = heads.map(|hdr| (hdr.msg_type, hdr.seq, hdr.pid));
        heads.collect()
    };
    let new = NLM_F_CREATE | NLM_F_EXCL;
    let echoed = [
        about(new | NLM_F_ECHO, RTM_NEWLINK),
        about(NLM_F_ECHO, RTM_DELLINK),
    ];
    let plain = [about(new, RTM_NEWLINK), about(0, RTM_DELLINK)];
    let ack = (NLMSG_ERROR, 5, 0);
    if echoed != [RTM_NEWLINK, RTM_DELLINK].map(|kind| alloc::vec![(kind, 5, PORT), ack]) {
        return TestResult::Fail("a sender with NLM_F_ECHO is not told of a device once");
    }
    if plain != [alloc::vec![ack], alloc::vec![ack]] {
        return TestResult::Fail("a sender is told what it did not ask for");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/link_events",
    smoke_link_events_answer_a_sender_that_asks
);

fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// `register_netdevice`, `netif_open`, `rtnetlink_event`, `netif_change_flags`,
/// `netif_state_change` and `unregister_netdevice_many_notify`: a device that a
/// driver has is told of when it comes and goes, and for each of its changes there
/// is one message, whether the kernel makes it or a request with several.
fn smoke_link_events_one_for_each_change() -> TestResult {
    let result = (|| {
        let new = |change| (RTM_NEWLINK, true, change);
        if told(|| {
            iface::register(DEV, MAC, discard);
        }) != [(RTM_NEWLINK, false, ALL)]
        {
            return Err("a new device: not one message with all flags");
        }
        let index = iface::ifindex_of(DEV).ok_or("no device")?;
        let down = told(|| {
            for _ in 0..2 {
                iface::set_mtu(DEV, 1400);
            }
            iface::netdev_state_change(DEV);
        });
        if down != [(RTM_NEWLINK, false, 0)] {
            return Err("a closed device: not one message for one new MTU");
        }
        let open = told(|| {
            iface::set_link_state(DEV, true);
            iface::set_link_state(DEV, true);
        });
        if open != [new(OPEN)] {
            return Err("dev_open: not one message with IFF_UP and IFF_RUNNING");
        }
        let kernel = told(|| {
            iface::set_mac(DEV, [0x02, 0, 0, 0, 0x4c, 0x46]);
            let _ = iface::change_tx_queue_len(DEV, 77);
            iface::netdev_state_change(DEV);
        });
        if kernel != [new(0); 3] {
            return Err("changes that the kernel makes: not a message for each");
        }
        // The queue's length, then the MTU and the group: the group has no event, and
        // the end of the request tells of it. The flags are as they were.
        let (long, mtu, group) = (
            88u32.to_ne_bytes(),
            1300u32.to_ne_bytes(),
            7u32.to_ne_bytes(),
        );
        let attrs = [
            (IFLA_TXQLEN, &long[..]),
            (IFLA_MTU, &mtu[..]),
            (IFLA_GROUP, &group[..]),
        ];
        if told(|| send(RTM_SETLINK, 0, index, true, &attrs)) != [new(0); 3] {
            return Err("a request with three changes: not three messages");
        }
        if !told(|| send(RTM_SETLINK, 0, index, true, &attrs[..2])).is_empty() {
            return Err("a request that changes nothing is told of");
        }
        // What was done before the error is told of as well.
        let bad = [(IFLA_GROUP, &group[..]), (IFLA_TXQLEN, &[0xff; 4][..])];
        if told(|| send(RTM_SETLINK, 0, index, true, &bad)) != [new(0)]
            || iface::lookup(DEV).is_none_or(|dev| dev.tx_queue_len != 88)
        {
            return Err("a request that failed later: not one message of its group");
        }
        let gone = told(|| {
            iface::unregister(DEV);
        });
        if gone != [(RTM_NEWLINK, false, OPEN), (RTM_DELLINK, false, ALL)] {
            return Err("the end of a device: not that it closes and that it goes");
        }
        Ok(())
    })();
    iface::unregister(DEV);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/netlink_route", smoke_link_events_one_for_each_change);

/// `__dev_notify_flags`, `netif_open`, `netif_close_many` and `rtnl_configure_link`: who
/// listens to `RTNLGRP_LINK` hears that a device is up or down before the notifiers do,
/// and so before what they make of it, as the devices on top. NETDEV_GOING_DOWN is
/// before the message.
fn smoke_link_events_come_before_the_notifiers() -> TestResult {
    use crate::netdev_notifier as nn;
    /// How many messages there were at each event of the device.
    static AT: IrqSafeSpinLock<Vec<(u32, usize)>> = IrqSafeSpinLock::new(Vec::new());
    fn note(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
        let is_it = matches!(
            event,
            nn::NETDEV_UP | nn::NETDEV_GOING_DOWN | nn::NETDEV_DOWN
        );
        if is_it && info.dev.name == DEV {
            let messages = HEARD.lock().len();
            AT.lock().push((event, messages));
        }
        nn::NOTIFY_DONE
    }
    static NOTE: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: note,
        priority: 0,
    };
    let at = |f: &mut dyn FnMut()| {
        AT.lock().clear();
        let ((), _) = heard(DEV, f);
        core::mem::take(&mut *AT.lock())
    };
    let up = [(nn::NETDEV_UP, 1)];
    let down = [(nn::NETDEV_GOING_DOWN, 0), (nn::NETDEV_DOWN, 1)];
    iface::register(DEV, MAC, discard);
    let mut outcome = Ok(());
    if nn::register_netdevice_notifier(&NOTE).is_err() {
        outcome = Err("no notifier");
    }
    let index = iface::ifindex_of(DEV).unwrap_or(0);
    if at(&mut || send(RTM_SETLINK, 0, index, true, &[])) != up
        || at(&mut || send(RTM_SETLINK, 0, index, false, &[])) != down
    {
        outcome = outcome.and(Err(
            "the flags of a request: the notifiers are not after the message",
        ));
    }
    let mut open = || {
        iface::set_link_state(DEV, true);
    };
    let mut close = || {
        iface::set_link_state(DEV, false);
    };
    if at(&mut open) != up || at(&mut close) != down {
        outcome = outcome.and(Err(
            "dev_open and dev_close: the notifiers are not after the message",
        ));
    }
    open();
    let mut end = || {
        iface::unregister(DEV);
    };
    if at(&mut end) != down {
        outcome = outcome.and(Err(
            "the end of a device: the notifiers are not after the message",
        ));
    }
    let mut info = Vec::new();
    push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, b"dummy\0");
    let attrs = [
        (IFLA_IFNAME, &b"lnevent0\0"[..]),
        (link_ops::IFLA_LINKINFO, &info[..]),
    ];
    let mut create = || send(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, 0, true, &attrs);
    if at(&mut create) != up {
        outcome = outcome.and(Err("a new device: the notifiers are not after the message"));
    }
    let _ = nn::unregister_netdevice_notifier(&NOTE);
    send(
        RTM_DELLINK,
        0,
        iface::ifindex_of(DEV).unwrap_or(0),
        false,
        &[],
    );
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "net/netlink_route",
    smoke_link_events_come_before_the_notifiers
);

/// `rtnl_link_initializing`: nothing is told of a device that a request makes before
/// it is as the request wants it. `NETDEV_FEAT_CHANGE` says so in `IFLA_EVENT`.
fn smoke_link_events_of_a_new_link() -> TestResult {
    const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
    let mut info = Vec::new();
    push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, b"dummy\0");
    let mtu = 1280u32.to_ne_bytes();
    let attrs = [
        (IFLA_IFNAME, &b"lnevent0\0"[..]),
        (IFLA_MTU, &mtu[..]),
        (link_ops::IFLA_LINKINFO, &info[..]),
    ];
    let result = (|| {
        if told(|| send(RTM_NEWLINK, CREATE, 0, true, &attrs)) != [(RTM_NEWLINK, true, ALL)] {
            return Err("a new device is not told of once, as it is when it is set up");
        }
        if iface::lookup(DEV).is_none_or(|dev| dev.mtu != 1280 || !dev.link_up) {
            return Err("the device is not as the request wants it");
        }
        let ((), features) = heard(DEV, || {
            iface::set_hw_features(DEV, 1 << 39, 1 << 39);
        });
        // IFLA_EVENT_FEATURES.
        let event = features.first().and_then(|m| find_attr(m, 16, IFLA_EVENT));
        if features.len() != 1 || event != Some(&2u32.to_ne_bytes()[..]) {
            return Err("other features: not one message with IFLA_EVENT");
        }
        let index = iface::ifindex_of(DEV).ok_or("no device")?;
        let gone = told(|| send(RTM_DELLINK, 0, index, false, &[]));
        if gone != [(RTM_NEWLINK, false, OPEN), (RTM_DELLINK, false, ALL)] {
            return Err("RTM_DELLINK: not that the device closes and that it goes");
        }
        Ok(())
    })();
    iface::unregister(DEV);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/netlink_route", smoke_link_events_of_a_new_link);

/// `rtnl_newlink_create`: `rtnl_configure_link` tells of the new device before
/// `do_set_master` gives it its master, which is a message of its own. A device that
/// does not get it is gone again, and that is told as well.
fn smoke_link_events_of_a_new_link_with_a_master() -> TestResult {
    const MASTER: &str = "lneventb0";
    const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
    let kind = |kind: &[u8]| {
        let mut info = Vec::new();
        push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, kind);
        info
    };
    let (bridge, dummy) = (kind(b"bridge\0"), kind(b"dummy\0"));
    let result = (|| {
        let attrs = [
            (IFLA_IFNAME, &b"lneventb0\0"[..]),
            (link_ops::IFLA_LINKINFO, &bridge[..]),
        ];
        send(RTM_NEWLINK, CREATE, 0, false, &attrs);
        let index = iface::ifindex_of(MASTER).ok_or("no bridge")?;
        let create = |master: u32| {
            let (master, group) = (master.to_ne_bytes(), 9u32.to_ne_bytes());
            let attrs = [
                (IFLA_IFNAME, &b"lnevent0\0"[..]),
                (IFLA_MASTER, &master[..]),
                (IFLA_GROUP, &group[..]),
                (link_ops::IFLA_LINKINFO, &dummy[..]),
            ];
            heard(DEV, || send(RTM_NEWLINK, CREATE, 0, false, &attrs)).1
        };
        let messages = create(index);
        let master = |message: &Vec<u8>| find_attr(message, 16, IFLA_MASTER).map(<[u8]>::to_vec);
        let Some((first, others)) = messages.split_first() else {
            return Err("nobody is told of a new device with a master");
        };
        if word(first, 28) != ALL
            || master(first).is_some()
            || find_attr(first, 16, IFLA_GROUP) != Some(&9u32.to_ne_bytes()[..])
        {
            return Err("the first message is not that of the device without a master");
        }
        if !others
            .iter()
            .any(|m| master(m) == Some(index.to_ne_bytes().to_vec()))
            || others.iter().any(|m| word(m, 28) == ALL)
        {
            return Err("the master is not a change of its own");
        }
        send(
            RTM_DELLINK,
            0,
            iface::ifindex_of(DEV).unwrap_or(0),
            false,
            &[],
        );
        if iface::lookup(DEV).is_some() {
            return Err("the device did not go");
        }
        let kinds: Vec<u16> = create(0x7fff_fff0)
            .iter()
            .map(|message| u16::from_ne_bytes([message[4], message[5]]))
            .collect();
        if kinds != [RTM_NEWLINK, RTM_DELLINK] || iface::lookup(DEV).is_some() {
            return Err("a device without the master that was asked for: not told of and gone");
        }
        Ok(())
    })();
    for name in [DEV, MASTER] {
        if let Some(index) = iface::ifindex_of(name) {
            send(RTM_DELLINK, 0, index, false, &[]);
        }
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "net/netlink_route",
    smoke_link_events_of_a_new_link_with_a_master
);

/// `linkwatch_fire_event`, `linkwatch_urgent_event` and `linkwatch_event`: the listeners hear
/// of a lost carrier when a second has gone by since they last did, once for what happened
/// meanwhile, or before when somebody asks for it. They hear at once that a device can send
/// again, and of what a device on top of another one lost.
fn a_lost_carrier_is_told_of_once_a_second() -> TestResult {
    const ENDS: [&str; 2] = ["lnevveth0", "lnevveth1"];
    const SECOND_NS: u64 = 1_000_000_000;
    let now = narf_scheduler::narf_time::monotonic_ns;
    // Whether the device has a carrier in each message.
    let carriers = |name: &str, f: &mut dyn FnMut()| -> Vec<bool> {
        let ((), messages) = heard(name, f);
        let has = |message: &Vec<u8>| word(message, 24) & IFF_LOWER_UP != 0;
        messages.iter().map(has).collect()
    };
    let set = |on: bool| {
        iface::set_link_metadata(DEV, on, None, None);
    };
    iface::register(DEV, MAC, discard);
    iface::set_link_state(DEV, true);
    set(true);
    let veth = link_ops::rtnl_link_ops_get("veth");
    let result = (|| {
        let index = iface::ifindex_of(DEV).ok_or("no device")?;
        // Whatever is not urgent waits for a second from here on.
        iface::linkwatch_run_queue();
        if !carriers(DEV, &mut || set(false)).is_empty() {
            return Err("a second lost carrier within a second was told of at once");
        }
        if !carriers(DEV, &mut || set(true)).is_empty() {
            return Err("a carrier that came back was told of before its loss");
        }
        if carriers(DEV, &mut iface::linkwatch_run_queue) != [true] {
            return Err("not one message for a carrier that went and came back");
        }
        set(false);
        let get = &mut || send(RTM_GETLINK, 0, index, false, &[]);
        if carriers(DEV, get) != [false] || !carriers(DEV, get).is_empty() {
            return Err("RTM_GETLINK did not have the listeners told of a lost carrier");
        }
        if carriers(DEV, &mut || set(true)) != [true] {
            return Err("a device that can send again was not told of at once");
        }
        let start = now();
        iface::linkwatch_run_queue();
        let by_itself = carriers(DEV, &mut || {
            set(false);
            let is_told = || {
                // The synchronous harness must run the worker queued by the timer.
                let _ = narf_scheduler::poll_one_round_nested();
                HEARD.lock().iter().any(|m| is_about(m, DEV)).then_some(())
            };
            let _ = crate::rtnl::wait_for(10_000, is_told);
        });
        if by_itself != [false] || now() - start < SECOND_NS {
            return Err("a lost carrier was not told of when the second was over");
        }

        let req = link_ops::LinkReq {
            ifname: Some(ENDS[0]),
            ..link_ops::LinkReq::default()
        };
        let peer = crate::veth_tests::peer_data(ENDS[1]);
        (veth.ok_or("no veth kind")?.newlink)(&req, Some(&peer)).map_err(|_| "no veth pair")?;
        for end in ENDS {
            iface::set_link_state(end, true);
        }
        iface::linkwatch_run_queue();
        let close = &mut || {
            iface::set_link_state(ENDS[0], false);
        };
        if carriers(ENDS[1], close) != [false] {
            return Err("the peer of a device that was set down was not told of at once");
        }
        Ok(())
    })();
    iface::unregister(DEV);
    if let Some(dellink) = veth.and_then(|ops| ops.dellink) {
        let _ = dellink(ENDS[0]);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/link_events", a_lost_carrier_is_told_of_once_a_second);
