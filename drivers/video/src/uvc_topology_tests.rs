// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of what a configuration has in cameras ([`crate::uvc::topology`]).

#![cfg(target_arch = "x86_64")]

use alloc::vec::Vec;

use crate::uvc::topology::cameras;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Interface `number` of the video class.
fn interface(number: u8, subclass: u8) -> Vec<u8> {
    alloc::vec![9, 4, number, 0, 0, 0x0e, subclass, 0, 0]
}

/// A VideoControl interface whose header names the interfaces `streaming`, with
/// the units and terminals `entities`.
fn control(number: u8, streaming: &[u8], entities: &[&[u8]]) -> Vec<u8> {
    let mut out = interface(number, 1);
    let count = streaming.len() as u8;
    out.extend([12 + count, 0x24, 1, 0, 1, 0, 0, 0, 0, 0, 0, count]);
    out.extend(streaming);
    out.extend(entities.concat());
    out
}

/// A VideoStreaming interface that has its data from terminal `link`.
fn streaming(number: u8, link: u8) -> Vec<u8> {
    let mut out = interface(number, 2);
    out.extend([13, 0x24, 1, 0, 13, 0, 0x81, 0, link, 0, 0, 0, 0]);
    out
}

fn camera(id: u8) -> [u8; 18] {
    let mut out = [0; 18];
    out[..6].copy_from_slice(&[18, 0x24, 2, id, 0x01, 0x02]);
    out[14] = 3;
    out
}

fn processing(id: u8, source: u8) -> [u8; 11] {
    [11, 0x24, 5, id, source, 0, 0, 2, 1, 0, 0]
}

fn output(id: u8, source: u8) -> [u8; 9] {
    [9, 0x24, 3, id, 0x01, 0x01, 0, source, 0]
}

/// An Extension Unit.
fn extension(id: u8, source: u8) -> Vec<u8> {
    let mut out = alloc::vec![26, 0x24, 6, id];
    out.extend([0x11; 16]);
    out.extend([1, 1, source, 1, 1, 0]);
    out
}

/// For each camera its interface, and for each node that of its stream and the
/// ids of its chain.
type Found = Vec<(u8, Vec<(u8, Vec<u8>)>)>;

fn found(parts: &[Vec<u8>]) -> Found {
    let mut config = alloc::vec![9, 2, 0, 0, 1, 1, 0, 0x80, 50];
    config.extend(parts.concat());
    let ids = |mut chain: &[u8]| {
        let mut ids = Vec::new();
        while let [len, _, kind, id, ..] = *chain {
            if kind != 1 {
                ids.push(id);
            }
            chain = &chain[usize::from(len)..];
        }
        ids
    };
    let cameras = cameras(&config).into_iter().map(|camera| {
        let streams = camera.streams.iter().map(|s| (s.interface, ids(&s.chain)));
        (camera.control, streams.collect())
    });
    cameras.collect()
}

/// `uvc_scan_chain`: from the output to the input, with all that hangs on the way.
fn smoke_uvc_chains_go_from_output_to_input() -> TestResult {
    let entities: [&[u8]; 5] = [
        &camera(1),
        &processing(2, 1),
        // One unit in the chain, one beside it.
        &extension(4, 2),
        &extension(6, 2),
        &output(3, 4),
    ];
    let one = found(&[control(0, &[1], &entities), streaming(1, 3)]);
    if one != [(0, alloc::vec![(1, alloc::vec![3, 4, 2, 6, 1])])] {
        return TestResult::Fail("a chain has all between its ends");
    }
    // Two outputs of one unit: both nodes have its controls.
    let entities: [&[u8]; 4] = [&camera(1), &processing(2, 1), &output(3, 2), &output(5, 2)];
    let two = found(&[
        control(0, &[1, 2], &entities),
        streaming(1, 5),
        streaming(2, 3),
    ]);
    let ids = || alloc::vec![3, 2, 5, 1];
    if two != [(0, alloc::vec![(2, ids()), (1, ids())])] {
        return TestResult::Fail("each output that streams should have a node");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_chains_go_from_output_to_input
);

/// A camera with several chains, and a device with several cameras: each node has
/// the units of its own.
fn smoke_uvc_cameras_have_units_of_their_own() -> TestResult {
    let entities: [&[u8]; 6] = [
        &camera(1),
        &processing(2, 1),
        &output(3, 2),
        &camera(4),
        &processing(5, 4),
        &output(6, 5),
    ];
    let first = control(0, &[1, 2], &entities);
    // The ids of another function begin anew.
    let entities: [&[u8]; 2] = [&camera(1), &output(3, 1)];
    let second = control(3, &[4], &entities);
    let all = found(&[
        first,
        streaming(1, 3),
        streaming(2, 6),
        second,
        streaming(4, 3),
    ]);
    let want = [
        (
            0,
            alloc::vec![(1, alloc::vec![3, 2, 1]), (2, alloc::vec![6, 5, 4])],
        ),
        (3, alloc::vec![(4, alloc::vec![3, 1])]),
    ];
    if all != want {
        return TestResult::Fail("each camera should have its own nodes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_cameras_have_units_of_their_own
);

/// What descriptors say wrongly: a source that is not there is found by
/// elimination (`uvc_scan_fallback`), a chain that ends in itself is none, and
/// without any chain nothing streams (`uvc_scan_device`).
fn smoke_uvc_chains_of_odd_cameras() -> TestResult {
    let entities: [&[u8]; 3] = [&camera(1), &processing(2, 9), &output(3, 8)];
    let odd = found(&[control(0, &[1], &entities), streaming(1, 3)]);
    if odd != [(0, alloc::vec![(1, alloc::vec![3, 2, 1])])] {
        return TestResult::Fail("a unit goes between the only ends");
    }
    // Two outputs keep it from that, and units that feed each other from more.
    let entities: [&[u8]; 4] = [
        &processing(1, 2),
        &processing(2, 1),
        &output(3, 2),
        &output(5, 1),
    ];
    let round = found(&[
        control(0, &[1, 2], &entities),
        streaming(1, 3),
        streaming(2, 5),
    ]);
    if round != [(0, Vec::new())] {
        return TestResult::Fail("without a chain nothing streams");
    }
    // An interface that no terminal leads to does not stream either.
    let lone = found(&[control(0, &[1], &[]), streaming(1, 1)]);
    if lone != [(0, Vec::new())] {
        return TestResult::Fail("without a terminal nothing streams");
    }
    // Neither an interface nor a descriptor that is cut off is a reason to stop.
    let mut cut = control(0, &[7], &[&camera(1)]);
    cut.extend([12, 0x24, 5]);
    if found(&[cut]) != [(0, Vec::new())] {
        return TestResult::Fail("a camera may have nothing to stream");
    }
    if !found(&[streaming(1, 3)]).is_empty() || !cameras(&[]).is_empty() {
        return TestResult::Fail("a stream alone is no camera");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_chains_of_odd_cameras);

/// `uvc_ctrl_prune_entity`, `uvc_ctrl_fixup_flags`: a camera does not have the
/// control that it is known to describe by mistake, and no other loses any.
fn smoke_uvc_known_cameras_lose_wrong_controls() -> TestResult {
    use crate::uvc::control::{CT_ZOOM_ABSOLUTE_CONTROL, PU_BRIGHTNESS_CONTROL};
    use crate::uvc::quirks::{known_info, prune_controls};
    let mut terminal = camera(1);
    let mut unit = processing(2, 1);
    terminal[15..].fill(0xff);
    unit[8..10].fill(0xff);
    let config = [
        alloc::vec![9, 2, 0, 0, 1, 1, 0, 0x80, 50],
        control(0, &[1], &[&terminal, &unit, &output(3, 2)]),
        streaming(1, 3),
    ]
    .concat();
    // The bits of the unit, and those of the terminal.
    let left = |ids: (u16, u16)| {
        let mut cameras = cameras(&config);
        prune_controls(ids, &mut cameras);
        let chain = &cameras[0].streams[0].chain;
        // The header has 13 bytes, and the output 9.
        let (unit, terminal) = (&chain[13 + 9..], &chain[13 + 9 + 11..]);
        (
            [unit[8], unit[9]],
            [terminal[15], terminal[16], terminal[17]],
        )
    };
    let whole = [0xff; 3];
    let known = [
        ((0x13d3, 0x509b), ([0xff, 0xfd], whole)),
        ((0x1c4f, 0x3000), ([0xbf, 0xff], whole)),
        ((0x5986, 0x0241), ([0xfb, 0xff], whole)),
        ((0x06f8, 0x3005), ([0xff, 0xff], [0xff, 0xfd, 0xff])),
        ((0x06f8, 0x3006), ([0xff, 0xff], whole)),
    ];
    if known.iter().any(|&(ids, want)| left(ids) != want) {
        return TestResult::Fail("a camera should lose its wrong control alone");
    }
    let zoom = CT_ZOOM_ABSOLUTE_CONTROL;
    if known_info((0x3564, 0xfef8), 1, zoom) != Some(0x0b)
        || known_info((0x3564, 0xfef8), 2, zoom).is_some()
        || known_info((0x3564, 0xfef8), 1, PU_BRIGHTNESS_CONTROL).is_some()
        || known_info((0x3564, 0xfef9), 1, zoom).is_some()
    {
        return TestResult::Fail("only what is known should take the place of GET_INFO");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_known_cameras_lose_wrong_controls
);

/// A camera of a vendor's own class is one when it is known, and Logitech's units are
/// Extension Units.
fn smoke_uvc_cameras_of_a_vendor_class() -> TestResult {
    use crate::uvc::vendor::as_video;
    // Three controls in two bytes, each with a bit that says whether it is relative.
    let mut unit = alloc::vec![31, 0x41, 1, 9];
    unit.extend([0x22; 16]);
    unit.extend([3, 1, 1, 2, 0x07, 0x00, 0x05, 0x00, 1, 4, 0]);
    let units: [&[u8]; 4] = [&camera(1), &processing(2, 1), &unit, &output(3, 9)];
    let mut config = [control(0, &[1], &units), streaming(1, 3), interface(2, 2)].concat();
    let as_vendor = |config: &mut [u8]| {
        let interface = |at: &usize| config[at + 1] == 4 && config[*at] == 9;
        let mut starts = alloc::vec![0];
        while let Some(&at) = starts.last().filter(|at| **at < config.len()) {
            starts.push(at + usize::from(config[at]));
        }
        starts.pop();
        starts.retain(interface);
        for at in starts {
            config[at + 5] = 0xff;
        }
    };
    as_vendor(&mut config);
    if !cameras(&config).is_empty() {
        return TestResult::Fail("an unknown device of a vendor's class is no camera");
    }
    // Known by its product alone.
    if !cameras(&as_video(0x046d, 0x08c4, config.clone())).is_empty()
        || !cameras(&as_video(0x1871, 0x0517, config.clone())).is_empty()
    {
        return TestResult::Fail("only the devices of uvc_ids are cameras");
    }
    let known = as_video(0x046d, 0x08c2, config.clone());
    let found = cameras(&known);
    if found.len() != 1 || found[0].streams.len() != 1 || found[0].streams[0].interface != 1 {
        return TestResult::Fail("a known camera of a vendor's class has its stream");
    }
    let has_unit = |config: &[u8]| {
        let extension = [31, 0x24, 6, 9, 0x22];
        let found = cameras(config);
        let chain = found[0].streams.first().map(|stream| &stream.chain);
        chain.map(|chain| chain.windows(5).any(|part| part == extension))
    };
    if has_unit(&known) != Some(true) {
        return TestResult::Fail("Logitech's unit should be an Extension Unit");
    }
    // The interface that no header names keeps its class.
    if known[known.len() - 9 + 5] != 0xff {
        return TestResult::Fail("an interface that is not the camera's changed");
    }
    // Another vendor's descriptor of that kind is not known.
    if has_unit(&as_video(0x1871, 0x0516, config)) != Some(false) {
        return TestResult::Fail("such units are Logitech's alone");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_cameras_of_a_vendor_class);
