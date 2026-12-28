// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a camera's transfers become, as `uvc_video.c` of Linux v7.4 has it:
//! frames, their numbers, their times and whether they are damaged. Both camera
//! drivers use the code that these tests run.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::uvc::decode::{HW_TIMESTAMPS, NO_DROP};
use crate::uvc::negotiate::bulk_transfer_len;
use crate::uvc::{
    Clock, Decoder, DecoderConfig, Frame, Host, ReassemblyConfig, BFH_EOF, BFH_EOH, BFH_ERR,
    BFH_FID, BFH_PTS, BFH_SCR,
};

/// The host at one moment: its clock, and the number of the USB frame.
struct At(u64, Option<u16>);

impl Host for At {
    fn now(&self) -> u64 {
        self.0
    }

    fn frame_number(&self) -> Option<u16> {
        self.1
    }
}

const FID: u8 = BFH_EOH | BFH_FID;
const NO_FID: u8 = BFH_EOH;

fn payload(flags: u8, data: &[u8]) -> Vec<u8> {
    let mut payload = alloc::vec![2, flags];
    payload.extend_from_slice(data);
    payload
}

/// A decoder of frames of up to 8 bytes.
fn decoder(frame_bytes: Option<u32>, max_payload: u32) -> Decoder {
    Decoder::new(DecoderConfig {
        bounds: ReassemblyConfig::bounded(8),
        frame_bytes,
        max_payload,
        quirks: 0,
    })
}

/// What `packets`, each of which arrives a nanosecond after the last, become.
/// An empty one is lost.
fn decode(decoder: &mut Decoder, packets: &[(u8, &[u8])]) -> Vec<(u32, u64, bool, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut done = |frame: Frame| {
        frames.push((frame.sequence, frame.timestamp, frame.damaged, frame.data));
    };
    for (now, (flags, data)) in packets.iter().enumerate() {
        match *flags {
            0 => decoder.lost(),
            flags => decoder.packet(&payload(flags, data), &At(now as u64, None), &mut done),
        }
    }
    frames
}

/// A frame that the camera calls damaged, one that lacks a packet and one that
/// does not fit its buffer are delivered, and say that they are damaged.
fn smoke_uvc_damaged_frames_are_delivered() -> TestResult {
    let frames = decode(
        &mut decoder(None, 0),
        &[
            (NO_FID, b"ab"),
            (NO_FID | BFH_EOF, b"c"),
            (FID | BFH_ERR, b"d"),
            (FID | BFH_EOF, b"e"),
            (NO_FID, b"fg"),
            (0, b""),
            (NO_FID | BFH_EOF, b"h"),
            // Nine bytes. What follows of the frame is not another one.
            (FID, b"12345678"),
            (FID, b"9"),
            (FID | BFH_EOF, b"0"),
            // The mark that a packet was lost is gone with its frame.
            (NO_FID | BFH_EOF, b"i"),
        ],
    );
    let want = [
        (0, 0, false, b"abc".to_vec()),
        (1, 2, true, b"de".to_vec()),
        (2, 4, true, b"fgh".to_vec()),
        (3, 7, true, b"12345678".to_vec()),
        (4, 10, false, b"i".to_vec()),
    ];
    if frames != want {
        return TestResult::Fail("wrong frames, numbers, times or marks of damage");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_damaged_frames_are_delivered);

/// An uncompressed frame that is not as long as its picture is damaged.
fn smoke_uvc_uncompressed_frames_have_one_length() -> TestResult {
    let frames = decode(
        &mut decoder(Some(4), 0),
        &[
            (NO_FID | BFH_EOF, b"abcd"),
            (FID | BFH_EOF, b"abc"),
            (NO_FID | BFH_EOF, b"abcde"),
        ],
    );
    let marks: Vec<bool> = frames.iter().map(|frame| frame.2).collect();
    if marks != [false, true, true] {
        return TestResult::Fail("only the frame of four bytes is whole");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_uncompressed_frames_have_one_length
);

/// A frame ends where the next begins, if the camera marks no end. An EOF with
/// nothing before it ends none, and every frame that began has a number.
fn smoke_uvc_the_next_frame_ends_the_last() -> TestResult {
    let mut decoder = decoder(None, 0);
    let frames = decode(
        &mut decoder,
        &[
            (NO_FID, b"ab"),
            (NO_FID, b"cd"),
            (FID, b"ef"),
            // Nothing came of this one, but it has begun.
            (NO_FID | BFH_EOF, b""),
            (FID | BFH_EOF, b"gh"),
        ],
    );
    let want = [
        (0, 0, false, b"abcd".to_vec()),
        (1, 2, false, b"ef".to_vec()),
        (3, 4, false, b"gh".to_vec()),
    ];
    if frames != want {
        return TestResult::Fail("wrong frames or numbers");
    }
    // Headers that say more than there is.
    for broken in [&[][..], &[2], &[1, NO_FID, 1], &[4, NO_FID, 1]] {
        decoder.packet(broken, &At(9, None), &mut |_| ());
    }
    if decode(&mut decoder, &[(NO_FID | BFH_EOF, b"i")]) != [(4, 0, false, b"i".to_vec())] {
        return TestResult::Fail("a broken header must change nothing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_the_next_frame_ends_the_last);

/// On a bulk endpoint a payload has one header, and takes as many transfers as
/// it needs: a short one ends it, or its agreed length does.
fn smoke_uvc_bulk_payload_takes_several_transfers() -> TestResult {
    let mut decoder = decoder(None, 8);
    let mut frames = Vec::new();
    let transfers: [&[u8]; 6] = [
        &[2, NO_FID | BFH_EOF, 1, 2],
        // Data, though it looks like a header. The payload has its 8 bytes.
        &[2, FID | BFH_EOF, 3, 4],
        // The next one ends with a short transfer.
        &[2, FID | BFH_EOF, 5, 6],
        &[7],
        // This one is broken, and is left out up to its end.
        &[9, NO_FID, 1, 2],
        &[2, NO_FID | BFH_EOF, 3],
    ];
    for transfer in transfers {
        let mut done = |frame: Frame| frames.push((frame.sequence, frame.data));
        decoder.transfer(transfer, 4, &At(0, None), &mut done);
    }
    if frames
        != [
            (0, alloc::vec![1, 2, 2, FID | BFH_EOF, 3, 4]),
            (1, alloc::vec![5, 6, 7]),
        ]
    {
        return TestResult::Fail("wrong frames out of bulk payloads");
    }
    let lens = [
        bulk_transfer_len(3000, 512, 4096),
        bulk_transfer_len(100_000, 512, 4096),
        bulk_transfer_len(100_000, 64, 4096),
        bulk_transfer_len(0, 0, 4096),
    ];
    if lens != [3072, 4096, 2048, 1] {
        return TestResult::Fail("a transfer has whole packets, up to 32 of them");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_bulk_payload_takes_several_transfers
);

/// Cameras that are known not to toggle the FID, or not to mark the end of an
/// MJPEG picture.
fn smoke_uvc_known_cameras_are_decoded() -> TestResult {
    use crate::uvc::quirks::{lookup, MJPEG_NO_EOF, STREAM_NO_FID};
    let decoder = |quirks| {
        Decoder::new(DecoderConfig {
            bounds: ReassemblyConfig::bounded(8),
            quirks,
            ..Default::default()
        })
    };
    let end = NO_FID | BFH_EOF;
    let same: [(u8, &[u8]); 3] = [(end, b"a"), (end, b"b"), (end, b"c")];
    if decode(&mut decoder(0), &same).len() != 1
        || decode(&mut decoder(STREAM_NO_FID), &same).len() != 3
    {
        return TestResult::Fail("without a new FID there is a next frame only by the quirk");
    }
    let frames = decode(
        &mut decoder(MJPEG_NO_EOF),
        &[
            (NO_FID, b"\xff\xd8a"),
            (NO_FID, b"b"),
            (NO_FID, b"\xff\xd8c"),
        ],
    );
    if frames != [(0, 0, true, b"\xff\xd8ab".to_vec())] {
        return TestResult::Fail("an SOI ends the picture before it");
    }
    if lookup(0x03f0, 0xe207, 0).quirks != STREAM_NO_FID
        || lookup(0x19ab, 0x1000, 0x0126) == lookup(0x19ab, 0x1000, 0x0127)
        || lookup(0x0408, 0x4033, 0).version != 0x010a
        || lookup(1, 2, 0) != Default::default()
    {
        return TestResult::Fail("wrong facts about a camera");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_known_cameras_are_decoded);

/// The parameter `nodrop`.
fn smoke_uvc_nodrop_leaves_damaged_frames_out() -> TestResult {
    let packets: [(u8, &[u8]); 2] = [(NO_FID | BFH_EOF | BFH_ERR, b"a"), (FID | BFH_EOF, b"b")];
    let was = NO_DROP.swap(false, Ordering::Relaxed);
    let frames = decode(&mut decoder(None, 0), &packets);
    NO_DROP.store(was, Ordering::Relaxed);
    if frames != [(1, 1, false, b"b".to_vec())] {
        return TestResult::Fail("nodrop=0 must leave the damaged frame out");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_nodrop_leaves_damaged_frames_out
);

/// A header with PTS and SCR: what the camera's clock said when the picture was
/// taken, and what it says in USB frame `frame`.
fn stamped(flags: u8, pts: u32, clock: u32, frame: u16) -> Vec<u8> {
    let mut packet = alloc::vec![12, flags | BFH_PTS | BFH_SCR];
    packet.extend_from_slice(&pts.to_le_bytes());
    packet.extend_from_slice(&clock.to_le_bytes());
    packet.extend_from_slice(&frame.to_le_bytes());
    packet
}

/// With `hwtimestamps` a frame has the time that the camera's clock says, which
/// the USB frames compare with the host's. Both count on past their ends, and a
/// camera may count the USB frames from anywhere.
fn smoke_uvc_camera_clock_stamps_frames() -> TestResult {
    const START: u64 = 5_000_000_000;
    // 48 MHz: 48000 ticks for each USB frame.
    let clock_at = |start: u32, ms: u32| start.wrapping_add(ms * 48_000);
    for (first, behind, start, samples) in [
        (100u16, 0u16, 0u32, 12u32),
        (1990, 500, 0xffff_0000, 12),
        (5, 700, 123, 40),
    ] {
        let mut clock = Clock::new();
        for sample in 0..samples {
            let ms = sample * 10;
            let frame = first.wrapping_add(ms as u16) & 2047;
            let packet = stamped(0, 0, clock_at(start, ms), frame.wrapping_sub(behind) & 2047);
            let host = At(START + u64::from(ms) * 1_000_000, Some(frame));
            let _ = clock.learn(&packet, false, true, &host);
            // Too little is known in the first 100 ms.
            if sample == 5 && clock.time_of(clock_at(start, 45)).is_some() {
                return TestResult::Fail("50 ms are too few for a time");
            }
        }
        let ms = samples * 10 - 15;
        let time = clock.time_of(clock_at(start, ms)).unwrap_or(0);
        if time.abs_diff(START + u64::from(ms) * 1_000_000) > 20_000 {
            return TestResult::Fail("wrong time by the camera's clock");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_camera_clock_stamps_frames);

/// A frame has the time of its first packet, unless `hwtimestamps` is set.
fn smoke_uvc_hwtimestamps_is_a_choice() -> TestResult {
    /// The time of a frame that the camera took 5 ms before it sent it.
    fn time() -> Option<u64> {
        let mut decoder = decoder(None, 0);
        let mut last = None;
        for sample in 0..12u32 {
            let ms = sample * 10;
            let flags = if sample % 2 == 0 { NO_FID } else { FID } | BFH_EOF;
            let clock = ms * 48_000;
            let pts = clock.wrapping_sub(5 * 48_000);
            let mut packet = stamped(flags, pts, clock, ms as u16);
            packet.push(1);
            let host = At(1_000_000_000 + u64::from(ms) * 1_000_000, Some(ms as u16));
            decoder.packet(&packet, &host, &mut |frame| last = Some(frame.timestamp));
        }
        last
    }
    let was = HW_TIMESTAMPS.swap(false, Ordering::Relaxed);
    let host = time();
    HW_TIMESTAMPS.store(true, Ordering::Relaxed);
    let camera = time();
    HW_TIMESTAMPS.store(was, Ordering::Relaxed);
    if host != Some(1_110_000_000) {
        return TestResult::Fail("by default the host's clock stamps the first packet");
    }
    if !camera.is_some_and(|time| time.abs_diff(1_105_000_000) < 20_000) {
        return TestResult::Fail("hwtimestamps must use the camera's clock");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_hwtimestamps_is_a_choice);
