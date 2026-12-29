// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a camera's transfers become, as `uvc_video.c` of Linux v7.4 has it:
//! frames, their numbers, their times and whether they are damaged. Both camera
//! drivers use the code that these tests run.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::Ordering;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::uvc::decode::{HW_TIMESTAMPS, NO_DROP};
use crate::uvc::messages::{Flag, Totals};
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
            if sample == 5 && clock.time_of(clock_at(start, 45), 0, &host).is_some() {
                return TestResult::Fail("50 ms are too few for a time");
            }
        }
        let ms = samples * 10 - 15;
        let time = clock.time_of(clock_at(start, ms), 0, &At(0, None));
        let time = time.unwrap_or(0);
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

/// The descriptor of a format, uncompressed or frame-based, with one frame of
/// 64 x 32 pixels.
fn format_blob(guid: &[u8; 16], bits: u8, varies: Option<bool>) -> Vec<u8> {
    let (len, format, frame) = match varies {
        None => (27, 0x04, 0x05),
        Some(_) => (28, 0x10, 0x11),
    };
    let mut blob = alloc::vec![len, 0x24, format, 1, 1];
    blob.extend_from_slice(guid);
    blob.extend_from_slice(&[bits, 1, 0, 0, 0, 0]);
    blob.extend(varies.map(u8::from));
    blob.extend_from_slice(&[30, 0x24, frame, 1, 0, 64, 0, 32, 0]);
    blob.extend_from_slice(&[0; 8]);
    let interval = 333_333u32.to_le_bytes();
    if varies.is_none() {
        blob.extend_from_slice(&u32::MAX.to_le_bytes());
        blob.extend_from_slice(&interval);
        blob.push(1);
    } else {
        blob.extend_from_slice(&interval);
        blob.push(1);
        blob.extend_from_slice(&[0; 4]);
    }
    blob.extend_from_slice(&interval);
    blob
}

/// The formats of single vendors, of Direct3D and of depth cameras have the
/// names that `uvc_fmts` gives them.
fn smoke_uvc_vendor_formats_have_names() -> TestResult {
    use crate::uvc::PixelFmt;
    let named = |name: &[u8; 4]| {
        let mut guid = *b"....\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71";
        guid[..4].copy_from_slice(name);
        guid
    };
    let direct3d = |first| {
        let mut guid = *b"\0\xeb\x36\xe4\x4f\x52\xce\x11\x9f\x53\0\x20\xaf\x0b\xa7\x70";
        guid[0] = first;
        guid
    };
    for (guid, name) in [
        (named(b"P010"), b"P010"),
        (named(b"Y8I "), b"Y8I "),
        (named(b"Y12I"), b"Y12I"),
        (named(b"Y16I"), b"Y16I"),
        (named(b"RW10"), b"pRAA"),
        (named(b"BG16"), b"BYR2"),
        (named(b"GB16"), b"GB16"),
        (named(b"RG16"), b"RG16"),
        (named(b"GR16"), b"GR16"),
        (named(b"C   "), b"CNF4"),
        (direct3d(0x7b), b"RGBP"),
        (direct3d(0x7d), b"BGR3"),
        (direct3d(0x7e), b"XR24"),
        (*b"YUY2\0\0\x10\0\x80\0\0\0\0\x38\x9b\x71", b"YUYV"),
        (
            *b"INVZ\x90\x2d\x58\x4a\x92\x0b\x77\x3f\x1f\x2c\x55\x6b",
            b"Z16 ",
        ),
        (
            *b"INZI\x66\x1a\x42\xa2\x90\x65\xd0\x18\x14\xa8\xef\x8a",
            b"INZI",
        ),
        (
            *b"INVI\xdb\x57\x49\x5e\x8e\x3f\xf4\x79\x53\x2b\x94\x6f",
            b"Y10 ",
        ),
    ] {
        if PixelFmt::from_guid(&guid).v4l2_fourcc() != Some(u32::from_le_bytes(*name)) {
            return TestResult::Fail("a GUID should have the name that V4L2 gives it");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_vendor_formats_have_names);

/// How long a frame is goes by `bBitsPerPixel` and `bVariableSize`, not by the
/// format's name. DV has one frame, without a size.
fn smoke_uvc_frame_length_is_the_cameras() -> TestResult {
    use crate::uvc::commit::VsProbeCommit;
    use crate::uvc::negotiate::negotiated_frame_limit;
    use crate::uvc::{parse_streaming_descriptors, PixelFmt};
    const H264: &[u8; 16] = b"H264\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71";
    const YUY2: &[u8; 16] = b"YUY2\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71";
    let control = VsProbeCommit {
        format_index: 1,
        frame_index: 1,
        max_video_frame_size: 5000,
        ..Default::default()
    };
    // (GUID, bits, varies), whether that is compressed, and the longest frame.
    for ((guid, bits, varies), compressed, len) in [
        ((YUY2, 16, None), false, 4096),
        ((YUY2, 12, None), false, 3072),
        ((YUY2, 0, None), false, 4096),
        ((H264, 16, Some(true)), true, 5000),
        ((H264, 16, Some(false)), false, 4096),
        ((YUY2, 16, Some(true)), true, 5000),
    ] {
        let blob = format_blob(guid, bits, varies);
        let Ok(formats) = parse_streaming_descriptors(&blob) else {
            return TestResult::Fail("the format should be read");
        };
        let [format] = formats.as_slice() else {
            return TestResult::Fail("there is one format");
        };
        let config = DecoderConfig::for_stream(&formats, &control, 0);
        if format.is_compressed() != compressed
            || negotiated_frame_limit(&formats, &control) != len
            || config.frame_bytes != (!compressed).then_some(len)
        {
            return TestResult::Fail("wrong length of a frame");
        }
    }
    let dv = [9, 0x24, 0x0c, 3, 0, 0, 0, 0, 0x81];
    let Ok(formats) = parse_streaming_descriptors(&dv) else {
        return TestResult::Fail("DV should be read");
    };
    let table = crate::v4l2_ioctl::uvc_to_v4l2_formats(&formats);
    if formats[0].pixel_fmt != PixelFmt::Dv
        || table.len() != 1
        || table[0].fourcc != u32::from_le_bytes(*b"dvsd")
        || !table[0].compressed
        || table[0].sizes.len() != 1
        || parse_streaming_descriptors(&[9, 0x24, 0x0c, 3, 0, 0, 0, 0, 3]).is_ok()
    {
        return TestResult::Fail("DV has one frame, and three kinds");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_frame_length_is_the_cameras);

/// A host that keeps the lengths of the headers it is given, with a 0 for each
/// frame.
struct Listener(IrqSafeSpinLock<Vec<usize>>);

impl Host for Listener {
    fn now(&self) -> u64 {
        0
    }

    fn frame_number(&self) -> Option<u16> {
        None
    }

    fn header(&self, header: &[u8]) {
        self.0.lock().push(header.len());
    }
}

/// The headers that tell something new come between the frames, each before the
/// frame that it belongs to.
fn smoke_uvc_headers_come_before_their_frame() -> TestResult {
    let listener = Listener(IrqSafeSpinLock::new(Vec::new()));
    let mut decoder = decoder(None, 0);
    let header = |len: u8, flags: u8, clock: u8| {
        let mut payload = alloc::vec![clock; usize::from(len) + 1];
        payload[0] = len;
        payload[1] = flags;
        payload
    };
    let packets = [
        // The same clock again, none, and a header with more than the standard.
        header(8, NO_FID | BFH_SCR, 1),
        header(8, NO_FID | BFH_SCR, 1),
        header(6, NO_FID | BFH_PTS, 1),
        header(9, NO_FID | BFH_SCR, 1),
        // Of the next frame, which ends the one before.
        header(12, FID | BFH_PTS | BFH_SCR, 2),
        header(2, FID | BFH_EOF, 0),
    ];
    for packet in &packets {
        decoder.packet(packet, &listener, &mut |_| listener.0.lock().push(0));
    }
    if *listener.0.lock() != [8, 9, 0, 12, 0] {
        return TestResult::Fail("wrong headers, or in the wrong place");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_headers_come_before_their_frame
);

/// `isight_decode`: a picture of a built-in iSight begins with a header in a packet
/// of its own and ends with the next or with its buffer. It has no number and no
/// time. A lost packet says nothing about it, and neither does its length.
fn smoke_uvc_isight_pictures_have_one_header() -> TestResult {
    let mut decoder = Decoder::new(DecoderConfig {
        bounds: ReassemblyConfig::bounded(8),
        frame_bytes: Some(8),
        max_payload: 0,
        quirks: crate::uvc::quirks::BUILTIN_ISIGHT,
    });
    let mark = [
        0x11, 0x22, 0x33, 0x44, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xfa, 0xce,
    ];
    let header = [&[30, 0x80][..], &mark, &[0; 16]].concat();
    // One with a byte more before it.
    let longer = [&[0][..], &header].concat();
    let packets: [&[u8]; 11] = [
        // The rest of a picture whose header was not seen.
        b"zz", &header, b"abc", &longer, b"defg", b"hijkl", b"mn", &header, b"o", b"p", &header,
    ];
    let mut frames = Vec::new();
    let mut done = |frame: Frame| {
        frames.push((frame.sequence, frame.timestamp, frame.damaged, frame.data));
    };
    for (now, packet) in packets.into_iter().enumerate() {
        decoder.lost();
        decoder.packet(packet, &At(now as u64, None), &mut done);
    }
    let want = [
        (0, 0, false, b"abc".to_vec()),
        (0, 0, false, b"defghijk".to_vec()),
        (0, 0, false, b"op".to_vec()),
    ];
    if frames != want {
        return TestResult::Fail("a picture should have all packets between two headers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/uvc",
    smoke_uvc_isight_pictures_have_one_header
);

/// A host whose log is told of the steps in the mask, and that keeps the lines, each with
/// whether the camera's name is before it.
struct Log(u32, IrqSafeSpinLock<Vec<(bool, String)>>);

impl Log {
    fn of(flags: &[Flag]) -> Self {
        let mask = flags.iter().fold(0, |mask, flag| mask | *flag as u32);
        Log(mask, IrqSafeSpinLock::new(Vec::new()))
    }

    fn has(&self, lines: &[&str]) -> bool {
        let told = self.1.lock();
        let told = told.iter().map(|(_, line)| line.as_str());
        told.eq(lines.iter().copied())
    }
}

impl Host for Log {
    fn now(&self) -> u64 {
        0
    }

    fn frame_number(&self) -> Option<u16> {
        None
    }

    fn traces(&self, flag: Flag) -> bool {
        self.0 & flag as u32 != 0
    }

    fn say(&self, named: bool, line: fmt::Arguments<'_>) {
        self.1.lock().push((named, line.to_string()));
    }
}

/// `trace` has the log say how each frame came to its end and what its packets were like,
/// and nothing that was not asked for.
fn smoke_uvc_trace_tells_how_a_frame_ends() -> TestResult {
    let packets: [(u8, &[u8]); 7] = [
        (NO_FID, b"ab"),
        (NO_FID | BFH_EOF, b"c"),
        (NO_FID, b"d"),
        (FID | BFH_ERR, b"e"),
        (NO_FID, b"0123456789"),
        (FID, b"f"),
        (FID | BFH_EOF, b""),
    ];
    let run = |log: &Log| {
        let mut decoder = decoder(None, 0);
        for (flags, data) in packets {
            decoder.packet(&payload(flags, data), log, &mut |_| {});
        }
    };
    let logs = [
        Log::of(&[]),
        Log::of(&[Flag::Video, Flag::Clock]),
        Log::of(&[Flag::Frame, Flag::Stats]),
    ];
    logs.iter().for_each(run);
    if !logs[0].has(&[]) || !logs[1].has(&[]) {
        return TestResult::Fail("the log was told of steps that were not chosen");
    }
    let lines = [
        "Frame complete (EOF found)",
        "Dropping payload (out of sync)",
        "frame 1 stats: 0/3/3 packets, 0/0/0 pts (!early !initial), 0/0 scr, \
         last pts/stc/sof 0/0/0",
        "Marking buffer as bad (error bit set)",
        "Frame complete (FID bit toggled)",
        "frame 2 stats: 0/1/1 packets, 0/0/0 pts (!early !initial), 0/0 scr, \
         last pts/stc/sof 0/0/0",
        "Frame complete (overflow)",
        "frame 3 stats: 0/1/1 packets, 0/0/0 pts (!early !initial), 0/0 scr, \
         last pts/stc/sof 0/0/0",
        "Frame complete (EOF found)",
        "EOF in empty payload",
    ];
    if !logs[2].has(&lines) {
        return TestResult::Fail("the log does not say how the frames ended");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_trace_tells_how_a_frame_ends);

/// The log says of a frame how its time stamps changed, and how its time was made of the
/// camera's clock.
fn smoke_uvc_trace_tells_of_the_clocks() -> TestResult {
    let log = Log::of(&[Flag::Stats, Flag::Clock]);
    let mut decoder = decoder(None, 0);
    let filled = |mut packet: Vec<u8>| {
        packet.push(1);
        packet
    };
    let packets = [
        stamped(NO_FID, 7, 1, 3),
        filled(stamped(NO_FID, 7, 2, 4)),
        filled(stamped(NO_FID | BFH_EOF, 9, 2, 5)),
        payload(FID, b"a"),
    ];
    for packet in &packets {
        decoder.packet(packet, &log, &mut |_| {});
    }
    let line = "frame 1 stats: 1/2/3 packets, 1/2/3 pts (early initial), 1/3 scr, \
                last pts/stc/sof 9/2/5";
    if !log.has(&[line]) {
        return TestResult::Fail("the log does not say how the stamps of a frame changed");
    }
    // The packet of the second frame counts when that is over.
    let totals = "frames:  1\npackets: 3\nempty:   1\nerrors:  0\ninvalid: 0\n\
                  pts: 1 early, 1 initial, 0 ok\nscr: 1 count ok, 0 diff ok\n\
                  sof: 3 <= sof <= 5, ";
    let counted = decoder.totals();
    if counted.to_string() != totals || counted.usb_frames() != 2 || !counted.has_begun() {
        return TestResult::Fail("the frames of a stream do not come to what they are");
    }
    if Totals::from_words(counted.words()) != *counted {
        return TestResult::Fail("the loadable driver tells other totals");
    }
    let mut clock = Clock::new();
    for ms in (0..130u32).step_by(10) {
        let host = At(u64::from(ms) * 1_000_000, Some(ms as u16));
        let _ = clock.learn(&stamped(0, 0, ms * 48_000, ms as u16), false, true, &host);
    }
    log.1.lock().clear();
    let time = clock.time_of(100 * 48_000, 77, &log).unwrap_or(0);
    let told = core::mem::take(&mut *log.1.lock());
    let wanted = [
        "PTS 4800000 y ".to_string(),
        alloc::format!(" ts {time} buf ts 77 (x1 "),
    ];
    let fits = told
        .iter()
        .zip(&wanted)
        .all(|((named, line), part)| *named && line.contains(part.as_str()));
    if told.len() != 2 || !fits {
        return TestResult::Fail("the log does not say what the clocks make of a frame's time");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/uvc", smoke_uvc_trace_tells_of_the_clocks);
