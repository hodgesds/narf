// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GPIO character-device ABI codec (`/dev/gpiochip<N>`, v2 ioctls).
//!
//! NARF has GPIO controllers and a registry but no userspace surface:
//! no `gpiochip` node exists anywhere in the tree (#3755 census).
//! This module is the first slice — the exact Linux UAPI shapes and
//! the validation gpiolib applies to a line request, as pure
//! functions over byte buffers so the devfs wiring slice that
//! follows only has to copy in/out and dispatch. Nothing here
//! touches hardware or registers a device node yet.
//!
//! Constants and layouts are copied from Linux
//! `include/uapi/linux/gpio.h` (GPL-2.0 WITH Linux-syscall-note):
//! `GPIO_GET_CHIPINFO_IOCTL`, the `GPIO_V2_*` ioctls,
//! `struct gpiochip_info` / `gpio_v2_line_info` /
//! `gpio_v2_line_request` / `gpio_v2_line_config` /
//! `gpio_v2_line_values`, the `GPIO_V2_LINE_FLAG_*` bits and the
//! `GPIO_V2_LINE_ATTR_ID_*` ids. Validation mirrors
//! `drivers/gpio/gpiolib-cdev.c` (`gpio_v2_line_config_validate`
//! and the request path): unknown flag bits, direction conflicts,
//! edge detection on an output, open-drain/source on an input,
//! mutually exclusive bias, and the 1..=64 line bound are refused
//! with `-EINVAL` there and [`ChardevError::Invalid`] here.

/// `_IOC` direction bits (Linux `include/uapi/asm-generic/ioctl.h`).
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// `_IOC(dir, type, nr, size)` for the generic ioctl encoding.
const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (ty << 8) | nr
}

/// GPIO ioctl type byte (`0xB4` in `include/uapi/linux/gpio.h`).
pub const GPIO_IOC_TYPE: u32 = 0xB4;

/// `sizeof(struct gpiochip_info)`: name[32] + label[32] + lines u32.
pub const GPIOCHIP_INFO_SIZE: usize = 68;
/// `sizeof(struct gpio_v2_line_attr)`: id u32 + padding u32 + value u64.
pub const GPIO_V2_LINE_ATTR_SIZE: usize = 16;
/// `GPIO_V2_LINE_NUM_ATTRS_MAX`.
pub const GPIO_V2_LINE_NUM_ATTRS_MAX: usize = 10;
/// `sizeof(struct gpio_v2_line_info)`.
pub const GPIO_V2_LINE_INFO_SIZE: usize =
    32 + 32 + 4 + 4 + 8 + GPIO_V2_LINE_NUM_ATTRS_MAX * GPIO_V2_LINE_ATTR_SIZE;
/// `sizeof(struct gpio_v2_line_config)`.
pub const GPIO_V2_LINE_CONFIG_SIZE: usize =
    8 + 4 + 4 + GPIO_V2_LINE_NUM_ATTRS_MAX * GPIO_V2_LINE_ATTR_SIZE;
/// `GPIO_V2_LINES_MAX`.
pub const GPIO_V2_LINES_MAX: usize = 64;
/// `sizeof(struct gpio_v2_line_request)`.
pub const GPIO_V2_LINE_REQUEST_SIZE: usize =
    GPIO_V2_LINES_MAX * 4 + 32 + GPIO_V2_LINE_CONFIG_SIZE + 4 + 4 + 5 * 4 + 4;
/// `sizeof(struct gpio_v2_line_values)`: bits u64 + mask u64.
pub const GPIO_V2_LINE_VALUES_SIZE: usize = 16;

/// `GPIO_GET_CHIPINFO_IOCTL` = `_IOR(0xB4, 0x01, gpiochip_info)`.
pub const GPIO_GET_CHIPINFO_IOCTL: u32 =
    ioc(IOC_READ, GPIO_IOC_TYPE, 0x01, GPIOCHIP_INFO_SIZE as u32);
/// `GPIO_V2_GET_LINEINFO_IOCTL` = `_IOWR(0xB4, 0x05, gpio_v2_line_info)`.
pub const GPIO_V2_GET_LINEINFO_IOCTL: u32 = ioc(
    IOC_READ | IOC_WRITE,
    GPIO_IOC_TYPE,
    0x05,
    GPIO_V2_LINE_INFO_SIZE as u32,
);
/// `GPIO_V2_GET_LINE_IOCTL` = `_IOWR(0xB4, 0x07, gpio_v2_line_request)`.
pub const GPIO_V2_GET_LINE_IOCTL: u32 = ioc(
    IOC_READ | IOC_WRITE,
    GPIO_IOC_TYPE,
    0x07,
    GPIO_V2_LINE_REQUEST_SIZE as u32,
);
/// `GPIO_V2_LINE_SET_CONFIG_IOCTL` = `_IOWR(0xB4, 0x0D, gpio_v2_line_config)`.
pub const GPIO_V2_LINE_SET_CONFIG_IOCTL: u32 = ioc(
    IOC_READ | IOC_WRITE,
    GPIO_IOC_TYPE,
    0x0D,
    GPIO_V2_LINE_CONFIG_SIZE as u32,
);
/// `GPIO_V2_LINE_GET_VALUES_IOCTL` = `_IOWR(0xB4, 0x0E, gpio_v2_line_values)`.
pub const GPIO_V2_LINE_GET_VALUES_IOCTL: u32 = ioc(
    IOC_READ | IOC_WRITE,
    GPIO_IOC_TYPE,
    0x0E,
    GPIO_V2_LINE_VALUES_SIZE as u32,
);
/// `GPIO_V2_LINE_SET_VALUES_IOCTL` = `_IOWR(0xB4, 0x0F, gpio_v2_line_values)`.
pub const GPIO_V2_LINE_SET_VALUES_IOCTL: u32 = ioc(
    IOC_READ | IOC_WRITE,
    GPIO_IOC_TYPE,
    0x0F,
    GPIO_V2_LINE_VALUES_SIZE as u32,
);

/// `GPIO_V2_LINE_FLAG_*` bits (`include/uapi/linux/gpio.h`).
pub mod line_flags {
    pub const USED: u64 = 1 << 0;
    pub const ACTIVE_LOW: u64 = 1 << 1;
    pub const INPUT: u64 = 1 << 2;
    pub const OUTPUT: u64 = 1 << 3;
    pub const EDGE_RISING: u64 = 1 << 4;
    pub const EDGE_FALLING: u64 = 1 << 5;
    pub const OPEN_DRAIN: u64 = 1 << 6;
    pub const OPEN_SOURCE: u64 = 1 << 7;
    pub const BIAS_PULL_UP: u64 = 1 << 8;
    pub const BIAS_PULL_DOWN: u64 = 1 << 9;
    pub const BIAS_DISABLED: u64 = 1 << 10;
    pub const EVENT_CLOCK_REALTIME: u64 = 1 << 11;
    pub const EVENT_CLOCK_HTE: u64 = 1 << 12;
    /// Every flag bit Linux defines; anything else is `-EINVAL`.
    pub const ALL: u64 = (1 << 13) - 1;
}

/// `GPIO_V2_LINE_ATTR_ID_*` (`include/uapi/linux/gpio.h`).
pub mod attr_id {
    pub const FLAGS: u32 = 1;
    pub const OUTPUT_VALUES: u32 = 2;
    pub const DEBOUNCE: u32 = 3;
}

/// Why a request/config was refused. Linux returns `-EINVAL` for
/// all of these; the distinction is for NARF-side logging/tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChardevError {
    /// Buffer smaller than the UAPI struct.
    ShortBuffer,
    /// Flag bits outside `GPIO_V2_LINE_FLAG_*`, or a bad combination.
    InvalidFlags,
    /// `num_lines` outside 1..=`GPIO_V2_LINES_MAX`, a duplicate
    /// offset, or an offset at/past the chip's line count.
    InvalidLines,
    /// Unknown attribute id or `num_attrs` over the maximum.
    InvalidAttrs,
}

/// Validate a `gpio_v2_line_config` flag word the way
/// `gpio_v2_line_config_validate` does. `USED` is output-only
/// (reported in line info); a config carrying it is invalid.
pub fn validate_line_flags(flags: u64) -> Result<(), ChardevError> {
    use line_flags as f;
    if flags & !f::ALL != 0 || flags & f::USED != 0 {
        return Err(ChardevError::InvalidFlags);
    }
    let input = flags & f::INPUT != 0;
    let output = flags & f::OUTPUT != 0;
    if input && output {
        return Err(ChardevError::InvalidFlags);
    }
    // Edge detection is an input feature; open-drain/source an
    // output feature. Linux refuses each on the wrong direction
    // (and with no direction at all).
    if flags & (f::EDGE_RISING | f::EDGE_FALLING) != 0 && !input {
        return Err(ChardevError::InvalidFlags);
    }
    if flags & (f::OPEN_DRAIN | f::OPEN_SOURCE) != 0 && !output {
        return Err(ChardevError::InvalidFlags);
    }
    if flags & f::OPEN_DRAIN != 0 && flags & f::OPEN_SOURCE != 0 {
        return Err(ChardevError::InvalidFlags);
    }
    // Bias settings are mutually exclusive.
    let bias = flags & (f::BIAS_PULL_UP | f::BIAS_PULL_DOWN | f::BIAS_DISABLED);
    if bias.count_ones() > 1 {
        return Err(ChardevError::InvalidFlags);
    }
    // The two event clocks are mutually exclusive.
    if flags & f::EVENT_CLOCK_REALTIME != 0 && flags & f::EVENT_CLOCK_HTE != 0 {
        return Err(ChardevError::InvalidFlags);
    }
    Ok(())
}

/// A decoded `gpio_v2_line_request` header: the offsets asked for
/// and the config flag word. Attr payloads stay in the caller's
/// buffer; this validates their count/ids only.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LineRequest {
    pub num_lines: u32,
    pub flags: u64,
    pub event_buffer_size: u32,
}

/// Byte offsets inside `struct gpio_v2_line_request`.
mod request_off {
    pub const OFFSETS: usize = 0;
    pub const CONFIG: usize = super::GPIO_V2_LINES_MAX * 4 + 32;
    pub const NUM_LINES: usize = CONFIG + super::GPIO_V2_LINE_CONFIG_SIZE;
    pub const EVENT_BUFFER_SIZE: usize = NUM_LINES + 4;
}

fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn rd_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

/// Decode + validate a `GPIO_V2_GET_LINE_IOCTL` buffer against a
/// chip with `chip_lines` lines. On success returns the request
/// header; the offsets themselves are read with [`request_offset`].
pub fn decode_line_request(buf: &[u8], chip_lines: u32) -> Result<LineRequest, ChardevError> {
    if buf.len() < GPIO_V2_LINE_REQUEST_SIZE {
        return Err(ChardevError::ShortBuffer);
    }
    let num_lines = rd_u32(buf, request_off::NUM_LINES);
    if num_lines == 0 || num_lines as usize > GPIO_V2_LINES_MAX {
        return Err(ChardevError::InvalidLines);
    }
    for i in 0..num_lines as usize {
        let off = request_offset(buf, i);
        if off >= chip_lines {
            return Err(ChardevError::InvalidLines);
        }
        for j in 0..i {
            if request_offset(buf, j) == off {
                return Err(ChardevError::InvalidLines);
            }
        }
    }
    let flags = rd_u64(buf, request_off::CONFIG);
    validate_line_flags(flags)?;
    validate_attrs(buf, request_off::CONFIG)?;
    Ok(LineRequest {
        num_lines,
        flags,
        event_buffer_size: rd_u32(buf, request_off::EVENT_BUFFER_SIZE),
    })
}

/// The `i`-th requested line offset in a request buffer.
pub fn request_offset(buf: &[u8], i: usize) -> u32 {
    rd_u32(buf, request_off::OFFSETS + i * 4)
}

/// Validate the attr array of a `gpio_v2_line_config` at `off`:
/// count within bounds, ids known, no duplicate id.
fn validate_attrs(buf: &[u8], config_off: usize) -> Result<(), ChardevError> {
    let num_attrs = rd_u32(buf, config_off + 8) as usize;
    if num_attrs > GPIO_V2_LINE_NUM_ATTRS_MAX {
        return Err(ChardevError::InvalidAttrs);
    }
    let mut seen = [0u32; GPIO_V2_LINE_NUM_ATTRS_MAX];
    for i in 0..num_attrs {
        let id = rd_u32(buf, config_off + 16 + i * GPIO_V2_LINE_ATTR_SIZE);
        if !matches!(
            id,
            attr_id::FLAGS | attr_id::OUTPUT_VALUES | attr_id::DEBOUNCE
        ) {
            return Err(ChardevError::InvalidAttrs);
        }
        if seen[..i].contains(&id) {
            return Err(ChardevError::InvalidAttrs);
        }
        seen[i] = id;
    }
    Ok(())
}

/// Encode a `gpiochip_info` reply: NUL-padded name/label truncated
/// to 31 chars + NUL (Linux `strscpy` into the 32-byte fields) and
/// the line count.
pub fn encode_chip_info(
    name: &str,
    label: &str,
    lines: u32,
    out: &mut [u8],
) -> Result<(), ChardevError> {
    if out.len() < GPIOCHIP_INFO_SIZE {
        return Err(ChardevError::ShortBuffer);
    }
    out[..GPIOCHIP_INFO_SIZE].fill(0);
    for (dst, src) in [(0usize, name), (32usize, label)] {
        let n = src.len().min(31);
        out[dst..dst + n].copy_from_slice(&src.as_bytes()[..n]);
    }
    out[64..68].copy_from_slice(&lines.to_le_bytes());
    Ok(())
}

/// Decode a `gpio_v2_line_values` buffer into (bits, mask).
pub fn decode_line_values(buf: &[u8]) -> Result<(u64, u64), ChardevError> {
    if buf.len() < GPIO_V2_LINE_VALUES_SIZE {
        return Err(ChardevError::ShortBuffer);
    }
    Ok((rd_u64(buf, 0), rd_u64(buf, 8)))
}

/// Encode a `gpio_v2_line_values` reply.
pub fn encode_line_values(bits: u64, mask: u64, out: &mut [u8]) -> Result<(), ChardevError> {
    if out.len() < GPIO_V2_LINE_VALUES_SIZE {
        return Err(ChardevError::ShortBuffer);
    }
    out[0..8].copy_from_slice(&bits.to_le_bytes());
    out[8..16].copy_from_slice(&mask.to_le_bytes());
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_gpio_chardev_ioctl_numbers() -> TestResult {
        // Pinned Linux values from include/uapi/linux/gpio.h.
        if GPIO_GET_CHIPINFO_IOCTL != 0x8044_b401
            || GPIO_V2_GET_LINEINFO_IOCTL != 0xc0f0_b405
            || GPIO_V2_GET_LINE_IOCTL != 0xc1f0_b407
            || GPIO_V2_LINE_SET_CONFIG_IOCTL != 0xc0b0_b40d
            || GPIO_V2_LINE_GET_VALUES_IOCTL != 0xc010_b40e
            || GPIO_V2_LINE_SET_VALUES_IOCTL != 0xc010_b40f
        {
            return TestResult::Fail("gpio ioctl numbers differ from Linux");
        }
        if GPIO_V2_LINE_INFO_SIZE != 240
            || GPIO_V2_LINE_CONFIG_SIZE != 176
            || GPIO_V2_LINE_REQUEST_SIZE != 496
        {
            return TestResult::Fail("gpio v2 struct sizes differ from Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-gpio", smoke_gpio_chardev_ioctl_numbers);

    fn smoke_gpio_chardev_flag_validation() -> TestResult {
        use line_flags as f;
        let ok = [
            0,
            f::INPUT | f::EDGE_RISING | f::BIAS_PULL_UP,
            f::OUTPUT | f::OPEN_DRAIN | f::ACTIVE_LOW,
            f::INPUT | f::EVENT_CLOCK_REALTIME,
        ];
        let bad = [
            f::USED,
            1 << 13,
            f::INPUT | f::OUTPUT,
            f::OUTPUT | f::EDGE_FALLING,
            f::EDGE_RISING,
            f::INPUT | f::OPEN_SOURCE,
            f::OUTPUT | f::OPEN_DRAIN | f::OPEN_SOURCE,
            f::INPUT | f::BIAS_PULL_UP | f::BIAS_DISABLED,
            f::INPUT | f::EVENT_CLOCK_REALTIME | f::EVENT_CLOCK_HTE,
        ];
        if ok.iter().any(|&v| validate_line_flags(v).is_err())
            || bad.iter().any(|&v| validate_line_flags(v).is_ok())
        {
            return TestResult::Fail("gpio line-flag validation differs from gpiolib");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-gpio", smoke_gpio_chardev_flag_validation);

    fn smoke_gpio_chardev_request_decode() -> TestResult {
        let mut buf = [0u8; GPIO_V2_LINE_REQUEST_SIZE];
        // offsets [3, 17], consumer "test", INPUT|EDGE_BOTH-ish flags.
        buf[0..4].copy_from_slice(&3u32.to_le_bytes());
        buf[4..8].copy_from_slice(&17u32.to_le_bytes());
        let flags = line_flags::INPUT | line_flags::EDGE_RISING | line_flags::EDGE_FALLING;
        buf[request_off::CONFIG..request_off::CONFIG + 8].copy_from_slice(&flags.to_le_bytes());
        buf[request_off::NUM_LINES..request_off::NUM_LINES + 4]
            .copy_from_slice(&2u32.to_le_bytes());
        let req = match decode_line_request(&buf, 54) {
            Ok(r) => r,
            Err(_) => return TestResult::Fail("valid gpio line request refused"),
        };
        if req.num_lines != 2 || req.flags != flags || request_offset(&buf, 1) != 17 {
            return TestResult::Fail("gpio line request decoded wrong");
        }
        // Offset past the chip, duplicate offset, zero lines: refuse.
        if decode_line_request(&buf, 17).is_ok() {
            return TestResult::Fail("offset == chip_lines accepted");
        }
        buf[4..8].copy_from_slice(&3u32.to_le_bytes());
        if decode_line_request(&buf, 54).is_ok() {
            return TestResult::Fail("duplicate offset accepted");
        }
        buf[request_off::NUM_LINES..request_off::NUM_LINES + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        if decode_line_request(&buf, 54).is_ok() {
            return TestResult::Fail("zero-line request accepted");
        }
        if decode_line_request(&buf[..100], 54) != Err(ChardevError::ShortBuffer) {
            return TestResult::Fail("short request buffer not refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-gpio", smoke_gpio_chardev_request_decode);

    fn smoke_gpio_chardev_chip_info_and_values() -> TestResult {
        let mut out = [0xffu8; GPIOCHIP_INFO_SIZE];
        if encode_chip_info("gpiochip0", "pinctrl-bcm2835", 54, &mut out).is_err()
            || &out[..9] != b"gpiochip0"
            || out[9] != 0
            || &out[32..47] != b"pinctrl-bcm2835"
            || rd_u32(&out, 64) != 54
        {
            return TestResult::Fail("gpiochip_info encoding wrong");
        }
        let mut v = [0u8; GPIO_V2_LINE_VALUES_SIZE];
        if encode_line_values(0b1010, 0b1111, &mut v).is_err()
            || decode_line_values(&v) != Ok((0b1010, 0b1111))
        {
            return TestResult::Fail("gpio_v2_line_values round-trip wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-gpio", smoke_gpio_chardev_chip_info_and_values);
}

/// gpiochip v2 line-request validation: an empty request and a request
/// wider than the chip are refused, edge detection on an output line is
/// refused, and debounce without edge detection is refused instead of being
/// silently dropped by the controller trait.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpioLineRequestInput {
    /// line count.
    pub line_count: u32,
    /// chip lines.
    pub chip_lines: u32,
    /// debounce us.
    pub debounce_us: u32,
    /// edge events.
    pub edge_events: bool,
    /// output.
    pub output: bool,
}

/// Outcome of the line-request validation decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpioLineRequestDecision {
    /// Accept.
    Accept,
    /// RefuseEmpty.
    RefuseEmpty,
    /// RefuseRange.
    RefuseRange,
    /// RefuseEdgeOnOutput.
    RefuseEdgeOnOutput,
    /// RefuseDebounceWithoutEdge.
    RefuseDebounceWithoutEdge,
}

/// Decide the gpio line request outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_gpio_line_request(input: GpioLineRequestInput) -> GpioLineRequestDecision {
    if input.line_count == 0 {
        return GpioLineRequestDecision::RefuseEmpty;
    }
    if input.line_count > input.chip_lines {
        return GpioLineRequestDecision::RefuseRange;
    }
    if input.edge_events && input.output {
        return GpioLineRequestDecision::RefuseEdgeOnOutput;
    }
    if input.debounce_us > 0 && !input.edge_events {
        return GpioLineRequestDecision::RefuseDebounceWithoutEdge;
    }
    GpioLineRequestDecision::Accept
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn gpio_line_request_decision_code(decision: GpioLineRequestDecision) -> u32 {
    match decision {
        GpioLineRequestDecision::Accept => 0,
        GpioLineRequestDecision::RefuseEmpty => 1,
        GpioLineRequestDecision::RefuseRange => 2,
        GpioLineRequestDecision::RefuseEdgeOnOutput => 3,
        GpioLineRequestDecision::RefuseDebounceWithoutEdge => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn gpio_line_request_is_refusal(decision: GpioLineRequestDecision) -> bool {
    matches!(
        decision,
        GpioLineRequestDecision::RefuseEmpty
            | GpioLineRequestDecision::RefuseRange
            | GpioLineRequestDecision::RefuseEdgeOnOutput
            | GpioLineRequestDecision::RefuseDebounceWithoutEdge
    )
}

#[cfg(feature = "kernel-test")]
mod gpio_line_request_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_gpio_line_request_wave3700() -> TestResult {
        if decide_gpio_line_request(GpioLineRequestInput {
            line_count: 0,
            chip_lines: 32,
            debounce_us: 0,
            edge_events: false,
            output: false,
        }) != GpioLineRequestDecision::RefuseEmpty
        {
            return TestResult::Fail("gpio-line-request decision wrong");
        }
        if decide_gpio_line_request(GpioLineRequestInput {
            line_count: 33,
            chip_lines: 32,
            debounce_us: 0,
            edge_events: false,
            output: false,
        }) != GpioLineRequestDecision::RefuseRange
        {
            return TestResult::Fail("gpio-line-request decision wrong");
        }
        if decide_gpio_line_request(GpioLineRequestInput {
            line_count: 1,
            chip_lines: 32,
            debounce_us: 0,
            edge_events: true,
            output: true,
        }) != GpioLineRequestDecision::RefuseEdgeOnOutput
        {
            return TestResult::Fail("gpio-line-request decision wrong");
        }
        if decide_gpio_line_request(GpioLineRequestInput {
            line_count: 1,
            chip_lines: 32,
            debounce_us: 100,
            edge_events: false,
            output: false,
        }) != GpioLineRequestDecision::RefuseDebounceWithoutEdge
        {
            return TestResult::Fail("gpio-line-request decision wrong");
        }
        if decide_gpio_line_request(GpioLineRequestInput {
            line_count: 4,
            chip_lines: 32,
            debounce_us: 100,
            edge_events: true,
            output: false,
        }) != GpioLineRequestDecision::Accept
        {
            return TestResult::Fail("gpio-line-request decision wrong");
        }
        if gpio_line_request_decision_code(GpioLineRequestDecision::Accept) != 0 {
            return TestResult::Fail("gpio-line-request decision code wrong");
        }
        if !gpio_line_request_is_refusal(GpioLineRequestDecision::RefuseEmpty) {
            return TestResult::Fail("gpio-line-request refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpio/src", smoke_gpio_line_request_wave3700);
}
