// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! The level maths for `ledtrig-narf`'s triggers.
//!
//! Every function maps (attributes, `max`, `elapsed_ms`) to a
//! brightness in `0..=max` with integer arithmetic only, so it runs
//! unchanged in the kernel and in host unit tests. `elapsed_ms` is
//! the time since the trigger was installed on the LED or one of its
//! attributes was last written.

/// Shortest and longest `period` for `breathe` and `lighthouse` (ms).
pub const PERIOD_MIN_MS: u32 = 500;
/// See [`PERIOD_MIN_MS`].
pub const PERIOD_MAX_MS: u32 = 60_000;
/// Deepest `candle` flicker, as a percent of brightness.
pub const DEPTH_MAX: u32 = 90;
/// Longest `morse` message, in bytes.
pub const MORSE_MAX_LEN: usize = 64;
/// Shortest `morse` dot: the engine ticks every 100 ms.
pub const UNIT_MIN_MS: u32 = 100;
/// Longest `morse` dot.
pub const UNIT_MAX_MS: u32 = 2_000;
/// Longest `pomodoro` session, in minutes.
pub const MINUTES_MAX: u32 = 240;

/// Parse a decimal attribute value within `lo..=hi`.
pub fn parse_in(value: &str, lo: u32, hi: u32) -> Option<u32> {
    let v: u32 = value.trim().parse().ok()?;
    (lo..=hi).contains(&v).then_some(v)
}

/// Scale `max` by `num / den` without overflow.
fn scale(max: u32, num: u64, den: u64) -> u32 {
    if den == 0 {
        return 0;
    }
    (u64::from(max) * num / den) as u32
}

// ── breathe ────────────────────────────────────────────────────────

/// `breathe`: rise and fall once per `period_ms` along a smoothstep
/// curve, squared so the LED lingers near dark and swells through the
/// middle the way a sleeping laptop's light does.
pub fn breathe(period_ms: u32, max: u32, elapsed_ms: u32) -> u32 {
    let period = period_ms.max(2);
    let phase = elapsed_ms % period;
    let half = period / 2;
    // Triangle wave in 0..=1000.
    let x: u64 = if phase < half {
        u64::from(phase) * 1000 / u64::from(half)
    } else {
        u64::from(period - phase) * 1000 / u64::from(period - half)
    };
    // Smoothstep x²(3 − 2x), scaled to 0..=1000.
    let s = x * x * (3000 - 2 * x) / 1_000_000;
    // Perceptual squaring.
    let g = s * s / 1000;
    scale(max, g, 1000)
}

// ── candle ─────────────────────────────────────────────────────────

/// SplitMix64: a small, well-mixed hash for deterministic flicker.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// How many percent the flame dims in 100 ms slot `slot` of LED
/// `led`: mostly a small random dip up to `depth`, with roughly one
/// slot in 40 a gust that dips it twice as hard.
fn candle_dip(led: u64, slot: u32, depth: u32) -> u32 {
    let h = mix(led.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ u64::from(slot));
    let dip = (h % u64::from(depth + 1)) as u32;
    if (h >> 40) % 40 == 0 {
        (depth * 2).min(DEPTH_MAX)
    } else {
        dip
    }
}

/// `candle`: an irregular flame flicker. Each 100 ms slot blends its
/// own dip with the previous slot's so the flame wavers rather than
/// strobes; `led` seeds the sequence so neighbouring LEDs differ.
pub fn candle(depth: u32, led: u64, max: u32, elapsed_ms: u32) -> u32 {
    let depth = depth.min(DEPTH_MAX);
    let slot = elapsed_ms / 100;
    let now = candle_dip(led, slot, depth);
    let prev = candle_dip(led, slot.wrapping_sub(1), depth);
    let dip = (2 * now + prev) / 3;
    scale(max, u64::from(100 - dip), 100)
}

// ── morse ──────────────────────────────────────────────────────────

/// International Morse code for one character, or `None` when it has
/// none we send.
fn morse_code(c: u8) -> Option<&'static str> {
    Some(match c.to_ascii_uppercase() {
        b'A' => ".-",
        b'B' => "-...",
        b'C' => "-.-.",
        b'D' => "-..",
        b'E' => ".",
        b'F' => "..-.",
        b'G' => "--.",
        b'H' => "....",
        b'I' => "..",
        b'J' => ".---",
        b'K' => "-.-",
        b'L' => ".-..",
        b'M' => "--",
        b'N' => "-.",
        b'O' => "---",
        b'P' => ".--.",
        b'Q' => "--.-",
        b'R' => ".-.",
        b'S' => "...",
        b'T' => "-",
        b'U' => "..-",
        b'V' => "...-",
        b'W' => ".--",
        b'X' => "-..-",
        b'Y' => "-.--",
        b'Z' => "--..",
        b'0' => "-----",
        b'1' => ".----",
        b'2' => "..---",
        b'3' => "...--",
        b'4' => "....-",
        b'5' => ".....",
        b'6' => "-....",
        b'7' => "--...",
        b'8' => "---..",
        b'9' => "----.",
        b'.' => ".-.-.-",
        b',' => "--..--",
        b'?' => "..--..",
        b'/' => "-..-.",
        b'=' => "-...-",
        b'-' => "-....-",
        _ => return None,
    })
}

/// Whether `message` can be sent: 1 to [`MORSE_MAX_LEN`] bytes of
/// characters [`morse_code`] knows and spaces, with at least one
/// character.
pub fn valid_morse(message: &str) -> bool {
    let m = message.trim_end();
    !m.is_empty()
        && m.len() <= MORSE_MAX_LEN
        && m.bytes().all(|c| c == b' ' || morse_code(c).is_some())
        && m.bytes().any(|c| c != b' ')
}

/// Walk `message` as (on, units) spans: a dot is 1 unit on, a dash 3,
/// with 1 unit off between elements, 3 between letters and 7 between
/// words and after the last word (before the message repeats). Runs
/// of spaces count as one word gap. `f` returns `false` to stop.
fn for_each_span(message: &str, mut f: impl FnMut(bool, u32) -> bool) {
    for word in message.split(' ').filter(|w| !w.is_empty()) {
        let bytes = word.as_bytes();
        for (ci, &c) in bytes.iter().enumerate() {
            let Some(code) = morse_code(c) else { continue };
            let elems = code.as_bytes();
            for (ei, &e) in elems.iter().enumerate() {
                if !f(true, if e == b'-' { 3 } else { 1 }) {
                    return;
                }
                let gap = if ei + 1 < elems.len() {
                    1
                } else if ci + 1 < bytes.len() {
                    3
                } else {
                    7
                };
                if !f(false, gap) {
                    return;
                }
            }
        }
    }
}

/// `morse`: whether the LED is lit `elapsed_ms` into `message`, sent
/// at `unit_ms` per dot and repeated forever.
pub fn morse_lit(message: &str, unit_ms: u32, elapsed_ms: u32) -> bool {
    let mut total = 0u32;
    for_each_span(message, |_, u| {
        total += u;
        true
    });
    if total == 0 || unit_ms == 0 {
        return false;
    }
    let mut at = (elapsed_ms / unit_ms) % total;
    let mut lit = false;
    for_each_span(message, |on, u| {
        if at < u {
            lit = on;
            false
        } else {
            at -= u;
            true
        }
    });
    lit
}

/// `morse` brightness: full while a dot or dash is lit.
pub fn morse(message: &str, unit_ms: u32, max: u32, elapsed_ms: u32) -> u32 {
    if morse_lit(message, unit_ms, elapsed_ms) {
        max
    } else {
        0
    }
}

// ── pomodoro ───────────────────────────────────────────────────────

/// `pomodoro`: full at the start of a `minutes` session, dimming
/// linearly to a tenth of `max` as it runs out; once it has, a quick
/// double blink every two seconds until the session restarts.
pub fn pomodoro(minutes: u32, max: u32, elapsed_ms: u32) -> u32 {
    let total = u64::from(minutes.max(1)) * 60_000;
    let t = u64::from(elapsed_ms);
    if t < total {
        let dimmed = scale(max, 9 * t, 10 * total);
        return max - dimmed;
    }
    let p = (t - total) % 2000;
    if p < 200 || (400..600).contains(&p) {
        max
    } else {
        0
    }
}

// ── lighthouse ─────────────────────────────────────────────────────

/// `lighthouse`: a low glow (a twentieth of `max`) with a bright beam
/// sweeping past once per `period_ms`. The beam takes a sixth of the
/// period (at least 300 ms) and has soft shoulders, so it swells,
/// peaks and fades rather than switching.
pub fn lighthouse(period_ms: u32, max: u32, elapsed_ms: u32) -> u32 {
    let period = period_ms.max(1);
    let glow = max / 20;
    let width = (period / 6).max(300).min(period);
    let phase = elapsed_ms % period;
    if phase >= width {
        return glow;
    }
    // x in −1000..=1000 across the beam; bell = 1 − x², squared.
    let x = i64::from(phase) * 2000 / i64::from(width) - 1000;
    let bell = (1000 - x * x / 1000).max(0) as u64;
    let b = bell * bell / 1000;
    glow + scale(max - glow, b, 1000)
}

#[cfg(test)]
mod host_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn breathe_shape() {
        assert_eq!(breathe(4000, 255, 0), 0);
        assert_eq!(breathe(4000, 255, 2000), 255);
        assert_eq!(breathe(4000, 255, 4000), 0);
        // Rising: monotone through the first half.
        let mut last = 0;
        for t in (0..=2000).step_by(100) {
            let b = breathe(4000, 255, t);
            assert!(b >= last, "not monotone at {t}");
            last = b;
        }
        // Lingers near dark: a quarter of the way up is well under half.
        assert!(breathe(4000, 255, 1000) < 128);
    }

    #[test]
    fn candle_flickers_within_depth() {
        let mut seen_low = false;
        let mut seen_high = false;
        for t in (0..60_000).step_by(100) {
            let b = candle(35, 7, 255, t);
            assert!(b <= 255);
            assert!(b >= 255 * (100 - 70) / 100, "below a gust at {t}: {b}");
            seen_low |= b < 200;
            seen_high |= b > 240;
        }
        assert!(seen_low && seen_high);
        assert_ne!(
            (0..50)
                .map(|s| candle(35, 1, 255, s * 100))
                .collect::<Vec<_>>(),
            (0..50)
                .map(|s| candle(35, 2, 255, s * 100))
                .collect::<Vec<_>>()
        );
        assert_eq!(candle(0, 3, 255, 12_300), 255);
    }

    #[test]
    fn morse_sos_timing() {
        // S = ... (1 on 1 off ×3, last gap 3), O = --- (3 on), S, word gap 7.
        let lit: Vec<bool> = (0..34).map(|u| morse_lit("SOS", 100, u * 100)).collect();
        let want = "1010100011101110111000101010000000";
        let want: Vec<bool> = want.bytes().map(|b| b == b'1').collect();
        assert_eq!(lit, want);
        // Repeats.
        assert!(morse_lit("SOS", 100, 3400));
        assert!(valid_morse("sos") && valid_morse("HI THERE 73"));
        assert!(!valid_morse("") && !valid_morse("   ") && !valid_morse("é"));
    }

    #[test]
    fn pomodoro_dims_then_alarms() {
        assert_eq!(pomodoro(1, 255, 0), 255);
        let mid = pomodoro(1, 255, 30_000);
        assert!((140..=145).contains(&mid), "{mid}");
        assert!(pomodoro(1, 255, 59_900) >= 25);
        assert_eq!(pomodoro(1, 255, 60_000), 255);
        assert_eq!(pomodoro(1, 255, 60_300), 0);
        assert_eq!(pomodoro(1, 255, 60_500), 255);
        assert_eq!(pomodoro(1, 255, 61_000), 0);
        assert_eq!(pomodoro(1, 255, 62_000), 255);
    }

    #[test]
    fn lighthouse_beam() {
        assert_eq!(lighthouse(6000, 255, 3000), 12);
        let peak = lighthouse(6000, 255, 500);
        assert_eq!(peak, 255);
        assert!(lighthouse(6000, 255, 250) > 12 && lighthouse(6000, 255, 250) < 255);
        assert_eq!(lighthouse(6000, 255, 6500), peak);
    }

    #[test]
    fn parse_bounds() {
        assert_eq!(parse_in("4000\n", PERIOD_MIN_MS, PERIOD_MAX_MS), Some(4000));
        assert_eq!(parse_in("100", PERIOD_MIN_MS, PERIOD_MAX_MS), None);
        assert_eq!(parse_in("-1", 0, 10), None);
    }
}
