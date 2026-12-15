// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The pattern maths (pure, testable in both builds).
//!
//! Linux ref: `drivers/leds/trigger/ledtrig-pattern.c` —
//! `pattern_trig_store_patterns_string` (parsing),
//! `pattern_trig_compute_brightness` (the gradient) and
//! `pattern_trig_timer_function` (step order, zero-duration steps,
//! repeat accounting). Linux advances a timer step by step; NARF's
//! engine instead asks for the level at an elapsed time, so the
//! position inside the pattern is derived from `elapsed_ms`.

/// Longest `pattern` value accepted (characters).
pub const MAX_PATTERN_LEN: usize = 1024;

/// A step shorter than this is a jump, not a gradient (Linux
/// `UPDATE_INTERVAL`).
pub const GRADIENT_MIN_MS: u32 = 50;

/// One `(brightness, duration_ms)` step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Target brightness (clamped to the LED's maximum when played).
    pub brightness: u32,
    /// How long the step lasts, in milliseconds.
    pub duration_ms: u32,
}

/// Iterate the steps of a pattern string, or `None` if any token is
/// not a number or a brightness has no duration.
fn steps(pattern: &str) -> impl Iterator<Item = Option<Step>> + '_ {
    let mut tokens = pattern.split_ascii_whitespace();
    core::iter::from_fn(move || {
        let b = tokens.next()?;
        let step = match (b.parse::<u32>(), tokens.next().map(str::parse::<u32>)) {
            (Ok(brightness), Some(Ok(duration_ms))) => Some(Step {
                brightness,
                duration_ms,
            }),
            _ => None,
        };
        Some(step)
    })
}

/// Whether `pattern` is acceptable: at most [`MAX_PATTERN_LEN`]
/// characters of whole `brightness duration` pairs, at least one
/// pair, and a non-zero total duration (a pattern that never
/// advances is refused, as Linux refuses an empty one).
pub fn valid_pattern(pattern: &str) -> bool {
    if pattern.len() > MAX_PATTERN_LEN {
        return false;
    }
    let mut total: u64 = 0;
    let mut count = 0usize;
    for step in steps(pattern) {
        let Some(step) = step else {
            return false;
        };
        total += u64::from(step.duration_ms);
        count += 1;
    }
    count > 0 && total > 0
}

/// Parse `repeat`: `-1` (forever) or a positive count. Linux
/// `repeat_store` refuses 0 and anything below -1.
pub fn parse_repeat(s: &str) -> Option<i32> {
    match s.trim().parse::<i32>() {
        Ok(-1) => Some(-1),
        Ok(n) if n > 0 => Some(n),
        _ => None,
    }
}

/// The level the pattern sets after `elapsed_ms` of play, clamped to
/// `max`. `repeat` is `-1` for forever or the number of plays. An
/// invalid pattern computes dark.
pub fn brightness(pattern: &str, repeat: i32, max: u32, elapsed_ms: u32) -> u32 {
    if !valid_pattern(pattern) {
        return 0;
    }
    let period: u64 = steps(pattern)
        .flatten()
        .map(|s| u64::from(s.duration_ms))
        .sum();
    let mut t = u64::from(elapsed_ms);
    if repeat > 0 {
        let end = period * repeat as u64;
        if t >= end {
            // Finished: hold the level the last cycle ended on.
            t = end - 1;
        }
    }
    let t = t % period;
    let n = steps(pattern).count();
    let mut start: u64 = 0;
    for (i, step) in steps(pattern).flatten().enumerate() {
        let end = start + u64::from(step.duration_ms);
        if t < end {
            let next = steps(pattern)
                .flatten()
                .nth((i + 1) % n)
                .unwrap_or(step)
                .brightness;
            let level = if step.duration_ms < GRADIENT_MIN_MS || next == step.brightness {
                step.brightness
            } else {
                let offset = t - start;
                let span = u64::from(step.duration_ms);
                let (a, b) = (u64::from(step.brightness), u64::from(next));
                if b > a {
                    (a + (b - a) * offset / span) as u32
                } else {
                    (a - (a - b) * offset / span) as u32
                }
            };
            return level.min(max);
        }
        start = end;
    }
    0
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn parses_and_validates() {
        assert!(valid_pattern("0 1000 255 1000"));
        assert!(valid_pattern("255 500 0 0"));
        assert!(!valid_pattern(""));
        assert!(!valid_pattern("255"));
        assert!(!valid_pattern("255 x"));
        assert!(!valid_pattern("255 0 0 0"));
        assert_eq!(parse_repeat("-1"), Some(-1));
        assert_eq!(parse_repeat("3\n"), Some(3));
        assert_eq!(parse_repeat("0"), None);
        assert_eq!(parse_repeat("-2"), None);
    }

    #[test]
    fn gradients_and_jumps() {
        // Ramp 0 -> 200 over 1 s, then 200 -> 0 over 1 s.
        let p = "0 1000 200 1000";
        assert_eq!(brightness(p, -1, 255, 0), 0);
        assert_eq!(brightness(p, -1, 255, 500), 100);
        assert_eq!(brightness(p, -1, 255, 1000), 200);
        assert_eq!(brightness(p, -1, 255, 1500), 100);
        assert_eq!(brightness(p, -1, 255, 2000), 0);
        // Equal neighbours: square wave.
        let sq = "255 500 255 0 0 500 0 0";
        assert_eq!(brightness(sq, -1, 255, 100), 255);
        assert_eq!(brightness(sq, -1, 255, 600), 0);
        // Clamped to max.
        assert_eq!(brightness(sq, -1, 1, 100), 1);
    }

    #[test]
    fn repeat_holds_the_final_level() {
        let p = "255 300 255 0 0 300 0 0";
        assert_eq!(brightness(p, 1, 255, 100), 255);
        assert_eq!(brightness(p, 1, 255, 400), 0);
        // After one play: hold the end of the last cycle (still 0).
        assert_eq!(brightness(p, 1, 255, 5000), 0);
        // Forever keeps cycling.
        assert_eq!(brightness(p, -1, 255, 5000 + 100 - 5000 % 600), 255);
    }
}
