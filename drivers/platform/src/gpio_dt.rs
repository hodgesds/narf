// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DT GPIO specifier decode (issue #1049).
//!
//! SoC GPIO is absent and pinctrl is uncomposed codecs. The
//! consumer-side specifier format is standard: pin plus flags.
//! Decoding it with contradiction checks (open-drain and
//! open-source together, pull-up and pull-down together) is
//! the piece every GPIO consumer shares.

/// DT GPIO specifier flags word (pin carried separately).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpioSpecifier {
    /// Pin number within the controller (bits 15:0).
    pub pin: u32,
    /// Active low (bit 16, `GPIO_ACTIVE_LOW`).
    pub gpio_active_low: bool,
    /// Single-ended (bit 17, `GPIO_SINGLE_ENDED`).
    pub gpio_single_ended: bool,
    /// Open drain (bit 18, `GPIO_OPEN_DRAIN`).
    pub gpio_open_drain: bool,
    /// Open source (bit 19, `GPIO_OPEN_SOURCE`).
    pub gpio_open_source: bool,
    /// Pull up (bit 20, `GPIO_PULL_UP`).
    pub gpio_pull_up: bool,
    /// Pull down (bit 21, `GPIO_PULL_DOWN`).
    pub gpio_pull_down: bool,
    /// Pull disable (bit 22, `GPIO_PULL_DISABLE`).
    pub gpio_pull_disable: bool,
}

/// Active low.
pub const GPIO_ACTIVE_LOW: u32 = 1 << 16;

/// Single-ended.
pub const GPIO_SINGLE_ENDED: u32 = 1 << 17;

/// Open drain.
pub const GPIO_OPEN_DRAIN: u32 = 1 << 18;

/// Open source.
pub const GPIO_OPEN_SOURCE: u32 = 1 << 19;

/// Pull up.
pub const GPIO_PULL_UP: u32 = 1 << 20;

/// Pull down.
pub const GPIO_PULL_DOWN: u32 = 1 << 21;

/// Pull disable.
pub const GPIO_PULL_DISABLE: u32 = 1 << 22;

impl GpioSpecifier {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.pin >= (1u32 << 16) {
            return None;
        }
        Some(
            self.pin
                | if self.gpio_active_low {
                    GPIO_ACTIVE_LOW
                } else {
                    0
                }
                | if self.gpio_single_ended {
                    GPIO_SINGLE_ENDED
                } else {
                    0
                }
                | if self.gpio_open_drain {
                    GPIO_OPEN_DRAIN
                } else {
                    0
                }
                | if self.gpio_open_source {
                    GPIO_OPEN_SOURCE
                } else {
                    0
                }
                | if self.gpio_pull_up { GPIO_PULL_UP } else { 0 }
                | if self.gpio_pull_down {
                    GPIO_PULL_DOWN
                } else {
                    0
                }
                | if self.gpio_pull_disable {
                    GPIO_PULL_DISABLE
                } else {
                    0
                },
        )
    }

    /// Decode a hardware word. Reserved bits are ignored on
    /// read (forward compatibility); fields are extracted at
    /// their documented positions.
    pub fn decode(word: u32) -> Self {
        Self {
            pin: (word & 0xffff),
            gpio_active_low: word & GPIO_ACTIVE_LOW != 0,
            gpio_single_ended: word & GPIO_SINGLE_ENDED != 0,
            gpio_open_drain: word & GPIO_OPEN_DRAIN != 0,
            gpio_open_source: word & GPIO_OPEN_SOURCE != 0,
            gpio_pull_up: word & GPIO_PULL_UP != 0,
            gpio_pull_down: word & GPIO_PULL_DOWN != 0,
            gpio_pull_disable: word & GPIO_PULL_DISABLE != 0,
        }
    }

    /// Contradictory flag combinations refuse: a pin cannot be
    /// both open-drain and open-source, nor pulled both ways.
    pub fn validate(&self) -> Result<(), GpioError> {
        if self.gpio_open_drain && self.gpio_open_source {
            return Err(GpioError::ContradictoryDrive);
        }
        let pulls =
            self.gpio_pull_up as u32 + self.gpio_pull_down as u32 + self.gpio_pull_disable as u32;
        if pulls > 1 {
            return Err(GpioError::ContradictoryPull);
        }
        Ok(())
    }

    /// Logical level for a physical pin reading, honouring
    /// active-low.
    pub fn logical_level(&self, physical_high: bool) -> bool {
        physical_high != self.gpio_active_low
    }

    /// Physical level to drive for a logical value.
    pub fn physical_level(&self, logical_high: bool) -> bool {
        logical_high != self.gpio_active_low
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> GpioSpecifier {
        GpioSpecifier {
            pin: 17,
            gpio_active_low: true,
            gpio_single_ended: true,
            gpio_open_drain: true,
            gpio_open_source: true,
            gpio_pull_up: true,
            gpio_pull_down: true,
            gpio_pull_disable: true,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(GpioSpecifier::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.pin = 1 << 16;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = GpioSpecifier::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn validation_and_levels() {
        let mut g = sample();
        g.gpio_open_drain = false;
        g.gpio_open_source = false;
        g.gpio_pull_up = false;
        g.gpio_pull_down = false;
        g.gpio_pull_disable = false;
        assert_eq!(g.validate(), Ok(()));
        g.gpio_open_drain = true;
        g.gpio_open_source = true;
        assert_eq!(g.validate(), Err(GpioError::ContradictoryDrive));
        g.gpio_open_drain = false;
        g.gpio_open_source = false;
        g.gpio_pull_up = true;
        g.gpio_pull_down = true;
        assert_eq!(g.validate(), Err(GpioError::ContradictoryPull));
        g.gpio_active_low = true;
        assert!(g.logical_level(false));
        assert!(!g.physical_level(true));
    }
}

/// Why a GPIO specifier is refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpioError {
    ContradictoryDrive,
    ContradictoryPull,
}
