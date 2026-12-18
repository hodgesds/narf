// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Goodix GT9xx configuration block validation (Refs #2810).
//!
//! The GT9xx direct-I2C driver is a stub plus a dead codec: no
//! probe, no IRQ, no config, no firmware. Linux `goodix.c`
//! reads the config block, validates its checksum before
//! trusting a single field, and derives the touch geometry
//! (x/y maxima, touch count, trigger mode) from it; a config
//! with a bad checksum is either rejected or rewritten from
//! the firmware-supplied default, never parsed as-is.
//!
//! This module is the config codec + validation: checksum
//! verification, field decode, and the probe decisions derived
//! from a valid block (geometry, slot count, IRQ trigger).
//! The I2C probe wiring slice reads the block and calls this;
//! a corrupt config fails here, in a test, instead of
//! producing a touchpad with mirrored axes on hardware.

/// GT9xx config block length the codec validates. The full
/// register block is larger; the first 186 bytes carry the
/// checksum-covered configuration Linux validates.
pub const GT9XX_CONFIG_LEN: usize = 186;
/// Offset of the checksum byte within the config block.
pub const GT9XX_CHECKSUM_OFFSET: usize = GT9XX_CONFIG_LEN - 2;
/// Offset of the config-version byte.
pub const GT9XX_VERSION_OFFSET: usize = 0;

/// IRQ trigger mode from the config's trigger byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Gt9xxTrigger {
    /// Rising edge.
    Rising,
    /// Falling edge.
    Falling,
    /// Level, active low.
    LevelLow,
    /// Level, active high.
    LevelHigh,
}

/// Decoded GT9xx configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gt9xxConfig {
    /// Config version byte.
    pub version: u8,
    /// X coordinate maximum.
    pub x_max: u16,
    /// Y coordinate maximum.
    pub y_max: u16,
    /// Maximum simultaneous touches (1..=10 on GT9xx).
    pub max_touches: u8,
    /// IRQ trigger mode.
    pub trigger: Gt9xxTrigger,
    /// Whether the config requests the "switch" (touch-key)
    /// area be reported.
    pub touch_keys: bool,
}

/// Why a config block was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gt9xxConfigError {
    /// Block shorter than the checksum-covered length.
    TooShort {
        /// Length supplied.
        len: usize,
    },
    /// Checksum mismatch: block is corrupt or from another IC.
    BadChecksum {
        /// Checksum stored in the block.
        stored: u8,
        /// Checksum computed over the block.
        computed: u8,
    },
    /// Geometry fields are zero or implausible.
    BadGeometry,
    /// Touch count outside the GT9xx range.
    BadTouchCount {
        /// Count decoded.
        count: u8,
    },
}

/// GT9xx config checksum: two's-complement of the byte sum
/// over the block excluding the checksum and final byte, as
/// Linux `goodix_checksum_config` computes it. A valid block
/// sums (with its checksum byte) to zero modulo 256.
pub fn gt9xx_checksum(block: &[u8]) -> u8 {
    let sum: u32 = block[..GT9XX_CHECKSUM_OFFSET]
        .iter()
        .map(|b| *b as u32)
        .sum();
    (0u32.wrapping_sub(sum) & 0xff) as u8
}

/// Validate and decode a config block.
///
/// Field offsets follow the GT9xx config map as used by Linux:
/// x_max at 1..3, y_max at 3..5 (little-endian), touch count
/// in the low nibble of byte 5, trigger mode in the low two
/// bits of byte 6, touch-key enable in byte 7 bit 0.
pub fn decode_gt9xx_config(block: &[u8]) -> Result<Gt9xxConfig, Gt9xxConfigError> {
    if block.len() < GT9XX_CONFIG_LEN {
        return Err(Gt9xxConfigError::TooShort { len: block.len() });
    }
    let stored = block[GT9XX_CHECKSUM_OFFSET];
    let computed = gt9xx_checksum(block);
    if stored != computed {
        return Err(Gt9xxConfigError::BadChecksum { stored, computed });
    }
    let x_max = u16::from_le_bytes([block[1], block[2]]);
    let y_max = u16::from_le_bytes([block[3], block[4]]);
    if x_max == 0 || y_max == 0 {
        return Err(Gt9xxConfigError::BadGeometry);
    }
    let max_touches = block[5] & 0x0f;
    if max_touches == 0 || max_touches > 10 {
        return Err(Gt9xxConfigError::BadTouchCount { count: max_touches });
    }
    let trigger = match block[6] & 0x03 {
        0 => Gt9xxTrigger::Rising,
        1 => Gt9xxTrigger::Falling,
        2 => Gt9xxTrigger::LevelLow,
        _ => Gt9xxTrigger::LevelHigh,
    };
    Ok(Gt9xxConfig {
        version: block[GT9XX_VERSION_OFFSET],
        x_max,
        y_max,
        max_touches,
        trigger,
        touch_keys: block[7] & 0x01 != 0,
    })
}

/// Whether a config version is newer than the one currently
/// programmed, for the firmware-config update decision: equal
/// or older versions are not rewritten (rewriting config on
/// every probe wears the panel's config flash and risks a
/// brick on power loss mid-write).
pub const fn config_update_needed(current: u8, candidate: u8) -> bool {
    candidate > current
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_block() -> alloc::vec::Vec<u8> {
        let mut block = alloc::vec![0u8; GT9XX_CONFIG_LEN];
        block[0] = 0x42; // version
        block[1..3].copy_from_slice(&1080u16.to_le_bytes());
        block[3..5].copy_from_slice(&1920u16.to_le_bytes());
        block[5] = 10; // touches
        block[6] = 1; // falling edge
        block[7] = 1; // touch keys
        let checksum = gt9xx_checksum(&block);
        block[GT9XX_CHECKSUM_OFFSET] = checksum;
        block
    }

    #[test]
    fn valid_block_decodes() {
        let config = decode_gt9xx_config(&valid_block()).unwrap();
        assert_eq!(config.version, 0x42);
        assert_eq!(config.x_max, 1080);
        assert_eq!(config.y_max, 1920);
        assert_eq!(config.max_touches, 10);
        assert_eq!(config.trigger, Gt9xxTrigger::Falling);
        assert!(config.touch_keys);
    }

    #[test]
    fn corrupt_block_fails_checksum() {
        let mut block = valid_block();
        block[10] ^= 0xff;
        assert!(matches!(
            decode_gt9xx_config(&block),
            Err(Gt9xxConfigError::BadChecksum { .. })
        ));
    }

    #[test]
    fn short_block_rejected() {
        assert_eq!(
            decode_gt9xx_config(&[0u8; 10]),
            Err(Gt9xxConfigError::TooShort { len: 10 })
        );
    }

    #[test]
    fn bad_geometry_and_touch_count_rejected() {
        let mut block = valid_block();
        block[1] = 0;
        block[2] = 0;
        let checksum = gt9xx_checksum(&block);
        block[GT9XX_CHECKSUM_OFFSET] = checksum;
        assert_eq!(
            decode_gt9xx_config(&block),
            Err(Gt9xxConfigError::BadGeometry)
        );
        let mut block = valid_block();
        block[5] = 15;
        let checksum = gt9xx_checksum(&block);
        block[GT9XX_CHECKSUM_OFFSET] = checksum;
        assert_eq!(
            decode_gt9xx_config(&block),
            Err(Gt9xxConfigError::BadTouchCount { count: 15 })
        );
    }

    #[test]
    fn trigger_modes_decode() {
        for (bits, expected) in [
            (0, Gt9xxTrigger::Rising),
            (1, Gt9xxTrigger::Falling),
            (2, Gt9xxTrigger::LevelLow),
            (3, Gt9xxTrigger::LevelHigh),
        ] {
            let mut block = valid_block();
            block[6] = bits;
            let checksum = gt9xx_checksum(&block);
            block[GT9XX_CHECKSUM_OFFSET] = checksum;
            assert_eq!(decode_gt9xx_config(&block).unwrap().trigger, expected);
        }
    }

    #[test]
    fn config_update_only_when_newer() {
        assert!(config_update_needed(1, 2));
        assert!(!config_update_needed(2, 2));
        assert!(!config_update_needed(3, 2));
    }
}
