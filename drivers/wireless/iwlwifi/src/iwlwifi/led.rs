// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The radio LED (B21): Linux mvm/led.c and mld/led.c. Built in, each radio
//! registers one on/off LED class device `phyN-led` (`led_mode` default:
//! `IWL_LED_RF_STATE`) whose default trigger is mac80211's `phyNradio`: on
//! while the device is started, off when it stops (`ieee80211_led_radio`).
//! NARF's LED class has no radio trigger, so the driver applies it while it
//! is still selected; a user trigger, or a brightness write of 0
//! (`brightness_store` -> `led_trigger_remove`), replaces it. A brightness
//! change reaches the device as `LEDS_CMD` (mvm with `LED_CMD_SUPPORT`, mld
//! always; only with running firmware) or, on mvm without it, the
//! `CSR_LED_REG` register.
use alloc::{format, string::String};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_drivers_leds::{class::LedDevice, Trigger};
use narf_lib::sync::IrqSafeSpinLock;

/// `WIDE_ID(LONG_GROUP, LEDS_CMD)`.
pub(in crate::iwlwifi) const LEDS_CMD: (u8, u8) = (1, 0x48);
/// `IWL_UCODE_TLV_CAPA_LED_CMD_SUPPORT`.
pub(in crate::iwlwifi) const LED_CMD_SUPPORT: usize = 88;
/// `CSR_LED_REG`, `CSR_LED_REG_TURN_ON`, `CSR_LED_REG_TURN_OFF`.
pub(in crate::iwlwifi) const CSR_LED_REG: u32 = 0x094;
pub(in crate::iwlwifi) const CSR_LED_REG_TURN_ON: u32 = 0x60;
pub(in crate::iwlwifi) const CSR_LED_REG_TURN_OFF: u32 = 0x20;

/// `struct iwl_led_cmd` (LEDS_CMD_API_S_VER_2).
pub(in crate::iwlwifi) fn command(on: bool) -> [u8; 4] {
    u32::from(on).to_le_bytes()
}

/// One radio's `led_classdev` (max_brightness 1).
#[derive(Debug)]
pub(in crate::iwlwifi) struct Led {
    name: String,
    brightness: AtomicU32,
    trigger: IrqSafeSpinLock<Trigger>,
    /// mac80211's `phyNradio` default trigger is still selected.
    radio_trigger: AtomicBool,
    /// A brightness change not yet given to the device
    /// (`brightness_set`).
    pending: AtomicBool,
}

impl Led {
    /// `iwl_m{vm,ld}_leds_init`: `"%s-led"` of the wiphy name.
    pub(in crate::iwlwifi) fn new(wiphy_index: u32) -> Self {
        Self {
            name: format!("phy{wiphy_index}-led"),
            brightness: AtomicU32::new(0),
            trigger: IrqSafeSpinLock::new(Trigger::None),
            radio_trigger: AtomicBool::new(true),
            pending: AtomicBool::new(false),
        }
    }
    pub(in crate::iwlwifi) fn name(&self) -> &str {
        &self.name
    }
    pub(in crate::iwlwifi) fn on(&self) -> bool {
        self.brightness.load(Ordering::Acquire) > 0
    }
    fn set(&self, level: u32) {
        self.brightness.store(level.min(1), Ordering::Release);
        self.pending.store(true, Ordering::Release);
    }
    /// `ieee80211_led_radio` through the default trigger.
    pub(in crate::iwlwifi) fn radio(&self, enabled: bool) {
        if self.radio_trigger.load(Ordering::Acquire) {
            self.set(u32::from(enabled));
        }
    }
    /// The device needs the current state again (firmware restart:
    /// `iwl_mvm_leds_sync`, `iwl_mld_led_config_fw`).
    pub(in crate::iwlwifi) fn resync(&self) {
        self.pending.store(true, Ordering::Release);
    }
    /// The brightness to give the device, once per change.
    pub(in crate::iwlwifi) fn take_pending(&self) -> Option<bool> {
        self.pending
            .swap(false, Ordering::AcqRel)
            .then(|| self.on())
    }
    pub(in crate::iwlwifi) fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }
}

impl LedDevice for Led {
    fn name(&self) -> &str {
        &self.name
    }
    fn max_brightness(&self) -> u32 {
        1
    }
    fn brightness(&self) -> u32 {
        self.brightness.load(Ordering::Acquire)
    }
    fn set_brightness(&self, level: u32) {
        if level == 0 {
            self.radio_trigger.store(false, Ordering::Release);
        }
        self.set(level);
    }
    fn current_trigger(&self) -> Trigger {
        self.trigger.lock().clone()
    }
    fn set_trigger(&self, trigger: Trigger) {
        self.radio_trigger.store(false, Ordering::Release);
        *self.trigger.lock() = trigger;
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "led_tests.rs"]
mod tests;
