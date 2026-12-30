// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the ACP cards do before a system sleep: the sound core pauses their
//! streams, as `snd_pcm_suspend_all` does for a card in Linux. The drivers'
//! own callbacks then stop the block. After the resume, a program goes on
//! with `SNDRV_PCM_IOCTL_RESUME`.

use alloc::{boxed::Box, vec::Vec};
use narf_lib::tcb_arena::TcbArc;
use narf_power::system_pm::{register_async_system_pm, AsyncSystemPm, SystemPmFuture};

/// Sound core indices of the cards on one function.
struct Cards(Vec<u32>);

impl AsyncSystemPm for Cards {
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_drivers_sound::domain::SOUND
    }

    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            for card in &self.0 {
                // A stream that could not be paused is in an overrun now, and
                // the block stops all the same.
                let _ = narf_drivers_sound::suspend_hardware_card(*card).await;
            }
            Ok(())
        })
    }

    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

/// Pause the streams of `cards` before each system sleep.
pub(crate) fn pause_streams_for_sleep(name: &str, cards: Vec<u32>) {
    register_async_system_pm(name, TcbArc::new(Cards(cards)));
}
