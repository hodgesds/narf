// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A sound card's driver, called from every domain.
//!
//! `/dev/snd` runs in the drivers' domain, but procfs and sysfs read a card
//! with the rights of a system call, the kernel's own streams have those of
//! their task, and a USB card goes away in the hub's. The registry therefore
//! keeps each backend behind a [`DomainCard`], which enters the sound domain
//! for every call and for the drop. What a call allocates is shared memory:
//! its text and its lists go to the caller, and what it changes in the driver
//! is read by the driver's own tasks, whichever domain they are in.
//!
//! Linux has one address space for the kernel, and no counterpart.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::ioctl_domain::InstanceOwned;
use narf_lib::id::DomainId;
use narf_scheduler::domain_scope::NestedDomainScope;

use crate::format::HwParams;
use crate::hardware::{ControlWire, PcmCapabilities, PcmDevice, PcmHardware};
use crate::SoundError;

/// The domain of the sound drivers and of `/dev/snd`.
pub const SOUND: DomainId = DomainId::DRIVER_3;

/// Run `f` in the sound domain, with shared allocations. It may sleep on a
/// stackful task.
pub fn call<R>(f: impl FnOnce() -> R) -> R {
    let _scope = NestedDomainScope::enter(SOUND);
    narf_lib::sync::with_shared_alloc(f)
}

/// A card's backend as the registry has it (see the module docs).
#[derive(Debug)]
struct DomainCard {
    card: InstanceOwned<Arc<dyn PcmDevice>>,
}

/// `card` behind the crossing, in shared memory.
pub(crate) fn card(card: Arc<dyn PcmDevice>) -> Arc<dyn PcmDevice> {
    narf_lib::sync::shared_arc(DomainCard {
        card: InstanceOwned::new(SOUND, card),
    })
}

impl PcmDevice for DomainCard {
    fn control_info(
        &self,
        id: crate::mixer::ControlId,
    ) -> Result<crate::mixer::ControlInfo, SoundError> {
        call(|| self.card.control_info(id))
    }
    fn control_tlv(&self, id: crate::mixer::ControlId) -> Result<Vec<u32>, SoundError> {
        call(|| self.card.control_tlv(id))
    }
    fn has_fixed_tlv(&self, id: crate::mixer::ControlId) -> bool {
        call(|| self.card.has_fixed_tlv(id))
    }
    fn control_items(&self, id: crate::mixer::ControlId) -> Vec<&'static str> {
        call(|| self.card.control_items(id))
    }
    fn capabilities(&self, capture: bool) -> PcmCapabilities {
        call(|| self.card.capabilities(capture))
    }
    fn device_capabilities(&self, capture: bool, device: u32) -> PcmCapabilities {
        call(|| self.card.device_capabilities(capture, device))
    }
    fn supports(&self, capture: bool, device: u32, params: &HwParams) -> bool {
        call(|| self.card.supports(capture, device, params))
    }
    fn sample_bits(&self, capture: bool, device: u32, params: &HwParams) -> Option<u32> {
        call(|| self.card.sample_bits(capture, device, params))
    }
    fn controls(&self) -> Vec<crate::mixer::ControlId> {
        call(|| self.card.controls())
    }
    fn long_name(&self) -> Option<String> {
        call(|| self.card.long_name())
    }
    fn mixer_name(&self) -> Option<String> {
        call(|| self.card.mixer_name())
    }
    fn components(&self) -> Option<String> {
        call(|| self.card.components())
    }
    fn pcm_name(&self, capture: bool, device: u32) -> Option<String> {
        call(|| self.card.pcm_name(capture, device))
    }
    fn noninterleaved(&self) -> bool {
        call(|| self.card.noninterleaved())
    }
    fn pcm_devices(&self, capture: bool) -> Option<Vec<u32>> {
        call(|| self.card.pcm_devices(capture))
    }
    fn control_wire(&self, id: crate::mixer::ControlId) -> Option<ControlWire> {
        call(|| self.card.control_wire(id))
    }
    fn codec_proc(&self) -> Vec<(u8, String)> {
        call(|| self.card.codec_proc())
    }
    fn proc_files(&self) -> Vec<String> {
        call(|| self.card.proc_files())
    }
    fn proc_text(&self, name: &str) -> Option<String> {
        call(|| self.card.proc_text(name))
    }
    fn get_control(
        &self,
        id: crate::mixer::ControlId,
    ) -> Result<crate::mixer::ControlValue, SoundError> {
        call(|| self.card.get_control(id))
    }
    fn set_control(
        &self,
        id: crate::mixer::ControlId,
        value: crate::mixer::ControlValue,
    ) -> Result<(), SoundError> {
        call(|| self.card.set_control(id, value))
    }
    fn default_params(&self, capture: bool) -> HwParams {
        call(|| self.card.default_params(capture))
    }
    fn open(&self, capture: bool, device: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        call(|| {
            let stream = self.card.open(capture, device)?;
            let stream: Box<dyn PcmHardware> = Box::new(DomainStream {
                stream: InstanceOwned::new(SOUND, stream),
            });
            Ok(stream)
        })
    }
}

/// One open stream of a [`DomainCard`].
#[derive(Debug)]
struct DomainStream {
    stream: InstanceOwned<Box<dyn PcmHardware>>,
}

impl PcmHardware for DomainStream {
    fn configure(&mut self, params: HwParams) -> Result<(), SoundError> {
        call(|| self.stream.configure(params))
    }
    fn prepare(&mut self) -> Result<(), SoundError> {
        call(|| self.stream.prepare())
    }
    fn start(&mut self) -> Result<(), SoundError> {
        call(|| self.stream.start())
    }
    fn stop(&mut self) -> Result<(), SoundError> {
        call(|| self.stream.stop())
    }
    fn pointer(&self) -> u64 {
        call(|| self.stream.pointer())
    }
    fn write(&mut self, samples: &[u8]) -> Result<usize, SoundError> {
        call(|| self.stream.write(samples))
    }
    fn read(&mut self, out: &mut [u8]) -> Result<usize, SoundError> {
        call(|| self.stream.read(out))
    }
    fn drain(&mut self) -> Result<(), SoundError> {
        call(|| self.stream.drain())
    }
    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        call(|| self.stream.pause(paused))
    }
    fn reset(&mut self) -> Result<(), SoundError> {
        call(|| self.stream.reset())
    }
    fn free_running(&mut self, enabled: bool) -> Result<(), SoundError> {
        call(|| self.stream.free_running(enabled))
    }
    fn overwrite(&mut self, frame: u64, samples: &[u8]) -> Result<(), SoundError> {
        call(|| self.stream.overwrite(frame, samples))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "domain_tests.rs"]
mod tests;
