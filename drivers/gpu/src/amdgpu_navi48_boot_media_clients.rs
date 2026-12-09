// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retained media client publication and reset phases under the platform owner.
use super::*;
use crate::{amdgpu_navi48_dispatch as dispatch, amdgpu_vcn_navi48 as vcn};

impl ColdBoot {
    /// The current proven client transport must retain the same PSP TMR
    /// and firmware image. Diagnostic-only stopped media grants no query.
    pub(crate) fn client_media_firmware_version(&self) -> Option<u32> {
        if self.state() != State::MemoryReady {
            return None;
        }
        self.client_media_fence_reader()?;
        self.sequence
            .backend
            .psp
            .as_ref()?
            .authenticated_vcn_version()
    }
    pub(crate) fn client_media_fence_reader(&self) -> Option<vcn::FenceReader> {
        let hw = &self.sequence.backend;
        if !self.media_submission_ready() || hw.vcn_owner.is_none() {
            return None;
        }
        let vcn = hw.vcn.as_ref()?;
        vcn.ib_result()?.ok()?;
        if hw.media_decode_required {
            vcn.decode_result()?.ok()?;
            vcn.hevc_result()?.ok()?;
            vcn.hevc10_result()?.ok()?;
            vcn.vp9_result()?.ok()?;
            vcn.vp9_10_result()?.ok()?;
            vcn.av1_result()?.ok()?;
            vcn.av1_10_result()?.ok()?;
        }
        if hw.media_encode_required {
            vcn.encode_result()?.ok()?;
            vcn.hevc_encode_result()?.ok()?;
            vcn.av1_encode_result()?.ok()?;
        }
        vcn.fence_reader()
    }
    /// Codec directions whose native proof passed on rings clients can use
    /// now, as `amdgpu_video_caps_navi48` bits.
    pub(crate) fn proven_video(&self) -> u8 {
        use crate::amdgpu_video_caps_navi48 as caps;
        let mut proven = 0;
        if let Some(vcn) = self
            .sequence
            .backend
            .vcn
            .as_ref()
            .filter(|_| self.client_media_fence_reader().is_some())
        {
            if matches!(vcn.decode_result(), Some(Ok(_))) {
                proven |= caps::AVC_DECODE;
            }
            if matches!(vcn.encode_result(), Some(Ok(_))) {
                proven |= caps::AVC_ENCODE;
            }
        }
        if self.client_jpeg_fence_reader().is_some()
            && matches!(self.media_jpeg_decode_result(), Some(Ok(_)))
        {
            proven |= caps::JPEG_DECODE;
        }
        proven
    }
    pub(crate) fn client_media_owner(&self) -> Option<dispatch::Handle> {
        self.sequence.backend.vcn_owner
    }
    /// # Safety
    /// A coordinated recovery receipt retired every owned queue and renewed
    /// this media registration. OWNER excludes all submissions and PM writers.
    pub(crate) unsafe fn media_rearmed(&mut self, handle: dispatch::Handle) {
        let hw = &mut self.sequence.backend;
        assert!(hw.vcn_owner.is_some());
        hw.vcn_owner = Some(handle);
    }
    /// # Safety
    /// OWNER serializes publication. The caller lends a distinct MMHUB VMID
    /// and retains this job's complete VM/BO backing until its translated
    /// fence passes or a reset proves the engine cannot access it again.
    pub(crate) unsafe fn submit_client_media_job(
        &mut self,
        job: crate::amdgpu_gfx12_queue::Job,
    ) -> Result<u32, vcn::Error> {
        if self.state() != State::MemoryReady
            || !self.media_submission_ready()
            || crate::amdgpu_navi48_interrupts::blocked()
            || self.sequence.backend.vcn_owner.is_none()
        {
            return Err(vcn::Error::Busy);
        }
        let vcn = self.sequence.backend.vcn.as_mut().ok_or(vcn::Error::Busy)?;
        if !matches!(
            vcn.active_state(),
            vcn::State::IbVerified
                | vcn::State::DecodeVerified
                | vcn::State::Av1Verified
                | vcn::State::Av1TenVerified
                | vcn::State::Vp9TenVerified
                | vcn::State::Vp9Verified
                | vcn::State::Hevc10Verified
                | vcn::State::HevcVerified
                | vcn::State::EncodeVerified
                | vcn::State::HevcEncodeVerified
                | vcn::State::Av1EncodeVerified
        ) {
            return Err(vcn::Error::Busy);
        }
        // SAFETY: the caller supplies the owned MMHUB binding and resources.
        unsafe { vcn.submit(job) }
    }
    /// # Safety
    /// OWNER excludes all client/clear/reset/PM writers. All ledgers are
    /// frozen; all pending media contexts are cancelled before entering.
    /// Retain every allocation through failure or cancellation. A successful
    /// return proves old media work retired, but does not permit replay or
    /// retirement until global re-arm and a fresh media interrupt proof.
    pub(crate) async unsafe fn retire_client_media(&mut self) -> Result<(), Error> {
        self.wake_media().await?;
        self.sequence.backend.static_media_power().await?;
        if self.sequence.backend.vcn_owner.is_none() {
            return Err(Error::Busy);
        }
        // Current media evidence cannot outlive a reset or its cancellation.
        // The platform republishes only after reproof and replay commit.
        crate::amdgpu_info::publish_navi48_media(0, None);
        let hw = &mut self.sequence.backend;
        hw.media_test = Some(Err(Error::Busy));
        if hw.media_jpeg_clients && hw.jpeg_owner.is_some() {
            // VCN's stop closes the shared NBIO range; retire JPEG first.
            // SAFETY: the caller froze the JPEG ledger too; its jobs keep
            // their staged slots and mappings for replay after re-proof.
            unsafe { hw.retire_client_jpeg().await }?;
        }
        let vcn = hw.vcn.as_mut().ok_or(Error::Invalid)?;
        // SAFETY: all publishers are excluded and pending resources remain
        // retained. Failure to drain/idle requires whole-device recovery.
        unsafe { vcn.stop().await }.map_err(Error::Vcn)?;
        let power = {
            let mut slot = smu::lock().await;
            let smu = slot.as_mut().ok_or(Error::Invalid)?;
            // SAFETY: VCPU/LMI retirement precedes static domain power-down.
            hw.power = Some(unsafe { smu.set_vcn_power(false).await }.map_err(Error::Smu)?);
            // SAFETY: exclusive static media owner, no concurrent PM transition.
            unsafe { smu.set_vcn_power(true).await }.map_err(Error::Smu)?
        };
        hw.power = Some(power);
        let firmware = hw.psp.as_ref().ok_or(Error::Invalid)?.media_firmware();
        // SAFETY: retained PSP TMR/GMC, power and backing on the same GPU.
        // Restart clears codec context; no old media job may be replayed.
        unsafe { vcn.start(firmware, power).await }.map_err(Error::Vcn)?;
        // SAFETY: exclusive restarted ring and retained firmware windows.
        unsafe { vcn.prove().await }.map_err(Error::Vcn)?;
        Ok(())
    }
    /// # Safety
    /// OWNER retains the restarted media ring and its renewed interrupt
    /// registration. All ledgers stay frozen until this proof and every
    /// healthy graphics/compute/SDMA replay complete publication.
    pub(crate) async unsafe fn reprove_client_media(
        &mut self,
    ) -> Result<vcn::InterruptProof, Error> {
        let hw = &mut self.sequence.backend;
        if hw.vcn_owner.is_none() {
            return Err(Error::Busy);
        }
        hw.media_test = Some(Err(Error::Busy));
        let decode = hw.media_decode_required;
        let encode = hw.media_encode_required;
        let jpeg = hw.media_jpeg_required;
        let jpeg_decode = hw.media_jpeg_decode_required;
        let jpeg_clients = hw.media_jpeg_clients;
        // SAFETY: coordinated re-arm completed, media registration retained,
        // native transport drained and independent IH service remains active.
        let result = async {
            let vcn = hw.vcn.as_mut().ok_or(Error::Invalid)?;
            // SAFETY: same renewed owner and exclusively retained transport.
            unsafe { vcn.prove_interrupts().await }.map_err(Error::Vcn)?;
            // SAFETY: ring drained, no client replay and kernel VMID0 retained.
            let mut proof = unsafe { vcn.prove_ibs().await }.map_err(Error::Vcn)?;
            if decode {
                // SAFETY: same retained kernel VMID0 and no replay until the
                // requested picture proof and all other rings finish.
                unsafe { vcn.prove_decode().await }.map_err(Error::Vcn)?;
                // SAFETY: the AVC proof drained the same retained transport;
                // clients remain excluded through this independent Main8 proof.
                unsafe { vcn.prove_hevc().await }.map_err(Error::Vcn)?;
                // SAFETY: no client publication; fresh drained Main8 transport.
                unsafe { vcn.prove_hevc10().await }.map_err(Error::Vcn)?;
                // SAFETY: retained kernel VMID0 and drained Main10 predecessor.
                unsafe { vcn.prove_vp9().await }.map_err(Error::Vcn)?;
                // SAFETY: retained VMID0 and drained Profile0 predecessor.
                unsafe { vcn.prove_vp9_10().await }.map_err(Error::Vcn)?;
                // SAFETY: retained VMID0 and drained Profile2 predecessor.
                unsafe { vcn.prove_av1().await }.map_err(Error::Vcn)?;
                // SAFETY: retained VMID0 and drained AV1 Main8 predecessor;
                // clients remain excluded through the full P010 precision proof.
                proof = unsafe { vcn.prove_av1_10().await }
                    .map_err(Error::Vcn)?
                    .completion;
            }
            if encode {
                // SAFETY: all ledgers remain frozen, including media, until
                // the new requested proof and every healthy replay finish.
                unsafe { vcn.prove_encode().await }.map_err(Error::Vcn)?;
                // SAFETY: same retained owner; exact encode output remains pinned
                // through the independent decoder and per-component fidelity check.
                unsafe { vcn.prove_hevc_encode().await }.map_err(Error::Vcn)?;
                // SAFETY: same retained native owner through both AV1 sessions.
                proof = unsafe { vcn.prove_av1_encode().await }
                    .map_err(Error::Vcn)?
                    .decoded
                    .completion;
            }
            if jpeg {
                // SAFETY: same owned PCI function and BAR2, all client
                // ledgers frozen; VCN retains the shared range until JPEG stops.
                let doorbells =
                    unsafe { mes::map_doorbells(&hw.pci, &hw.authority) }.map_err(Error::Mes)?;
                // SAFETY: registered media, retained GMC and active IH route.
                unsafe { hw.prove_jpeg(doorbells, jpeg_decode, jpeg_clients).await }?;
            }
            hw.configure_media_power().await?;
            Ok(proof)
        }
        .await;
        hw.media_test = Some(result);
        result
    }
    /// # Safety
    /// OWNER excludes all publishers/PM and the media ledger is frozen with
    /// every old media context cancelled. Keep its resources retained until
    /// the caller commits retirement after both new native proofs.
    pub(crate) async unsafe fn recover_client_media(&mut self) -> Result<u32, Error> {
        // SAFETY: same exclusive retained owner and cancelled media ledger.
        unsafe { self.retire_client_media().await }?;
        // SAFETY: the IH service stayed armed during this queue-only reset;
        // its retained registration and new transport now support the proof.
        let proof = unsafe { self.reprove_client_media().await }?;
        Ok(proof.fence.sequence)
    }
    pub(crate) fn client_jpeg_fence_reader(
        &self,
    ) -> Option<crate::amdgpu_jpeg_navi48::FenceReader> {
        let hw = &self.sequence.backend;
        if !self.media_submission_ready() || !hw.media_jpeg_clients || hw.jpeg_owner.is_none() {
            return None;
        }
        hw.jpeg_test?.ok()?;
        hw.jpeg.as_ref()?.fence_reader()
    }
    pub(crate) fn client_jpeg_owner(&self) -> Option<dispatch::Handle> {
        let hw = &self.sequence.backend;
        hw.media_jpeg_clients.then_some(hw.jpeg_owner).flatten()
    }
    /// # Safety
    /// A coordinated recovery receipt retired and renewed this JPEG owner.
    pub(crate) unsafe fn jpeg_rearmed(&mut self, handle: dispatch::Handle) {
        let hw = &mut self.sequence.backend;
        assert!(hw.jpeg_owner.is_some() && hw.media_jpeg_clients);
        hw.jpeg_owner = Some(handle);
    }
    fn jpeg_clients_open(&self) -> bool {
        self.state() == State::MemoryReady
            && self.media_submission_ready()
            && !crate::amdgpu_navi48_interrupts::blocked()
            && self.client_jpeg_owner().is_some()
            && self.sequence.backend.jpeg_test.is_some_and(|r| r.is_ok())
            && self
                .sequence
                .backend
                .jpeg
                .as_ref()
                .map(crate::amdgpu_jpeg_navi48::Jpeg::active_state)
                == Some(crate::amdgpu_jpeg_navi48::State::Clients)
    }
    /// # Safety
    /// OWNER serializes staging; the slot's previous job has completed and
    /// the slot stays reserved for the job that is published next.
    pub(crate) unsafe fn stage_client_jpeg(
        &mut self,
        slot: usize,
        copies: &[alloc::vec::Vec<u32>],
    ) -> Result<alloc::vec::Vec<(u64, u32)>, crate::amdgpu_jpeg_navi48::Error> {
        if !self.jpeg_clients_open() {
            return Err(crate::amdgpu_jpeg_navi48::Error::Busy);
        }
        let jpeg = self.sequence.backend.jpeg.as_mut();
        // SAFETY: forwarded caller contract.
        unsafe {
            jpeg.ok_or(crate::amdgpu_jpeg_navi48::Error::Busy)?
                .stage(slot, copies)
        }
    }
    /// # Safety
    /// OWNER serializes publication. The caller lends a distinct MMHUB VMID,
    /// the staged slot and the job's VM/BO backing until its fence passes or
    /// a reset proves the engine cannot access them again.
    pub(crate) unsafe fn submit_client_jpeg_job(
        &mut self,
        job: crate::amdgpu_gfx12_queue::Job,
    ) -> Result<u32, crate::amdgpu_jpeg_navi48::Error> {
        if !self.jpeg_clients_open() {
            return Err(crate::amdgpu_jpeg_navi48::Error::Busy);
        }
        let jpeg = self.sequence.backend.jpeg.as_mut();
        // SAFETY: forwarded caller contract.
        unsafe {
            jpeg.ok_or(crate::amdgpu_jpeg_navi48::Error::Busy)?
                .submit(job)
        }
    }
    /// JPEG-only ring reset (jpeg_v5_0_0_ring_reset): retire, power-cycle,
    /// restart and re-prove in place, then reopen clients. VCN keeps running.
    /// # Safety
    /// OWNER excludes publishers/PM, the JPEG ledger is frozen and keeps
    /// every pending job's slot and mappings through failure/cancellation.
    pub(crate) async unsafe fn recover_client_jpeg(&mut self) -> Result<u32, Error> {
        self.begin_media_use(true).await?;
        // SAFETY: forwarded exclusion and retention.
        unsafe { self.sequence.backend.retire_client_jpeg().await }?;
        let hw = &mut self.sequence.backend;
        let decode = hw.media_jpeg_decode_required;
        // SAFETY: same owned PCI function and BAR2; VCN retains the range.
        let doorbells =
            unsafe { mes::map_doorbells(&hw.pci, &hw.authority) }.map_err(Error::Mes)?;
        // SAFETY: retained registration and IH route; ring retirement proved.
        let proof = unsafe { hw.prove_jpeg(doorbells, decode, true).await }?;
        hw.configure_media_power().await?;
        Ok(proof.sequence)
    }
}
