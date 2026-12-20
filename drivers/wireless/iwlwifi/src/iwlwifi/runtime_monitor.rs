// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Monitor injection publication, shared by both builds: the built-in
//! listener and `iwlwifi.ko` (through the KABI monitor-TX hook) publish
//! injected MPDUs on the monitor station queue the same way. Split from
//! `runtime_ap.rs`, whose AP/GO owners stay built-in only.
use super::*;
impl Hardware {
    /// Publish one monitor-injected MPDU without waiting for its status.
    /// Only an installed emission program admits it; every publication
    /// re-checks that program, the device source and the 6GHz TPE state.
    pub(in crate::iwlwifi) fn enqueue_injected(
        &mut self,
        id: u16,
        frame: &[u8],
        header: usize,
        rate: u32,
    ) -> Result<(), &'static str> {
        if self.is_failed() {
            return Err("monitor injection transport failed");
        }
        if !matches!(
            self.rf_policy,
            Some(super::super::mld_policy::Authority::Station(_))
        ) {
            return Err("monitor injection has no emission program");
        }
        let source = self.source_fence()?;
        self.check_six_tx_publication()?;
        let queue = self
            .resources
            .data
            .iter_mut()
            .find(|q| q.id() == Some(id))
            .ok_or("monitor injection queue absent")?;
        source.invoke_packet(|| queue.send_injected(&mut self.mmio, frame, header, rate))?;
        Ok(())
    }
}
