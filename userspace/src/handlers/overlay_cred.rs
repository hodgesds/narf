// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The credentials an overlay does its work in the layers with (Linux
//! `ofs->creator_cred`): those of the task that mounted it, as they were.

use super::*;
use narf_filesystem::overlay_access::{self as access, OverlayMounter};
use narf_filesystem::{Accessor, FsError};

/// The capabilities the checks ask for.
const ASKED: u64 = (1 << access::CAP_CHOWN)
    | (1 << access::CAP_DAC_OVERRIDE)
    | (1 << access::CAP_FOWNER)
    | (1 << access::CAP_SYS_ADMIN)
    | (1 << access::CAP_MKNOD)
    | (1 << access::CAP_SETFCAP);

struct MounterCred(Arc<crate::cred::Cred>);

/// The credentials of the calling task for an overlay it mounts. `None` when
/// they are the host administrator's, whom no check would refuse.
pub(super) fn current_mounter() -> Option<Arc<dyn OverlayMounter>> {
    let cred = MounterCred(crate::cred::snapshot(current_task_id()));
    if cred.is_host() && cred.0.caps.effective & ASKED == ASKED {
        return None;
    }
    Some(Arc::new(cred))
}

impl core::fmt::Debug for MounterCred {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MounterCred")
            .field("ids", &self.0.ids)
            .field("host", &self.is_host())
            .finish_non_exhaustive()
    }
}

impl MounterCred {
    /// Whether these are credentials of the initial user namespace.
    fn is_host(&self) -> bool {
        #[cfg(feature = "container")]
        {
            self.0.user_ns.as_ref().is_none_or(|ns| ns.is_initial())
        }
        #[cfg(not(feature = "container"))]
        {
            true
        }
    }

    fn has(&self, cap: u32) -> bool {
        self.0.caps.effective & (1 << cap) != 0
    }
}

impl OverlayMounter for MounterCred {
    fn ids(&self) -> (u32, u32) {
        (self.0.ids.fsuid, self.0.ids.fsgid)
    }

    fn accessor(&self, owners: (u32, u32)) -> Accessor {
        Accessor {
            uid: self.0.ids.fsuid,
            gid: self.0.ids.fsgid,
            groups: self.0.groups.as_deref().unwrap_or_default().to_vec(),
            dac_override: self.capable_over(owners, CAP_DAC_OVERRIDE),
            dac_read_search: self.capable_over(owners, CAP_DAC_READ_SEARCH),
        }
    }

    fn maps(&self, owners: (u32, u32)) -> bool {
        if narf_filesystem::has_unmapped_id(owners) {
            return false;
        }
        #[cfg(feature = "container")]
        if let Some(ns) = self.0.user_ns.as_ref().filter(|ns| !ns.is_initial()) {
            return ns.translate_uid_from_host(owners.0).is_some()
                && ns.translate_gid_from_host(owners.1).is_some();
        }
        true
    }

    fn capable_over(&self, owners: (u32, u32), cap: u32) -> bool {
        self.has(cap) && self.maps(owners)
    }

    fn capable(&self, cap: u32) -> bool {
        self.is_host() && self.has(cap)
    }

    fn copied_file_caps(&self, value: &[u8]) -> Result<Option<alloc::vec::Vec<u8>>, FsError> {
        // `ovl_no_fscap`: "It grants no capability, so treat it as none".
        let Some(root) = narf_filesystem::idmap::caps_root(value) else {
            return Ok(None);
        };
        #[cfg(feature = "container")]
        if let Some(ns) = self.0.user_ns.as_ref().filter(|ns| !ns.is_initial()) {
            // `cap_inode_getsecurity`: those of the namespace's own root, or
            // of an ancestor's, are read without an id, and set again as the
            // namespace's own.
            let inside = ns.translate_uid_from_host(root);
            if inside.is_some_and(|inside| inside != 0) {
                return Ok(Some(value.to_vec()));
            }
            if inside.is_none() && !rootid_owns_ns(Arc::clone(ns), root) {
                return Err(FsError::Overflow);
            }
            let own = (ns.translate_uid_range_to_host(0, 1)).ok_or(FsError::InvalidData)?;
            return Ok(Some(narf_filesystem::idmap::caps_with_root(value, own)));
        }
        // The host's: read and set as they are.
        let _ = root;
        Ok(Some(value.to_vec()))
    }
}
