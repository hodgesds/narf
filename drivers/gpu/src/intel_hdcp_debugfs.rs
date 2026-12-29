// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The per-connector HDCP debugfs files of an Intel card, behind
//! `narf.intel.hdcp=1` (MIT Linux 7.4-rc4
//! `drivers/gpu/drm/i915/display/intel_hdcp.c`):
//!
//! - `intel_hdcp_connector_debugfs_add`: every DisplayPort, HDMI-A and
//!   HDMI-B connector gets `i915_hdcp_sink_capability` (0444) and
//!   `i915_force_hdcp14` (0644) in its `connector->debugfs_entry`, which
//!   DRM names `/sys/kernel/debug/dri/<minor>/<connector name>`
//!   (`drm_debugfs_connector_add`; the name is `drm_connector_init`'s
//!   "%s-%d" of the type and its 1-based index).
//! - `intel_hdcp_sink_capability_show`: "<name>:<id> HDCP version: "
//!   then `__intel_hdcp_info` ("HDCP1.4 ", "HDCP2.2 ", or "None", and a
//!   newline), -ENODEV without an encoder on a connected connector.
//! - `intel_hdcp_force_14_show` / `_write`: "yes" or "no"
//!   (`str_yes_no`), -ENODEV without an encoder on a connected connector
//!   with a CRTC; the write takes `kstrtobool_from_user` and sets
//!   `hdcp->force_hdcp14`.
//!
//! The files live in the DRM core's device directory
//! ([`crate::drm_debugfs::device_dir`], `dri/<unique>/`, which `dri/<minor>`
//! links to), in a directory per connector this module creates there for
//! the Intel cards whose connectors HDCP attached (only with the option). A
//! refresh hook on `dri/` keeps those directories in step with the attached
//! connectors. The sink is read on the GT runtime actor's HDCP pass, which
//! owns the route's AUX or DDC ([`crate::intel_hdcp_live::ask_capability`]);
//! a read waits for it, bounded. Nothing here logs; the files carry
//! versions only, never a KSV or key.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(any(test, feature = "kernel-test"))]
use narf_filesystem::debugfs::copy_at;
use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::drm::card::ConnectorType;
use crate::intel_hdcp::HdcpError;
use crate::intel_hdcp_live as live;

/// The file names `intel_hdcp_connector_debugfs_add` creates.
pub const SINK_CAPABILITY: &str = "i915_hdcp_sink_capability";
pub const FORCE_HDCP14: &str = "i915_force_hdcp14";

/// How long a read waits for the HDCP pass to read the sink.
const ANSWER_NS: u64 = 2_000_000_000;
const ANSWER_POLL_US: u64 = 5_000;

/// This module's refresh-hook owner name on `dri/`.
const OWNER: &str = "intel-hdcp";

static REGISTERED: AtomicBool = AtomicBool::new(false);

/// The connector directories this module made: (card, connector id,
/// connector name).
static MADE: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, u32, narf_lib::tcb_arena::TcbString)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Hook the connector files into `/sys/kernel/debug/dri` once, when HDCP
/// first attaches to a card.
pub(crate) fn register() {
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(dri) = crate::drm_debugfs::dri_dir() {
        dri.set_refresh(OWNER, refresh);
    }
}

/// `drm_connector_enum_list`'s names of the types that carry the files.
pub(crate) fn type_name(ty: ConnectorType) -> Option<&'static str> {
    match ty {
        ConnectorType::DisplayPort => Some("DP"),
        ConnectorType::HdmiA => Some("HDMI-A"),
        ConnectorType::HdmiB => Some("HDMI-B"),
        _ => None,
    }
}

/// The connector's DRM name: the type, then `connector_type_id` counted
/// from 1 (`drm_connector_init`'s `ida_alloc_min(.., 1, ..)`).
pub(crate) fn connector_name(ty: ConnectorType, type_index: u32) -> Option<String> {
    let mut name = String::from(type_name(ty)?);
    let _ = write!(name, "-{}", type_index + 1);
    Some(name)
}

/// `intel_hdcp_sink_capability_show`'s text for the (HDCP 1.4, HDCP 2.2)
/// answer of connector `name` with object id `id`.
pub(crate) fn sink_capability_text(name: &str, id: u32, hdcp1: bool, hdcp2: bool) -> String {
    let mut text = String::new();
    let _ = write!(text, "{name}:{id} HDCP version: ");
    if hdcp1 {
        text.push_str("HDCP1.4 ");
    }
    if hdcp2 {
        text.push_str("HDCP2.2 ");
    }
    if !hdcp1 && !hdcp2 {
        text.push_str("None");
    }
    text.push('\n');
    text
}

/// `kstrtobool`: y/Y/t/T/1 and "on" are true, n/N/f/F/0 and "off" false;
/// anything else is -EINVAL (`None`).
pub(crate) fn kstrtobool(buf: &[u8]) -> Option<bool> {
    match buf.first()? {
        b'y' | b'Y' | b't' | b'T' | b'1' => Some(true),
        b'n' | b'N' | b'f' | b'F' | b'0' => Some(false),
        b'o' | b'O' => match buf.get(1)? {
            b'n' | b'N' => Some(true),
            b'f' | b'F' => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// The errno a show or write returns for an HDCP refusal.
fn fs_error(error: HdcpError) -> FsError {
    match error {
        HdcpError::NoRoute => FsError::NoDevice,
        HdcpError::Timeout | HdcpError::MsgTimeout => FsError::TimedOut,
        HdcpError::Disabled | HdcpError::Unsupported => FsError::Unsupported,
        _ => crate::intel_gpu_user::io_error(),
    }
}

/// The connectors that should carry the files now: (card, connector id,
/// connector name).
fn wanted() -> Vec<(u32, u32, String)> {
    let mut want = Vec::new();
    for card in 0..crate::drm_registry::count() as u32 {
        for (id, ty, index) in live::debugfs_connectors(card) {
            if let Some(name) = connector_name(ty, index) {
                want.push((card, id, name));
            }
        }
    }
    want
}

/// Bring the connector directories in step with the attached connectors:
/// drop the ones no longer attached, (re)create the files of the rest (the
/// DRM core may have replaced a card's directory since).
fn refresh() {
    // The files' callbacks run in the domain that adds them.
    let _scope = crate::domain::enter();
    let want = wanted();
    let stale: narf_lib::tcb_arena::TcbVec<(u32, u32, narf_lib::tcb_arena::TcbString)> = {
        let mut made = MADE.lock();
        let (keep, stale) = core::mem::take(&mut *made).into_iter().partition(|m| {
            want.iter()
                .any(|w| w.0 == m.0 && w.1 == m.1 && w.2.as_str() == m.2.as_str())
        });
        *made = keep;
        stale
    };
    for (card, _, name) in stale {
        if let Some(dir) = crate::drm_debugfs::device_dir(card) {
            remove_connector(&dir, &name);
        }
    }
    let mut device_dirs: Vec<(u32, Option<DebugDir>)> = Vec::new();
    for (card, connector, name) in want {
        let dir = match device_dirs.iter().find(|(c, _)| *c == card) {
            Some((_, dir)) => dir.clone(),
            None => {
                let dir = crate::drm_debugfs::device_dir(card);
                device_dirs.push((card, dir.clone()));
                dir
            }
        };
        let Some(dir) = dir.and_then(|d| d.dir(&name)) else {
            continue;
        };
        add_files(&dir, card, connector, &name);
        let mut made = MADE.lock();
        if !made
            .iter()
            .any(|m| m.0 == card && m.1 == connector && m.2.as_str() == name.as_str())
        {
            made.push((
                card,
                connector,
                narf_lib::tcb_arena::TcbString::copy_from_str(&name),
            ));
        }
    }
}

/// `intel_hdcp_connector_debugfs_add`: the two files in the connector's
/// directory.
fn add_files(dir: &DebugDir, card: u32, connector: u32, name: &str) {
    let name = String::from(name);
    dir.ensure_file(SINK_CAPABILITY, || {
        DebugFile::show_async(0o444, move || {
            let name = name.clone();
            Box::pin(async move { show_sink_capability(card, connector, name).await })
        })
    });
    dir.ensure_file(FORCE_HDCP14, || {
        DebugFile::show(0o644, move |out| {
            let force = live::force_hdcp14(card, connector).map_err(fs_error)?;
            out.push_str(if force { "yes\n" } else { "no\n" });
            Ok(())
        })
        .store(move |buf| match kstrtobool(buf) {
            Some(force) => live::set_force_hdcp14(card, connector, force).map_err(fs_error),
            None => Err(FsError::InvalidData),
        })
    });
}

/// Remove this module's files from a connector directory, and the
/// directory once nothing else is in it.
fn remove_connector(dir: &DebugDir, name: &str) {
    let Some(connector) = dir.child(name) else {
        return;
    };
    connector.remove(SINK_CAPABILITY);
    connector.remove(FORCE_HDCP14);
    if connector.names().is_empty() {
        dir.remove(name);
    }
}

/// `i915_hdcp_sink_capability`: ask the sink on the next HDCP pass and wait
/// for the answer, bounded.
async fn show_sink_capability(card: u32, connector: u32, name: String) -> Result<String, FsError> {
    let ticket = live::ask_capability(card, connector).map_err(fs_error)?;
    let deadline = narf_time::monotonic_ns().saturating_add(ANSWER_NS);
    loop {
        if let Some(answer) = live::capability_answer(card, connector, ticket) {
            let (hdcp1, hdcp2) = answer.map_err(fs_error)?;
            return Ok(sink_capability_text(&name, connector, hdcp1, hdcp2));
        }
        if narf_time::monotonic_ns() >= deadline {
            return Err(FsError::TimedOut);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(ANSWER_POLL_US).as_instant())
            .await;
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_hdcp_debugfs_tests.rs"]
mod tests;
