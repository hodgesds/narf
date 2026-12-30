// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! 9P2000 volume — `FsInstance` adapter.
//!
//! Mounts a 9P session over any `Transport` impl: issues Tversion +
//! Tattach during `mount`, hands callers a `NinepNode` rooted at the
//! attached fid. Per-call ops (lookup, read, etc.) live on the node.
//!
//! References: `version(5)`, `attach(5)`.

use alloc::sync::Arc;

use narf_driver_runtime::DomainId;
use narf_filesystem::{DirOps, FsError, FsInstance};

use super::message::{
    decode_header, decode_rerror, decode_rversion, encode_tattach, encode_tversion, qtype, MsgType,
    Qid, WireRead, NOFID, NOTAG,
};
use super::node::{NinepNode, P9Times};
use super::session::{frame_message, P9Session, Transport};
use narf_lib::tcb_arena::TcbArc;

/// 9P2000 base protocol version string (version(5)).
pub const PROTO_VERSION: &str = "9P2000";

/// The smallest msize a server may answer with.
const MIN_MSIZE: u32 = 4096;

/// Mounted 9P session.
#[derive(Debug)]
pub struct NinepVolume {
    pub transport: Arc<dyn Transport>,
    pub session: Arc<P9Session>,
    pub root_fid: u32,
    pub root_qid: Qid,
    pub domain: DomainId,
    /// The attached root's times, from the `Tstat` Linux's `v9fs_mount`
    /// issues to build the root inode.
    pub root_times: P9Times,
    /// The attached root's length, from the same mount `Tstat`
    /// (a directory's length is whatever the server reports).
    pub root_length: u64,
}

impl NinepVolume {
    /// Issue Tversion + Tattach over `transport`, return the mounted
    /// session. uname / aname are empty (anonymous attach).
    pub async fn mount(
        transport: Arc<dyn Transport>,
        domain: DomainId,
    ) -> Result<TcbArc<Self>, FsError> {
        let session = Arc::new(P9Session::new());

        // ── Tversion ────────────────────────────────────────────
        let req = frame_message(session.msize(), MsgType::Tversion, NOTAG, |w| {
            encode_tversion(w, session.msize(), PROTO_VERSION)
        })
        .map_err(map_tx_err)?;
        let reply = narf_memory::context::nofs(transport.rpc(&req))
            .await
            .map_err(map_tx_err)?;
        let mut r = WireRead::new(&reply);
        let (_size, mt, _tag) = decode_header(&mut r).map_err(map_tx_err)?;
        match mt {
            MsgType::Rversion => {
                let rv = decode_rversion(&mut r).map_err(map_tx_err)?;
                // `p9_client_version`: another protocol, or an msize that a
                // request does not fit, is `-EREMOTEIO`. The msize is signed
                // there.
                if rv.version != PROTO_VERSION || !(MIN_MSIZE..=i32::MAX as u32).contains(&rv.msize)
                {
                    return Err(FsError::RemoteIo);
                }
                session.set_msize(rv.msize);
            }
            MsgType::Rerror => {
                let _ = decode_rerror(&mut r);
                return Err(FsError::Unsupported);
            }
            _ => return Err(FsError::Unsupported),
        }

        // ── Tattach ─────────────────────────────────────────────
        let root_fid = session.alloc_fid();
        let tag = session.alloc_tag();
        let req = frame_message(session.msize(), MsgType::Tattach, tag, |w| {
            encode_tattach(w, root_fid, NOFID, "", "")
        })
        .map_err(map_tx_err)?;
        let reply = narf_memory::context::nofs(transport.rpc(&req))
            .await
            .map_err(map_tx_err)?;
        let mut r = WireRead::new(&reply);
        let (_, mt, _) = decode_header(&mut r).map_err(map_tx_err)?;
        let root_qid = match mt {
            MsgType::Rattach => r.read_qid().map_err(map_tx_err)?,
            MsgType::Rerror => {
                let _ = decode_rerror(&mut r);
                return Err(FsError::Unsupported);
            }
            _ => return Err(FsError::Unsupported),
        };
        // Sanity: per attach(5) the root must be a directory.
        if (root_qid.qid_type & qtype::DIR) == 0 {
            return Err(FsError::Unsupported);
        }

        // ── Tstat(root) ─────────────────────────────────────────
        let probe = NinepNode::new_root(
            transport.clone(),
            session.clone(),
            root_fid,
            root_qid,
            None,
            0,
        );
        let root_stat = probe.stat_fid(root_fid).await?;
        let root_times = P9Times::from_stat(&root_stat);
        let root_length = root_stat.length;

        Ok(TcbArc::new(Self {
            transport,
            session,
            root_fid,
            root_qid,
            domain,
            root_times,
            root_length,
        }))
    }
}

fn map_tx_err<E: core::fmt::Debug>(_e: E) -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

impl FsInstance for NinepVolume {
    fn name(&self) -> &str {
        "9p"
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(NinepNode::new_root(
            self.transport.clone(),
            self.session.clone(),
            self.root_fid,
            self.root_qid,
            Some(self.root_times),
            self.root_length,
        ))
    }
}
