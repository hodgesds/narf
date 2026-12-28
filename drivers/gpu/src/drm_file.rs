// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The DRM core's per-open record (`struct drm_file`'s identity half) and
//! each device's list of them (`drm_device::filelist`), after Linux
//! 7.4-rc6 `drivers/gpu/drm/drm_file.c`.
//!
//! Every `/dev/dri/card<N>` and `renderD<N>` open registers one
//! [`DrmFile`] for its lifetime: the minor it opened, its client id
//! (`drm_file_alloc`'s `atomic64_inc_return(&ident)`), the process using it
//! (`drm_file_update_pid`), whether `capable(CAP_SYS_ADMIN)` held at open
//! (`drm_file_alloc`'s `authenticated`), and the name a client gave it
//! with `DRM_IOCTL_SET_CLIENT_NAME`. Master and magic state stay where the
//! master arbitration keeps them (`drm::card::Card`), keyed by the open's
//! master id. `debugfs dri/<dev>/clients` walks the list
//! ([`clients_text`], `drm_debugfs.c::drm_clients_info`).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

/// `DRM_CLIENT_NAME_MAX_LEN` (include/uapi/drm/drm.h).
pub const DRM_CLIENT_NAME_MAX_LEN: usize = 64;

/// `DRM_IOWR(0xD1, struct drm_set_client_name)`: name_len u64, name u64.
pub const DRM_IOCTL_SET_CLIENT_NAME: u32 = 0xc010_64d1;

/// `CAP_SYS_ADMIN`.
pub(crate) const CAP_SYS_ADMIN: u32 = 21;

/// One open DRM file.
#[derive(Debug)]
pub struct DrmFile {
    /// The device (card index) the minor belongs to.
    pub card: u32,
    /// `priv->minor->index`: the card index for a primary minor, 128 + it
    /// for a render minor.
    pub minor: u32,
    /// The open's DRM-master identity (0 for a render open, which never
    /// takes part in master arbitration).
    pub open_id: u64,
    /// `drm_file::client_id`: unique per open, never reused, from 1.
    pub client_id: u64,
    /// `capable(CAP_SYS_ADMIN)` at open (drm_file_alloc: "for compatibility
    /// root is always authenticated").
    sys_admin: bool,
    /// The process using the file (`drm_file::pid`, a tgid): the opener,
    /// then whoever issues ioctls on it unless it was ever master.
    pid: AtomicU64,
    /// `drm_file::client_name`.
    name: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbString>>,
}

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// Every open file, oldest first (Linux keeps `filelist` youngest first and
/// `drm_clients_info` walks it backwards).
static FILES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<DrmFile>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// An open's registration; dropping it removes the file from the list
/// (drm_close_helper's `list_del(&file_priv->lhead)`).
#[derive(Debug)]
pub struct DrmFileHandle(narf_lib::tcb_arena::TcbArc<DrmFile>);

impl DrmFileHandle {
    /// `drm_file_alloc` + drm_open_helper's `list_add(&priv->lhead,
    /// &dev->filelist)` for an open of card `card`'s minor `minor`.
    pub fn open(card: u32, minor: u32, open_id: u64) -> Self {
        Self::open_as(
            card,
            minor,
            open_id,
            narf_filesystem::caller_capable(CAP_SYS_ADMIN),
        )
    }

    /// [`Self::open`] by an opener that does (`sys_admin`) or does not hold
    /// CAP_SYS_ADMIN: `drm_file_alloc`'s `file->authenticated =
    /// capable(CAP_SYS_ADMIN)`.
    pub(crate) fn open_as(card: u32, minor: u32, open_id: u64, sys_admin: bool) -> Self {
        let file = narf_lib::tcb_arena::TcbArc::new(DrmFile {
            card,
            minor,
            open_id,
            client_id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            sys_admin,
            pid: AtomicU64::new(narf_filesystem::procfs::current_process_id()),
            name: IrqSafeSpinLock::new(None),
        });
        crate::tcb_map::lock_with_room(&FILES, 1)
            .expect("list of open files")
            .push(file.clone());
        Self(file)
    }

    /// The registered file.
    pub fn file(&self) -> &narf_lib::tcb_arena::TcbArc<DrmFile> {
        &self.0
    }
}

impl Drop for DrmFileHandle {
    fn drop(&mut self) {
        FILES
            .lock()
            .retain(|f| !narf_lib::tcb_arena::TcbArc::ptr_eq(f, &self.0));
    }
}

impl DrmFile {
    /// Whether this open has held master since it opened.
    fn was_master(&self) -> bool {
        self.open_id != 0
            && crate::drm_registry::mode_state(self.card)
                .is_some_and(|m| m.lock().was_master(self.open_id))
    }

    /// `drm_file_update_pid`, run at the top of every ioctl: the calling
    /// process becomes the file's user, unless the file was ever master
    /// (a master keeps its original owner for drm_master_check_perm).
    pub fn update_pid(&self) {
        let pid = narf_filesystem::procfs::current_process_id();
        if pid == 0 || self.pid.load(Ordering::Relaxed) == pid || self.was_master() {
            return;
        }
        self.pid.store(pid, Ordering::Relaxed);
    }

    /// `drm_master_check_perm`, asked before DRM_IOCTL_SET_MASTER and
    /// DROP_MASTER: the process that opened a file which has held master may
    /// drop it and take it back; anyone else needs CAP_SYS_ADMIN
    /// (`sys_admin`), and gets EACCES without it. logind and seatd hold it.
    pub(crate) fn check_master_perm(&self, sys_admin: bool) -> Result<(), FsError> {
        let opener = narf_filesystem::procfs::current_process_id() == self.pid();
        if sys_admin || (opener && self.was_master()) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// The process using the file.
    pub fn pid(&self) -> u64 {
        self.pid.load(Ordering::Relaxed)
    }

    /// The client name set with SET_CLIENT_NAME, if any.
    pub fn client_name(&self) -> Option<String> {
        self.name.lock().as_ref().map(|n| String::from(n.as_str()))
    }

    /// `drm_ioctl.c::drm_set_client_name` for an already copied-in name:
    /// at most `DRM_CLIENT_NAME_MAX_LEN` bytes, no NUL, every byte ASCII
    /// and `isgraph` (drm_validate_value_string); empty clears it.
    pub fn set_client_name(&self, name: &[u8]) -> Result<(), FsError> {
        if name.len() > DRM_CLIENT_NAME_MAX_LEN {
            return Err(FsError::InvalidData);
        }
        let new = if name.is_empty() {
            None
        } else {
            if !name.iter().all(|b| b.is_ascii_graphic()) {
                return Err(FsError::InvalidData);
            }
            // Every byte is ASCII-graphic, so the bytes are UTF-8.
            Some(narf_lib::tcb_arena::TcbString::copy_from_str(
                core::str::from_utf8(name).map_err(|_| FsError::InvalidData)?,
            ))
        };
        *self.name.lock() = new;
        Ok(())
    }
}

/// `DRM_IOCTL_SET_CLIENT_NAME` (DRM_RENDER_ALLOW: every open may name
/// itself): copy `struct drm_set_client_name` and the name in through
/// `context` and set it. EINVAL past `DRM_CLIENT_NAME_MAX_LEN` or for a
/// name that is not all printable ASCII; EFAULT for a bad pointer
/// (memdup_user_nul).
pub fn set_client_name_ioctl(
    file: &DrmFile,
    arg: u64,
    context: &dyn narf_filesystem::IoctlContext,
) -> Result<u64, FsError> {
    let mut req = [0u8; 16];
    context
        .read(arg, &mut req)
        .map_err(|_| FsError::BadAddress)?;
    let len = u64::from_le_bytes(req[0..8].try_into().unwrap_or([0; 8]));
    let ptr = u64::from_le_bytes(req[8..16].try_into().unwrap_or([0; 8]));
    if len > DRM_CLIENT_NAME_MAX_LEN as u64 {
        return Err(FsError::InvalidData);
    }
    let mut name = alloc::vec![0u8; len as usize];
    if len != 0 {
        context
            .read(ptr, &mut name)
            .map_err(|_| FsError::BadAddress)?;
        // memdup_user_nul + `strlen(new_name) != len`: an embedded NUL
        // shortens the string and fails.
        if name.contains(&0) {
            return Err(FsError::InvalidData);
        }
    }
    file.set_client_name(&name).map(|()| 0)
}

/// The open files of card `card`, oldest first.
pub fn files_of(card: u32) -> Vec<narf_lib::tcb_arena::TcbArc<DrmFile>> {
    narf_lib::sync::snapshot_pre_reserved(
        || FILES.lock(),
        |all| all.len(),
        |all, files| files.extend(all.iter().filter(|f| f.card == card).cloned()),
    )
}

/// `current->comm` for an object the calling task makes
/// (drm_framebuffer_init's `fb->comm`): the calling process's name, or
/// `kernel` (the name `/proc` gives the kernel's own context) when no
/// process is calling.
pub fn current_comm() -> String {
    let pid = narf_filesystem::procfs::current_process_id();
    narf_filesystem::procfs::process_comm(pid)
        .filter(|comm| !comm.is_empty())
        .unwrap_or_else(|| String::from("kernel"))
}

/// One `clients` row's values, as drm_clients_info reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRow {
    /// `task->comm`, or `None` when the process is gone (`<unknown>`).
    pub command: Option<String>,
    /// `pid_vnr(pid)`.
    pub tgid: u64,
    /// `priv->minor->index`.
    pub dev: u32,
    /// `drm_is_current_master(priv)`.
    pub master: bool,
    /// `priv->authenticated`.
    pub authenticated: bool,
    /// The task's euid (`GLOBAL_ROOT_UID` when the task is gone).
    pub uid: u32,
    /// `priv->magic`.
    pub magic: u32,
    /// `priv->client_name`.
    pub name: Option<String>,
    /// `priv->client_id`.
    pub id: u64,
}

/// The row of one file.
pub fn client_row(file: &DrmFile) -> ClientRow {
    let (master, was_master, magic, magic_authed) = match crate::drm_registry::mode_state(file.card)
    {
        Some(state) if file.open_id != 0 => {
            let card = state.lock();
            let (magic, authed) = card.magic_of(file.open_id);
            (
                card.is_master(file.open_id),
                card.was_master(file.open_id),
                magic,
                authed,
            )
        }
        _ => (false, false, 0, false),
    };
    let pid = file.pid();
    let task = if pid == 0 {
        None
    } else {
        narf_filesystem::procfs::process_comm_euid(pid)
    };
    let (command, uid) = match task {
        Some((comm, uid)) => (Some(comm), uid),
        None => (None, 0),
    };
    ClientRow {
        command,
        tgid: narf_filesystem::procfs::process_vnr(pid),
        dev: file.minor,
        master,
        // drm_file_alloc (CAP_SYS_ADMIN), drm_new_set_master and
        // drm_authmagic each set it; nothing clears it.
        authenticated: file.sys_admin || was_master || magic_authed,
        uid,
        magic,
        name: file.client_name(),
        id: file.client_id,
    }
}

/// `drm_clients_info`'s header line.
pub fn clients_header() -> String {
    alloc::format!(
        "{:>20} {:>5} {:>3} master a {:>5} {:>10} {:>w$} {:>20}\n",
        "command",
        "tgid",
        "dev",
        "uid",
        "magic",
        "name",
        "id",
        w = DRM_CLIENT_NAME_MAX_LEN
    )
}

/// One `drm_clients_info` row:
/// `"%20s %5d %3d   %c    %c %5d %10u %*s %20llu\n"`.
pub fn client_line(row: &ClientRow, out: &mut String) {
    let yn = |b: bool| if b { 'y' } else { 'n' };
    let _ = writeln!(
        out,
        "{:>20} {:>5} {:>3}   {}    {} {:>5} {:>10} {:>w$} {:>20}",
        row.command.as_deref().unwrap_or("<unknown>"),
        row.tgid,
        row.dev,
        yn(row.master),
        yn(row.authenticated),
        row.uid,
        row.magic,
        row.name.as_deref().unwrap_or("<unset>"),
        row.id,
        w = DRM_CLIENT_NAME_MAX_LEN
    );
}

/// `dri/<dev>/clients` for card `card`.
pub fn clients_text(card: u32) -> String {
    let mut out = clients_header();
    for file in files_of(card) {
        client_line(&client_row(&file), &mut out);
    }
    out
}
