// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `dri/<dev>/{clients,framebuffer}` fixtures, laid out from Linux 7.4-rc6
//! `drm_debugfs.c::drm_clients_info`, `drm_framebuffer.c::
//! drm_framebuffer_print_info` and `drm_gem.c::drm_gem_print_info`.

use super::*;
use crate::drm_debugfs::tests::{poll_once, vfs_dri, TestCard};
use crate::drm_file::{client_line, client_row, clients_header, ClientRow, DrmFileHandle};
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_filesystem::FileOps;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

/// The whole text of a debugfs file, read on until EOF.
fn read_text(file: &TcbArc<dyn FileOps>) -> Result<String, narf_filesystem::FsError> {
    let mut text = alloc::vec::Vec::new();
    let mut buf = alloc::vec![0u8; 1024];
    loop {
        let n = poll_once(file.read(text.len() as u64, &mut buf))
            .ok_or(narf_filesystem::FsError::WouldBlock)??;
        if n == 0 {
            break;
        }
        text.extend_from_slice(&buf[..n]);
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

fn spaces(n: usize) -> String {
    " ".repeat(n)
}

/// drm_clients_info's header and one row, byte for byte.
fn smoke_drm_debugfs_clients_format() -> TestResult {
    let header = alloc::format!(
        "{}command  tgid dev master a   uid      magic {}name {}id\n",
        spaces(13),
        spaces(60),
        spaces(18)
    );
    if clients_header() != header {
        return TestResult::Fail("clients header");
    }
    let row = ClientRow {
        command: Some("weston".to_string()),
        tgid: 412,
        dev: 0,
        master: true,
        authenticated: true,
        uid: 1000,
        magic: 0,
        name: None,
        id: 7,
    };
    let mut line = String::new();
    client_line(&row, &mut line);
    let want = alloc::format!(
        "{}weston   412   0   y    y  1000          0 {}<unset> {}7\n",
        spaces(14),
        spaces(57),
        spaces(19)
    );
    if line != want {
        return TestResult::Fail("clients row");
    }
    let gone = ClientRow {
        command: None,
        tgid: 9,
        dev: 128,
        master: false,
        authenticated: false,
        uid: 0,
        magic: 3,
        name: Some("mesa".to_string()),
        id: 12,
    };
    let mut line = String::new();
    client_line(&gone, &mut line);
    let want = alloc::format!(
        "{}<unknown>     9 128   n    n     0          3 {}mesa {}12\n",
        spaces(11),
        spaces(60),
        spaces(18)
    );
    if line != want {
        return TestResult::Fail("clients row of a gone task");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm_debugfs", smoke_drm_debugfs_clients_format);

/// Opens show up oldest first with their minor, master, authentication
/// (master, AUTH_MAGIC) and magic; SET_CLIENT_NAME's checks; a close
/// takes the row away.
fn smoke_drm_debugfs_clients_follow_opens() -> TestResult {
    crate::drm_debugfs::init();
    let kms = crate::drm::card::Card::new("narf-drmcli", "debugfs test", (1, 0, 0));
    let card = crate::drm_registry::register_drm_card_with_state(Arc::new(TestCard), kms);
    let finish = |result| {
        crate::drm_registry::unplug(card);
        result
    };
    let Some(state) = crate::drm_registry::mode_state(card) else {
        return finish(TestResult::Fail("no mode state"));
    };
    const FIRST: u64 = 0x7e57_c001;
    const SECOND: u64 = 0x7e57_c002;
    // The kernel-test harness holds CAP_SYS_ADMIN, and drm_file_alloc
    // authenticates such an opener outright; open the second primary and
    // the render node as an unprivileged client would, so only master and
    // AUTH_MAGIC can authenticate them.
    let first = DrmFileHandle::open(card, card, FIRST);
    state.lock().master_open(FIRST);
    let second = DrmFileHandle::open_as(card, card, SECOND, false);
    let render = DrmFileHandle::open_as(card, 128 + card, 0, false);
    let magic = state.lock().get_magic(SECOND);
    let rows: Vec<ClientRow> = crate::drm_file::files_of(card)
        .iter()
        .map(|f| client_row(f))
        .collect();
    if rows.len() != 3
        || rows[0].id != first.file().client_id
        || rows[1].id != second.file().client_id
        || rows[2].id != render.file().client_id
        || !(rows[0].master && rows[0].authenticated)
        || rows[1].master
        || rows[1].authenticated
        || rows[1].magic != magic
        || rows[2].dev != 128 + card
        || rows[0].dev != card
        || rows[0].id >= rows[1].id
    {
        return finish(TestResult::Fail("clients rows"));
    }
    if !state.lock().auth_magic(magic) || !client_row(second.file()).authenticated {
        return finish(TestResult::Fail("AUTH_MAGIC does not authenticate"));
    }
    // drm_file_alloc: a CAP_SYS_ADMIN opener is authenticated without
    // master or a magic, and `open` asks the caller's capability.
    {
        const ROOT: u64 = 0x7e57_c003;
        const CALLER: u64 = 0x7e57_c004;
        const CAP_SYS_ADMIN: u32 = 21;
        let root = DrmFileHandle::open_as(card, card, ROOT, true);
        let caller = DrmFileHandle::open(card, card, CALLER);
        let root_row = client_row(root.file());
        if !root_row.authenticated
            || root_row.master
            || root_row.magic != 0
            || client_row(caller.file()).authenticated
                != narf_filesystem::caller_capable(CAP_SYS_ADMIN)
        {
            return finish(TestResult::Fail("CAP_SYS_ADMIN opener"));
        }
    }
    // drm_set_client_name: too long, a space, a control byte fail; a
    // printable name sets it; an empty one clears it.
    let long = [b'a'; crate::drm_file::DRM_CLIENT_NAME_MAX_LEN + 1];
    if render.file().set_client_name(&long).is_ok()
        || render.file().set_client_name(b"two words").is_ok()
        || render.file().set_client_name(b"tab\t").is_ok()
        || render.file().set_client_name(b"mesa-radv").is_err()
        || client_row(render.file()).name.as_deref() != Some("mesa-radv")
    {
        return finish(TestResult::Fail("SET_CLIENT_NAME"));
    }
    let Some(file) = vfs_dri()
        .and_then(|dri| dri.lookup_dir(&crate::drm_debugfs::unique(card)?))
        .and_then(|dir| dir.lookup("clients"))
    else {
        return finish(TestResult::Fail("dri/<dev>/clients missing"));
    };
    let Ok(text) = read_text(&file) else {
        return finish(TestResult::Fail("clients read"));
    };
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 4
        || !text.starts_with(clients_header().as_str())
        || !lines[3].contains(" mesa-radv ")
        || file.stat().mode.perms != 0o444
    {
        return finish(TestResult::Fail("clients file"));
    }
    if render.file().set_client_name(b"").is_err() || client_row(render.file()).name.is_some() {
        return finish(TestResult::Fail("SET_CLIENT_NAME clear"));
    }
    drop(second);
    if crate::drm_file::files_of(card).len() != 2 {
        return finish(TestResult::Fail("closed open still listed"));
    }
    drop(first);
    drop(render);
    finish(TestResult::Pass)
}
kernel_test_in!(
    "drivers/gpu/drm_debugfs",
    smoke_drm_debugfs_clients_follow_opens
);

/// `%p4cc` as lib/vsprintf.c's fourcc_string prints a pixel format.
fn smoke_drm_debugfs_p4cc() -> TestResult {
    if p4cc(0x3432_5258) != "XR24 little-endian (0x34325258)"
        || p4cc(0x3231_564e) != "NV12 little-endian (0x3231564e)"
        || p4cc(0x8000_0000 | 0x3631_4752) != "RG16 big-endian (0xb6314752)"
    {
        return TestResult::Fail("p4cc");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm_debugfs", smoke_drm_debugfs_p4cc);

/// A dumb-buffer framebuffer: allocator, holders (the creating file and
/// the CRTC scanning it), format, layers and the GEM object it reads.
fn smoke_drm_debugfs_framebuffer_text() -> TestResult {
    let mut card = crate::drm::card::Card::new("narf-drmfb", "debugfs test", (1, 0, 0));
    let Ok(handle) = card.register_dumb_backing(0x4000_0000, 8192, 1) else {
        return TestResult::Fail("dumb backing");
    };
    let Ok(fb) = card.addfb2(64, 32, 0x3432_5258, 256, handle) else {
        return TestResult::Fail("addfb2");
    };
    card.set_fb_creator(fb, 0x7e57_f001);
    let comm = crate::drm_file::current_comm();
    let want = alloc::format!(
        "framebuffer[{fb}]:\n\
         \tallocated by = {comm}\n\
         \trefcount=1\n\
         \tformat=XR24 little-endian (0x34325258)\n\
         \tmodifier=0x0\n\
         \tsize=64x32\n\
         \tlayers:\n\
         \t\tsize[0]=64x32\n\
         \t\tpitch[0]=256\n\
         \t\toffset[0]=0\n\
         \t\tobj[0]:\n\
         \t\t\tname=0\n\
         \t\t\trefcount=2\n\
         \t\t\tstart={handle:08x}\n\
         \t\t\tsize=8192\n\
         \t\t\timported=no\n"
    );
    let card = narf_lib::sync::IrqSafeSpinLock::new(card);
    if framebuffer_text(&card) != want {
        return TestResult::Fail("framebuffer text");
    }
    let mut card = card.lock();
    // A CRTC showing it holds a second reference.
    if let Some(crtc) = card.crtcs.first_mut() {
        crtc.primary_fb = Some(fb);
        let shown = card.framebuffer(fb).map(|f| fb_refcount(&card, f));
        if shown != Ok(2) {
            return TestResult::Fail("refcount with a plane");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_debugfs",
    smoke_drm_debugfs_framebuffer_text
);

/// A card with mode-setting state lists `framebuffer` beside `name` and
/// `clients`, newest framebuffer first.
fn smoke_drm_debugfs_framebuffer_file() -> TestResult {
    crate::drm_debugfs::init();
    let kms = crate::drm::card::Card::new("narf-drmfbf", "debugfs test", (1, 0, 0));
    let card = crate::drm_registry::register_drm_card_with_state(Arc::new(TestCard), kms);
    let finish = |result| {
        crate::drm_registry::unplug(card);
        result
    };
    let Some(state) = crate::drm_registry::mode_state(card) else {
        return finish(TestResult::Fail("no mode state"));
    };
    let ids = {
        let mut kms = state.lock();
        let a = kms.register_dumb_backing(0x4000_0000, 4096, 0);
        let b = kms.register_dumb_backing(0x4000_1000, 4096, 0);
        match (a, b) {
            (Ok(a), Ok(b)) => (
                kms.addfb2(16, 16, 0x3432_5258, 64, a),
                kms.addfb2(16, 16, 0x3432_5258, 64, b),
            ),
            _ => return finish(TestResult::Fail("dumb backings")),
        }
    };
    let (Ok(older), Ok(newer)) = ids else {
        return finish(TestResult::Fail("addfb2"));
    };
    let Some(dir) = vfs_dri().and_then(|dri| dri.lookup_dir(&crate::drm_debugfs::unique(card)?))
    else {
        return finish(TestResult::Fail("dri/<dev> missing"));
    };
    let names: Vec<String> = dir.enumerate(0, 64).into_iter().map(|(n, _)| n).collect();
    if !["name", "clients", "framebuffer"]
        .iter()
        .all(|n| names.iter().any(|m| m == n))
    {
        return finish(TestResult::Fail("dri/<dev> listing"));
    }
    let Some(Ok(text)) = dir.lookup("framebuffer").map(|f| read_text(&f)) else {
        return finish(TestResult::Fail("framebuffer read"));
    };
    let newer_at = text.find(&alloc::format!("framebuffer[{newer}]:\n"));
    let older_at = text.find(&alloc::format!("framebuffer[{older}]:\n"));
    match (newer_at, older_at) {
        (Some(n), Some(o)) if n < o => finish(TestResult::Pass),
        _ => finish(TestResult::Fail("framebuffer order")),
    }
}
kernel_test_in!(
    "drivers/gpu/drm_debugfs",
    smoke_drm_debugfs_framebuffer_file
);
