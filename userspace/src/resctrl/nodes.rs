// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux resctrl files: fs/resctrl/rdtgroup.c (ecd997b0189a). Uses the NARF
// synthetic filesystem contracts in filesystem/src/lib.rs (a6ab6bf18).

use super::Policy;
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat,
};
use narf_lib::tcb_arena::TcbArc;

pub(super) struct Mount(pub(super) Arc<Policy>);
impl FsInstance for Mount {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(Node {
            policy: Arc::downgrade(&self.0),
            kind: Kind::Group(0),
        })
    }
    fn name(&self) -> &str {
        "resctrl"
    }
}

const ATTRS: &[&str] = &[
    "cbm_mask",
    "min_cbm_bits",
    "num_closids",
    "shareable_bits",
    "sparse_masks",
];
#[derive(Clone, Copy)]
enum Kind {
    Group(u64),
    Info,
    L3,
    Schemata(u64),
    Tasks(u64),
    Attribute(usize),
}
#[derive(Clone)]
struct Node {
    policy: Weak<Policy>,
    kind: Kind,
}

impl Node {
    fn inode(&self) -> u64 {
        match self.kind {
            Kind::Group(0) => 1,
            Kind::Info => 2,
            Kind::L3 => 3,
            Kind::Attribute(index) => 4 + index as u64,
            Kind::Schemata(0) => 9,
            Kind::Tasks(0) => 10,
            Kind::Group(token) => 16 + 3 * (token >> 8),
            Kind::Schemata(token) => 17 + 3 * (token >> 8),
            Kind::Tasks(token) => 18 + 3 * (token >> 8),
        }
    }
    fn live(&self) -> Result<Arc<Policy>, FsError> {
        self.policy.upgrade().ok_or(FsError::NoDevice)
    }
    fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Group(_) | Kind::Info | Kind::L3)
    }
    fn child(&self, name: &str) -> Option<TcbArc<Self>> {
        let policy = self.policy.upgrade()?;
        let kind = match (self.kind, name) {
            (Kind::Group(token), _) if policy.class(token).is_err() => return None,
            (Kind::Group(token), "schemata") => Kind::Schemata(token),
            (Kind::Group(token), "tasks") => Kind::Tasks(token),
            (Kind::Group(0), "info") => Kind::Info,
            (Kind::Group(0), group) => Kind::Group(policy.groups.lock().get(group)?.token),
            (Kind::Info, "L3") => Kind::L3,
            (Kind::L3, attr) => Kind::Attribute(ATTRS.iter().position(|&a| a == attr)?),
            _ => return None,
        };
        Some(TcbArc::new(Self {
            policy: self.policy.clone(),
            kind,
        }))
    }
    fn text(&self, policy: &Policy) -> Result<String, FsError> {
        match self.kind {
            Kind::Schemata(token) => policy.schemata(token),
            Kind::Tasks(token) => policy.tasks(token),
            Kind::Attribute(i) => {
                let caps = policy.hw.caps;
                Ok(match ATTRS[i] {
                    "cbm_mask" => format!("{:x}\n", caps.cbm),
                    "min_cbm_bits" => format!("{}\n", u8::from(!caps.per_cpu)),
                    "num_closids" => format!("{}\n", caps.classes),
                    "shareable_bits" => format!("{:x}\n", caps.shareable),
                    _ => format!("{}\n", u8::from(caps.sparse)),
                })
            }
            _ => Err(FsError::InvalidData),
        }
    }
}

impl DirOps for Node {
    fn ino(&self) -> u64 {
        self.inode()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.child(name).map(|node| node as TcbArc<dyn FileOps>)
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let node = self.child(name)?;
        if node.is_dir() {
            Some(node as TcbArc<dyn DirOps>)
        } else {
            None
        }
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        let mut entries = Vec::new();
        let mut add = |name: &str, file_type| {
            entries.push(DirEntry {
                name: name.to_string().into(),
                file_type,
            })
        };
        match self.kind {
            Kind::Group(token) => {
                if let Some(policy) = self.policy.upgrade() {
                    if policy.class(token).is_ok() {
                        add("schemata", FileType::File);
                        add("tasks", FileType::File);
                        if token == 0 {
                            add("info", FileType::Dir);
                            for name in policy.groups.lock().keys() {
                                add(name, FileType::Dir);
                            }
                        }
                    }
                }
            }
            Kind::Info => add("L3", FileType::Dir),
            Kind::L3 => {
                for &attr in ATTRS {
                    add(attr, FileType::File);
                }
            }
            _ => {}
        }
        Box::new(entries.into_iter())
    }
    /// resctrl is a kernfs filesystem (`kernfs_fop_readdir`): positions are
    /// name hashes, so a group removed during a listing moves no other.
    fn readdir_async<'a>(
        &'a self,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<narf_filesystem::ReaddirEntry>> {
        let entries =
            narf_filesystem::readdir_by_name_hash(self.enumerate(0, usize::MAX), pos, max);
        Box::pin(async move { Ok(entries) })
    }
    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            if !matches!(self.kind, Kind::Group(0)) {
                return Err(FsError::PermissionDenied);
            }
            let token = self.live()?.create(name)?;
            Ok(TcbArc::new(Self {
                policy: self.policy.clone(),
                kind: Kind::Group(token),
            }) as TcbArc<dyn DirOps>)
        })
    }
    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if !matches!(self.kind, Kind::Group(0)) {
                return Err(FsError::PermissionDenied);
            }
            self.live()?.remove(name)
        })
    }
}

impl FileOps for Node {
    fn ino(&self) -> u64 {
        self.inode()
    }
    fn as_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        self.is_dir()
            .then(|| TcbArc::new(self.clone()) as TcbArc<dyn DirOps>)
    }
    fn stat(&self) -> Stat {
        let (file_type, perms) = match self.kind {
            Kind::Group(_) => (FileType::Dir, 0o755),
            Kind::Info | Kind::L3 => (FileType::Dir, 0o555),
            Kind::Attribute(_) => (FileType::File, 0o444),
            _ => (FileType::File, 0o644),
        };
        Stat {
            mode: Mode { file_type, perms },
            size: 0,
            blocks: 0,
            mtime_cycles: 0,
        }
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let policy = self.live()?;
            let value = self.text(&policy)?;
            let bytes = value
                .as_bytes()
                .get(usize::try_from(offset).unwrap_or(usize::MAX)..)
                .unwrap_or(&[]);
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        })
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            if offset != 0 || buf.len() > 4096 {
                return Err(FsError::InvalidData);
            }
            let value = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
            let policy = self.live()?;
            match self.kind {
                Kind::Schemata(token) => policy.set_schemata(token, value)?,
                Kind::Tasks(token) => policy.assign(token, value)?,
                _ => return Err(FsError::ReadOnly),
            }
            Ok(buf.len())
        })
    }
}
