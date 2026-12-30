// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock_reuseport.c (reuseport_attach_prog,
// reuseport_detach_prog), net/core/filter.c (sk_reuseport_attach_filter,
// sk_reuseport_attach_bpf), net/core/sock.c (sk_setsockopt).
// Linux kernel credits: see LICENSES.md.

//! The `SO_REUSEPORT` group of a socket and its place in the hash chain of its
//! port, by which `narf_net::reuseport` chooses the socket for a packet, and the
//! programs that choose in its place.

use core::sync::atomic::AtomicI64;

use narf_net::cbpf;
use narf_net::raw_sock::SkFilter;
use narf_net::reuseport::{next_place, Candidate, Group};
use narf_net::tcp::listeners::Choice;

use super::*;

/// The sockets that a packet may be for, found under the lock of a table.
pub(super) type Candidates = TcbChunks<Candidate<TcbArc<SocketFile>>>;

/// What a socket is in the hash chain of its port.
#[derive(Debug)]
pub(super) struct InChain {
    /// [`next_place`].
    place: AtomicI64,
    /// `sk->sk_reuseport_cb`.
    group: IrqSafeSpinLock<Option<Arc<Group>>>,
}

impl InChain {
    pub(super) const fn new() -> Self {
        Self {
            place: AtomicI64::new(0),
            group: IrqSafeSpinLock::new(None),
        }
    }
}

/// What makes sockets on one address and port a group: `sk_reuseport`,
/// `ipv6_only_sock`, `sk_bound_dev_if` and `sk_uid`.
#[derive(PartialEq, Eq)]
struct Sharing {
    reuseport: bool,
    v6only: bool,
    dev: u32,
    uid: u32,
}

impl SocketFile {
    /// What this socket is called in its group.
    fn group_key(&self) -> u64 {
        self.inode.ino
    }

    fn group(&self) -> Option<Arc<Group>> {
        self.in_chain.group.lock().clone()
    }

    /// The group that this socket is chosen from, as `options`, which are its
    /// own, have SO_REUSEPORT.
    fn group_with(&self, options: &SockOptions) -> Option<Arc<Group>> {
        options.reuseport.then(|| self.group()).flatten()
    }

    fn sharing_of_group(&self) -> Sharing {
        let options = self.options.lock();
        Sharing {
            reuseport: options.reuseport,
            v6only: self.domain == AF_INET6 && options.ipv6_v6only,
            dev: options.bindtodevice_index,
            uid: self.sk_uid(),
        }
    }

    /// This socket enters the hash chain of its port. The sockets of its family
    /// on the same address are `beside` it, the newest first. With SO_REUSEPORT
    /// it joins the group of one of them, or has one of its own
    /// (`inet_reuseport_add_sock`, `udp_reuseport_add_sock`).
    pub(super) fn enter_chain<'a>(&self, mut beside: impl Iterator<Item = &'a TcbArc<Self>>) {
        let sharing = self.sharing_of_group();
        let at_tail = sharing.reuseport && self.domain == AF_INET6;
        self.in_chain
            .place
            .store(next_place(at_tail), Ordering::Release);
        if !sharing.reuseport {
            return;
        }
        let key = self.group_key();
        let cpu = self.options.lock().ext.incoming_cpu;
        let Some(other) = beside.find(|other| {
            !core::ptr::eq(TcbArc::as_ptr(other), self) && other.sharing_of_group() == sharing
        }) else {
            // `reuseport_alloc`: one that a program was attached to stays.
            let mut own = self.in_chain.group.lock();
            if own.is_none() {
                *own = Some(Group::of(key, cpu));
            }
            return;
        };
        let group = {
            let other_cpu = other.options.lock().ext.incoming_cpu;
            let mut theirs = other.in_chain.group.lock();
            theirs
                .get_or_insert_with(|| Group::of(other.group_key(), other_cpu))
                .clone()
        };
        group.add(key, cpu);
        let old = self.in_chain.group.lock().replace(group);
        if let Some(old) = old {
            old.remove(key);
        }
    }

    /// `reuseport_detach_sock`: this socket has no port any more.
    pub(super) fn leave_group(&self) {
        let group = self.in_chain.group.lock().take();
        if let Some(group) = group {
            group.remove(self.group_key());
        }
    }

    /// `udp_lib_rehash`: a UDP socket has another address on its port. It leaves
    /// its group and is the first of the other chain.
    pub(super) fn rehashed(&self) {
        self.leave_group();
        self.in_chain
            .place
            .store(next_place(false), Ordering::Release);
    }

    /// `reuseport_has_conns_set`, for a UDP socket that has a peer now or none
    /// any more.
    pub(super) fn group_member_connected(&self, connected: bool) {
        if let Some(group) = self.group() {
            group.set_connected(self.group_key(), connected);
        }
    }

    /// This socket as one that a packet may be for, with what `compute_score`
    /// has for it but SO_INCOMING_CPU, which counts one point.
    pub(super) fn candidate(
        self: &TcbArc<Self>,
        exact: bool,
        score: u32,
        connected: bool,
    ) -> Candidate<TcbArc<Self>> {
        let options = self.options.lock();
        let here = narf_lib::percpu::current_cpu() as i32;
        Candidate {
            exact,
            score: score + u32::from(options.ext.incoming_cpu == here),
            place: self.in_chain.place.load(Ordering::Acquire),
            connected,
            group: self.group_with(&options),
            key: self.group_key(),
            socket: self.clone(),
        }
    }

    /// The TCP stack chooses the listener `id` of this socket as a connect
    /// within the host does.
    pub(super) fn tell_choice(&self, id: u32, options: &SockOptions) {
        narf_net::tcp::listeners::set_choice(
            id,
            Choice {
                place: self.in_chain.place.load(Ordering::Acquire),
                incoming_cpu: options.ext.incoming_cpu,
                group: self.group_with(options),
                key: self.group_key(),
            },
        );
    }

    /// `SO_INCOMING_CPU` (`reuseport_update_incoming_cpu`).
    pub(super) fn set_incoming_cpu(&self, cpu: i32) {
        self.options.lock().ext.incoming_cpu = cpu;
        if let Some(group) = self.group() {
            group.set_incoming_cpu(self.group_key(), cpu);
        }
        if let Some((rx, _)) = self.loopback_rings() {
            rx.incoming_cpu.store(cpu, Ordering::Relaxed);
        } else if let Some(id) = self.kernel_tcb_id() {
            narf_net::tcp::core::set_incoming_cpu(id, cpu);
        }
        self.update_choice();
    }

    /// An option that the choice of a listener goes by has changed.
    pub(super) fn update_choice(&self) {
        let state = self.state.lock();
        if let SocketState::InetListener {
            listen_id: Some(id),
            ..
        }
        | SocketState::Inet6Listener {
            listen_id: Some(id),
            ..
        } = &*state
        {
            self.tell_choice(*id, &self.options.lock());
        }
    }

    /// The classic program that a `struct sock_fprog` at `value` points to
    /// (`copy_bpf_fprog_from_user`, `__get_filter`).
    pub(super) fn classic_program(&self, value: &[u8]) -> Result<cbpf::Program, SockError> {
        // u16 len, six bytes padding, u64 filter.
        let Ok(fprog) = <[u8; 16]>::try_from(value) else {
            return Err(SockError::InvalidArg);
        };
        if self.options.lock().ext.filter_locked {
            return Err(SockError::PermDenied);
        }
        let count = usize::from(u16::from_ne_bytes([fprog[0], fprog[1]]));
        let [.., a, b, c, d, e, f, g, h] = fprog;
        let filter_ptr = u64::from_ne_bytes([a, b, c, d, e, f, g, h]);
        // `bpf_check_basics_ok`.
        if filter_ptr == 0 || count == 0 || count > cbpf::BPF_MAXINSNS {
            return Err(SockError::InvalidArg);
        }
        let mut image = alloc::vec![0u8; count * 8];
        // SAFETY: `filter_ptr` came from the userspace sock_fprog. The guarded
        // copy validates the entire instruction image and maps a bad pointer to
        // Linux's EFAULT.
        if unsafe { crate::handlers::copy_from_user(&mut image, filter_ptr) }.is_err() {
            return Err(SockError::Stack(errno::EFAULT as i32));
        }
        cbpf::Program::from_bytes(&image).ok_or(SockError::InvalidArg)
    }

    /// `SO_ATTACH_REUSEPORT_CBPF` (`sk_reuseport_attach_filter`).
    pub(super) fn attach_reuseport_cbpf(&self, value: &[u8]) -> Result<(), SockError> {
        let program = self.classic_program(value)?;
        let len = program.insns().len();
        self.attach_reuseport(SkFilter::Classic(Arc::new(program)), len)
    }

    /// `SO_ATTACH_REUSEPORT_EBPF` (`sk_reuseport_attach_bpf`), with a program of
    /// the type `BPF_PROG_TYPE_SOCKET_FILTER`. narf loads none of the type
    /// `BPF_PROG_TYPE_SK_REUSEPORT`.
    pub(super) fn attach_reuseport_ebpf(&self, value: &[u8]) -> Result<(), SockError> {
        let Ok(fd) = <[u8; 4]>::try_from(value) else {
            return Err(SockError::InvalidArg);
        };
        if self.options.lock().ext.filter_locked {
            return Err(SockError::PermDenied);
        }
        let socket_filter = narf_bpf::prog::BPF_PROG_TYPE_SOCKET_FILTER;
        let program =
            bpf_prog_get_type(u32::from_ne_bytes(fd), socket_filter).map_err(SockError::Stack)?;
        let len = program.len();
        self.attach_reuseport(SkFilter::Ebpf(program), len)
    }

    /// `reuseport_attach_prog`, for a program of `len` instructions. A socket
    /// that has no port yet gets a group for it, and one that has a port must
    /// have got it with SO_REUSEPORT.
    fn attach_reuseport(&self, program: SkFilter, len: usize) -> Result<(), SockError> {
        if optmem::filter_size(len) > narf_filesystem::procfs::sys_net::optmem_max(self.net_ns_id())
        {
            return Err(SockError::NoMemory);
        }
        let (reuseport, cpu) = {
            let options = self.options.lock();
            (options.reuseport, options.ext.incoming_cpu)
        };
        let hashed = self.is_hashed();
        let group = {
            let mut own = self.in_chain.group.lock();
            if own.is_none() && !hashed && reuseport {
                *own = Some(Group::of(self.group_key(), cpu));
            }
            own.clone()
        };
        let group = group
            .filter(|_| hashed || reuseport)
            .ok_or(SockError::InvalidArg)?;
        // The old one is dropped with no lock held.
        let _old = group.set_program(Some(program));
        Ok(())
    }

    /// `sk_hashed`: a packet can come to this socket.
    fn is_hashed(&self) -> bool {
        match &*self.state.lock() {
            SocketState::Fresh => self.kind == SOCK_RAW,
            SocketState::InetListener { listening, .. }
            | SocketState::Inet6Listener { listening, .. } => *listening,
            SocketState::InetDgram { local_port, .. }
            | SocketState::Inet6Dgram { local_port, .. } => *local_port != 0,
            _ => true,
        }
    }

    /// `SO_DETACH_REUSEPORT_BPF` (`reuseport_detach_prog`).
    pub(super) fn detach_reuseport(&self) -> Result<(), SockError> {
        let reuseport = {
            let options = self.options.lock();
            if options.ext.filter_locked {
                return Err(SockError::PermDenied);
            }
            options.reuseport
        };
        let Some(group) = self.group() else {
            return Err(match reuseport {
                true => SockError::NoEntry,
                false => SockError::InvalidArg,
            });
        };
        let old = group.set_program(None);
        old.map(drop).ok_or(SockError::NoEntry)
    }
}
