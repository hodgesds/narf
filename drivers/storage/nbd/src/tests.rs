// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The driver against a server in the same kernel, at the other end of a
//! socket that is a pair of byte queues.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_block::registry::{find_block_device, BlockDeviceSync};
use narf_block::{BlockOp, BlockRequest, LbaRange, QosHint, SgRequest, SyncBlock};
use narf_filesystem::stream_socket::{recv_exact, send_all, StreamSocket};
use narf_filesystem::{
    FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat, POLL_HUP, POLL_IN, POLL_OUT,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::netlink_generic::{
    build_replies_with_context, install_event_sink, ReplyOptions, RequestContext,
};
use narf_time::Deadline;

use crate::device;
use crate::genl::{self, attributes, put};
use crate::node::NbdFile;
use crate::proto::{self, server as wire, Op, Reply, REQUEST_LEN};

type Checked = Result<(), &'static str>;

// ── the socket ──────────────────────────────────────────────────────────

#[derive(Default)]
struct Bytes {
    queue: VecDeque<u8>,
    /// Nothing more goes in.
    closed: bool,
}

/// Two queues of `ROOM` bytes, the first of which end 0 fills.
struct Pair {
    queues: IrqSafeSpinLock<[Bytes; 2]>,
    waiters: [WaitQueue; 2],
}

/// Less than a request with its data, so that senders have to wait.
const ROOM: usize = 32 * 1024;

struct End {
    pair: Arc<Pair>,
    side: usize,
    /// Services that keep it.
    keepers: AtomicU32,
}

fn pair() -> (TcbArc<End>, TcbArc<End>) {
    let pair = Arc::new(Pair {
        queues: IrqSafeSpinLock::new(Default::default()),
        waiters: [WaitQueue::new(), WaitQueue::new()],
    });
    let end = |side| {
        TcbArc::new(End {
            pair: pair.clone(),
            side,
            keepers: AtomicU32::new(0),
        })
    };
    (end(0), end(1))
}

impl End {
    fn change<R>(&self, f: impl FnOnce(&mut [Bytes; 2]) -> R) -> R {
        let out = f(&mut self.pair.queues.lock());
        self.pair.waiters.iter().for_each(|w| w.wake(u32::MAX));
        out
    }

    fn level(&self) -> u32 {
        let queues = self.pair.queues.lock();
        let (out, incoming) = (&queues[self.side], &queues[1 - self.side]);
        let mut level = 0;
        if !incoming.queue.is_empty() || incoming.closed {
            level |= POLL_IN;
        }
        if out.queue.len() < ROOM || out.closed {
            level |= POLL_OUT;
        }
        if out.closed && incoming.closed {
            level |= POLL_HUP;
        }
        level
    }
}

impl Drop for End {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl StreamSocket for End {
    fn recv_now(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        self.change(|queues| {
            let from = &mut queues[1 - self.side];
            let n = from.queue.len().min(buf.len());
            if n == 0 {
                return match from.closed {
                    true => Ok(0),
                    false => Err(FsError::WouldBlock),
                };
            }
            for (to, byte) in buf.iter_mut().zip(from.queue.drain(..n)) {
                *to = byte;
            }
            Ok(n)
        })
    }

    fn send_now(&self, buf: &[u8], _more: bool) -> Result<usize, FsError> {
        self.change(|queues| {
            let to = &mut queues[self.side];
            if to.closed {
                return Err(FsError::BrokenPipe);
            }
            let n = (ROOM - to.queue.len()).min(buf.len());
            if n == 0 {
                return Err(FsError::WouldBlock);
            }
            to.queue.extend(&buf[..n]);
            Ok(n)
        })
    }

    fn shutdown(&self) {
        self.change(|queues| queues.iter_mut().for_each(|q| q.closed = true));
    }

    fn keep(&self) {
        self.keepers.fetch_add(1, Ordering::AcqRel);
    }

    fn let_go(&self, file: &TcbArc<dyn FileOps>) {
        assert!(core::ptr::addr_eq(TcbArc::as_ptr(file), self));
        self.keepers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl FileOps for End {
    fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn stat(&self) -> Stat {
        no_stat()
    }
    fn stream_socket(&self) -> Option<&dyn StreamSocket> {
        Some(self)
    }
    fn arm_readiness(&self, id: u64, interest: u32, waker: &Waker) -> Option<Poll<u32>> {
        Some(self.pair.waiters[self.side].arm(id, interest, waker, || self.level()))
    }
    fn disarm_readiness(&self, id: u64) -> bool {
        self.pair.waiters[self.side].disarm(id);
        true
    }
}

fn no_stat() -> Stat {
    Stat {
        size: 0,
        blocks: 0,
        mode: Mode {
            file_type: FileType::Socket,
            perms: 0o777,
        },
        mtime_cycles: 0,
    }
}

/// A file that is no socket.
struct NoSocket;

impl FileOps for NoSocket {
    fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }
    fn stat(&self) -> Stat {
        no_stat()
    }
}

// ── the server ──────────────────────────────────────────────────────────

/// How the server answers.
const PROPERLY: u32 = 0;
/// It takes requests and says nothing.
const NOT: u32 = 1;
/// Every request has an error.
const WITH_ERRORS: u32 = 2;
/// Several at a time, the last one first.
const BACKWARDS: u32 = 3;
/// Something that is no reply.
const WITH_GARBAGE: u32 = 4;
/// A reply to a request that was answered before.
const TWICE: u32 = 5;

struct Server {
    disk: IrqSafeSpinLock<Vec<u8>>,
    seen: IrqSafeSpinLock<Vec<wire::Request>>,
    answers: AtomicU32,
}

const CODE_READ: u32 = 0;
const CODE_WRITE: u32 = 1;
const CODE_DISCONNECT: u32 = 2;
const CODE_FLUSH: u32 = 3;
const CODE_TRIM: u32 = 4;

impl Server {
    fn new(bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            disk: IrqSafeSpinLock::new(vec![0; bytes]),
            seen: IrqSafeSpinLock::new(Vec::new()),
            answers: AtomicU32::new(PROPERLY),
        })
    }

    fn answer(&self, how: u32) {
        self.answers.store(how, Ordering::Release);
    }

    /// How many requests with the code `code` came.
    fn count(&self, code: u32) -> usize {
        let seen = self.seen.lock();
        seen.iter().filter(|r| r.code == code).count()
    }

    /// Serve one connection in a task of its own. Gives the client's end.
    fn accept(self: &Arc<Self>) -> TcbArc<End> {
        let (ours, theirs) = pair();
        let server = self.clone();
        narf_scheduler::spawn(async move {
            // The connection ends however it wants.
            let _ = server.serve(&ours).await;
        });
        theirs
    }

    async fn serve(&self, end: &TcbArc<End>) -> Result<(), FsError> {
        let mut held = Vec::new();
        loop {
            let request = wire::decode(&get::<REQUEST_LEN>(end).await?).ok_or(FsError::Protocol)?;
            let (from, len) = (request.from as usize, request.len as usize);
            if request.code & !wire::FUA == CODE_WRITE {
                let mut data = vec![0; len];
                receive(end, &mut data).await?;
                self.disk.lock()[from..from + len].copy_from_slice(&data);
            }
            if request.code == CODE_TRIM {
                self.disk.lock()[from..from + len].fill(0);
            }
            self.seen.lock().push(request);
            if request.code == CODE_DISCONNECT {
                return Ok(());
            }
            match self.answers.load(Ordering::Acquire) {
                NOT => {}
                WITH_ERRORS => transmit(end, &wire::reply(5, request.cookie)).await?,
                WITH_GARBAGE => transmit(end, &[0x55; proto::REPLY_LEN]).await?,
                BACKWARDS => {
                    held.push(request);
                    if held.len() == 4 {
                        while let Some(request) = held.pop() {
                            self.reply(end, request).await?;
                        }
                    }
                }
                TWICE => {
                    self.reply(end, request).await?;
                    self.reply(end, request).await?;
                }
                _ => self.reply(end, request).await?,
            }
        }
    }

    async fn reply(&self, end: &TcbArc<End>, request: wire::Request) -> Result<(), FsError> {
        let mut out = wire::reply(0, request.cookie).to_vec();
        if request.code == CODE_READ {
            let from = request.from as usize;
            out.extend_from_slice(&self.disk.lock()[from..from + request.len as usize]);
        }
        transmit(end, &out).await
    }
}

/// Ids for the server's waits.
fn id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0x5e4f << 48);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

async fn receive(end: &TcbArc<End>, buf: &mut [u8]) -> Result<(), FsError> {
    let len = buf.len();
    let mut at = |at: usize, f: &mut dyn FnMut(&mut [u8]) -> usize| {
        f(&mut buf[at..]);
    };
    recv_exact(&**end, id(), len, &|| false, &mut at).await
}

async fn get<const N: usize>(end: &TcbArc<End>) -> Result<[u8; N], FsError> {
    let mut raw = [0; N];
    receive(end, &mut raw).await?;
    Ok(raw)
}

async fn transmit(end: &TcbArc<End>, data: &[u8]) -> Result<(), FsError> {
    let at = |at: usize, f: &mut dyn FnMut(&[u8]) -> usize| {
        f(&data[at..]);
    };
    send_all(&**end, id(), data.len(), false, &|| false, &at).await
}

// ── the rest of the scene ───────────────────────────────────────────────

/// Who calls the ioctls.
struct Caller {
    file: Option<TcbArc<dyn FileOps>>,
    admin: bool,
}

impl IoctlContext for Caller {
    fn read(&self, _: u64, _: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        Err(FsError::BadAddress)
    }
    fn write(&self, _: u64, _: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        Err(FsError::BadAddress)
    }
    fn nonblocking(&self) -> bool {
        false
    }
    fn capable(&self, _: u32) -> bool {
        self.admin
    }
    fn file(&self, _: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.file.clone().ok_or(FsError::BadFd)
    }
    fn process_id(&self) -> u32 {
        4321
    }
}

fn admin(file: Option<TcbArc<dyn FileOps>>) -> Caller {
    Caller { file, admin: true }
}

fn open(name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    crate::node::lookup(name)
        .ok_or("no such device")?
        .open_instance_checked(true)
        .ok()
        .flatten()
        .ok_or("the device does not open")
}

async fn ioctl(
    file: &TcbArc<dyn FileOps>,
    cmd: u32,
    arg: u64,
    who: &Caller,
) -> Result<u64, FsError> {
    file.ioctl_user(cmd, arg, who).await
}

/// Wait for a condition that others bring about.
async fn soon(mut there: impl FnMut() -> bool) -> bool {
    let deadline = Deadline::after_ms(5_000);
    loop {
        if there() {
            return true;
        }
        if deadline.expired() {
            return false;
        }
        narf_time::sleep_until(Deadline::after_ms(1)).await;
    }
}

/// Run `body` as a task, with those that it starts, until all have returned.
fn run(body: impl Future<Output = Checked> + Send + 'static) -> TestResult {
    let outcome = Arc::new(IrqSafeSpinLock::new(None));
    let slot = outcome.clone();
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn_stackful(async move {
        let result = body.await;
        *slot.lock() = Some(result);
    });
    let deadline = Deadline::after_ms(60_000);
    loop {
        narf_scheduler::poll_one_round();
        let taken_outcome = outcome.lock().take();
        match taken_outcome {
            Some(Ok(())) => break,
            // Those that it started may wait for ever.
            Some(Err(why)) => return TestResult::Fail(why),
            None if deadline.expired() => return TestResult::Fail("the test does not finish"),
            None => core::hint::spin_loop(),
        }
    }
    narf_scheduler::run_until_empty();
    TestResult::Pass
}

fn check(holds: bool, or: &'static str) -> Checked {
    holds.then_some(()).ok_or(or)
}

fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9) | 1;
    let next = |_| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as u8
    };
    (0..len).map(next).collect()
}

const SET_SOCK: u32 = 0xab00;
const SET_BLKSIZE: u32 = 0xab01;
const DO_IT: u32 = 0xab03;
const CLEAR_SOCK: u32 = 0xab04;
const SET_SIZE_BLOCKS: u32 = 0xab07;
const DISCONNECT: u32 = 0xab08;
const SET_FLAGS: u32 = 0xab0a;

const ALL_FLAGS: u32 = proto::FLAG_HAS_FLAGS
    | proto::FLAG_SEND_FLUSH
    | proto::FLAG_SEND_FUA
    | proto::FLAG_SEND_TRIM
    | proto::FLAG_CAN_MULTI_CONN;

// ── generic netlink ─────────────────────────────────────────────────────

/// The sockets that a request may name, by descriptor.
static SOCKETS: IrqSafeSpinLock<Vec<TcbArc<dyn FileOps>>> = IrqSafeSpinLock::new(Vec::new());

fn socket_by_number(fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
    let sockets = SOCKETS.lock();
    sockets.get(fd as usize).cloned().ok_or(FsError::BadFd)
}

/// Requests over netlink from a caller whose descriptors are in [`SOCKETS`].
struct Netlink(Option<narf_filesystem::CallerFile>);

impl Drop for Netlink {
    fn drop(&mut self) {
        SOCKETS.lock().clear();
        if let Some(old) = self.0 {
            narf_filesystem::install_caller_file_hook(old);
        }
    }
}

impl Netlink {
    fn new() -> Self {
        SOCKETS.lock().clear();
        Self(narf_filesystem::install_caller_file_hook(socket_by_number))
    }

    /// The attributes of the answers, or the error.
    fn ask(&self, command: u8, attrs: &[u8], admin: bool) -> Result<Vec<u8>, i32> {
        let mut request = vec![0; 16];
        request.extend_from_slice(&[command, 1, 0, 0]);
        request.extend_from_slice(attrs);
        let len = request.len() as u32;
        request[..4].copy_from_slice(&len.to_ne_bytes());
        request[4..6].copy_from_slice(&genl::FAMILY.to_ne_bytes());
        // NLM_F_REQUEST | NLM_F_ACK.
        request[6..8].copy_from_slice(&5u16.to_ne_bytes());
        let options = ReplyOptions {
            ext_ack: false,
            cap_ack: true,
        };
        let context = RequestContext {
            init_sys_admin: admin,
            ..RequestContext::default()
        };
        let replies = build_replies_with_context(&request, options, context).map_err(|()| 0)?;
        let mut out = Vec::new();
        for reply in replies {
            let kind = u16::from_ne_bytes([reply[4], reply[5]]);
            if kind == genl::FAMILY {
                out.extend_from_slice(&reply[20..]);
                continue;
            }
            // NLMSG_ERROR.
            match i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]) {
                0 => {}
                errno => return Err(-errno),
            }
        }
        Ok(out)
    }

    /// Connect the device `index` with `sockets`. Gives its number.
    fn connect(
        &self,
        index: Option<u32>,
        sockets: &[TcbArc<End>],
        more: &[(u16, u64)],
    ) -> Result<u32, i32> {
        let mut attrs = socket_list(sockets);
        if let Some(index) = index {
            put(&mut attrs, genl::ATTR_INDEX, &index.to_ne_bytes());
        }
        for (kind, value) in more {
            put(&mut attrs, *kind, &value.to_ne_bytes());
        }
        let reply = self.ask(genl::CMD_CONNECT, &attrs, true)?;
        let index = attributes(&reply).find(|(kind, _)| *kind == genl::ATTR_INDEX);
        index
            .and_then(|(_, raw)| raw.first_chunk())
            .map(|raw| u32::from_ne_bytes(*raw))
            .ok_or(0)
    }

    fn about(&self, command: u8, index: u32, more: &[u8]) -> Result<Vec<u8>, i32> {
        let mut attrs = more.to_vec();
        put(&mut attrs, genl::ATTR_INDEX, &index.to_ne_bytes());
        self.ask(command, &attrs, true)
    }

    fn disconnect(&self, index: u32) -> Checked {
        self.about(genl::CMD_DISCONNECT, index, &[])
            .map(|_| ())
            .map_err(|_| "disconnecting failed")
    }

    /// What STATUS says about a device: whether it is connected.
    fn status(&self, index: u32) -> Option<bool> {
        let reply = self.about(genl::CMD_STATUS, index, &[]).ok()?;
        let (_, list) = attributes(&reply).find(|(k, _)| *k == genl::ATTR_DEVICE_LIST)?;
        let (_, item) = attributes(list).find(|(k, _)| *k == genl::DEVICE_ITEM)?;
        let number = attributes(item).find(|(k, _)| *k == genl::DEVICE_INDEX)?.1;
        let connected = attributes(item)
            .find(|(k, _)| *k == genl::DEVICE_CONNECTED)?
            .1;
        (number == index.to_ne_bytes()).then(|| connected == [1])
    }
}

/// `NBD_ATTR_SOCKETS`, naming `sockets`.
fn socket_list(sockets: &[TcbArc<End>]) -> Vec<u8> {
    let mut list = Vec::new();
    let mut known = SOCKETS.lock();
    for socket in sockets {
        let mut item = Vec::new();
        put(
            &mut item,
            genl::SOCK_FD,
            &(known.len() as u32).to_ne_bytes(),
        );
        put(&mut list, genl::SOCK_ITEM, &item);
        known.push(socket.clone());
    }
    let mut attrs = Vec::new();
    // NLA_F_NESTED.
    put(&mut attrs, genl::ATTR_SOCKETS | 0x8000, &list);
    attrs
}

const SIZE: u64 = 1 << 20;

fn basics() -> [(u16, u64); 3] {
    [
        (genl::ATTR_SIZE_BYTES, SIZE),
        (genl::ATTR_BLOCK_SIZE_BYTES, 512),
        (genl::ATTR_SERVER_FLAGS, u64::from(ALL_FLAGS)),
    ]
}

fn disk_of(name: &str) -> Result<TcbArc<dyn BlockDeviceSync>, &'static str> {
    find_block_device(name).ok_or("the disk is not there")
}

/// The attribute `attr` of the disk `name` in sysfs.
fn sysfs(name: &str, attr: &str) -> Option<String> {
    ["devices", "virtual", "block", name]
        .iter()
        .try_fold(narf_filesystem::sysfs::get_root(), |at, part| {
            at.get_child(part)
        })?
        .attr_show(attr)
}

// ── tests ───────────────────────────────────────────────────────────────

fn messages() -> Checked {
    let raw = proto::request(
        Op::Write { fua: true },
        0x0102_0304_0506_0708,
        0x1000,
        0x200,
    );
    let expected = [
        0x25, 0x60, 0x95, 0x13, 0, 1, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0x10, 0, 0,
        0, 2, 0,
    ];
    check(raw == expected, "encoding of a write")?;
    for (op, code) in [
        (Op::Read, 0),
        (Op::Write { fua: false }, 1),
        (Op::Disconnect, 2),
        (Op::Flush, 3),
        (Op::Trim, 4),
    ] {
        let raw = proto::request(op, 0, 0, 0);
        check(raw[4..8] == [0, 0, 0, code], "a request's code")?;
    }
    let raw = [0x67, 0x44, 0x66, 0x98, 0, 0, 0, 5, 0, 0, 0, 9, 0, 1, 0, 2];
    let reply = Reply {
        error: 5,
        cookie: 9 << 32 | 1 << 16 | 2,
    };
    check(Reply::decode(&raw) == Ok(reply), "decoding of a reply")?;
    check(Reply::decode(&[0; 16]) == Err(0), "a wrong magic number")?;
    // Names and numbers of disks and partitions.
    check(device::device_number("nbd0") == Some((43, 0)), "nbd0")?;
    check(device::device_number("nbd3p7") == Some((43, 103)), "nbd3p7")?;
    for no in ["nbd", "nbd01", "nbd1p", "nbd1p32", "nbdx", "nbd1p01", "nb0"] {
        check(device::device_number(no).is_none(), "a name that is none")?;
    }
    // Damaged attributes do not lead outside.
    check(attributes(&[3, 0, 1, 0]).count() == 0, "too short a length")?;
    check(
        attributes(&[9, 0, 1, 0, 1, 2, 3, 4]).count() == 0,
        "too long",
    )
}

fn smoke_nbd_messages() -> TestResult {
    match messages() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_messages);

/// The disk transfers, with the synchronous interface.
fn transfers(disk: &dyn BlockDeviceSync, server: &Server) -> Checked {
    let failed = |_| "a transfer failed";
    // More than goes in one request, and than the socket takes at once.
    let data = pattern(1, 700 * 512);
    disk.write(3, 700, &data).map_err(failed)?;
    check(
        server.disk.lock()[3 * 512..703 * 512] == data[..],
        "written data",
    )?;
    let mut back = vec![0; data.len()];
    disk.read(3, 700, &mut back).map_err(failed)?;
    check(back == data, "read data")?;
    check(server.count(CODE_WRITE) == 3, "the size of requests")?;

    disk.write_fua(9, 1, &data[..512]).map_err(failed)?;
    check(
        server.count(CODE_WRITE | wire::FUA) == 1,
        "no durable write",
    )?;
    let flushes = server.count(CODE_FLUSH);
    disk.flush().map_err(failed)?;
    check(server.count(CODE_FLUSH) == flushes + 1, "no flush")?;
    disk.trim(8, 4).map_err(failed)?;
    let zeros = server.disk.lock()[8 * 512..12 * 512]
        .iter()
        .all(|b| *b == 0);
    check(zeros && server.count(CODE_TRIM) == 1, "no trim")?;

    let last = disk.capacity();
    check(
        disk.read(last, 1, &mut back[..512]).is_err(),
        "past the end",
    )?;
    check(
        disk.write(last - 1, 2, &back[..1024]).is_err(),
        "over the end",
    )?;
    check(disk.read(0, 2, &mut back[..512]).is_err(), "a short buffer")
}

/// Set up by ioctl, as `nbd-client` and `qemu-nbd` do it.
async fn by_ioctl() -> Checked {
    const NAME: &str = "nbd9";
    let failed = |_| "a set-up ioctl failed";
    let server = Server::new(SIZE as usize);
    let socket = server.accept();
    let file = open(NAME)?;
    let caller = admin(Some(socket));

    let nobody = Caller {
        file: None,
        admin: false,
    };
    let refused = ioctl(&file, SET_FLAGS, 0, &nobody).await;
    check(refused == Err(FsError::OperationNotPermitted), "anyone may")?;
    let refused = ioctl(&file, SET_BLKSIZE, 768, &caller).await;
    check(refused == Err(FsError::InvalidData), "a block size of 768")?;
    let refused = ioctl(&file, 0xab42, 0, &caller).await;
    check(refused == Err(FsError::NotATty), "an unknown ioctl")?;
    let refused = ioctl(&file, DO_IT, 0, &caller).await;
    check(
        refused == Err(FsError::InvalidData),
        "a start without a socket",
    )?;
    let not = admin(Some(TcbArc::new(NoSocket)));
    let refused = ioctl(&file, SET_SOCK, 3, &not).await;
    check(
        refused == Err(FsError::InvalidData),
        "a file that is no socket",
    )?;

    ioctl(&file, SET_BLKSIZE, 512, &caller)
        .await
        .map_err(failed)?;
    ioctl(&file, SET_SIZE_BLOCKS, SIZE / 512, &caller)
        .await
        .map_err(failed)?;
    ioctl(&file, SET_FLAGS, u64::from(ALL_FLAGS), &caller)
        .await
        .map_err(failed)?;
    ioctl(&file, SET_SOCK, 3, &caller).await.map_err(failed)?;
    check(find_block_device(NAME).is_none(), "a disk before the start")?;
    check(file.stat().size == 0, "a size before the start")?;

    // This one returns when the connection has ended.
    let ended = Arc::new(IrqSafeSpinLock::new(None));
    let (slot, starter) = (ended.clone(), file.clone());
    narf_scheduler::spawn(async move {
        let result = ioctl(&starter, DO_IT, 0, &caller).await;
        *slot.lock() = Some(result);
    });
    check(soon(|| find_block_device(NAME).is_some()).await, "no disk")?;
    let disk = disk_of(NAME)?;
    check(
        disk.lba_size() == 512 && disk.capacity() == SIZE / 512,
        "the size",
    )?;
    check(file.stat().size == SIZE, "the size of the node")?;
    check(
        sysfs(NAME, "pid").as_deref() == Some("4321\n"),
        "the pid in sysfs",
    )?;
    check(sysfs(NAME, "backend").is_none(), "a backend in sysfs")?;
    transfers(&*disk, &server)?;

    // Through the node, at any place.
    let mut some = [0; 700];
    let read = file.read(3 * 512 + 100, &mut some).await;
    check(read == Ok(700), "reading the node")?;
    check(
        some[..] == server.disk.lock()[1636..2336],
        "the node's data",
    )?;

    let again = ioctl(&file, DO_IT, 0, &admin(None)).await;
    check(again == Err(FsError::Busy), "started twice")?;
    ioctl(&file, DISCONNECT, 0, &admin(None))
        .await
        .map_err(failed)?;
    check(soon(|| ended.lock().is_some()).await, "it does not end")?;
    check(*ended.lock() == Some(Ok(0)), "it ended with an error")?;
    check(
        server.count(CODE_DISCONNECT) == 1,
        "the server was not told",
    )?;
    check(
        disk.read(0, 1, &mut some[..512]).is_err(),
        "a disk that is gone",
    )?;
    ioctl(&file, CLEAR_SOCK, 0, &admin(None))
        .await
        .map_err(failed)?;
    drop((disk, file));
    check(find_block_device(NAME).is_none(), "the disk stays")?;
    let device = device::by_name(NAME).ok_or("the device went")?;
    check(!device.is_connected() && !device.is_open(), "it is held")
}

fn smoke_nbd_by_ioctl() -> TestResult {
    run(by_ioctl())
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_by_ioctl);

/// The queue: many requests at once, answered in another order.
async fn queued() -> Checked {
    const BYTES: usize = 8192;
    let netlink = Netlink::new();
    let server = Server::new(SIZE as usize);
    let index = netlink
        .connect(Some(10), &[server.accept()], &basics())
        .map_err(|_| "connecting failed")?;
    check(index == 10, "another device")?;
    let disk = disk_of("nbd10")?;
    let queue = disk.queue().ok_or("no queue")?;
    check(queue.limits().queue_depth == 128, "the depth of the queue")?;

    let mut caps = Vec::new();
    for i in 0..16 {
        let buffer = narf_io::alloc_coherent(BYTES, DomainId::DRIVER_1).map_err(|_| "memory")?;
        let data = pattern(i, BYTES);
        // SAFETY: the buffer is new, this long, and nobody else has it.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), buffer.cpu_mut_ptr::<u8>(), BYTES);
        }
        caps.push(narf_io::register_with_cap(buffer));
    }
    let request = |op, i: usize, buffer: usize| -> Result<BlockRequest, &'static str> {
        Ok(BlockRequest {
            op,
            lba: (i * BYTES / 512) as u64,
            blocks: (BYTES / 512) as u32,
            buffer: caps[buffer].derive().map_err(|_| "derive")?,
            qos: QosHint::Throughput,
            user_tag: i as u64,
        })
    };
    // Answers that wait for others are nothing for the search for partitions,
    // which asks for one thing after the other.
    check(
        soon(|| device::find(index).is_none_or(|d| !d.is_scanning())).await,
        "the search for partitions does not end",
    )?;
    server.answer(BACKWARDS);
    // The first eight go out, and come back into the other eight.
    for (op, into) in [(BlockOp::Write { fua: false }, 0), (BlockOp::Read, 8)] {
        let mut futures = Vec::new();
        for i in 0..8 {
            futures.push(queue.submit(request(op, i, into + i)?));
        }
        for done in all(futures).await {
            check(done.result.is_ok(), "a queued request failed")?;
        }
    }
    for i in 0..8 {
        let buffer = narf_io::resolve_cap(&caps[8 + i]).ok_or("buffer")?;
        // SAFETY: no request has the buffer any more.
        let got = unsafe { core::slice::from_raw_parts(buffer.cpu_ptr::<u8>(), BYTES) };
        check(
            got == &pattern(i as u32, BYTES)[..],
            "data of a queued read",
        )?;
    }

    // Pages, from the middle of one on.
    server.answer(PROPERLY);
    let buffer = narf_io::resolve_cap(&caps[0]).ok_or("buffer")?;
    let first = buffer.phys_addr().raw();
    let pages = [first + 4096, first].map(narf_memory::PhysAddr::new);
    let list = narf_io::sg::PageList::new(pages.to_vec(), BYTES, DomainId::DRIVER_1)
        .map_err(|_| "page list")?;
    let list = narf_io::register_pages_with_cap(list);
    let read_only = list.derive().map_err(|_| "derive")?;
    let mut sg = SgRequest::new(BlockOp::Write { fua: false }, 512, 8, read_only, 0);
    sg.offset = 2048;
    let done = queue.submit_sg(sg).await;
    check(done.result.is_ok(), "a write of pages")?;
    let data = pattern(0, BYTES);
    let expected = [&data[4096 + 2048..], &data[..2048]].concat();
    let written = server.disk.lock()[512 * 512..520 * 512].to_vec();
    check(written == expected, "data of a write of pages")?;

    // Zeros, a discard, a flush; and nothing beyond the end.
    let zeros = queue.submit(request(BlockOp::WriteZeroes, 32, 0)?).await;
    let written = server.disk.lock()[32 * BYTES..33 * BYTES].to_vec();
    check(
        zeros.result.is_ok() && written.iter().all(|b| *b == 0),
        "zeros",
    )?;
    let range = |start, blocks| LbaRange { start, blocks };
    check(queue.discard(range(16, 8)).await.is_ok(), "a discard")?;
    check(server.count(CODE_TRIM) == 1, "no trim for a discard")?;
    check(queue.flush().await.is_ok(), "a flush")?;
    check(
        queue.discard(range(2047, 2)).await.is_err(),
        "a discard over the end",
    )?;
    let beyond = queue.submit(request(BlockOp::Read, 128, 0)?).await;
    check(beyond.result.is_err(), "a read beyond the end")?;
    check(queue.in_flight() == 0, "requests are left")?;
    drop(buffer);
    narf_io::unregister_pages(list);
    caps.into_iter().for_each(narf_io::unregister);
    netlink.disconnect(10)
}

/// Poll them all until all are finished.
async fn all<T>(mut futures: Vec<core::pin::Pin<Box<dyn Future<Output = T> + Send>>>) -> Vec<T> {
    let mut done = Vec::new();
    core::future::poll_fn(move |cx| {
        futures.retain_mut(|f| match f.as_mut().poll(cx) {
            Poll::Ready(one) => {
                done.push(one);
                false
            }
            Poll::Pending => true,
        });
        match futures.is_empty() {
            true => Poll::Ready(core::mem::take(&mut done)),
            false => Poll::Pending,
        }
    })
    .await
}

fn smoke_nbd_queued() -> TestResult {
    run(queued())
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_queued);

/// Netlink: what it refuses, and devices that come and go.
async fn by_netlink() -> Checked {
    let netlink = Netlink::new();
    let server = Server::new(SIZE as usize);
    let index = |i: u32| {
        let mut attrs = Vec::new();
        put(&mut attrs, genl::ATTR_INDEX, &i.to_ne_bytes());
        attrs
    };
    let refused = netlink.ask(genl::CMD_DISCONNECT, &index(11), false);
    check(refused == Err(1), "anyone may disconnect")?;
    let refused = netlink.connect(Some(11), &[server.accept()], &[]);
    check(refused == Err(22), "a device without a size")?;
    let refused = netlink.ask(genl::CMD_CONNECT, &index(11), true);
    check(refused == Err(22), "a device without sockets")?;
    let refused = netlink.connect(Some(1 << 15), &[server.accept()], &basics());
    check(refused == Err(22), "a number without minor numbers")?;
    let refused = netlink.ask(genl::CMD_STATUS, &[6, 0, 1, 0, 1, 1, 0, 0], true);
    check(refused == Err(34), "a short number")?;
    check(
        netlink.disconnect(4711).is_err(),
        "a device that is not there",
    )?;
    // Several connections are for servers that can have them.
    let sockets = [server.accept(), server.accept()];
    let single = [(genl::ATTR_SIZE_BYTES, SIZE), (genl::ATTR_SERVER_FLAGS, 1)];
    check(
        netlink.connect(Some(11), &sockets, &single) == Err(22),
        "two connections",
    )?;
    check(
        netlink.status(11) == Some(false),
        "a failed one is connected",
    )?;

    // Numbers past those that are there to begin with, and going again.
    let flags = [
        (genl::ATTR_SIZE_BYTES, SIZE),
        (genl::ATTR_CLIENT_FLAGS, genl::CFLAG_DESTROY_ON_DISCONNECT),
        (
            genl::ATTR_SERVER_FLAGS,
            u64::from(proto::FLAG_READ_ONLY | 1),
        ),
    ];
    check(
        netlink.connect(Some(70), &[server.accept()], &flags) == Ok(70),
        "device 70",
    )?;
    check(netlink.status(70) == Some(true), "the state of device 70")?;
    let disk = disk_of("nbd70")?;
    check(disk.lba_size() == 1024, "the usual block size")?;
    check(disk.is_read_only(), "read-only")?;
    check(disk.write(0, 1, &[0; 1024]).is_err(), "a write")?;
    check(server.count(CODE_WRITE) == 0, "the write was sent")?;
    check(!disk.supports_trim(), "a trim")?;
    check(disk.read(5, 1, &mut [0; 1024]).is_ok(), "a read")?;
    check(
        sysfs("nbd70", "backend").as_deref() == Some("\n"),
        "the backend",
    )?;
    let busy = netlink.connect(Some(70), &[server.accept()], &flags);
    check(busy == Err(16), "connected twice")?;
    // Its ioctls are for getting rid of it.
    let file = open("nbd70")?;
    let refused = ioctl(&file, SET_FLAGS, 0, &admin(None)).await;
    check(refused == Err(FsError::InvalidData), "an ioctl on it")?;
    netlink.disconnect(70)?;
    // Whoever has it open keeps a disk, but one that does nothing. A mount is
    // as good as an open file.
    let mounted = SyncBlock::new(disk_of("nbd70")?);
    drop(file);
    check(find_block_device("nbd70").is_some(), "its disk goes")?;
    check(
        disk.read(5, 1, &mut [0; 1024]).is_err(),
        "a read without a server",
    )?;
    check(device::find(70).is_some(), "it goes while it is open")?;
    drop(mounted);
    check(find_block_device("nbd70").is_none(), "its disk stays")?;
    check(device::find(70).is_none(), "it does not go")?;
    check(crate::node::lookup("nbd70").is_none(), "its node stays")?;

    // Any that is free; and it disconnects when the last one closes it, be that
    // a program or a mount.
    let on_close = [
        (genl::ATTR_SIZE_BYTES, SIZE),
        (genl::ATTR_CLIENT_FLAGS, genl::CFLAG_DISCONNECT_ON_CLOSE),
    ];
    let socket = server.accept();
    let kept = || socket.keepers.load(Ordering::Acquire) != 0;
    let some = netlink
        .connect(None, core::slice::from_ref(&socket), &on_close)
        .map_err(|_| "connecting any device")?;
    check(kept(), "the socket is not kept")?;
    let name = format!("nbd{some}");
    let mounted = SyncBlock::new(disk_of(&name)?);
    let gone = || netlink.status(some) == Some(false);
    drop(open(&name)?);
    narf_time::sleep_until(Deadline::after_ms(100)).await;
    check(!gone(), "disconnected in use")?;
    drop(mounted);
    check(soon(gone).await, "not disconnected on close")?;
    check(soon(|| !kept()).await, "the socket is kept")?;

    // The same without the node, and a look at the disk is no use of it.
    let some = netlink
        .connect(None, &[server.accept()], &on_close)
        .map_err(|_| "connecting once more")?;
    let gone = || netlink.status(some) == Some(false);
    let disk = disk_of(&format!("nbd{some}"))?;
    disk.read(0, 1, &mut [0; 1024]).map_err(|_| "a read")?;
    narf_time::sleep_until(Deadline::after_ms(100)).await;
    check(!gone(), "disconnected although nobody used it")?;
    let mounted = SyncBlock::new(disk.clone());
    narf_time::sleep_until(Deadline::after_ms(100)).await;
    check(!gone(), "disconnected while mounted")?;
    drop(mounted);
    check(soon(gone).await, "not disconnected after the last use")
}

fn smoke_nbd_by_netlink() -> TestResult {
    run(by_netlink())
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_by_netlink);

/// A server that has errors, and one that is not in order.
async fn errors() -> Checked {
    let netlink = Netlink::new();
    let server = Server::new(SIZE as usize);
    // Without a time limit, a request whose only connection dies waits for
    // another connection for ever.
    let mut set = basics().to_vec();
    set.push((genl::ATTR_TIMEOUT, 1));
    let connect = || {
        netlink
            .connect(Some(12), &[server.accept()], &set)
            .map_err(|_| "connecting failed")
    };
    let mut sector = [0; 512];
    connect()?;
    let disk = disk_of("nbd12")?;
    server.answer(WITH_ERRORS);
    check(
        disk.read(0, 1, &mut sector).is_err(),
        "a read with an error",
    )?;
    check(disk.write(0, 1, &sector).is_err(), "a write with an error")?;
    server.answer(PROPERLY);
    check(
        disk.read(0, 1, &mut sector).is_ok(),
        "a read after an error",
    )?;
    // The reply to nothing ends the connection, and with it the device: there
    // is no other and no time was given to find one.
    for how in [TWICE, WITH_GARBAGE] {
        server.answer(how);
        let first = disk_of("nbd12")?.read(0, 1, &mut sector);
        if how == TWICE {
            check(first.is_ok(), "the first of two replies")?;
            server.answer(PROPERLY);
            let dead = |sector: &mut [u8]| match find_block_device("nbd12") {
                Some(disk) => disk.read(0, 1, sector).is_err(),
                None => true,
            };
            check(soon(|| dead(&mut sector)).await, "two replies are fine")?;
        } else {
            check(first.is_err(), "garbage is fine")?;
        }
        netlink.disconnect(12)?;
        check(find_block_device("nbd12").is_none(), "the disk stays")?;
        if how == TWICE {
            connect()?;
        }
    }
    // The old disk does not lead to a new server.
    connect()?;
    server.answer(PROPERLY);
    check(disk.read(0, 1, &mut sector).is_err(), "the old disk works")?;
    check(
        disk_of("nbd12")?.read(0, 1, &mut sector).is_ok(),
        "the new one",
    )?;
    drop(disk);
    netlink.disconnect(12)
}

fn smoke_nbd_errors() -> TestResult {
    run(errors())
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_errors);

/// Devices that listeners were told about.
static DEAD: IrqSafeSpinLock<Vec<u32>> = IrqSafeSpinLock::new(Vec::new());

fn listen(_: u64, group: u32, message: &[u8]) {
    if group == genl::GROUP && message[16] == genl::CMD_LINK_DEAD {
        let index = attributes(&message[20..]).find(|(kind, _)| *kind == genl::ATTR_INDEX);
        if let Some(index) = index.and_then(|(_, raw)| raw.first_chunk()) {
            DEAD.lock().push(u32::from_ne_bytes(*index));
        }
    }
}

/// Lost connections: another takes over, or a new one.
async fn lost() -> Checked {
    let netlink = Netlink::new();
    let server = Server::new(SIZE as usize);
    server.disk.lock()[..512].copy_from_slice(&pattern(7, 512));
    let mut sector = [0; 512];
    DEAD.lock().clear();

    // One of two connections does not answer.
    let silent = Server::new(SIZE as usize);
    silent.answer(NOT);
    let mut set = basics().to_vec();
    set.push((genl::ATTR_TIMEOUT, 1));
    netlink
        .connect(Some(13), &[silent.accept(), server.accept()], &set)
        .map_err(|_| "connecting failed")?;
    let disk = disk_of("nbd13")?;
    check(
        disk.queue().is_some_and(|q| q.limits().nr_queues == 2),
        "queues",
    )?;
    // Which of the two has it depends on the CPU, so ask from all queues.
    let mut asked = 0;
    while silent.count(CODE_READ) == 0 {
        check(asked < 300, "one connection is never used")?;
        asked += 1;
        disk.read(0, 1, &mut sector)
            .map_err(|_| "a read by the other")?;
        check(sector[..] == pattern(7, 512)[..], "data by the other")?;
        narf_scheduler::yield_now().await;
        if narf_lib::smp::online_count() < 2 && asked == 3 {
            break;
        }
    }
    netlink.disconnect(13)?;
    check(
        disk.read(0, 1, &mut sector).is_err(),
        "read when disconnected",
    )?;
    drop(disk);

    // The only connection dies. Requests wait for the next.
    let mut set = basics().to_vec();
    set.push((genl::ATTR_TIMEOUT, 1));
    set.push((genl::ATTR_DEAD_CONN_TIMEOUT, 20));
    DEAD.lock().clear();
    let first = server.accept();
    netlink
        .connect(Some(13), core::slice::from_ref(&first), &set)
        .map_err(|_| "connecting failed")?;
    let disk = disk_of("nbd13")?;
    disk.read(0, 1, &mut sector).map_err(|_| "a read before")?;
    first.shutdown();
    check(soon(|| *DEAD.lock() == [13]).await, "nobody was told")?;
    let queue = disk.queue().ok_or("no queue")?;
    let read = Arc::new(AtomicU32::new(0));
    let seen = read.clone();
    let reader = disk.clone();
    narf_scheduler::spawn_stackful(async move {
        let mut sector = [0; 512];
        let good = reader.read(0, 1, &mut sector).is_ok() && sector[..] == pattern(7, 512)[..];
        seen.store(if good { 1 } else { 2 }, Ordering::Release);
    });
    check(
        soon(|| queue.in_flight() == 1).await,
        "the read does not wait",
    )?;
    narf_time::sleep_until(Deadline::after_ms(50)).await;
    check(read.load(Ordering::Acquire) == 0, "a read without a server")?;
    let sockets = socket_list(&[server.accept()]);
    netlink
        .about(genl::CMD_RECONFIGURE, 13, &sockets)
        .map_err(|_| "a new socket")?;
    check(
        soon(|| read.load(Ordering::Acquire) != 0).await,
        "still no answer",
    )?;
    check(read.load(Ordering::Acquire) == 1, "the read failed")?;
    // Another one is not needed, which is no error.
    let sockets = socket_list(&[server.accept()]);
    let spare = netlink.about(genl::CMD_RECONFIGURE, 13, &sockets);
    check(spare.is_ok(), "a socket too many")?;

    // A server that does not answer, and nobody comes.
    let mut short = Vec::new();
    put(
        &mut short,
        genl::ATTR_DEAD_CONN_TIMEOUT,
        &1u64.to_ne_bytes(),
    );
    netlink
        .about(genl::CMD_RECONFIGURE, 13, &short)
        .map_err(|_| "another time limit")?;
    server.answer(NOT);
    check(
        disk.read(0, 1, &mut sector).is_err(),
        "a read without an answer",
    )?;
    server.answer(PROPERLY);
    check(
        disk.read(0, 1, &mut sector).is_err(),
        "it came back by itself",
    )?;
    drop((disk, queue));
    netlink.disconnect(13)
}

fn smoke_nbd_lost_connections() -> TestResult {
    let old = install_event_sink(listen);
    let result = run(lost());
    if let Some(old) = old {
        install_event_sink(old);
    }
    result
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_lost_connections);

/// The partitions of a disk, and a disk that changes its size.
async fn partitions() -> Checked {
    let netlink = Netlink::new();
    let server = Server::new(SIZE as usize);
    {
        let mut disk = server.disk.lock();
        // One entry of an MBR: Linux, 64 sectors from sector 16 on.
        disk[446 + 4] = 0x83;
        disk[446 + 8..446 + 12].copy_from_slice(&16u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&64u32.to_le_bytes());
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        disk[16 * 512..17 * 512].copy_from_slice(&pattern(3, 512));
    }
    netlink
        .connect(Some(14), &[server.accept()], &basics())
        .map_err(|_| "connecting failed")?;
    let there = || find_block_device("nbd14p1").is_some();
    check(soon(there).await, "no partition")?;
    {
        let partition = disk_of("nbd14p1")?;
        let mut sector = [0; 512];
        partition.read(0, 1, &mut sector).map_err(|_| "a read")?;
        check(sector[..] == pattern(3, 512)[..], "the partition's data")?;
    }
    let number = narf_filesystem::sysfs::get_root()
        .get_child("devices")
        .and_then(|d| d.get_child("virtual"))
        .and_then(|d| d.get_child("block"))
        .and_then(|d| d.get_child("nbd14"))
        .and_then(|d| d.get_child("nbd14p1"))
        .and_then(|d| d.attr_show("dev"));
    check(
        number.as_deref() == Some("43:449\n"),
        "the partition's number",
    )?;

    let mut smaller = Vec::new();
    put(
        &mut smaller,
        genl::ATTR_SIZE_BYTES,
        &(SIZE / 2).to_ne_bytes(),
    );
    netlink
        .about(genl::CMD_RECONFIGURE, 14, &smaller)
        .map_err(|_| "another size")?;
    check(disk_of("nbd14")?.capacity() == SIZE / 1024, "the new size")?;
    netlink.disconnect(14)?;
    check(soon(|| !there()).await, "the partition stays")
}

fn smoke_nbd_partitions() -> TestResult {
    run(partitions())
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_partitions);

/// Closing the device while requests are under way, and with a server that
/// reads nothing.
async fn given_up() -> Checked {
    let netlink = Netlink::new();
    let server = Server::new(SIZE as usize);
    server.answer(NOT);
    netlink
        .connect(Some(15), &[server.accept()], &basics())
        .map_err(|_| "connecting failed")?;
    let disk = disk_of("nbd15")?;
    let queue = disk.queue().ok_or("no queue")?;
    let left = Arc::new(AtomicU32::new(12));
    for i in 0..12u16 {
        let (disk, left) = (disk.clone(), left.clone());
        narf_scheduler::spawn_stackful(async move {
            let data = vec![0; 128 * 512];
            let result = match i % 2 {
                0 => disk.write(u64::from(i) * 128, 128, &data),
                _ => disk.read(u64::from(i) * 128, 128, &mut data.clone()),
            };
            if result.is_err() {
                left.fetch_sub(1, Ordering::AcqRel);
            }
        });
    }
    // With the driver's own, which looks for partitions.
    check(
        soon(|| queue.in_flight() == 13).await,
        "not all are under way",
    )?;
    netlink.disconnect(15)?;
    let done = soon(|| left.load(Ordering::Acquire) == 0).await;
    check(done, "requests are left")?;
    check(queue.in_flight() == 0, "tags are left")?;
    drop((disk, queue));

    // Nobody at the other end reads: the farewell does not get through.
    let (_kept, socket) = pair();
    let mut set = basics().to_vec();
    set.push((genl::ATTR_TIMEOUT, 1));
    netlink
        .connect(Some(15), &[socket], &set)
        .map_err(|_| "connecting again failed")?;
    let disk = disk_of("nbd15")?;
    let big = vec![0; 256 * 512];
    check(
        disk.write(0, 256, &big).is_err(),
        "a write that nobody reads",
    )?;
    netlink.disconnect(15)
}

fn smoke_nbd_given_up() -> TestResult {
    run(given_up())
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_given_up);

/// What the node is, and who may set it up.
fn smoke_nbd_nodes() -> TestResult {
    let Some(node) = crate::node::lookup("nbd8") else {
        return TestResult::Fail("no node");
    };
    if node.rdev() != narf_filesystem::devfs::linux_makedev(43, 256) {
        return TestResult::Fail("the node's number");
    }
    if node.stat().size != 0 || find_block_device("nbd8").is_some() {
        return TestResult::Fail("an unconnected device has a disk");
    }
    if crate::node::lookup("nbd16").is_some() || crate::node::lookup("nbd08").is_some() {
        return TestResult::Fail("a node too many");
    }
    // The minor numbers shared out, as far as they go.
    let shifts = [
        (0, 1 << 20),
        (1, 16),
        (15, 16),
        (16, 1 << 15),
        (255, 1 << 12),
    ]
    .map(|(partitions, devices)| device::split_minors(partitions, devices));
    if shifts != [Some(0), Some(1), Some(4), Some(5), Some(8)] {
        return TestResult::Fail("the bits for the partitions");
    }
    if device::split_minors(256, 1).is_some() || device::split_minors(16, (1 << 15) + 1).is_some() {
        return TestResult::Fail("more than there are minor numbers for");
    }
    let _: fn(&NbdFile) -> bool = NbdFile::can_poll;
    TestResult::Pass
}
kernel_test_in!("drivers/storage/nbd", smoke_nbd_nodes);
