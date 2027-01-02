# userspace — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 covered the
> Process abstraction + bootstrap + stable user-ABI promise;
> v1.0 locks the syscall versioning wire format that the
> drivers framework SDK mirrors, the PT_INTERP bootstrap, the
> POSIX-shim scope, and fork/exec semantics.

## 1. Purpose & scope

**Owns:** Process (and thread) abstraction at kernel level, ELF loader,
vDSO-like async-ring bootstrap page, relibc glue, minimal POSIX shim
surface that relibc needs.

**Does NOT own:** A specific shell / init / service manager. Those are
applications above NARF.

## 2. Assumptions

- `capabilities/` mints per-task cap tables.
- `ipc/` provides the ring pairs that a new process inherits.
- `memory/` allocates user address space and (optionally) a user PKU key.
- `scheduler/` schedules user tasks identically to kernel tasks (both
  are Futures).

## 3. Public interface

A pending interruptible DRM ioctl can arm a completion future against the
stackful caller's waker before parking. The syscall releases the registration
after wake, timeout or interruption and rechecks the original request.
An ioctl whose driver answers `FsError::Restart` (`-ERESTARTSYS`: a signal or
the freezer ended its wait before anything was done) runs again from its
original arguments, or returns `EINTR` after a handler without `SA_RESTART`.
A polled sync_file with a pending leaf shares one completion watch among its
poll and epoll registrations (`sync_file_poll`'s one fence callback), and
publishes no re-poll deadline. It becomes readable after every leaf has
terminated. The watch waits for a time-based leaf with a timer at its signal
time, and for a device leaf with its completion hint, rechecking every 1 ms
(the only wake for a fence without a hint). It runs on any CPU, as Linux runs
the callback wherever the fence signals.

#### Shared L3 cache allocation

A host `CAP_SYS_ADMIN` holder can mount one x86 `resctrl` instance and create
allocation groups directly beneath its root. Mounting probes every CPU of a
fully online machine. It requires compatible L3 CAT capabilities, an
unowned association on each CPU, and unified cache allocation. Group creation
allocates a free hardware class with neutral peer-resource profiles.

Write e.g. `L3:0=0f;7=f0` to a group's `schemata` to select allowed cache
ways by Linux cache ID. Partial domain updates preserve the other domains.
An AMD LLC updates every logical CPU in that domain. Shared Intel registers
use one representative. A failed transaction restores and verifies each
touched programming target. A failed restoration reports I/O failure.
Overlapping masks are allowed. CAT controls cache allocation and confers no
confidentiality or speculation-control guarantee.

Writing visible Linux TIDs to `tasks` moves those threads. A comma separates
multiple TIDs and an error stops the write at that entry. Zero selects the
caller. Children inherit their creator's committed class. Mask selection
follows migration. Removing a group returns its members to the root class,
and an old file descriptor cannot address a recycled group. Unmount restores
the original masks. An actual CPU reset, S3, or S4 invalidates active
allocation programming. The mount then reports I/O failure and task switches
select the default class. Unmount to restore the saved profiles before
creating a fresh policy. An unmounted system or an untouched mount makes no
CAT register writes during normal scheduling or resume.

This implementation provides task-based, unified L3 allocation. Additional
mount options, monitoring groups, CPU-based groups, L2, bandwidth, and
code/data partitions are outside this interface.

`proc_thread_list` enumerates the maintained thread-group membership index,
then validates each member against the task registry outside the index lock.
It includes registered zombies until reap, rejects stale or moved members,
and translates scheduler task IDs to namespace-visible Linux thread IDs.
Listing one process's threads does not snapshot unrelated tasks.

The `native-ring` Cargo feature is off by default. Enabling it registers
`Bootstrap` (0x4001) and `RingKick` (0x4003), compiles native session/dispatcher
support, and forwards the feature to `narf-abi` and `narf-scheduler`.
Without it these syscall numbers remain reserved and return `InvalidOp`
through the existing native syscall return convention; Tasks contain no
native session or caller-authority fields.
The Linux-compatible syscall surface and kernel IPC rings are independent.

Native Bootstrap installs a kernel-owned session in the executing Task. It
retains the submitting task's scheduler authority, execution generation,
explicit SQ/CQ page pins, address-space ownership and a terminal close flag.
Pins outlive munmap and keep kernel ring aliases valid until session release. The
wire header cannot choose its owner. RingKick borrows this session and owner
for its synchronous stack lifetime, without global bootstrap/task lookup or
per-operation Arc traffic. Bootstrap replacement closes the previous session;
successful exec replaces the authority image and closes old sessions before
entering the new image. Exit revokes admission before zombie publication.
Unspawned `PendingUserProcess` destruction retires and unregisters preparation.
Kernel ring endpoints are taken exactly once.

Async dispatch binds its originating session once and keeps that context
through admission to the backend. The native FD/MM bridge verifies that the
executing task owns the supplied authority; foreign-worker operations return
`Unsupported` until an explicit owner-aware backend exists. It never resolves
FDs or user addresses using a worker's ambient context. This kernel-only
context is not part of the frozen user ABI.

Sync-file FILE_INFO preserves native `DrmFence::status` errors for each leaf.
Poll and count-only FILE_INFO remain pending until all leaves terminate;
terminal errors then make the aggregate readable. Detailed FILE_INFO follows
Linux's ordered first-nonpositive leaf rule, which can expose an earlier error
while a later sibling is pending. Each leaf is filled as
`sync_fill_fence_info` does: its status first, then the names and the
timestamp of a leaf that is signalled, so a nonzero leaf status always comes
with a nonzero `timestamp_ns` (the driver's recorded signal time, else the
first instant the file saw the leaf signalled), even for a fence that
completes during the query. Intel NONBLOCK presentation exports its native
completion fence in the calling ioctl before the owned background job is
published; no user address or ioctl context escapes into that worker.

Device ioctl contexts implement the filesystem's atomic aligned qword
load-acquire/store-release hooks using `narf_arch::access_user_u64_guarded`.
The syscall boundary validates the full user range before entering the
fault-contained access, including on racing unmaps. User-fence reads and
writes do not pass through the byte-copy helpers.

Network device ioctls bridge bounded native NIC controls to Linux ethtool:
link settings, rings/channels/RSS/coalescing, pause/EEE/WoL, counters/names,
register/NVM reads, diagnostics, link restart and supported L2 flow rules.
Feature ioctl/netlink queries share the actual interface offload policy.
SFEATURES preserves Linux's positive status bitmap through the ioctl return;
GLINK requires administrative up and carrier. Generic Netlink exposes the
implemented native controls and both compact and verbose feature bitsets.
Existing network namespace checks and `CAP_NET_ADMIN` policy precede mutations.
`SIOCSHWTSTAMP`/`SIOCGHWTSTAMP` report the effective ALL/NONE RX and ON/OFF TX
configuration. `SO_TIMESTAMPING` (`_OLD`/`_NEW`, `struct so_timestamping`)
works on AF_PACKET, UDP, TCP, raw and ping sockets of both families
(`sock_set_timestamping`); a
send's `SO_TIMESTAMPING` / `SCM_TS_OPT_ID` control messages apply to it
(`__sock_cmsg_send`). TX reports (`SCHED`, `SND` software and hardware, TCP
`ACK`; `OPT_ID`, `OPT_TSONLY`, `OPT_STATS`, `OPT_TX_SWHW`) share the error
queue with ICMP errors and are read with `MSG_ERRQUEUE`: `SCM_TIMESTAMPING{,_NEW}`
(+ `SCM_TIMESTAMPING_OPT_STATS`) then `PACKET_TX_TIMESTAMP`, `IP_RECVERR`
(with `ip_cmsg_recv` under `OPT_CMSG`) or `IPV6_RECVERR`, raising POLLERR.
Datagrams the socket layer loops back in-process are stamped as `lo` stamps
them (`SCHED`, `SND`; TCP's `ACK` at once), with the statistics of the connection
within the host (`End::opt_stats`). Receives report
`SCM_TIMESTAMPING` (software and driver hardware stamps,
`SCM_TIMESTAMPING_PKTINFO`) per `__sock_recv_timestamp` / `tcp_recv_timestamp`.

Dynamic CLOCKFD ids resolve the open file's `hardware_clock` interface for
clock_gettime/getres/settime/adjtime. As Linux `kernel/time/posix-clock.c`,
the descriptor mode is the only authority (no `CAP_SYS_TIME`):
`pc_clock_settime` validates the timespec (`timespec64_valid_strict`,
-EINVAL) before it requires a writable description (-EACCES), and
`pc_clock_adjtime` requires one only for modes ≠ 0; offsets/times/frequency
modes are validated and copied through guarded user access. The PHC is independent of system time. `SO_TXTIME` and
`SCM_TXTIME` propagate hardware launch times (and `SO_PRIORITY` queue selection)
onto outbound `AF_PACKET` frames. `AF_XDP` (44) and `AF_BYPASS` (45) need
CAP_NET_RAW over the network namespace to open, bind to that namespace's
devices only (`ENODEV` for another's), and expose
UMEM/ring setup through `SOL_XDP` (including user-page `XDP_UMEM_REG`,
`XDP_MMAP_OFFSETS`, `XDP_STATISTICS`, and `mmap` of RX/TX/FILL/COMPLETION rings)
and direct queue binding through `XDP_ZEROCOPY` (flag 4), with network
administration permission for hardware binding and truthful `XDP_OPTIONS`.
`XDP_UMEM_REG` takes a range that is all memory the caller may write
(`xdp_umem_pin_pages`), faults it in and keeps its contents; `EFAULT` if the
first page is not such memory and `ENOMEM` if a later one is not, after which
the socket still has no UMEM. Its pages count against the `RLIMIT_MEMLOCK` of
the caller's user (`xdp_umem_account_pages`, `ENOBUFS`; not with
`CAP_IPC_LOCK`) and are charged to the caller's memory cgroup, until the socket
and every mapping of them is gone.

`AF_ALG` (38, `SOCK_SEQPACKET`, protocol 0; `crypto.af_alg_restrict` 2 →
`EAFNOSUPPORT`) binds a `sockaddr_alg` of type `hash`, `skcipher`, `aead` or
`rng` to an algorithm or driver name through the crypto API (templates such
as `hmac(sha256)` instantiate; at restriction level 1 Linux's per-type
allowlists apply and a refused bind is `ENOENT`). `setsockopt(SOL_ALG)` on
the bound socket takes `ALG_SET_KEY` (bounded by `net.core.optmem_max`,
`ENOMEM`), `ALG_SET_KEY_BY_KEY_SERIAL` (user and logon keys),
`ALG_SET_AEAD_AUTHSIZE` (value = optlen) and `ALG_SET_DRBG_ENTROPY`
(`CAP_SYS_ADMIN`, once, ≤ 128 bytes); options are `EBUSY` once a keyed
operation socket exists. `accept` returns an operation socket (`ECONNABORTED`
when an address is requested); accepted before the key, it answers `ENOKEY`
until the parent is keyed, unless the key of the hash is optional (`blake2b-*`,
`blake2s-*`, `crc32`, `crc32c`). Hash sockets stream with `MSG_MORE`, truncate a
short `recv` with `MSG_TRUNC`, and clone partial state on `accept`. An open
digest keeps the running state of the hash (`narf_crypto::api::HashStream`) and
none of its input, so its message may be of any length. Cipher
sockets take `ALG_SET_OP` / `ALG_SET_IV` / `ALG_SET_AEAD_ASSOCLEN` control
messages, queue up to `max(sk_sndbuf & PAGE_MASK, PAGE_SIZE)` (a send past it
is short; a full queue is `EAGAIN`/blocks), process whole chunks while
`MSG_MORE` keeps a request open (a `ctr(...)` chunk is its counter block:
8 bytes for `ctr(des3_ede)`), and carry the IV forward (CBC, CTR, LRW).
Template names (`cbc(des3_ede)`, `xts(aes)`, `cbc(aes-generic)`) are
instantiated on `bind` as on any crypto API lookup. AEAD
input is `AAD ‖ text`, output `AAD ‖ result`; a failed tag is `EBADMSG`. Rng
sockets return ≤ 128 bytes per `recv`; `ALG_SET_KEY` reseeds. `poll` follows
`af_alg_poll` for cipher sockets and reports nothing for hash and rng
sockets. Of two concurrent calls on one operation socket the second sleeps
until the first is done (`lock_sock`). Keys and queued data are wiped on
release. `/proc/sys/crypto/af_alg_restrict` (default 1) and
`/proc/sys/net/core/optmem_max` (default 131072) are the sysctls.
`net.core.optmem_max` and `net.unix.max_dgram_qlen` are of the network namespace: a
socket goes by that of its own, a new namespace begins with 131072 and 10 whatever the
others have (`preinit_net_sysctl`, `unix_net_init`), and the root of the user namespace
that owns it sets them (`procfs::net_values::NetValue`).

`AF_KEY` (15, `SOCK_RAW`, protocol `PF_KEY_V2` = 2) is PF_KEY v2
(`socket/pfkey.rs` over `narf_net::key`). `pfkey_create`'s order holds:
`CAP_NET_ADMIN` over the creator's network namespace (`EPERM`), then the
type (`ESOCKTNOSUPPORT`), then the protocol (`EPROTONOSUPPORT`).
`sendmsg` takes one PF_KEY message and ignores any address; a malformed
base header fails the call (`EINVAL`, `EMSGSIZE`; `MSG_OOB` is
`EOPNOTSUPP`), every later error comes back as a header-only message with
`sadb_msg_errno` and the call returns the length. `recvmsg` returns one
message (no address; `MSG_TRUNC` as for datagrams; `MSG_PEEK`), blocks or
is `EAGAIN` when none is queued, and polls `POLLIN` while one is. Only
`SOL_SOCKET` options exist (`SO_RCVBUF` / `SO_SNDBUF` bound the queue and
the message size); other levels, `bind`, `connect`, `listen`, `accept`,
`shutdown`, `getsockname`, `getpeername` and `socketpair` are
`EOPNOTSUPP`. Close leaves the namespace's PF_KEY table and wipes the
queue. Kernel tests: `userspace/af_key`.

The file-backed ELF loader returns `LoadedElf` (address space, entry, load
bias, parsed image). `load_elf_into_at_file` returns the entry; the
byte-only wrappers retain their existing return types. Demand-paged PT_LOAD
mappings fault in on first touch after the new image starts — there is no
eager page-in inside execve, matching Linux's `binfmt_elf`, which maps with
`elf_map` and reads zero file bytes before the image runs. The interpreter
is demand-paged the same way when it comes from the filesystem, writable
segments included: Linux never relocates any interpreter — ld.so relocates
itself in bootstrap — so no kernel pass writes its pages before first
touch. A segment under 64 KiB, and every segment of an image without a file, is
copied instead.

The numbers in ELF headers do not size kernel memory. A `PT_LOAD` that ends past
the user half is `ImageWindowOverflow`; one that is copied must lie inside the
image (`ByteCopyOutOfBounds`), and one of a file must have its bytes at the same
offset in the page as its address (`MisalignedSegment`, `elf_map`'s `EINVAL`),
all before memory is taken. The segments of an image without a file (a memfd) may
not add up to more than twice its size (`ByteCopyOutOfBounds`). `PT_INTERP` is the first such header and holds 2 to
`PATH_MAX` bytes that end in a NUL. At most 64 KiB of the first `PT_DYNAMIC` is
read. `stage_tls` lays out a TLS block of at most 1 MiB, TCB and alignment
included; a program with a larger template gets the block of one without
`PT_TLS`, and sets up its own as on Linux.

The pages of copied segments, the stack and the TLS block are user memory
(memory §3 `alloc_user_frame_waiting`). `NewFrames` owns them until the region
does, so a load that fails at any point gives all of them back. `execve` has the
point of no return of Linux (`begin_new_exec`): the argument strings are asked
about, and the headers of the image and of its interpreter are read, before
anything is mapped. An error up to there is the call's, and its caller runs on as
it was: `ENOMEM` when memory was short (`ProcessLoadError::is_out_of_memory`),
`E2BIG` for strings that `vm.overcommit_memory` refuses, that of the interpreter's
lookup, `ELIBBAD` for an interpreter that is no program of the same kind, and
otherwise `ENOEXEC`. After it the process dies of SIGSEGV instead
(`bprm_execve`): a segment that cannot be mapped, or a program past `RLIMIT_AS`,
`RLIMIT_DATA` or `vm.overcommit_memory`. That is asked about as if the old program
was gone (`exec_old`), unless a vfork parent or another process runs in its memory.
A usermode helper (`umh`) that fails to load gives `ENOMEM` for these errors.

Blocking poll/ppoll and select/pselect distinguish providers with a durable
readiness arm or broadcast notification from silent legacy providers (such
as serial ttys). A set containing a silent provider sleeps to a recheck no
later than 10 ms, clamped by any earlier provider deadline or application
timeout. This is a scheduler wake deadline only: the application's absolute
timeout survives syscall re-execution unchanged. Fully notifying sets keep
their event-driven wait, including infinite waits without periodic retries.
An empty or negative-only set waits only for its timeout or a signal.
Each entry in a blocking poll has its own wait registration, including
repeated descriptors and descriptors sharing a readiness queue. An entry
with no requested events still receives errors and hangups while another
entry for the same socket can wake independently on incoming data.

Device ioctl dispatch passes an `IoctlContext` with guarded process-memory
copies, the open description's O_NONBLOCK state, retained descriptor lookup
and the caller's thread-group ID to FileOps. The syscall layer also owns the
Linux sync_file type and serves its `IoctlContext` seam
(`sync_file_fences`, `install_sync_file`, `restart_after`) to drivers; `restart_after`
parks the ioctl with `park_reexecute_on_io_until` and re-executes it, which is
Linux's `-ERESTARTSYS` under `handle_signal`.
sync_file fds hold a set of leaf fences (Linux `dma_fence_unwrap`; a merge
or a multi-fence export is a `dma_fence_array`) and answer
`SYNC_IOC_MERGE` (fd reserved first, so EMFILE precedes EFAULT/EINVAL;
`flags`/`pad` EINVAL; non-sync_file `fd2` ENOENT; `__dma_fence_unwrap_merge`
semantics), `SYNC_IOC_FILE_INFO` (the two-call protocol of
`sync_file_ioctl_fence_info`, `sync_file_get_name` naming) and
`SYNC_IOC_SET_DEADLINE` (`pad` EINVAL, otherwise an accepted hint); others are
ENOTTY. A file is readable once every leaf signalled. Fence names: VirtIO-GPU
`virtio_gpu`/`controlq`; atomic `OUT_FENCE_PTR` fences `narf_kms`/`vblank`
(one context each, timestamp = the simulated vblank); stubs `stub`/`stub`;
signalled fences report Linux's `detached-driver`/`signaled-timeline`.
VirtIO-GPU atomic KMS commits resolve a plane `IN_FENCE_FD` through the same
`sync_file_fences` seam before any KMS mutation; a pending leaf requests a
side-effect-free parked retry, while `TEST_ONLY` validates but does not wait.
The shared sound
registry's PCM/control files implement the ALSA ABI; syscall handlers contain
no sound-card lookup or driver-specific request branches. Device mmap validation
runs before VMA replacement, and direct mappings atomically retain their backing
allocation and frames. Device errors propagate instead of selecting a copied
file fallback. A mapping keeps its device's protection limits for mprotect.
ALSA's EBADFD (77), ENXIO (6), EPIPE (32), ESTRPIPE (86), ENOSPC (28),
EAGAIN (11), ENOTTY (25) and EFAULT
(14) remain distinct. PCM EPIPE does not raise the pipe/socket SIGPIPE signal.
See [sound §3.1](../../drivers/sound/specification/spec.md#31-linux-alsa-pcm-and-control-abi)
for implemented requests and compatibility limits.

Seccomp, through `seccomp(2)` (317 on x86_64, 277 on arm64) and `prctl(2)`,
supports strict mode and classic-BPF filter chains, including TSYNC,
`RET_ERRNO`, `RET_TRAP`, `RET_TRACE`, and `RET_USER_NOTIF`. A user-notify
action without an attached listener returns `ENOSYS`; installing the filter
with `SECCOMP_FILTER_FLAG_NEW_LISTENER` returns one listener fd for that filter
(a second listener on the chain is `EBUSY`). When the last descriptor of the
listener is closed, the calls that wait for its answer and all later ones end
with `ENOSYS`, and the chain may get another listener. When no task has the
filter any more, the listener polls `POLLHUP` and a receive is `ENOENT`. The
listener serves
`SECCOMP_IOCTL_NOTIF_RECV`, `SECCOMP_IOCTL_NOTIF_SEND`, and
`SECCOMP_IOCTL_NOTIF_ID_VALID`: received records use the 80-byte
`seccomp_notif` layout, which has to be zero before, name the task by its number
in the receiver's pid namespace (0 if it has none there), IDs are unique per listener and stale after a response,
and a response either emulates a return or uses `CONTINUE` to dispatch the
original syscall. Forked tasks share the filter's listener and therefore feed
one notification stream. A tracer which opted into `PTRACE_O_TRACESECCOMP`
receives the filter data through `PTRACE_EVENT_SECCOMP`; before resume it may
replace `orig_rax`, which is rechecked once and then dispatched as the
replacement syscall. For a task with a filter the NARF-private numbers
(`0x4000..0x4100`) are not system calls: a call that the filter lets through,
by `ALLOW`, by a tracer or by `CONTINUE`, returns `ENOSYS`. Every call that
such a task can make therefore has the one number that Linux gives it on that
architecture. A filter that names a private number to allow it does not get it
back.

**File notification** (`fsnotify`). An inotify watch and a fanotify mark are on an
object and never on a path: on an inode (`object::Inode`: `SuperActive::inode_identity`
and `InodeKey`), or for fanotify also on a mount, a superblock or a mount namespace.
So a watch follows its file through renames, and is told of what is done by every
hard link, bind mount and descriptor, in every mount namespace. It ends
- with its inode (`IN_DELETE_SELF`, `IN_IGNORED`): after the last name and the last
  close, whichever comes last, or when a rename replaces the last name;
- with the last mount of its filesystem (`IN_UNMOUNT`, `IN_IGNORED`), once
  `narf_filesystem::watch` says that the superblock is gone;
- after its first event with `IN_ONESHOT`, with `inotify_rm_watch`, or with its group.

A file on no mount, as a pipe or a socket that a `/proc/<pid>/fd` link leads to, is
known by its device and inode number. An inode without a number is known by the object
that is kept for it; its key has a number that stands for that (`InodeKey::stand_in`). A
mark holds its inode, and with it this object. An evictable one does not, and ends with
the object. A device node that `mknod` made is the inode of the filesystem it is on,
whatever device it opens.
What an event is about besides its inode comes from the name of the open file
(`fd::names`): its directory, its name there, and its mount. Open files learn their
directory once somebody watches a directory; before that nobody asks.

`fsnotify::hooks` is what the system calls say, in Linux's order: an open that
creates is `CREATE`, `OPEN` and, with `O_TRUNC`, `MODIFY`; an exec `OPEN | OPEN_EXEC`
for the program, each script and the ELF interpreter; `unlink` `ATTRIB` for the inode,
`DELETE_SELF` if it is gone, and then `DELETE`; `link` `ATTRIB` and `CREATE`; `rename`
`RENAME`, `MOVED_FROM`, `MOVED_TO` (one cookie), `ATTRIB` of what it replaces,
`MOVE_SELF`, and the end of what it replaced. A change of both times is `ATTRIB`, of
one `ACCESS` or `MODIFY`; a truncation that takes a set-user-ID bit is one event with
`MODIFY | ATTRIB`. `sendfile`, `copy_file_range`, `splice`, `tee`, `vmsplice` and
asynchronous I/O tell of both files. `O_PATH` opens and the descriptors that fanotify
hands out (`FMODE_NONOTIFY`) tell nobody. A rename of one name of a file to another
name of it does nothing and tells nobody.
What the kernel changes in `cgroup.events` is told by superblock and inode.
A mapping holds the open file (`MappingOwner::file`, `vma->vm_file`), so `CLOSE_*`, and
`DELETE_SELF` for a file that is removed, come with the last descriptor or mapping,
whichever goes last; the segments of the ELF interpreter hold its open file as well.
An unmap closes it with no lock held (`mapped_file::release_retired`, §3.2).
LINUX-GAP: a node that the kernel itself makes or removes in devtmpfs is told to nobody
(`CREATE`, `DELETE`). The root of a bind mount goes by the name that it had when it was
bound, also after a rename by another path.

*Cost.* `mark::interested` is one relaxed load, and all that a call does while nobody
in the system wants such an event. If somebody does, `mark::maybe_marked` tells an
object without marks by one more load for each of file, directory, mount and
superblock, without a lock, and `FileName::is_watched_for` asks the mask of one that may
have some. The marks of an object are a slice that a change replaces,
so telling them holds no lock. Queues take their memory outside their locks and hold
`max_queued_events` and one that says that others were lost.

A fanotify event has the pid of the process that caused it, or with
`FAN_REPORT_TID` the tid of the thread, in the reader's PID namespace. In a group
made without CAP_SYS_ADMIN it is 0 for a process other than the reader.

An inotify descriptor implements `FIONREAD` / `TIOCINQ` (`0x541b`), returning
the bounded `int` byte count of its unread serialized event records. This is
the size a caller must be able to read without splitting an event; it remains
level-readable until those records are consumed.
`INOTIFY_IOC_SETNEXTWD` (`_IOW('I', 0, __s32)`, `0x40044900`) is available for
checkpoint/restore: its scalar ioctl argument sets the positive cursor for the
next new watch descriptor, with occupied values skipped cyclically. Zero or a
value above `INT_MAX` is `EINVAL`; other inotify-specific ioctl numbers are
`ENOTTY`. Generic `FIONBIO` remains the VFS-wide nonblocking flag operation.
A user has at most `fs.inotify.max_user_instances` instances
(`inotify_init1` is `EMFILE`) and, in all of them, `max_user_watches` watches
(`inotify_add_watch` of another file is `ENOSPC`). An event that says what the last
one that waits says (watch, mask and name) is not queued again.

`SocketFile::delegate_netlink_admin` accepts route and generic netlink
sockets in the delegated interface's namespace. Generic-family requests
receive that stored handle through `net::netlink_generic::RequestContext`;
ordinary socket creation conveys no Wi-Fi mutation authority.
`delegate_stack_admin_to_generic_socket` lets the trusted launcher attach
the admin handle returned by stack attachment to a task's generic-netlink
fd. This is an internal launcher API, not a Linux syscall accepting raw
capability bytes. Kernel generic-netlink events reach only subscribers in
the event's namespace and preserve their multicast group in packet info.
Native asynchronous control ACKs use `GenericReplyEndpoint`, which holds a
weak reference to the exact sending `SocketFile` and checks its namespace,
protocol and bound port before publication. It never looks up a replacement
socket by port id and does not keep a closed file alive across firmware waits.
Its optional native-emission source is a weak receipt from the actual
`SocketFile` provider, captured only after the full socket check outside
native device State. Final native checks use only concrete lifetime state,
without taking the socket lock or calling the sink. Namespace changes retire
the old source before publication, including move/back; final file Drop
retires and wakes native cleanup before release notifications. A reused port
never revives that weak source. Each endpoint captures its source generation
once; an old request cannot recapture a fresh source after namespace move/back.
A bound generic socket cannot rebind to a
different port. The receipt grants no administration, native key or packet
authority, and does not replace ordinary exact-source ACK/event checks.
The endpoint may explicitly retain a fresh control-child Admin after its
authorized parent/daemon/child delegation. These handles remain attached to
that exact file, alongside its existing parent handle, and preserve actual
parent/daemon/child grant and registration lifetimes. Lookup checks the actual
child namespace and prunes retired/revoked controls; a same-name successor,
closed source or reused port obtains no inherited grant. Replacing the base
socket delegation clears its retained child controls. Ordinary endpoints keep
their existing behavior, and no capability bytes cross the Linux wire ABI.
Owned command replies are queued with that socket's port id and group0 only
after actual terminal completion; multicast delivery remains independent.
A wireless-only service obtains its reply with
`net::stack::control_registered`, leaving IP frame delivery with the existing
stack. `network_daemon::prepare(process, &StackAttachReply, TaskSpec)` installs
that interface's explicit grant before making the loaded service runnable;
`spawn` prepares and publishes in one call. The pending form lets the
launcher install stdio/root/cwd before publishing. The service's ordinary
route/generic `socket()` calls automatically receive the grant. Fork/clone
inherit it (including supplicant daemonization), and exec retains it.
Revocation and interface/namespace authorization are checked at delegation
and every control request. A namespace move cannot transfer authority.
Netlink receive metadata keeps Linux's two multicast representations distinct:
`NETLINK_PKTINFO` carries the numeric group id, while the returned
`sockaddr_nl.nl_groups` carries the corresponding legacy 32-bit group mask
(zero for unicast and numeric groups above 32).
Netlink datagrams attach authenticated `SCM_CREDENTIALS` only when the receiver
enabled `SO_PASSCRED`: kernel-originated records use the kernel identity
(translated into the receiver's namespaces), while user-originated records
retain the sender's real uid/gid and pid captured at send time. This is
independent of `NETLINK_PKTINFO`, so a caller requesting only packet info needs
room for only that control record. Packet info precedes credentials, matching
Linux netlink ancillary ordering; truncation follows normal `MSG_CTRUNC` rules.
All that waits to be received on a netlink socket is charged at skb `truesize`
against its `SO_RCVBUF`; an empty queue takes one message of any size. A
unicast from another socket to a full queue waits, or returns `EAGAIN`
(`netlink_attachskb`), and a receive or the receiver's close wakes its sender.
A group message or a reply of the kernel that does not fit is lost, and the
socket's next receive reports `ENOBUFS`, once until everything queued before
was read, unless `NETLINK_NO_ENOBUFS` is set. The messages of one datagram are
handled one after the other, up to the first with an invalid `nlmsg_len`. A dump
of any family is made as it is read (`narf_net::netlink_dump`): the first datagram
with the request, if anything of `SO_RCVBUF` is free, and one more after each
receive that leaves half of it free, so that no more of a dump waits than that and
one datagram. A datagram holds as many messages as fit in 3776 bytes or, up to
32448, in the largest buffer that the socket was read with. Until its end another
request for a dump is `EBUSY`, and it ends with the socket. A dump whose
first datagram finds no room is answered with `ENOBUFS` and goes on later in the
same way. A dump ends with `NLMSG_DONE` and is not acknowledged as well. A
datagram over `SO_SNDBUF - 32` is `EMSGSIZE`.
Other tasks, including UID 0, acquire none. The caller remains responsible
for selecting/loading the service executable and presenting stack authority;
these APIs never infer a grant from a process name or UID.
AF_UNIX ancillary credentials follow Linux's common-SCM contract. Automatic
credentials capture the sender's real uid/gid and send-time pid when either
endpoint requests credential passing; an explicit `SCM_CREDENTIALS` record is
accepted only for the caller's real/effective/saved IDs and own pid, unless the
corresponding namespace capability authorizes an override. Accepted sockets
inherit the listener's `SO_PASSCRED` state. Datagram, seqpacket, stream-range,
and netlink receive metadata stays associated with the dequeuing task, and a
stream receive does not combine ranges from different credential identities.
On AF_UNIX receive, credentials precede rights; an exact `CMSG_LEN` buffer is
sufficient and a failed user control copy cannot leave an unreachable installed
descriptor.

```rust
pub struct Process { /* cap table root, VM root, threads */ }
pub fn spawn_process(elf: &Elf, caps: CapBundle) -> Cap<Process, Own>;
pub fn exec_into(proc: &Process, arg0: &str, argv: &[&str], env: &[&str]);
```

`load_user_process_with_root` is the kernel-boot counterpart to an exec under
an already-established process root: it resolves a filesystem-backed
`PT_INTERP` beneath an explicit mounted-root prefix, and the caller installs
that same root on the reserved task before making it runnable. This permits a
dynamic service manager to be the direct PID 1 without a userspace chroot
launcher. `user_task::init_task_spec()` is the scheduling spec that PID 1
starts with: `TaskSpec::user_task()`, allowed on every online CPU, as Linux
moves init off the boot CPU (`sched_init_smp`). It is not pinned to the
boot CPU.

A task root is stored as a directory's canonical host path (no trailing `/`
except `/` itself, no empty or dot components), and a task's `/` joins to
that root exactly. `chroot("/")` or `chroot(".")` naming the current root
therefore leaves the root unchanged, as on Linux — pacman runs every hook
with `chroot("/")` inside PID 1's root, and `ldconfig -r .` adds its own
`chroot(".")`.

Linux 7.3 `fchroot(int fd, unsigned int flags)` (472 on x86_64, AArch64
and i386) sets the shared filesystem root from an open directory, including
an `O_PATH` directory. It leaves the working directory alone. Nonzero flags
give `EINVAL` before descriptor lookup. A bad fd gives `EBADF`, a file that
is not a directory gives `ENOTDIR`, and search permission is checked again
before `CAP_SYS_CHROOT` in the caller's user namespace (`EPERM`).
The open description tracks renames and supplies the mount reference.
NARF still needs a host path for the root. A directory it cannot identify
at that path on the original mount (including an unlinked directory) gives
`ENOENT`. Linux can install a root by reference alone. NARF has no failfs,
so `FD_FAILFS_ROOT` (-10004) with zero flags returns `ENOSYS`.

`pivot_root(new_root, put_old)` attaches the old root at `put_old` with every
mount below it except the new root's own subtree, as Linux `path_pivot_root`
moves the whole old root tree: right after `pivot_root("/tmp", "oldroot")` the
old root's procfs is at `/oldroot/proc`, and `/proc/self/fd/N` read through it
names files relative to the caller's new root. The mount table is path-keyed,
so the attachment copies each entry (filesystem, root, flags, peer group,
source); the originals stay at their old paths outside the new root, where
only a descriptor opened before the pivot still reaches them. If the old root
was the root of the mount namespace, the new one is from then on
(`VfsRegistry::namespace_root`): no `..` leads out of it, neither from a
working directory nor from a descriptor outside the root of the task, and a
host path below it is walked from there. Nor does one lead out of a root that a
further pivot left, for whoever is still in it. Both names are followed through
links. The refusals are Linux's: `EBUSY` for
a `new_root` or `put_old` on the mount of the old root, then `EINVAL` for an old
or a new root that is no mount point, a `put_old` that is not below `new_root`
and a `new_root` that is not below the old one.
`setns` into a mount namespace makes that root the root and the working
directory of the caller, as `mntns_install` does, also when it is the
namespace the caller is in.
Mount listings — `/proc/<pid>/mountinfo`, `/proc/<pid>/mounts`, `listmount`
and `statmount` — show the mounts the reader's root reaches, each once, with
mount points relative to that root and unique ids in attachment order. After
a pivot a reader in the new root sees the old root's mounts at `put_old`, not
at their former paths; a task still rooted in the old tree (one chrooted
below the old root, which `chroot_fs_refs` leaves where it is) sees that tree
as it was, without the new root's subtree or the `put_old` attachment.
Mounts left below a `put_old` attachment that is no longer mounted belong to
no tree and are not listed. A root that reaches no mount has empty listings.
A task that has exited has none: `/proc/<pid>/{mountinfo,mounts,mountstats}`
are `EINVAL` (`mounts_open_common`), and its `root` and `cwd` links `ENOENT`.
As Linux `chroot_fs_refs` does, the swap moves every task of the caller's
mount namespace, not only the caller: each one whose root is the old root
gets the new root, and each whose cwd is at the old root moves to the new
root; both then hold the new root's mount reference (`fs->root`,
`fs->pwd`). Tasks sharing an fs_struct (`CLONE_FS`) move together. A cwd is a path in its root's frame,
so one that stays where it was under a moved root is re-expressed from the
new root: inside the new root's tree, or under `put_old` in the old tree.
A cwd at the old root under a root that did not move is left where it is
when the new root is outside that root.
A directory descriptor opened inside that old root follows it to `put_old`:
`fchdir` to it lands at its `put_old` location while the attachment is
mounted, as bubblewrap's `fchdir` back to the old root after its second
`pivot_root(".", ".")`, before `umount2(".", MNT_DETACH)`, requires.
`fchdir` to any other directory outside the root of the task goes there too.

`narf_user_runtime::execve` does not return on success and returns the kernel's
positive Linux errno on failure. `narf-libc::execve` publishes that exact value
through thread-local `errno`; it must not collapse path-resolution failures,
permission failures, and malformed images into one `ENOEXEC`, because PATH
search depends on distinguishing `ENOENT` and `ENOTDIR` from terminal errors.

Linux kernel-AIO contexts retain NARF's synchronous submit/reap backend. In a
real user address space, `io_setup(2)` returns a mapped, writable opaque
context page with no Linux AIO-ring magic: libaio may safely probe it, then
falls back to the `io_submit`/`io_getevents` syscall path. The input/output
`aio_context_t` word must be zero on entry, is nonzero on success, and the
context page is removed by `io_destroy(2)` or address-space teardown.

A context's completion ring has the slots Linux's `ioctx_alloc` and
`aio_setup_ring` give it for the same `nr_events` (`-EINVAL` past the largest
ring), beside the `fs.aio-max-nr` reservation. A completion keeps its slot until
it is reaped. `io_submit(2)` takes requests while a slot is free and returns how
many it took; with none free it is `-EAGAIN`, and the refused request does
nothing.

An iocb names its file as the positional system calls do (`fget`): an `O_PATH`
descriptor is not open, PREAD/PREADV need a descriptor opened for reading and
PWRITE/PWRITEV one opened for writing, and the transfer is the body `pread64`,
`pwrite64`, `preadv` and `pwritev` run, with its `rw_verify_area` offset rule,
`RLIMIT_FSIZE`, seal and swap-file checks. FSYNC/FDSYNC are `fsync(2)` and
`fdatasync(2)`. `aio_resfd` must be an eventfd (`-EINVAL` otherwise, `-EBADF`
when it is not open); a request that names it or its file wrongly does no I/O.
These errors are reported in the request's `io_event.res`.

`uname(2)` presents the Linux compatibility identity: `sysname` is `Linux`,
while the NARF build identity remains visible in the release and version
fields. This lets Linux services select their normal code paths without
mistaking the kernel for an unrelated operating system.

The loader publishes the finalized SysV auxiliary vector and environment to
`/proc/<pid>/auxv` and `/proc/<pid>/environ` only after a successful image
load. Thus procfs and the initial stack carry the same `AT_PHDR`, `AT_PHENT`,
`AT_PHNUM`, interpreter, capability, and terminator entries. On x86_64,
`PTRACE_GETREGSET` supports both `NT_PRSTATUS` and `NT_PRFPREG`; the latter is
the 512-byte FXSAVE-compatible legacy prefix of the task's saved XSAVE image.
The same exec commit publishes the loader's PT_LOAD ranges with their page
offsets, backing `(st_dev, st_ino)` identities, and resolved paths for
`/proc/<pid>/maps`; the main image uses the resolved `/proc/<pid>/exe` path
and an interpreter range keeps its own path. Fork copies this snapshot, a
later exec replaces it atomically, and task exit removes it. This keeps VM
ownership free of VFS names while allowing ELF consumers to group file VMAs
and compute an image base from the offset-zero maps entry.
Loader records also retain the file extent (`p_filesz`, including the initial
page offset) separately from the rounded memory extent. Exec publishes the
main executable's page-rounded start_code/end_code span for `statm`; fork
inherits it and exec replaces it. Interpreter/library ranges, later JIT
mappings, and BSS beyond the last executable file byte do not enlarge this
code span. Procfs `Maps` queries use address-space metadata snapshots, while
only `Vmas` queries collect page residency, PSS, and NUMA policy details.
Both queries read file identity and smaps flags from one sorted snapshot of
the mmap owner table. They skip argv, file descriptor and credential snapshots.
`mmap(2)` of a file records the same identity on the mapping's file-owner row
(`mapped_file::MappingProvenance`: `st_dev`, `st_ino`, and the fd's recorded
open path), so it follows munmap/MAP_FIXED splits, mremap and fork exactly as
the owner does; procfs consults owner rows before the exec image table. The
eager private-file copy (`MAP_POPULATE`/`MAP_LOCKED` without `MAP_NONBLOCK`)
registers no owner and still renders as unknown backing (`LINUX-GAP`).

Procfs identity is retained by each refcounted task. Fork and clone inherit
immutable argv, environment, auxiliary-vector, executable-path and loader-map
buffers by shared ownership in constant time with respect to their byte and
mapping counts. Replacing a field publishes a new buffer for that task;
retained readers and children continue to own their prior snapshot. Thread
names remain independently writable. Early loader and kernel-task publications
use a sharded binding directory; registering a user task retains that same
binding before publication. Exit clears the task's image references, and reap
retires its directory binding without invalidating already retained snapshots.
The OOM name-copy accessor allocates nothing and returns an unknown name on
lock contention; timer diagnostics likewise use nonblocking identity access.

ELF `PT_LOAD` construction follows Linux's BSS split: file-image pages are
materialized, the unused tail of the final file page is zero-filled, and every
following full page through `p_memsz` is private anonymous demand-zero memory.
Untouched BSS therefore consumes neither a frame nor fork-COW ownership, while
first access observes zeroes with the segment's original permissions. A segment
with a zero `p_memsz` maps nothing.

The stat family (`stat`, `lstat`, `fstat`, `newfstatat`) writes the
architecture's uapi `struct stat`: the 144-byte x86_64 layout
(`arch/x86/include/uapi/asm/stat.h`) on x86_64, and the 128-byte
`include/uapi/asm-generic/stat.h` layout on aarch64, where `st_mode` (offset
16) precedes a 32-bit `st_nlink` and `st_blksize` is 32-bit.

Architecture syscall reverse tables are unambiguous: every published wire
number resolves through `Syscall::from_raw` to a single canonical variant. On
aarch64, generic-ABI numbers such as `openat`, `newfstatat`, and `pipe2` are
not also assigned to legacy variants that the generic ABI omitted. Calls that
the architecture's Linux ABI does not have (NARF's own, and on aarch64 the
legacy operations) are numbered in the private range `0x4000..0x4100`; a call
with a Linux number there has no private one (`NARF_EXTENSION_TABLE`), and its
row in that range is `ENOSYS`. The sole forward-only alias is `Syscall::raw(EpollWait)` on aarch64:
internal four-argument callers emit generic `epoll_pwait` number 22, whose
zero-sigmask behavior shares the same handler; reverse lookup canonically
returns `EpollPwait`.

`mount(2)`, `fsopen(2)` and `fsconfig(FSCONFIG_CMD_CREATE)` use the
filesystem type registry. `fsopen` performs lookup only, so probing a supported
storage type succeeds without a device and has no construction side effects.
`fsconfig` retains `source` separately from filesystem options and builds only
at CMD_CREATE. It marks the context as constructing, releases its IRQ-safe
lock, invokes the constructor, then publishes success or failure. Competing
configuration calls see EBUSY while construction is in progress. Both mount
APIs attach instances through the caller's mount namespace and report shared
construction errors (including ENOENT for a missing registered block source).
Beside CAP_SYS_ADMIN over the caller's mount namespace, a new instance takes it
over the owner that the type names (`FileSystemType::owner`, `mount_capable`):
a type that is not made for user namespaces is EPERM for anyone but the host's
administrator, before its constructor runs. A context that `fsconfig` refuses
this way stays as it was.
A context has the user, network, PID, IPC and cgroup namespace of its maker
(`alloc_fs_context`, `proc_init_fs_context`, `mqueue_init_fs_context`,
`cgroup_init_fs_context`; `ContextNamespaces`), whatever `setns(2)` or `unshare(2)`
follows, and keeps them until it is closed. An mqueue filesystem shows that IPC
namespace, and a cgroup filesystem begins at the root of that cgroup namespace. `fsopen` and `fspick` of a sysfs are EPERM without
CAP_SYS_ADMIN over the caller's network namespace. Every mount of sysfs for one network
namespace has the same superblock; a new one leaves its flags alone, and
`FSCONFIG_CMD_CREATE_EXCL` is EBUSY while it is mounted.
`mount(2)` of a filesystem is EBUSY where the same superblock is the topmost mount at the
same place (`do_add_mount`): sysfs, devtmpfs, cgroup2, debugfs, tracefs, securityfs,
configfs, fusectl, pstore, efivarfs or the mqueue of one IPC namespace over itself
(`FsInstance::superblock_identity`).
proc has a superblock for each mount. The mounts that the kernel makes before init (/proc,
/sys, /dev, /sys/fs/cgroup) do not count, so an init that mounts them itself succeeds once,
as on Linux, where nothing is there yet.
Bind, move, remount and propagation operate on existing mount objects.
Filesystem-context and detached-mount state lives until the final shared
file reference closes, including dup/fork aliases and process exit. Final
close releases the context's filesystem or an abandoned detached tree and
its pending attributes outside their registry locks; failed fd installation
also releases them outside the fd-table lock. Attached mounts retain their
namespace-owned reference until unmount.
Each in-flight fd-based mount operation retains the shared file reference
through completion, including construction outside registry locks; concurrent
descriptor close cannot remove its context or resurrect detached attributes.
`mount_setattr` with `AT_RECURSIVE` applies the attributes to the named mount
and every mount below it; without it, to the named mount only.
A mount a task makes — `mount(2)`, a bind or recursive bind, an `fsmount` or
`open_tree` graft, a propagated copy — goes on top of whatever is mounted at
or below its mountpoint and covers it until it is unmounted, as Linux's
`graft_tree` does: after a tmpfs is mounted on a directory, the mounts made
below that directory earlier are unreachable (`mkdir` of their mountpoint
names creates in the tmpfs) and appear again once the tmpfs goes.
Mounts and unmounts propagate between peer groups and to slaves as
`Documentation/filesystems/sharedsubtree.rst` specifies (narf-filesystem §3,
`propagation`). `mount(2)` with one of `MS_SHARED`, `MS_SLAVE`, `MS_PRIVATE`,
`MS_UNBINDABLE` is `EINVAL` where nothing is mounted at the target; so are a
bind and `open_tree(OPEN_TREE_CLONE)` of an unbindable mount, a move out of a
shared mount, a move of a tree holding an unbindable mount onto a shared one,
and a `pivot_root` whose old root, new root or `put_old` is on a shared mount.
In a mount namespace of another user namespace than the one it was copied from,
the mounts it was made with are locked (narf-filesystem §3, `propagation`).
Clearing a `ro`, `nosuid`, `nodev` or `noexec` that such a mount had, or
changing its access time policy, is `EPERM` from `mount(MS_REMOUNT)` and
`mount_setattr`, which changes nothing then. `EINVAL` are `umount2` and a move
of such a mount, a `pivot_root` to one, and a bind,
`open_tree(OPEN_TREE_CLONE)` or overlay layer of a directory with one at or
below it, unless the clone is recursive. An fd of `open_tree` without
`OPEN_TREE_CLONE` has every mount below its directory, so the same holds for a
clone made from it. LINUX-GAP: `move_mount` from such an fd attaches a copy,
with all that is locked below, where Linux moves the mount itself. A new proc or
sysfs there is `EPERM` from `mount(2)` and
`fsmount(2)` unless one in the namespace, also outside the caller's root,
already shows all of it, with nothing locked over a part of it but on the
directories made to be mounted on (`mount_too_revealing`); it is read-only if
that one is for good. What `pivot_root` left outside the new root is not in the
namespace. Renaming a directory with such a mount below it is `EBUSY`
(LINUX-GAP: there the mount goes along). A bind keeps the `MNT_*` flags of its
source, whatever flags are given with `MS_BIND`.
A detached mount keeps the group, the `MNT_*` flags and the source of the mount
it was cloned from, and `mount_setattr` changes them at once, with
`AT_RECURSIVE` on every mount of the tree. `MOUNT_ATTR_IDMAP` gives a detached
mount the ID mapping of the user namespace behind `userns_fd` (narf-filesystem
§3, `idmap`): `EBADF` for a closed fd, `EINVAL` for one that is no user
namespace, for the one the filesystem was mounted from, for a filesystem
without `FS_ALLOW_IDMAP` and for a mount that is attached, `EPERM` for the
initial user namespace, without `CAP_SYS_ADMIN` over the filesystem's, and for
a mount that has a mapping. Only `open_tree_attr(OPEN_TREE_CLONE)` replaces or
clears one. In the mount, a file cannot get an owner the mapping leaves out
(`EOVERFLOW` from `chown` and from creating one), and one that has such an
owner cannot be written. `umount2` is `EBUSY` while a cwd, a
root or an open file is on the mount itself, whatever has the same path, or
while a copy it would take is in use in its own namespace. After
`unshare(CLONE_NEWNS)`, or once the mount a cwd is on was detached, the mount
its path reaches counts as the one in use until the next `chdir`.
`/proc/<pid>/mountinfo` prints the optional propagation fields and `statmount(2)` fills
`mnt_propagation`, `mnt_peer_group`, `mnt_master` and `propagate_from`.
`move_mount(MOVE_MOUNT_SET_GROUP)` takes two mountpoint paths (LINUX-GAP: both
in the caller's mount namespace, and no detached source). An attach, a move or
a bind that would leave a namespace with more than `fs.mount-max` mounts,
propagated copies included, is `ENOSPC`.
`mount(MS_MOVE)` and `move_mount(2)` of an attached mount take it with every
mount below it (`do_move_mount`) and put the tree on top at the target; a
target inside the moved tree, the mount itself included, is `ELOOP`.
`umount2(2)` reaches only the mount a walk reaches at its target: the path
of a covered mount is `ENOENT`, or `EINVAL` where the cover has a directory
there. When the mount was its superblock's last reference, `umount2` returns
only after the filesystem is synced (`cleanup_mnt` → `deactivate_super` →
`sync_filesystem`, filesystem spec §3.5.2). After `MNT_DETACH`, the sync runs
when the last reference on the mount is released: a description opened
through it (`file->f_path.mnt`), a task's root or cwd on it (`fs->root`,
`fs->pwd`: taken by `chroot`, `pivot_root`, `chdir`, `fchdir`, `fchroot` — from the
descriptor's own reference — copied by a fork without `CLONE_FS`, dropped
when the fs_struct's last user exits), a file mapping (`vma->vm_file`: one
made by `mmap(2)`, from the mapped descriptor's reference, an eagerly read
`MAP_POPULATE`/`MAP_LOCKED` private copy included, or a segment of the ELF
interpreter `execve` maps) or the executable of a running program
(`mm->exe_file`, held until it exits or execs). `mount(MS_REMOUNT)` and
`fsconfig(FSCONFIG_CMD_RECONFIGURE)` sync the filesystem before
reconfiguring it. `FSCONFIG_CMD_RECONFIGURE` releases the fs-context table
lock for that I/O; a concurrent `fsconfig` on the same context gets `EBUSY`
meanwhile.
Mount listings print each mount's Linux filesystem type
(`FsInstance::fs_type`: `vfat`, `fuse.<subtype>`, `tmpfs` for an in-memory
tree, the source's type for a bind), and `/proc/filesystems` lists only
registered Linux types, not the aliases mount(2) also accepts (`shm`,
`procfs`, `fat32`, ...). `statmount(2)` splits that type as Linux keeps it:
`STATMOUNT_FS_TYPE` is the type name alone (`fuse`) and
`STATMOUNT_FS_SUBTYPE` the subtype (`portal`), whose mask bit comes back
clear for a filesystem that has none.
`statfs(2)` and `fstatfs(2)` report the filesystem's Linux superblock magic as
`f_type` (`FsInstance::magic`: `BTRFS_SUPER_MAGIC`, `MSDOS_SUPER_MAGIC` for
every FAT width, `0xEF53` for ext2/3/4, `DEVPTS_SUPER_MAGIC`, ...; a bind
answers for its source filesystem, numbers included), `f_flags` as
`calculate_f_flags` computes it (`ST_VALID`, the `ST_*` twin of each `MNT_*`
restriction and atime mode, and the superblock's synchronous, mandatory-lock
and read-only state), and `f_frsize` as `f_bsize` when the filesystem leaves
it 0. `statfs` follows a final symlink (LOOKUP_FOLLOW); `fstatfs` names the
descriptor's file. `f_fsid` is the filesystem's own where it derives one
(ext2 and btrfs from their UUIDs, FUSE none), otherwise the encoded device
`st_dev` reports (`simple_statfs`, the block filesystems).
`open_tree(OPEN_TREE_CLONE)` clones the selected mount. Adding `AT_RECURSIVE`
includes its child mounts. A relative lookup from a detached mount fd clones
the selected inode, reroots its directory/file adapter, and retains only
recursive descendants below it with paths rebased to the new root. Detached
lookup follows ordinary symlinks with the 40-link limit, honors final nofollow,
clamps dot-dot at the detached root, and rejects traversal through a file.
An absolute symlink restarts at the caller's filesystem root, retaining the
same symlink-hop budget; a detached dirfd does not create a chroot.
The descriptor reports the selected file type, inode and owner; an empty
AT_EMPTY_PATH lookup can retain a file root. This follows Linux
`b90c984d615e8ce2af96f5b1411a962d83fed2ad`, `fs/namespace.c::vfs_open_tree`,
`copy_tree` and `clone_mnt`. It does not establish the cause of the captured
Polkit namespace failure. A plain bind of the installed root therefore exposes
the on-disk directory beneath a mounted `/run`.

The Linux ABI installation registers the linked FAT aliases, ext2/3/4,
btrfs, SquashFS, exFAT, MINIX, ISO9660 and UDF constructors. Filesystem-owned
constructors parse their options; overlay, FUSE and mqueue adapters retain
access to the calling task's namespace or descriptors. FUSE subtype lookup is
registry metadata and its INIT exchange still runs asynchronously. A FUSE
mount needs `fd`, `rootmode`, `user_id` and `group_id` (`fuse_fill_super`,
EINVAL otherwise); the ids are translated through the mounter's user namespace.
Without `allow_other` only a task whose real, effective and saved ids are all
`user_id` and `group_id` may use the mount, and with it every task in the
mounter's user namespace (`fuse_allow_current_process`). Anybody else, root
included, gets EACCES ahead of every other permission check and without a
request to the daemon: from path walks through the mount, open, access, stat,
attribute changes, ioctl, directory changes, listxattr, and reading or writing
`user.*` xattrs, by path and by descriptor. A statx whose mask names none of
`STATX_ALL` succeeds and tells only `st_dev` and what the mount knows
(`fuse_getattr`), an `O_PATH` open through `/proc/<pid>/fd` is not refused,
statfs succeeds with zeroes and FUSE_SUPER_MAGIC, and reads and writes of a
file already open go on. An admitted caller opens, truncates and executes a
file as the owner and mode that the daemon reports for it allow. In a directory
the daemon decides (`fuse_permission`), unless the mount has
`default_permissions`: the VFS then checks no mode for searching, listing or
changing it, chdir(2), chroot(2) and access(2) ask with FUSE_ACCESS, and a
daemon without that request allows everything. access(2) of a file takes both,
the mode and FUSE_ACCESS, which carries the caller's real ids but for
`AT_EACCESS`. chmod and chown are the daemon's to allow too: FUSE_SETATTR goes
out without an owner check (`ATTR_FORCE`), and what is made has the mode less the
umask, which the daemon sees beside it. `user.*` xattrs are always checked by the mode. With
`default_permissions` the VFS goes by the owner and mode for directories as
well, and checks the owner for a chmod or chown. It asks for a directory's with
FUSE_GETATTR when they have expired, and once more before it refuses by ones
that have not; a daemon that is gone is ENOTCONN. Without FUSE_POSIX_ACL no ACL
is asked for, and `O_TMPFILE` on a daemon without FUSE_TMPFILE is EOPNOTSUPP.
The mount listings show `user_id`, `group_id`, `default_permissions`,
`allow_other` and `max_read` as given (`fuse_show_options`), a remount ignores
them (LINUX-GAP: Linux refuses them from fsconfig(2), EINVAL), and sync(2) sends
the daemon no FUSE_SYNCFS. Owners in what the daemon says are
kernel-global ids (LINUX-GAP: Linux takes them as the mounter's user namespace
has them). stat(2) asks for attributes that have expired with FUSE_GETATTR
(`fuse_getattr`), of a directory too. The overlay
adapter looks its layers up as the caller (EACCES below a directory that may not
be searched), takes no `upperdir` or `workdir` on a read-only mount (EINVAL) nor
a `workdir` that the caller may not write to (EACCES; Linux mounts read-only),
and hands the caller's credentials to the overlay. Names
without a usable constructor, including XFS and the unconnected 9p/virtiofs
transports, return ENODEV and are absent from `/proc/filesystems`.

The Linux new-mount compatibility surface includes `open_tree_attr(2)` at
wire number 467 on x86_64 and aarch64. It preserves Linux's error ordering:
the exceptional null-attribute/nonzero-size pair is rejected before path
lookup, while all other `mount_attr` validation follows successful tree
acquisition. Attribute failure publishes no descriptor and retains no detached
mount object. Extensible-record size, user-copy, trailing-byte, flag, atime,
propagation, and idmapped-mount errors use Linux errno values.

User namespace maps follow the Linux authorization model in
`/usr/src/linux/kernel/user_namespace.c`: map extents are bounded and
non-overlapping, child writes are one-shot and authorized through the target
or parent namespace, and an unprivileged one-entry map is restricted to the
namespace owner. Mapping namespace uid 0 additionally follows Linux's
`CAP_SETFCAP` rule. `/proc/<pid>/setgroups` follows
`/usr/src/linux/fs/proc/base.c`: `deny` is irreversible, while
`setgroups(2)` follows `/usr/src/linux/kernel/groups.c` and stays blocked
until a gid map exists and thereafter while the child namespace's policy is
deny. The id-map proc files retain host-absolute namespace-owner inode IDs,
matching Linux `task_dump_owner()` and allowing the creator to open them
before the first map is installed.

`statx(fd, NULL/"", AT_EMPTY_PATH, ...)` returns the mount-root attribute
retained by that open description, including O_PATH file and directory roots.
Dup, fork and descriptor transfer share it; a later overmount or detach does
not reclassify an older descriptor by its pathname. Anonymous/O_TMPFILE
inodes are not mount roots.

For a block device `STATX_DIOALIGN` reports the logical block and the memory
alignment that an `O_DIRECT` transfer has to keep, and the block size is the
disk's `io_min`. Direct reads and writes of a block device that start or end
inside a logical block, in any segment, or whose memory is not aligned, are
`EINVAL`.

Linux `statx(2)` returns a stable `STATX_MNT_ID` whenever the resolved path
has a covering NARF mount, even when the request mask names only basic fields.
This is a deliberately useful Linux-permitted superset: service managers use
the mount ID together with type and inode to decide whether inherited API
filesystems are already mounted. `STATX_ATTR_MOUNT_ROOT` is advertised on
every response. Pathname queries set it when the resolved path is the visible
mount root; descriptor queries use the retained open-description identity.
These are the modern systemd API-filesystem mount probes.

Linux `munmap(addr, len)` rejects an unaligned address or zero length and
rounds a non-page-multiple length upward. An end inside a huge page of a hugetlb
mapping is `EINVAL` (`hugetlb_vm_op_split`), for `MAP_FIXED` as well. It removes only the overlapping
range, splitting VMAs as needed so a surviving prefix or suffix retains its
backing, permissions, and file-mapping lifetime reference. This does not alter
the v1 native `OpCode::Munmap` contract: that base-only ring operation still
removes the whole VMA beginning at `inline[0]` through its compatibility
bridge; changing it requires the ABI versioning process in `abi/` §4.

Linux-compatible anonymous private `mmap(2)` records lazy zero-backed VMAs;
the mapping syscall does not walk unrelated regions or allocate resident data
pages or one backing descriptor per untouched virtual page unless
`MAP_POPULATE` requests a best-effort prefault. The VMA's materialized backing
prefix grows through each faulted page, and its omitted tail retains normal
demand-zero semantics. `MAP_NONBLOCK` suppresses prefaulting without changing
VMA publication. No-hint private-anonymous placement first validates the
address-space high-water candidate and falls back to the locked live-topology
search when necessary; caller hints remain advisory. Anonymous
`MAP_SHARED` mappings publish an unlinked lightweight shmem object, matching Linux's
shmem-file model: mmap allocates no resident data pages, first access allocates
and zeroes only the faulted page, and every alias at the same object offset sees
the same frame. VMA splits and fork clone the mapping-held file reference; the
last owner drop reclaims all resident pages. Blocking `MAP_POPULATE` and
`MAP_LOCKED` prefault this sparse object, while `MAP_NONBLOCK` suppresses that
work.
Named and System V shared-memory objects retain the public-handle registry.
Ordinary unlocked file-backed `MAP_PRIVATE` mappings likewise publish only
VMA and file-owner metadata. First access reads exactly the faulting page into
a newly allocated address-space-owned frame; a page wholly beyond EOF takes
the Linux `SIGBUS` fault path, while a final partial page remains zero-filled
past EOF. Resident pages follow the ordinary private COW rules across fork,
and untouched pages remain absent in both parent and child. Explicit
`MAP_LOCKED` or blocking `MAP_POPULATE` retains eager best-effort population;
`MAP_NONBLOCK` suppresses prefaulting.
Generic file-owner publication installs the same truncate-revocation hook as
direct file mappings, independently of any earlier mappings. A filesystem
shrink can therefore revoke tracked pages wholly past EOF before retiring
their backing, including pages already made resident by a private demand fault.
`MAP_FIXED_NOREPLACE` publishes its exact address non-destructively under the
address-space VMA transaction. An occupied target returns `EEXIST`, including
when a `CLONE_VM` peer claims the range after the syscall's initial fast probe;
the syscall never punches that peer or retires file/SysV owner metadata.
The native mmap entry validates a page-aligned byte offset before descriptor
lookup, resolves non-anonymous descriptors before `do_mmap`-style validation,
rejects an exact zero length with `EINVAL`, and distinguishes fixed-address
misalignment (`EINVAL`), range exhaustion (`ENOMEM`), and the protected
low-address floor (`EPERM`) in Linux order. The retained open-file description
is the sole admission authority for a file-backed VMA: every such mapping
requires a readable description, and `MAP_SHARED` with `PROT_WRITE` also
requires a writable one (`EACCES` otherwise). Once admitted, the VMA retains
that exact `FileOps` reference across descriptor close/reuse; lazy demand
faults load its pages without re-running path DAC or substituting a reused fd.

The checks follow `ksys_mmap_pgoff` and `do_mmap`: the offset, the
descriptor and `MAP_HUGETLB`; the zero length; `READ_IMPLIES_EXEC`; the
length's rounding; `vm.max_map_count` (`ENOMEM`); `get_unmapped_area` (the fixed address's range,
alignment, floor and `MAP_FIXED_NOREPLACE`, or a free gap); `MAP_LOCKED`'s
privilege and the lock limit (`mlock_future_ok`, `EAGAIN`); a file range that
ends past 2^64 (`file_mmap_ok`, `EOVERFLOW`); the mapping
type (`EINVAL`; an anonymous mapping has no `MAP_SHARED_VALIDATE`); for a
file, `MAP_SHARED_VALIDATE` with a flag outside `LEGACY_MAP_MASK`
(`EOPNOTSUPP`; `MAP_SHARED` drops such flags), the access mode (`EACCES`),
`path_noexec` with `PROT_EXEC` (`EPERM`), and `MAP_GROWSDOWN` (`EINVAL`,
also for a shared anonymous mapping); then what the file refuses
(`FileOps::validate_mmap`: memfd seals, a driver's own checks), a sealed
range under a destructive `MAP_FIXED` (`EPERM`), a cut of an
unsplittable mapping (`EINVAL`), and `RLIMIT_AS` and, for a private writable
mapping, `RLIMIT_DATA` (`ENOMEM`; what a `MAP_FIXED` replaces is taken off).
The count and the byte limits are asked again under the address-space
transaction that publishes the mapping, before anything is replaced; `shmat`,
`io_setup` and `Bootstrap` ask them there too. `munmap` (a hole inside a
mapping), `mprotect` and `mlock` (a split; none where the access is what it
was), `mremap` (a move needs four mappings to spare, one with a chosen
destination six) and `brk` are held to `vm.max_map_count` as well, and a
`mprotect` that makes private memory writable to `RLIMIT_DATA`: `ENOMEM`, or
the old break. `path_noexec` holds for an `anon_inodefs`
file (`FileOps::anon_name`, perf events among them), a `memfd_secret`
file, a file on a superblock Linux marks `SB_I_NOEXEC` (procfs, sysfs,
cgroupfs, mqueue: `SuperActive::sb_noexec`), and a file opened through a
`noexec` mount. It also clears the mapping's `VM_MAYEXEC`
(`RegionPerms::NO_MAY_EXEC`): `mprotect` refuses `PROT_EXEC` on it with
`EACCES`, and `READ_IMPLIES_EXEC` adds no `PROT_EXEC` to such a mapping.
`mprotect` gives it to the others of its range in the one change that it makes
of the address space (`Protection::with_implied_exec`), and to none that would
be written and executed without a JIT capability (`EACCES`).

A memfd is a tmpfs file (`memfs::new_shmem_file`) with a seal word in front of
it. `ftruncate` and `mmap` take no memory; reads of a hole are zero; a fault
past the end is SIGBUS. Seals are looked at and the file is changed under one
lock, which `F_ADD_SEALS` takes too. `fallocate` follows `shmem_fallocate`:
punching a hole under a write seal and growing under `F_SEAL_GROW` are `EPERM`.
`F_SEAL_WRITE` is `EBUSY` while a shared mapping may write the file, now or after
an `mprotect` (`FileOps::mmap_map_writable` counts them), and from it on none can
be made. `F_SEAL_EXEC` on an executable memfd adds the shrink, grow and write
seals. `MFD_NOEXEC_SEAL` allows sealing and sets `F_SEAL_EXEC`, as in Linux.

File/device mapping publication holds the address-space transaction and that
address space's owner bucket while it atomically retires overlapping owners
and registers the new external owner. A `FILE_DEMAND` fault that observes
newly-published VMA metadata blocks on the same per-address-space transaction
until the file reference is visible; unrelated address spaces do not share
that lock. Deferred PTE
materialization and error rollback carry an opaque memory publication receipt;
a concurrent identical-address replacement makes the receipt stale and cannot
be materialized, removed, or registered by the losing syscall.
Before requesting device backing, `sys_mmap` installs
`mapped_file::relocate_device_frames` as the `mmap_relocation` VM hook, and it
calls `FileOps::mmap_published` after successful materialization and before
releasing that transaction. The hook snapshots every process address space
plus the current one and delegates to
`address_space::with_revoked_shared_frames`; a census shortfall from a root
outside the snapshot (fork child, exiting process) refuses `Busy` without
mutation, and a driver commit error is returned unchanged. External shared-frame
retain/release consult the device alias registry first. Userspace does not
depend on the GPU crate.

A `MAP_SHARED` mapping of a file whose `FileOps::mmap_object` answers is a
`FILE_DEMAND` mapping of that object: `mmap` asks for no page, the first access
does (`mapped_file::demand_frame`), and `fault_around` then asks for the rest of
the window that `mmap_fault_policy` names. `mapped_file::unmap_object`, which
`sys_mmap` installs as the `mmap_relocation::unmap` hook before it publishes the
mapping, finds the address spaces that map the object in the reverse map, and
zaps at most 16 resident pages (`AddressSpace::next_resident`) per hold of each
one's VMA transaction. The owner rows stay, so the next access asks the object
again; its refusal is SIGBUS.

`mremap(2)` supports no-op resize, real tail shrink, in-place lazy grow,
`MREMAP_MAYMOVE`, disjoint `MREMAP_FIXED`, and `MREMAP_DONTUNMAP`. Pages that KSM
merged are copied before private memory moves (`prep_move_vma`), with the locks let go
of; without memory for that it is `ENOMEM`. With
`MREMAP_FIXED` and one length for both it moves every mapping of the range
(`remap_move`) and keeps the gaps between them; the range may not begin with
one. All move under one hold of the locks, up to 64; a range of more lets go of
them after each 64, since they keep interrupts out. The first error, `EPERM` for
a sealed page among them, ends it with the mappings before it moved. A mapping of a
file that chooses its own addresses (`FileOps::chooses_mmap_address`,
`vma_multi_allowed`: BPF maps, ramfs, DRM devices with `DRM_GEM_FOPS`) moves alone, and
is `EFAULT` in a range with others. What is sealed at the destination is not replaced
(`EPERM`).
A hugetlb mapping moves with `MREMAP_FIXED` and shrinks, in place or as it moves, by whole
huge pages: lengths are rounded up to them, an address inside one is `EINVAL`, the new
address also where nothing moves, and so are growing and `MREMAP_DONTUNMAP`
(`align_hugetlb`, `VM_DONTEXPAND`). Its pages go along, those it gives up go back to the pool.
Private
relocation may select an interval contained in one VMA, preserves unselected
head/tail fragments with their exact backing offsets, and transfers selected
resident backing without copying it; DONTUNMAP retains its exact-private-VMA
restriction, leaves a lazy anonymous source range, and transfers its lock
contract to the destination. A non-fixed private MAYMOVE destination uses the
same first-gap search as mmap while the address-space transaction is held, so
released holes are reused and a failed relocation consumes no cursor space.
One-Region base-page shared mappings (a grown one ends in SIGBUS where its
object does) support ordinary shrink, in-place grow, MAYMOVE/FIXED relocation and equal-length
DONTUNMAP, plus the historical `old_len == 0` duplication form. Ordinary
relocation transfers kept backing and resident leaves, leaves a grown tail
lazy, and releases a truncated tail only after source invalidation. DONTUNMAP
and legacy duplication instead
keep the backing owned by both VMAs; resident leaves move for DONTUNMAP and
clone for duplication. Pages of shared memory (tmpfs, memfd, SysV, shared
anonymous) go to the destination of a DONTUNMAP, and the source gets them from
the file again. File-demand slices and SysV attachment/nattch state are
fallibly prepared and published atomically with every memory outcome,
including fixed target retirement and a later source-tail shrink on failure.
Huge, swapped, and cross-Region shared moves still fail explicitly.
Parameter checks precede VMA lookup as on Linux. Every accepted lookup,
resource-limit decision, resize, and move shares one address-space transaction,
so a CLONE_VM peer cannot replace the source between validation and mutation.
Growth checks locked bytes first (`EAGAIN`), then page-rounded `RLIMIT_AS` and
private-writable non-stack `RLIMIT_DATA` (`ENOMEM`), including Linux's
soft-DATA-zero/hard-limit compatibility rule. Fixed replacement conditionally
takes the address space's shared-backing shard only when the target overlaps
borrowed backing, and `munmap` and private `MAP_FIXED` mappings do the same. The
shard always comes before the file owners' rows; file/SysV owner rows are retired on success and on typed
post-punch failure, and eager locked-tail population runs after all IRQ-safe
transactions are released. Cross-address-space MOVE_ALL migration exclusively
acquires every shard in ascending order.

Linux-compatible `brk(2)` likewise changes only the address-space break and
its single anonymous heap VMA. Growth appends lazy zero-backed page slots and
does not allocate, zero, or materialize resident frames in syscall context;
first touch uses the ordinary user-reserve-aware demand-fault path. Shrink
retires only the rounded tail. Validation, `RLIMIT_DATA`/`RLIMIT_AS` and
inherited-memory-lock admission, VMA mutation, and break publication share one
address-space transaction, so CLONE_VM peers cannot publish a stale break.
Requests below the arena base, a metadata-allocation or overlap failure, and a
failed tail teardown return the previous break as required by the Linux syscall
ABI. `RLIMIT_DATA` includes the main executable's file-backed data span and is
checked against the byte-precise request before page alignment; `RLIMIT_AS`
charges page-rounded VMA growth.
A shrink unmaps the tail as Linux's `do_vmi_align_munmap` does: a mapping
that refuses splits (a perf ring) and that the tail cuts fails the call with
the break unchanged, checked under `mapped_file::with_unsplittable_lock`
(see "Unsplittable mappings" in §3.2); one wholly inside the tail is unmapped
and its owner row retired under that lock, and the ring closes after it. Other file
mappings inside a shrunk tail keep their owner rows until the address space
goes: retiring them needs the break update and the owner rows in one
transaction, which the memory crate does not offer yet.

`mlock(2)` and `munlock(2)` round byte intervals outward to pages, reject a
non-empty range containing any unmapped page, and split VMAs so LOCKED applies
exactly to the visited request prefix; as on Linux, a later hole does not undo
flags already applied to earlier VMAs. A zero length is a successful no-op.
Plain `mlock` publishes LOCKED before eagerly populating anonymous and
file-demand pages, and population failure does not roll that flag back.
Before each eager page fault, `mlock`, `mlock2(flags=0)`, and eager
`mlockall(MCL_CURRENT)` perform Linux's O(1) `fatal_signal_pending(current)`
check outside address-space locks. Pending SIGKILL stops population promptly so
the syscall can reach return-to-user signal delivery; already-published LOCKED
state remains visible, as for any other population failure.
Malformed/wrapping range arithmetic returns `EINVAL`, an uncovered range
returns `ENOMEM`, and eager-population failure returns `EAGAIN`.
`mlock2(MLOCK_ONFAULT)` records LOCKED without populating lazy pages;
their ordinary first fault supplies backing that reclaim must then retain.
`munlock` clears the marker without discarding resident contents.
`mlockall(MCL_CURRENT|MCL_ONFAULT)` applies the same lazy pinning to existing
VMAs. `MCL_FUTURE` is address-space state shared by CLONE_VM tasks: ordinary
new mappings and `brk` growth inherit its eager or on-fault mode, while each
subsequent `mlockall` replaces the prior future policy. A CURRENT-only call
therefore clears an older future policy, FUTURE-only leaves current VMA lock
bits unchanged, and `munlockall` clears both in one address-space transaction.
Fork children start with neither current nor future memory locks. Eager
population performed for CURRENT or inherited FUTURE locking is best-effort
after the lock flags are published, matching Linux; hardware huge mappings are
lock-exempt.

The family enforces the caller's process-shared `RLIMIT_MEMLOCK` against
virtual locked bytes, including lazy ONFAULT pages. Invalid flags precede the
authority check; a zero limit without authenticated lock authority returns
`EPERM`, `mlock`/CURRENT-limit excess returns `ENOMEM`, and locked `mmap` or
`mremap` admission returns `EAGAIN` before any fixed target is replaced.
`MAP_LOCKED` selects eager mode. Locked `brk` growth that exceeds the limit
returns the unchanged break. Rlimits are shared by CLONE_THREAD tasks, copied
by process fork/clone, and retired only when the process is reaped. Device/PFN
mappings, vDSO/vvar, kernel control rings, guards, and hardware huge mappings
are lock-exempt; inaccessible PROT_NONE reservations are not populated.
Each process owns a refcounted limits object shared by its threads. Internal
enforcement checks use individual `AtomicU64` relaxed loads, the Rust analogue
of Linux `READ_ONCE`; they do not promise a coherent soft/hard pair. Ordinary
current-task reads follow the task's immutable initial owner with no global
lookup, lock, refcount change, or generation retry. Rare identity rebinding
publishes a replacement under a per-task IRQ-safe binding gate before setting
a monotone release flag. Acquire readers of that replacement borrow it under
the gate, including in timer IRQ context, without RCU or an Arc drop. The
original owner remains pinned by the task's lifetime.
`getrlimit`, `setrlimit`, `prlimit64`, and `/proc` snapshots use the process's
own transaction lock for coherent values and hard-limit validation. The global
index serves only construction, identity rebinding, and retirement. Fork copies
under the parent's lock before publishing the child PID; CLONE_THREAD shares
the existing object. Rebind and every task-unregistration path take the same
binding gate as retained-target revalidation, so reap or cancellation cannot
revive a retired row. Unregistration needs no shared process lock: siblings
retain their own owners. TaskId keys remain non-reusable and permission checks
retain their existing credential and namespace rules.
Updates borrow the owner while holding the binding gate and then the process
lock. Rebinding and task unregistration also take the identity-mutation lock
first, serializing them with a writer that has already resolved its task.
`prlimit64` copies a proposed limit before PID/permission validation, returns
`ESRCH` for a nonexistent target, and requires the caller's real uid+gid to
match all representable target real/effective/saved IDs unless the target is
the exact caller. It retains the target task through the operation and
atomically snapshots the old value with any successful update. Raising a hard
limit, by `setrlimit` or `prlimit64`, takes `CAP_SYS_RESOURCE` in the initial
user namespace (`capable`) and is `EPERM` without. Automatic
stack expansion uses the faulting task's process-shared `RLIMIT_STACK`,
`RLIMIT_AS`, and `RLIMIT_MEMLOCK`; limit failure leaves the stack and PTEs
unchanged and reaches userspace through the Linux stack-fault `ENOMEM`/SIGSEGV
path. The stack of a new program is that of `setup_arg_pages`: it ends up to 16 GiB
(x86_64) or 1 GiB (aarch64) below `DEFAULT_USER_STACK_TOP`, holds the arguments and
128 KiB more, or up to `RLIMIT_STACK`, and has pages only where the loader wrote. It
counts in `vm_committed_as` with the size it has. A private anonymous mapping with
`MAP_GROWSDOWN` is a stack, too. `mremap` treats one as other anonymous memory.

Linux job-control state is process-shared. `setsid(2)` rejects an existing
process-group leader with `EPERM` without mutation; otherwise SID, PGID, and
controlling-terminal detachment publish under one fixed-order transaction and
the returned SID is translated into the caller's visible PID space. PTY
`TIOCSCTTY` accepts either endpoint, preserves Linux's same-session idempotent
success ordering, requires a detached session leader, applies the fd read-mode
check after ownership checks, and publishes raw session plus foreground group
together. PTY control IDs remain stable internal task identities and are
translated only by the querying `TIOCGPGRP`/`TIOCGSID` syscall. A slave query
requires that slave to be the caller's controlling tty; a master query bypasses
that ownership check. `TIOCSPGRP` on either endpoint requires the caller to
control the slave and distinguishes `ENOTTY`, `EFAULT`, `EINVAL`, `ESRCH`, and
`EPERM` in Linux order. `CAP_SYS_ADMIN` takes a pty that another session has
when the `TIOCSCTTY` argument is 1, which leaves that session without a
terminal, and acquires one through an unreadable fd. `TIOCNOTTY` is `ENOTTY`
unless the fd is a slave that is the caller's controlling tty. A member of the
session gives it up for itself; the leader gives it up for the session, with
`SIGHUP` and `SIGCONT` to the foreground process group. A leader that exits
does the same with `SIGHUP` alone. When the slave is hung up (the master
closes, `TIOCVHANGUP`, or `vhangup(2)` by a process whose controlling tty it
is) the session loses it, its leader gets `SIGHUP` and `SIGCONT`, and the
foreground process group gets both when that leader exits, or at once if it is
gone. Every one of these leaves the terminal free for another session.
A process whose group is not in the foreground of its controlling tty stops
with `SIGTTIN` when it reads it and with `SIGTTOU` when it changes it
(`TCSETS*`, `TIOCSPGRP`, `TCSBRK`, `TCXONC`, `TCFLSH`, `TIOCSETD`), before the
argument is looked at, and makes the call again when it continues
(`tty_check_change`). With `SIGTTOU` blocked or ignored the change goes ahead;
with `SIGTTIN` blocked or ignored the read is `EIO`. An orphaned group gets no
signal but `EIO` (`TIOCSPGRP` `ENOTTY`). A group that an exit orphans while one
of its processes is stopped gets `SIGHUP` and `SIGCONT`
(`kill_orphaned_pgrp`).
A console tty follows the same rules for the same ioctls. A session has it
through its leader, and loses it when the leader gives it up or exits; a
process that never had a terminal recorded keeps the boot console until a
session acquires it. Each `/dev/tty<n>` is a terminal of its own, recorded
under `narf_filesystem::tty_id_vt(n)`. `CAP_SYS_ADMIN` acquires a console tty
through an unreadable fd, and with a `TIOCSCTTY` argument of 1 one that another
session holds, whose processes then have no terminal. Opening a tty other than
`/dev/console`, `/dev/tty0` and a pty master for reading without `O_NOCTTY`, by
path or with `TIOCGPTPEER`, acquires it for a session leader that has no
terminal, if no session holds it. A read from the background is checked with
the same test of ownership, and `TIOCNOTTY` on a console tty that is not the
caller's terminal is `ENOTTY`. `vhangup(2)` and `TIOCVHANGUP` on a console tty
hang up the files open on it and end its session as on a pty. When a session
leader exits, the files still open on its console are hung up as well, and the
foreground process group gets `SIGHUP`. Ctrl+Alt+Del on a virtual terminal
restarts the machine, or sends `SIGINT` to init after
`reboot(LINUX_REBOOT_CMD_CAD_OFF)`. `/proc/sys/kernel/ctrl-alt-del` (0644) shows and
sets which, and `/proc/sys/kernel/cad_pid` (0600) names the process that gets the
signal, `ESRCH` without such a process.

`mprotect(2)` requires a page-aligned address, rounds a nonzero length
upward, and validates complete coverage across base and hardware-huge VMAs
before changing any permission. `madvise` rounds the length in the same way, and
a page-aligned zero-length request is a successful no-op. `MADV_DONTNEED`,
`MADV_DONTNEED_LOCKED` and `MADV_FREE` go through the mappings of the range in
order (`madvise_walk_vmas`) and end with an error at the first one that the advice
is not for, those before it done: `EINVAL` for a locked one
(`MADV_DONTNEED_LOCKED` takes it too), a `VM_PFNMAP` one, for `MADV_FREE` one that
is not anonymous memory, and for a range that begins inside a huge page; `EPERM`
for a sealed anonymous one that the thread may not write to, by its protection or
its protection key, which holds for `MADV_GUARD_INSTALL`, `MADV_DONTFORK` and
`MADV_WIPEONFORK` as well. A mapping of `/dev/zero` is anonymous memory, or shared
anonymous memory, in every respect (`mmap_zero_prepare`), but a private one has a
file for `MADV_WIPEONFORK` and `/proc/<pid>/maps`. A hole is passed over, and
`ENOMEM` once the rest is done. A shared mapping of a file lets go
of its pages like a private one, and the next access finds them in the file with
all that was stored; what was stored there is written back whether or not the page is
mapped. The huge pages of a private `MAP_HUGETLB` mapping that lie in the range as a
whole read as zero afterwards. One that a device has pinned keeps its contents there,
and the mapping gets another, or keeps it too, with `ENOMEM`, if the pool has none.
`MADV_COLD` and `MADV_PAGEOUT` go through the mappings in the same way, with `EINVAL` for
a locked, a `VM_PFNMAP` and a hugetlb one (`can_madv_lru_vma`). `process_madvise(2)`
is the same call for each of its ranges (`do_madvise`), whatever the advice: it
returns the bytes of the ranges before the first one that fails, or its error if that
is the first (`vector_madvise`). A private mapping that is locked and
becomes writable gets pages of its own at once (`mprotect_fixup`), not with
`MLOCK_ONFAULT`. `mprotect` stops with `EACCES` at the first mapping that may
not have the access (`RegionPerms::may`, Linux's `VM_MAYWRITE` and `VM_MAYEXEC`).
Changes to earlier mappings remain in effect. The vvar page is only ever readable, a SysV
segment attached with `SHM_RDONLY` cannot be made writable, and `mmap` gives a
file mapping the limits that `do_mmap` and `f_op->mmap` do (no write through a
shared mapping of a descriptor not open for writing or of a write-sealed memfd,
no exec from a `noexec` path, what `FileOps::mmap_max_prot` or
`mmap_shared_max_prot` leaves out). The limits are part of the mapping, go with
its splits, moves and fork copies, and are asked under the locks the change is
published under. `mincore(2)` samples
the complete range under one coherent
address-space metadata snapshot, reports lazy pages as nonresident, private ones that a
child has from a fork and has not touched as resident, swapped-out
ones as resident if the swap cache has them, and
hardware-huge pages as resident base-page equivalents, and returns `ENOMEM`
for any hole without quadratically cloning a VMA's complete backing list once
per queried page.
`pkey_alloc`, `pkey_free` and `pkey_mprotect` are the x86_64 protection keys,
and a CPU without them has only key 0 (`ENOSPC`). A mapping that can only be
executed has a key of its own, to which the thread that makes it has no access,
so it cannot be read. `pkey_mprotect` takes the arguments of `mprotect`, checks
them in the same order and then wants an allocated key or -1 (`EINVAL`). A load
or store that the thread's PKRU forbids is SIGSEGV with `SEGV_PKUERR` and
`si_pkey`, and `EFAULT` where a system call does it. `mmap(PROT_NONE)` makes a
mapping that nothing can access.

A blocking `write(2)` or `writev(2)` to either end of a pty waits until all of
it is written; `O_NONBLOCK`, a signal, a hangup or a fault ends it with the
count so far, or, when that is 0, with `EAGAIN`, the restart of an interrupted
call, `EIO` or `EFAULT`. One such call at a time writes to an end. A write to
any tty with `TOSTOP` set asks first whether the caller's group may change it
(`tty_check_change`), a pty for each 2048 bytes, the part that is copied in and
written at once.

`msync(2)` validates its complete rounded VMA coverage without allocating a
residency bitmap or consulting page tables. It rejects unknown flags and the
mutually exclusive `MS_ASYNC|MS_SYNC` combination. Only `MS_SYNC` initiates
shared-file writeback; `MS_ASYNC`, zero flags, and `MS_INVALIDATE` alone do
not. Invalidation still reports `EBUSY` for locked mappings before reporting
holes as `ENOMEM`. `madvise(MADV_POPULATE_READ|MADV_POPULATE_WRITE)` installs
the whole range through the bulk fault API, 512 pages at a time, and returns 0
only if every page was populated. The first page that cannot be populated ends
the call, and pages installed before it stay installed. A segment the caller
may not populate this way (insufficient access permission, or a device mapping)
is `EINVAL`, a hole `ENOMEM`, and a page whose access would be a signal (past a
file's EOF, a guard page) `EFAULT`; a killed task leaves with `EINTR`. A page in
swap is read back, and a shortage of memory is waited out as in a page fault.
`POPULATE_WRITE` resolves COW sharing in place so a successful return means
the pages are writable; `POPULATE_READ` leaves COW sharing intact.
`MADV_COLD` makes the pages of the range inactive that no other mapping has, and
`MADV_PAGEOUT` has them go to swap or back to their file at once, the pages of a file
only if the caller owns it or could open it for writing (`can_do_file_pageout`,
`AddressSpace::madvise_cold`).
`madvise(2)` accepts unimplemented performance-only hints
as no-ops, but unknown advice fails with `EINVAL`. `MADV_DONTFORK`,
`MADV_WIPEONFORK` and `MADV_DONTDUMP` (and `MADV_DOFORK`, `MADV_KEEPONFORK`,
`MADV_DODUMP`, which take them back) are flags of the mappings in the range
(`RegionPerms::{DONT_FORK, WIPE_ON_FORK, DONT_DUMP}`), which are cut at its ends:
they go with a mapping through `mprotect`, `mremap` and `fork` and end with it.
`EINVAL` is for a mapping that cannot have the advice (`MADV_WIPEONFORK` on a
shared or file mapping, `MADV_DOFORK` on a device's, `MADV_DODUMP` on a special
one), `EAGAIN` for `vm.max_map_count` or no memory, and `ENOMEM` for a hole.
`MADV_SEQUENTIAL`, `MADV_RANDOM` and `MADV_NORMAL` set or clear `SEQ_READ` and
`RAND_READ` in the same way; what a program uses through such a mapping does not stay
in memory for that. `MADV_HUGEPAGE` and `MADV_NOHUGEPAGE` set `HUGEPAGE` or `NO_HUGEPAGE`,
which only `smaps` and the cuts show. A fork child has neither a `DONT_FORK` mapping nor its file owner, SysV attachment
or memory policy, and has a `WIPE_ON_FORK` one empty. A driver's own
`VM_DONTCOPY` and `VM_DONTDUMP` stay in the mapping's owner row.

The Linux-compatibility syscall surface includes stored `prctl(2)` process
state required by service managers and brokers. Capability-shaped controls
such as `PR_SET_KEEPCAPS` round-trip according to the Linux ABI but do not mint
or retain NARF capabilities; authority remains capability-object based.
`PR_GET_SPECULATION_CTRL` and `PR_SET_SPECULATION_CTRL` implement Linux's
per-task speculation control (`userspace/src/speculation.rs`). Nonzero
reserved arguments return `EINVAL` before the control is looked at, and a
control the architecture does not have returns `ENODEV`.

- `PR_SPEC_STORE_BYPASS` on x86_64 follows `ssb_prctl_get` / `ssb_prctl_set`
  for the system's mode (`arch/specification/cpu-security.md`). In the
  per-task modes, the default, a task reports `PR_SPEC_PRCTL` with
  `PR_SPEC_ENABLE`, `PR_SPEC_DISABLE`, `PR_SPEC_FORCE_DISABLE` or
  `PR_SPEC_DISABLE_NOEXEC`, and may set any of them: `PR_SPEC_FORCE_DISABLE`
  is permanent (`PR_SPEC_ENABLE` and `PR_SPEC_DISABLE_NOEXEC` then return
  `EPERM`), any other value returns `ERANGE`. In the other modes the get
  reports `PR_SPEC_ENABLE` (vulnerable), `PR_SPEC_DISABLE` (always
  mitigated) or `PR_SPEC_NOT_AFFECTED`, and every set returns `ENXIO`.
  **A task that does not ask is not protected against Speculative Store
  Bypass, as on Linux.**
- The state is the task's (`Task::spec_flags`, Linux `PFA_SPEC_SSB_*`).
  `fork`/`clone` copy it to the new task; `execve` keeps it, except that
  `PR_SPEC_DISABLE_NOEXEC` ends there. The disable flag is mirrored into the
  scheduler's `TIF_SSBD` (`TaskCputime::set_ssbd`), applied to the CPU at
  once for the calling task and at the next switch-in for any other.
- Under `spec_store_bypass_disable=seccomp`, a task entering seccomp strict
  mode, or installing a filter without `SECCOMP_FILTER_FLAG_SPEC_ALLOW`, is
  force-disabled, as are the threads a `TSYNC` install moves into seccomp
  (`arch_seccomp_spec_mitigate`).
- `PR_SPEC_INDIRECT_BRANCH` on x86_64 follows `ib_prctl_get` / `ib_prctl_set`
  for what NARF runs: no IBPB between tasks, STIBP always on where the CPU
  has it. Neither is under task control, so the get reports `PR_SPEC_DISABLE`
  (STIBP on), `PR_SPEC_ENABLE` (no STIBP) or `PR_SPEC_NOT_AFFECTED`, a set
  that asks for the current state succeeds and the opposite returns `EPERM`.
  Linux with conditional IBPB reports `PR_SPEC_PRCTL | PR_SPEC_ENABLE` here.
- `PR_SPEC_L1D_FLUSH` on x86_64 reports `PR_SPEC_FORCE_DISABLE` and refuses
  every set with `EPERM`: NARF has no opt-in L1D flush.
- On aarch64 only `PR_SPEC_STORE_BYPASS` exists. NARF runs every task with
  the mitigation on (Linux `ssbd=force-on`): the get reports
  `PR_SPEC_NOT_AFFECTED` where the CPU has SSBS and `PR_SPEC_ENABLE` where
  it does not; `PR_SPEC_DISABLE` and `PR_SPEC_FORCE_DISABLE` succeed and are
  recorded and inherited; `PR_SPEC_ENABLE` and `PR_SPEC_DISABLE_NOEXEC`
  return `EPERM`.
- `/proc/<pid>/status` shows each thread's state on its
  `Speculation_Store_Bypass:` and `SpeculationIndirectBranch:` lines
  (`speculation::status_value`, rendered by `filesystem/` with Linux's
  `task_seccomp` text): what `PR_GET_SPECULATION_CTRL` would return to that
  thread. With the default mode a task reads `thread vulnerable` until it
  opts in, then `thread mitigated` or `thread force mitigated`;
  `spec_store_bypass_disable=on` reads `globally mitigated`. The indirect
  branch line reads `always disabled` where STIBP is on, `always enabled`
  where it is not. On aarch64 it reads `unknown`, as on Linux, whose arm64
  `arch_prctl_spec_ctrl_get` returns `-ENODEV` for that control.
`PR_SCHED_CORE` is Linux's `sched_core_share_pid` with all four commands and the
scopes thread, thread group and process group: `ENODEV` where no core has more
than one thread, then `EINVAL`, `ESRCH` and `EPERM`
(`PTRACE_MODE_READ_REALCREDS`, asked of every task of a group before any
changes) in Linux's order. `scheduler/` §3.3.1 says what a cookie does.
`rseq(2)` returns `ENOSYS` until the kernel maintains the registered ABI area
and performs critical-section aborts across preemption and CPU migration;
returning success without those semantics is forbidden on preemptive SMP.
`SO_PEERSEC` and `SO_PEERPIDFD` report `ENOPROTOOPT` while NARF has no Linux
Security Module label provider or retained peer pidfd; the compatibility layer
never fabricates security identity. Supplementary groups are stored per task,
inherited across fork/clone, replaced and queried by `setgroups(2)` and
`getgroups(2)`, and captured on Unix endpoints at listen/connect/socketpair
time. `SO_PEERGROUPS` returns that immutable peer snapshot, translated into
the reader's user namespace; an undersized option buffer returns `ERANGE`.
The `SO_TIMESTAMP{,NS}_{OLD,NEW}` receive-timestamp selectors follow Linux's
`sk_setsockopt` state transitions and round-trip through `getsockopt`; values
shorter than an `int` return `EINVAL`, and disabling any selector clears
receive timestamping. `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE` require
`CAP_NET_ADMIN` (`EPERM` otherwise), bypass normal maxima, and use Linux's
signed, doubled buffer accounting. `SO_ATTACH_FILTER` requires the native
16-byte `sock_fprog` shape and returns Linux-compatible `EINVAL`/`EFAULT` for
invalid descriptors or instruction images. On `AF_PACKET`, the checked image
is installed in the packet hook and its return value drops or snaplen-trims
each frame; synthetic uevent delivery remains independently restricted to
kernel-originated group-1 records.
`socket(AF_PACKET, SOCK_DGRAM|SOCK_RAW|SOCK_PACKET, protocol)` requires
`CAP_NET_RAW` over the creator's network namespace owning user namespace and
retains that network namespace. `sockaddr_ll` bind/send/getname, packet receive addresses,
plain and vectored socket I/O, polling, device events, `SOL_PACKET`
membership/options/statistics and `PACKET_AUXDATA` follow Linux
`net/packet/af_packet.c`; generic receive timestamps precede packet auxdata in
`recvmsg` control output. `PACKET_RX_RING`/`PACKET_TX_RING`, fanout and
non-zero virtio-net headers fail explicitly because packet mmap/GSO is not
implemented. Interface promiscuity/all-multicast memberships are
reference-counted and visible through net sysfs; `SIOCGIFFLAGS` and rtnetlink
report `IFF_PROMISC` and `IFF_ALLMULTI` as programs set them on the device.
Pathname AF_UNIX `bind` uses the bytes up to the first NUL within the supplied
`sun_path` for both inode creation and endpoint lookup. It creates its
socket marker with the caller's filesystem
UID and GID (the parent GID when the directory is setgid), mode `0777 & ~umask`,
and applicable inherited access ACL. The creator can subsequently `chmod` its
socket without `CAP_FOWNER`; ownership checks on unrelated inodes remain in
force. Abstract addresses create no filesystem inode.

Unix socket creation publishes a weak reference for procfs enumeration in
the creator's network namespace. A queued stream endpoint inherits the
connecting socket's namespace and the listener's local address. Accept
publishes its sockfs inode to procfs, and final destruction removes the row.
Connecting an AF_UNIX datagram socket marks both endpoints connected in
procfs. An explicit disconnect also clears the old destination's connected
state when that destination has no outgoing peer.

AF_UNIX stream clients may bind a local pathname or abstract address before
`connect(2)`; binding does not put the socket into listening state. Connected
pathname binds materialize their socket inode before publishing the endpoint
and emit `IN_CREATE` on the containing directory. Connected
stream receive operations honor `MSG_PEEK` without consuming queued bytes.
Connected AF_UNIX ancillary sends use the same recorded-reader targeting and
readiness-generation guard as ordinary data sends, with broadcast fallback
when the reader is unknown. Durable per-ring observers retain their readiness
notifications independently of that legacy wake target.
Each ring operation publishes its readiness level and activity event together,
notifying ordinary observers once and selecting at most one exclusive waiter
per ready direction.
On connected AF_UNIX streams, poll and epoll expose receive shutdown as
readable EOF and `EPOLLRDHUP` when requested. `EPOLLHUP` requires both
directions to be closed. An unconnected, merely bound, or stopped-listening
stream socket is in TCP_CLOSE and polls `EPOLLHUP|EPOLLOUT`; shutting down a
listener wakes waiters already armed on it with that terminal level. A Unix
listener instead stays listening across `shutdown()`: a receive shutdown
polls `EPOLLIN|EPOLLRDNORM|EPOLLRDHUP` (plus `EPOLLHUP` once both directions
shut), refuses new connects, and keeps queued connections acceptable. A peer's `SHUT_RD` leaves a read-only watcher quiet
until input, receive shutdown, or a pending error arrives. The FIN of the
other end of a TCP connection, by `shutdown` or `close`, shuts down one way of
the end that gets it, within the host as from elsewhere, so that this end polls
`EPOLLHUP` only once it has sent its own FIN or its connection was reset
(`RingBuf::shutdown_tcp`). On TCP within the
host a peer's `SHUT_RD` is not told at all: its reader gets what is queued and
then the end of the stream, the sender goes on, and only when that peer has sent
its FIN too does data for it bring a reset. NARF also wakes
a writer on a full, closed send ring with `POLLOUT` so it can observe
`EPIPE`. Final close with unread data preserves the one-shot reset.

Blocking connected AF_UNIX stream calls retain non-exclusive wait semantics.
Their native task wakers carry advisory `BlockingIo` wake metadata to the
scheduler policy. ClassScheduler may prefer those receivers within its charged
CPU-time credit; other policies keep their own ordering. Simultaneous wakes
remain per-task, and cancellation cannot strand another reader by consuming
an exclusive wake. Poll/epoll observers retain their original wakers and
delivery. Terminal close wakes
all waiters to observe EOF or `EPIPE`.
State sampling and readiness publication are serialized per ring, so an older
occupancy/close sample cannot replace a newer published level.
Connected AF_UNIX `SOCK_SEQPACKET` and datagram socketpairs retain one record
per send; receive consumes at most one record and reports truncation through
the existing `MSG_TRUNC` result path. Every record and every AF_UNIX datagram
is charged at skb `truesize` to its sender until it is received or discarded:
with `SO_SNDBUF` charged a send waits or returns `EAGAIN`, `POLL_OUT` returns
once at most a quarter is charged (`unix_writable`), and a record over
`SO_SNDBUF - 32` is `EMSGSIZE`. `SIOCOUTQ` and `SO_MEMINFO` report that charge. A datagram also
waits while the receiver has more queued than `net.unix.max_dgram_qlen` was when
it was created, unless the receiver is connected to its sender. The memory of all
that is queued on an AF_UNIX socket is also charged to the memory cgroup of the
sending task, and a send past `memory.max` is `ENOBUFS`. A new socket has
`net.core.wmem_default` and `rmem_default` as `SO_SNDBUF` and `SO_RCVBUF`, or
reports `net.ipv4.tcp_wmem[1]` and `tcp_rmem[1]` if it is TCP, whose stack sizes
the queues itself until one of the options is set. `net.core.wmem_max`
and `rmem_max` bound what an unprivileged task may ask for.
A receive, a reconnect, a shutdown or the receiver's
close wakes the sends of a socket that wait; one that finds no room again wakes
nobody. A datagram to a receiver after its `shutdown(SHUT_RD)` is `EPIPE`.
`EPIPE` from a socket raises `SIGPIPE` for `SOCK_STREAM` only, also from
`write`, `writev`, `sendfile`, `splice` and an AIO write.
Per-record `SCM_RIGHTS` and `SCM_CREDENTIALS` remain associated with that
record; credentials snapshot the sender's effective identity at send time.
`SO_PEERCRED` snapshots connection identity at `connect`/`listen`/`socketpair`.
Stored credentials are host-absolute and are translated into the receiving
task's PID/user namespace, with unmapped uid/gid values reported as the
overflow id.
Files sent with `SCM_RIGHTS` and not received yet are counted for the sending
user, in all namespaces. A `sendmsg` with rights while that user has more in
flight than the task's `RLIMIT_NOFILE` is `ETOOMANYREFS`, unless the task has
CAP_SYS_RESOURCE or CAP_SYS_ADMIN. Closing a socket closes the files in its
queue without nesting one close in another. AF_UNIX sockets that only the
queues of each other hold are found when the last descriptor of one in flight
is closed, or before a send is refused with `ETOOMANYREFS`, and their queues are
emptied (`unix_gc`).
Invalid SCM_RIGHTS descriptors fail `sendmsg` with `EBADF` without sending the
payload. A received descriptor retains the sender's file status flags, including
`O_NONBLOCK`; sender fd-slot flags are not copied, and `FD_CLOEXEC` is set only
when the receiver requests `MSG_CMSG_CLOEXEC`. Insufficient ancillary space
reports `MSG_CTRUNC`. Inline message scratch storage and its heap fallback
preserve the native iovec limits, complete descriptor-import validation, and
ancillary truncation/rollback behavior. On byte-stream Unix
sockets, rights are associated with the first byte of their `sendmsg`; they are
delivered only by a receive that reaches that byte, and an ordinary
`read`/`recv` consumes and discards them rather than exposing them to a later
`recvmsg`.
Linux-compatible `fcntl(2)` resolves the descriptor before command dispatch,
so a closed descriptor returns `EBADF` even for an unknown command; an unknown
command on a live non-`O_PATH` descriptor returns `EINVAL`. An `O_PATH`
description accepts only Linux's path-safe command whitelist; other commands
return `EBADF`. `F_GETFL` reads status from the shared open-file description.
An `ioctl(2)` whose argument names a descriptor returns `EBADF` when that one is
not open, unless Linux gives another errno for the request.
GPU ioctls reserve space in both slot arrays under the table lock, then
allocate storage for the shared open-file description after releasing the
lock and before reporting the number. Exhausting the descriptor limit gives `EMFILE`.
Failure to reserve the arrays or description gives `ENOMEM`. A failed copyout
before installation releases the reservation without a close notification.
Installation rechecks the reservation under the table lock. The slot arrays,
descriptions and RCU directory remain accessible after the driver scope ends.
Ordinary single-fd resolution uses a lazily initialized RCU directory of
direct-indexed descriptor slots, including for tables shared by `CLONE_FILES`.
Each task has a separate, cache-line-isolated ownership binding to its table;
lookups retain that binding without updating the shared table's reference count.
`CLONE_FILES` shares the table, while unshare and socket-alias checks compare
table ownership rather than binding identity.
Writers retain the per-table lock and publish slot replacement before releasing
the previous file/description. A reader upgrades weak file and description
references, revalidates both the directory and slot identity, and leaves its
RCU read section before I/O or parking; the returned references own their
lifetimes. `flock` obtains its operations and owner from one slot and retains
that description through each acquisition attempt even if a shared-table peer
closes the descriptor concurrently. A conflicting blocking `flock` waits
interruptibly even if the descriptor has `O_NONBLOCK`.
`LOCK_NB` requests an immediate `EWOULDBLOCK`. A conversion gives up the
previous lock first and stays without one if it fails. Owned references are
released before the wait parks, including the legacy nonlocal-yield path.
Retired metadata contains only weak references, so grace periods do not
postpone last-description close effects. Directory growth follows the table's
geometric capacity. All RCU metadata allocations are fallible, and allocation
failure falls back to locked lookup. Close clears a slot without allocating,
and metadata allocation runs outside read sections.
IRQ table access permanently selects that locked fallback without invoking
RCU. Whole-table replacement also invalidates the read view. `FdTable::get_mut`
returns an `FdEntryMut` guard which publishes changed slot metadata on drop.
The last shared-table owner performs descriptor cleanup even if it is a
temporary lookup owner surviving the last task's detach; cleanup never creates
a replacement task table.
`F_SETFD` retains only `FD_CLOEXEC`, silently ignores all other argument bits,
and `F_GETFD` reports only that retained bit.
`F_SETOWN`, `F_SETOWN_EX`, and `F_SETSIG` likewise update shared
open-description state; their get forms report namespace-visible pid, tid, or
process-group values and preserve Linux's `EFAULT`/`EINVAL`/`ESRCH` ordering.
On a pollable file, setting `O_ASYNC` installs an IRQ-safe persistent readiness
observer. The observer defers signal-table work to task context and delivers
ordinary `SIGIO`, or the `F_SETSIG` signal with Linux `si_code`, `si_band`, and
`si_fd`; clearing `O_ASYNC` or dropping the last description alias disarms it.
Files without a durable async-readiness path ignore `O_ASYNC`, as a Linux file
without `file_operations::fasync` does. `F_GET_RW_HINT` and `F_SET_RW_HINT`
operate on inode identity rather than descriptor identity, accept only the six
`RWH_WRITE_LIFE_*` values, and check owner-or-`CAP_FOWNER` before importing a
set value, so `EPERM` precedes pointer `EFAULT` for an unauthorized caller.
Epoll readiness callbacks run without holding the parent epoll instance lock,
including during edge-state write-back for nested epoll sets.
Epoll interest records retain a weak reference to the watched open file
description. Descriptor-number reuse cannot retarget an existing watch, a
duplicate descriptor keeps the watch live after the original descriptor
closes, and final close invalidates the watch without the epoll instance
artificially retaining the file. `EPOLLERR` and `EPOLLHUP` are delivered
regardless of the registered interest mask, matching Linux epoll semantics.
A connected stream socket registered with an interest naming neither
direction (`events` of 0, or `EPOLLET` alone) still arms its receive ring's
durable cell for the hangup, as Linux `ep_insert` installs the poll hook
whatever the mask, so the peer's close is queued on the ready list and the
registration does not move the instance onto the polled fallback path.
Each durable interest owns an intrusive ready-list node with four states:
idle, queued, polling, and pending. Dequeue transfers one occurrence to exactly
one collector; a provider callback racing the unlocked poll records pending and
write-back republishes it exactly once. Enqueue, dequeue, callback coalescing,
and deletion are O(1); only providers without a durable readiness cell occupy a
separate fallback-poll set. Blocking epoll waiters likewise use one task-owned
intrusive node, split into eligible and selected queue partitions, so selection,
re-arm, timeout/signal removal, and forced-exit cleanup are O(1) and the IRQ
callback neither allocates nor drops a waker.
An epoll wait first asks, without the ready-list lock, whether anything is
listed or needs a rescan (Linux `ep_events_available`); every holder of the
ready-list lock republishes those counts before releasing it. The lock-free
answer is only a hint that saves the scan. A waiter that goes on to sleep
publishes itself and then rechecks listing, fallback registrations and nested
deadlines in one acquisition of the ready-list lock, which is what orders it
against a provider callback; an instance watched by another epoll keeps the
locked scan. Such an instance publishes whether it is readable in its own cell
with the ready-list lock released, as Linux calls `ep_poll_safewake` after it
unlocks `ep->lock`: an event holds that cell while it takes the ready-list locks
of the epolls above. Each level carries the number of the ready-list sample it
comes from, and the cell keeps the latest. An epoll is readable while a file on its
ready list has an event that the registration asks for (Linux
`__ep_eventpoll_poll`); one whose event is gone leaves the list when it is asked. A provider callback reaches its instance through a back-pointer
in the registration (Linux `epitem::ep`) and takes no reference on the epoll
file. The pointer is read and cleared under a per-registration lock;
`EPOLL_CTL_DEL`, reaping a dead interest and destruction of the instance clear
it first, so a waker copy that a provider still holds reaches nothing.
Epolls that watch epolls form a graph without circles in which one chain has at
most `EP_MAX_NESTS` (4) registrations of an epoll with an epoll, counted above
and below the new one (`ELOOP`), and in which at most 500, 100, 50 and 10 chains
of 2, 3, 4 and 5 epolls lead from one watched file to an epoll that nothing
watches (`EINVAL`, Linux `reverse_path_check`); any number may watch a file
directly. The check and the registration are one step under one lock, whichever
descriptor tables the epolls come from, so a wakeup always ends and visits a
bounded number of nested epolls. An event wakes the epolls above once.
The epolls of one user watch at most `fs.epoll.max_user_watches` files in all
(`ENOSPC`, after `EEXIST` and before the number of chains), by default as many as
take 4% of the memory at Linux's `EP_ITEM_COST`. They count for the real uid that
made the epoll, whatever its user namespace.
Every ADD/MOD provider arm carries a fresh immutable subscription id. Completion
may publish cell/fallback metadata only while that exact id remains current;
stale work disarms only its own id. Delivery similarly validates the sampled id
under the registration-state lock before acknowledging provider state, advancing
the edge mask, or disarming a one-shot. The pre-poll identity is an acquire-loaded
atomic published by MOD under that same state lock; delivery needs no separate
metadata snapshot lock. Callbacks use an atomic armed flag and the ready-list
lock, leaving subscription metadata to control operations and delivery.
Cold fallback and forwarded-deadline
indexes are keyed by both registration identity and subscription id, so delayed
cleanup cannot remove a replacement that reused the same numeric fd.
`poll(2)` and `ppoll(2)` take up to RLIMIT_NOFILE entries (`EINVAL` above, asked
once as the call starts) and resolve them 64 at a time; only a poll that blocks
holds all its files at once (`ENOMEM` if it cannot). A `pollfd` array that
cannot be written is `EFAULT`, whatever else the call found, and a call that a
signal ends writes `revents` 0. They likewise report `POLLERR`, `POLLHUP`, and
`POLLNVAL` without requiring those bits in the requested event mask.
`select(2)` and `pselect6(2)` use Linux's distinct fd-set mapping: hangup and
error make a requested read set ready, error makes a requested write set
ready, and only priority/OOB data makes a requested exception set ready.
Their return value counts ready result-set bits (so one descriptor ready in
two sets contributes two), and an invalid selected descriptor returns `EBADF`.
Bad fd-set, timeout, signal-mask, or pselect argpack pointers return `EFAULT`;
negative descriptor counts, invalid timeout fields, and an invalid non-null
signal-mask size return `EINVAL`. Descriptor counts are signed 32-bit values
and positive counts are clamped to the process fdtable's current `max_fds`,
not libc's `FD_SETSIZE`; only the native-word-rounded prefix of each set is
accessed. Empty sets still perform an interruptible timeout wait. `pselect6`
installs its validated temporary signal mask atomically for the whole wait and
restores the prior mask on readiness, timeout, or post-handler `sigreturn`.
Both raw syscalls retain nanosecond deadline precision and best-effort write
the remaining timeout back without replacing the syscall's primary result if
that write-back faults.
An epoll wait accepts at most `maxevents` entries. Only entries actually
returned to the caller advance edge-trigger state, acknowledge provider-local
readiness, or disarm `EPOLLONESHOT`; additional ready entries remain pending
for a later wait. A batch containing only drained or otherwise stale ready-list
candidates advances to the remaining candidates before returning zero or
parking, matching Linux's `ep_send_events` skip of non-deliverable entries.
The initial ready-list length bounds this retry work: concurrent callbacks
cannot extend a single scan indefinitely. After an empty first batch, the
collector reserves a private window of at least 16 candidates even when
`maxevents` is smaller, polls outside the ready lock, and merges pending
callbacks once per window. Uninspected entries return to the front in their
original order; delivered level-triggered entries return to the tail. Other
collectors can process the remaining shared queue concurrently. A wait whose
task-owned waiter node was never published needs no waiter-lock cleanup.
A parked wait takes its node off the instance as soon as the sleep ends,
before it collects and copies out events, as Linux `ep_poll` removes its wait
entry before `ep_send_events`: an event that arrives while the task copies its
events out wakes another sleeper, and no return path, a faulting copy-out
included, leaves the node queued.
A watchdog worker scans parked tasks and prepares state dumps. Timer interrupts
sample CPU progress and detect lockups. The worker reads the level published by
a file's wait queue and checks whether an epoll ready list is empty. It avoids
calling file readiness methods that may sleep or take a lock held by a stalled task.
The epoll probe reports a wait when its ready list is nonempty at four
consecutive checks during one park. A new park on the same descriptor or
an empty list resets the count. A listed event may have been drained
before collection, so the report alone cannot establish a lost wakeup.
The task's record of a blocking wait's epoll descriptor, which the park
routing, the stall watchdog and the park census read as "parked in
`epoll_wait` on this fd", is scoped to the call as Linux's on-stack `ep_poll`
wait entry is: every return of `epoll_wait`, `epoll_pwait` and `epoll_pwait2`
clears it, so a task that later blocks in a futex, sleep or child wait is not
seen as an epoll waiter.
Successive waits round-robin through
ready level-triggered entries when the ready set exceeds `maxevents`.
`EPOLLEXCLUSIVE` arbitration is
attached to the watched provider's readiness queue and keyed by the persistent
subscription id: one matching exclusive epoll registration is selected and
rotated per source event, independent of process-local descriptor numbers.
Poll and epoll pass the file-description offset to offset-sensitive readiness
providers; `/dev/kmsg` is readable only while unread snapshot bytes remain.
Edge-triggered epoll records the last sampled mask and treats durable ready-list
membership as a fresh provider occurrence. Reads and writes that leave
readiness unchanged do not synthesize edges unless the provider explicitly
publishes a same-level event. A drain followed by new data before the next
`epoll_wait` remains deliverable even though both sampled masks contain
`POLL_IN`.
Blocking stream `send(2)`, `write(2)`, and `sendmsg(2)` (TCP and AF_UNIX)
wait for the connected ring's durable writable readiness in place, keeping
the committed prefix in the handler, and continue with the unsent suffix
after space or closure is published. They return the full request unless a
signal, the SO_SNDTIMEO timeout, or an error ends the wait, in which case
they return that prefix (a signal after progress is never turned into
`EINTR` or a restart). With nothing queued a signal is `sock_intr_errno`: a
restart-pending frame (`-ERESTARTSYS`, restarted under `SA_RESTART`) for an
infinite wait, `EINTR` for a finite SO_SNDTIMEO/SO_RCVTIMEO; an expired
timeout is `EAGAIN`. On AF_UNIX, SCM_RIGHTS and explicit credentials
remain attached only to the first queued unit. An AF_UNIX stream/seqpacket
endpoint that closes with unread data leaves its peer `ECONNRESET`: a send
woken from its wait by that close consumes it (the prefix, or `ECONNRESET`
with nothing queued, no SIGPIPE), otherwise `SO_ERROR` reports it once; a
send that finds the peer already gone is `EPIPE` plus SIGPIPE unless
`MSG_NOSIGNAL`. `O_NONBLOCK` and `MSG_DONTWAIT` return `EAGAIN` immediately.
`sendmmsg(2)` returns an already-transmitted prefix without retrying it; when
its first message would block it follows the same park-or-`EAGAIN` rule.
A blocking `read(2)` on a connected AF_UNIX stream socket waits the same way
on the receive ring and takes the data in the handler once woken (Linux
`unix_stream_read_generic`); it does not return to user mode to issue the
call again. A signal or the SO_RCVTIMEO timeout ends it as described for
sends above.
A `FileOps` read that answers `FsError::Restart` (`-ERESTARTSYS`: a
`/dev/hwrng` read that a signal or the freezer stopped before its first
byte), or such a write (one to `memory.reclaim`), leaves `read`, `readv`, `pread64`, `preadv`,
`sendfile`, `write`, `writev`, `pwrite64` and `pwritev` with a restart-pending frame (`splice` refuses character devices): the task freezes there if it has to, and the
call runs again, `O_NONBLOCK` or not, unless a handler without `SA_RESTART`
makes it `EINTR`. In an `io_submit` request it is `-EINTR` (`aio_rw_done`).
These in-place AF_UNIX stream waits sleep on the ring's readiness cell with
the task's own wait entry (`narf_lib::readiness::WaitNode`, held in
`UserTaskCtx::io_wait_node` so that a forced task exit unlinks it), queued
exclusive. The peer's publication selects one such waiter per event, wakes
it with the scheduler's synchronous wake (Linux `sock_def_readable` /
`unix_write_space`: `wake_up_interruptible_sync_poll`, which never asks to
preempt the waker), for every transfer size and after the cell's lock is
released, and takes its entry off the ring, so later sends do not
wake a reader that is already runnable. Because one event wakes one waiter,
a woken waiter hands the wake on in the same way (`SocketFile::unix_stream_relay`) after it
has taken what it wanted and when it leaves on a signal or timeout; the
next sleeper is woken only if data or room is still there. Poll and epoll
keep their keyed, non-exclusive registrations and are woken by every event.
`recv`, `recvfrom`, `recvmsg`, `accept`, `accept4` and `connect` on any
socket family also finish in the handler: a blocking call that finds nothing
sleeps there (`socket_wait_in_place`) and performs the operation again once
woken, with the socket it resolved on entry, as Linux sleeps inside
`sock_recvmsg`, `inet_csk_accept` and `inet_wait_for_connect`. A signal ends
an untimed wait with the frame left restart-pending and a timed one with
`EINTR`; an expired `SO_RCVTIMEO` / `SO_SNDTIMEO` returns `EAGAIN` (for
`connect`, the errno of the call that began waiting). On an AF_UNIX stream
these receives wait with the exclusive wait entry and relay as above; every
other socket keeps its keyed registration for the wait. A task that cannot
sleep on its own stack still re-executes the call.
A send or receive wakes its peer holding the readiness cell's lock and no
other: the socket's state lock is released before the ring is written or
read, and the ring's own lock before the level is published. Each ring
operation numbers the level it leaves behind, and the cell takes a level
only from a newer sample (`Readiness::publish_sample`), so operations that
overtake each other on the way to the cell cannot publish a stale level.
Linux calls `sk_data_ready` after `unix_state_unlock` and `unix_write_space`
from the skb destructor; `__wake_up` holds the wait-queue lock.
A stream or datagram ring's send also woke the reader through the legacy
I/O-waiter registry; it now does so only while a task is parked on that
registry (`handlers::io_waiters_registered`). A task that registers later
re-checks its descriptors after registering, under the lock the sender
published under, so it cannot miss the data.
A non-blocking `read(2)` or `write(2)` on an AF_UNIX stream socket takes
that same handler path and never waits: a read returns what is queued or
`EAGAIN`, a write queues what fits and returns that or `EAGAIN` (Linux
`unix_stream_read_generic` / `unix_stream_sendmsg` with `MSG_DONTWAIT`).
Neither goes through `FileOps::read` / `write`, so no future is boxed, and
a transfer of at most 256 bytes is staged on the handler's stack instead of
in a heap buffer. A send copies each byte of the request from user memory
once, in units of at most 64 KiB, and keeps a unit it could not queue in
full across the wait for room (Linux `unix_stream_sendmsg` copies an skb's
worth after `sock_alloc_send_pskb` returns).
A receive stages what the socket holds, not what the caller asked for: the
handler reads the queued byte count first when the request exceeds 256
bytes, so a large buffer offered for a short message is neither allocated
nor zeroed, and returns once it has taken everything that was queued.
`recv` / `recvfrom` with no flag but `MSG_DONTWAIT` and no address to report
takes this path too. Bytes still pass through a kernel staging buffer in
both directions (twice on a send, once on a receive); Linux copies between
user memory and the skb directly.
`read(2)` and `write(2)` on an object with a synchronous entry
(`FileOps::sync_io`, the eventfd) call `read_now` / `write_now` with a
buffer on the handler's stack: no staging allocation and no boxed future.
The results are those of the generic path; the file position is not used
and stays where it was (Linux `eventfd_read` / `eventfd_write` leave
`f_pos` alone). An empty request reaches the entry as well, since
`vfs_read` / `vfs_write` have no zero-count shortcut. A call that has to
wait parks and is issued again: a read until the object is readable, a
write until the object says the request can go through
(`FileOps::arm_write_now`).
An eventfd follows Linux `eventfd_read` / `eventfd_write`: a write whose
count is not exactly eight bytes, or whose value is `ULLONG_MAX`, is
`EINVAL`; a read of under eight bytes is `EINVAL`; a write that would take
the counter past `ULLONG_MAX - 1` is `EAGAIN` under `O_NONBLOCK` and
otherwise sleeps until reads have made room for that value. With
`EFD_SEMAPHORE` a read takes one and returns 1. Every write wakes the
readers and every read wakes the writers.
Native `read(2)`, `write(2)`, `readv(2)`, and `writev(2)` resolve the
descriptor and required access mode before user-range or iovec import,
including zero-length operations. Scalar buffers and every imported iovec are
validated before I/O, vector counts above 1024 return `EINVAL`, and effective
length is capped at Linux `MAX_RW_COUNT`. Transfers use bounded kernel staging,
preserve exact filesystem errors before progress, return an accepted prefix
after progress, and distinguish blocking, `O_NONBLOCK`/`EAGAIN`, interrupting
signals/`EINTR`, and broken-pipe `SIGPIPE`/`EPIPE`. A writev no larger than
`PIPE_BUF` reaches a pipe as one write transaction across iovec boundaries.
Kernel-TCP `readv` and `writev`, and nonblocking scalar `write`, preserve
the protocol errno directly, matching Linux `sock_read_iter` and
`sock_write_iter`: connection reset, timeout and unreachable errors remain
distinct from `EINVAL`. Vectors use bounded staging across iovec boundaries;
blocking TCP writes retain their accepted prefix across readiness waits,
signals and `SO_SNDTIMEO`, while nonblocking writes return a short count or
`EAGAIN` and an `EPIPE` write raises `SIGPIPE`.
Scalar and vector reads, including positioned reads, invoke
`FileOps::read_with_options` with current retained-description `O_NONBLOCK`
status immediately before each call. Aliased `dup`/`F_SETFL` changes after
lookup therefore affect the invocation; a previous lookup's cached flags do
not select blocking behavior. The same snapshot chooses `EAGAIN` versus
readiness parking. A stream's single-poll hint does not make a blocking
`readv` nonblocking. Ordinary-file defaults and generic zero-length shortcuts
retain their existing behavior.
Anonymous-pipe and named-FIFO reads retain each page-buffer prefix until its
complete guarded scalar/vector copy succeeds. A fault in the current buffer
leaves that buffer queued; earlier completed buffers remain consumed and the
syscall returns their byte count. Vector copies advance across iovecs without
allocating a payload staging vector. Fanotify removes a selected event on a copy fault as Linux does, but
reserves its object-fd numbers invisibly and publishes those fds only after the
complete metadata copy succeeds; EFAULT therefore cannot leak an object fd.

A fanotify event keeps the file that it is about, and where that is, until it is
read. Its descriptor is opened then, by the reader, with its credentials and the
`event_f_flags` of the group: Landlock, a read-only mount, a running program
(`ETXTBSY`) and a directory opened for writing (`EISDIR`) refuse it, which fails the
read, or is the errno in the place of the descriptor with `FAN_REPORT_FD_ERROR`. It has
the name of the file and tells nobody of what is done by it.
A group made with `FAN_REPORT_*` file ids or mount ids, the only kind an unprivileged
caller can make, reads `FAN_NOFD` and information records instead: the handle that
`name_to_handle_at` gives (`file_handle`) for the inode, for its directory with the
name, for both places of `FAN_RENAME`, for the inode of `FAN_FS_ERROR` with the errno
and the count, or the unique id of a mount. `FAN_REPORT_PIDFD` adds a pidfd and a
pre-content event its range.
Whether the reads and writes of a file are asked about is settled when it is opened
(`FMODE_NONOTIFY_PERM`). A permission event (`Listener::wait_for_answer`) holds its
caller until the group answers, the group ends (which allows it) or the caller is killed
(`EINTR`); the freezer freezes a caller that waits. One that does not get to a reader
with a descriptor is denied, and one that finds the queue full is not asked.
`FAN_PRE_ACCESS` is asked before reads, writes, truncations and mappings on ext4, btrfs
and xfs alone, as `SB_I_ALLOW_HSM` is.
LINUX-GAP: there is no audit log, so `FAN_AUDIT` is accepted from a group with
`FAN_ENABLE_AUDIT` and logs nothing.
A user has at most `fs.fanotify.max_user_groups` groups (`fanotify_init` is
`EMFILE`) and, in all of them, `max_user_marks` marks (`fanotify_mark` is
`ENOSPC`), not counting the marks of a group made with `FAN_UNLIMITED_MARKS`.
A queue holds the `max_queued_events` of the time the group was made and one
`FAN_Q_OVERFLOW` event, without a descriptor and with pid 0, for all that come
after them; `FAN_UNLIMITED_QUEUE` has no limit. An event that is about the same as one
of the last 128 that wait, by the same process, joins it.

Each fd slot references a separate shared open-file-description object for
file position and mutable status flags. `dup*`, `F_DUPFD`, fork inheritance,
and `SCM_RIGHTS` alias that object, while `FD_CLOEXEC` remains per descriptor;
independent opens create independent descriptions. Consequently `lseek`,
sequential I/O, readiness-at-offset, `/proc/*/fdinfo`, and `F_GETFL/F_SETFL`
observe changes made through any alias.

The description also carries what the file names (`fd::names::FileName`, Linux
`file->f_path`): the host-absolute, symlink-free path the open resolved, the
mount it was opened through, whether its opened dentry was that mount's root,
and whether that name has since been removed.
Every descriptor of the file — a `dup`, another `CLONE_FILES` thread, a forked
child, an `SCM_RIGHTS` or `pidfd_getfd` receiver — therefore reads one name,
whichever task asks, and closing the last one retires it; no per-task or
per-descriptor-number record exists. `rename`, `renameat2(RENAME_EXCHANGE)`,
`unlink` and `rmdir` report the names they change (`names::renamed`,
`exchanged`, `unlinked` — the counterparts of `d_move`, `d_exchange` and
`d_delete`), so a name follows a rename of the file or of a directory above
it, and a removed or replaced name is marked deleted. `fd::names` keeps the
reverse map those calls need, every named open file by path, which is also
what answers `umount(2)`'s busy check. A name goes with the mount the file was
opened on (`MountView`: the mount's root directory, its superblock and the
depth of its mountpoint), and those calls change the names for which that mount
leads to the directory they changed. One path in two mount namespaces is one place when
both lead to one directory there, over whichever mounts, and two when they do
not. When a directory above another mount is renamed, the files on that mount
follow it if the caller has the mount, or its namespace copied it; otherwise
they keep their path, as the mount itself does.

`/proc/<pid>/fd/<n>` (and `/proc/<pid>/task/<tid>/fd/<n>`, so
`/proc/thread-self/fd/<n>`) renders the name as `d_path` does: relative to the
reader's root, `<path> (deleted)` once the name is gone, `<dir>/#<ino>
(deleted)` for an `O_TMPFILE` inode. A file with no name in the namespace
reads its class: `pipe:[ino]`, `socket:[ino]`, `<nstype>:[ino]`,
`anon_inode:<class>` with the class name Linux's creator passes to
`anon_inode_getfile`, `/memfd:<name> (deleted)`, `/secretmem (deleted)`,
`/dmabuf:`. The helpers that re-resolve a descriptor (`fd_path_for_task`: a
`*at` directory, `fexecve`; a call that follows the link goes by the walk) return
a path only while it leads to the file; one whose name was removed is reached
as an object, like one that never had a name. So is one that something was
mounted over since it was opened, or that only another mount namespace has at its
path (`leads_to`), when it is reached by a link. Following `/proc/<pid>/fd/<n>`
names the descriptor of the task that `<pid>` is in the caller's PID namespace
(`find_task_by_vpid`, the namespace procfs lists pids in), checked with
`ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` unless it is the caller's own
thread group. A `self/fd/` directory opened through a `/proc` fd records that
own-namespace pid, which is how Chromium's sandbox walks it after chrooting.
The check is the same for every call that follows the link (`open`, `stat`,
`statx`, `access`, `chmod`, `chown`, `linkat`, `execve`, `mount`, `move_mount`,
the calls that go through `user_path_lookup`) and fails with `EACCES`.
`access(2)` without `AT_EACCESS` asks for the real ids at a path that names the
link itself.
Stdin is `O_RDONLY`, stdout/stderr are
`O_WRONLY`, and sockets/socketpairs are `O_RDWR`; constructors do not rely on
type-based access-mode exceptions. Sequential transfer syscalls pin these
descriptions, lock distinct implicit positions in stable address order (or an
alias once), snapshot positions only after locking, and commit directly to the
pinned descriptions rather than a numeric fd that may have been closed and
reused. Independent `O_APPEND` opens share an inode/FileOps append lock held
across EOF selection and write, while their ordinary positions remain
independent.

A write through a descriptor opened with `O_APPEND` goes to the end of a regular
file whatever position the call names (`generic_write_checks`): `pwrite64`,
`pwritev*` and an `io_submit` write too; `sendfile`, `splice` and
`copy_file_range` refuse such a descriptor. `RWF_APPEND` and `RWF_NOAPPEND` of
`pwritev2` say the same, or the opposite, for one write; the latter is `EPERM` on
an append-only file opened with `O_APPEND`. An append-only file is opened for
writing with `O_APPEND` alone, keeps its length and cannot be mapped shared through
a descriptor open for writing (`EACCES`). A descriptor from before the append-only
or the immutable flag goes on writing, except where the filesystem refuses that for
an immutable file, as ext4 does (`EPERM`).

Before the contents of a regular file change, by any write, `fallocate`,
`truncate`, `ftruncate` or `O_TRUNC`, it loses `security.capability`, whoever the
caller is, and its set-user-ID and set-group-ID bits unless the caller has
CAP_FSETID in the initial user namespace (`file_remove_privs`); if that fails, so
does the call. A call that writes in several steps asks again before each. A
`fallocate` mode that the filesystem does not have (`FileOps::fallocate_modes`)
changes nothing. A changed owner takes the same from anything but a directory, and
a chown that would take the bits away needs the file's owner or CAP_FOWNER, also
if it names no new owner; one that names none, by anybody else, leaves the
capabilities, which Linux takes. An open file remembers that it has no capabilities
until its inode number, or one of the few that share a counter with it, is given
one, also on a FUSE server that could give one by itself (Linux asks that at
each write). As on Linux, a store to a shared mapping takes
nothing away.

In the calls below, the length a program passes does not size a staging buffer
by itself. It is first cut to what the call can transfer: `PATH_MAX` for
`readlink`, the 12-byte `struct ucred` for `getsockopt(SO_PEERCRED)` and 256 KiB
for every other option, the queued frame for a read from an `AF_PACKET` socket,
the pages the pool reserved for `mmap(MAP_HUGETLB)`. `getrandom` stages 64 KiB
at a time. Socket sends and receives (at most 16 MiB per buffer), `move_pages`,
`bpf` map lookups, the `execve` argument arrays and the imported `pollfd` array
use a buffer whose allocation can fail with `ENOMEM`.

The `mq_*` calls take a descriptor of a queue from `mq_open(2)` or from a mounted
mqueue filesystem and go by the access it was opened for: sending needs one open
for writing and receiving one open for reading, and an `O_PATH` descriptor is no
queue (`EBADF`). `O_NONBLOCK` is the open file's as well.

The NARF-only `sock_register_buf` and `sock_send_zc` follow io_uring's rules for
registered buffers. A buffer has a non-null base in the user half and 1 byte to
1 GiB, else `EFAULT`. A task has at most 16384 (`IORING_MAX_REG_BUFFERS`), else
`EINVAL`, and they are dropped when it exits. A send copies at most 16 MiB of a
registered buffer, as `send(2)` does.

`quotactl(2)` and `quotactl_fd(2)` ask for CAP_SYS_ADMIN in the initial user
namespace, whoever owns the mount namespace. Without it a caller may ask for the
usage of its own effective uid or of a group it is in, numbered as in its user
namespace, and for what concerns no user. `quotactl_fd` acts on the filesystem
that the descriptor was opened on, and one that is on no mount has no quotas
(`ENOSYS`).

The native send-family preserves Linux validation and errno ordering.
Fallible socket queue growth reports `ENOMEM` without publishing a partial
stream write, ancillary record, or datagram.
`send(2)` validates a non-empty payload range before descriptor lookup;
`sendmsg(2)` and `sendmmsg(2)` reject the kernel-only compat-control flag
before distinguishing `EBADF` from `ENOTSOCK`, then import the complete native
message header, address, iovec array, ancillary data, and payload without
discarding user-copy failures. More than 1024 vectors returns `EMSGSIZE`. An
ancillary length above `INT_MAX`, or one above 36 bytes for which the socket
has no option memory left, returns `ENOBUFS`. The option memory of a socket
(`sk_omem_alloc`) is its filter, the multicast groups it joined, and the control
messages and `AF_ALG` keys of the calls being served; all of it stays below
`net.core.optmem_max`. A filter that does not fit is `ENOMEM`, an IPv4 group
`ENOBUFS`, an IPv6 group or anycast address `ENOMEM`, and the list of sources of an
IPv6 group `ENOBUFS`. `sendmmsg` resolves its
socket even when `vlen` is zero, caps `vlen` to 1024, returns the exact first
message or `msg_len` write-back error when no message completed, and suppresses
a later error only in favor of the number of already-completed messages.
`recvmmsg` returns the number of messages that it received before an error, and
the socket keeps the error: the next `recvmmsg` returns it before it looks at a
message, as do `SO_ERROR` and the next receive on a UDP, AF_UNIX datagram or
seqpacket, or netlink socket.
`sendto(2)` retains a non-null address with length zero so the protocol returns
`EINVAL`; `sendmsg(2)` instead treats a zero `msg_namelen` as no address. A
nonzero short sockaddr is copied before its protocol length check, so an
unreadable byte returns `EFAULT` rather than `EINVAL`. An `AF_PACKET` socket
judges the device and the length of a frame before its data (`packet_snd`): a
write or send past the MTU is `EMSGSIZE` also if its buffer cannot be read, and a
datagram without a destination `EINVAL`.
`recvfrom(2)` imports a
non-empty destination buffer before descriptor lookup, making `EFAULT` precede
`EBADF` when both arguments are invalid.
`sendfile(2)` imports and later writes back its optional 64-bit offset even
when the transfer result is an error. It validates the readable input fd and
explicit-offset seekability before resolving the writable output fd, rejects
an append-mode output, clamps successful transfers to Linux `MAX_RW_COUNT`,
and advances input and output positions only by bytes accepted by the sink.
Exact filesystem, `EAGAIN`, broken-pipe/`SIGPIPE`, and user-copy errors are
preserved; zero count still performs fd and mode validation. NARF stream
inputs currently fail closed because their `FileOps` do not expose Linux's
transactional `splice_read` source operation. The generic non-pipe splice
source is limited to regular and block-backed files; character devices such
as `/dev/zero` likewise return `EINVAL` when they lack that operation.
Into a socket each piece of `sendfile(2)`, 64 KiB, but the one that completes the request
goes with `MSG_MORE` (`splice_direct_to_actor`). If the file ends before that,
`SocketFile::splice_eof` has the socket send what waits (`sock_splice_eof`): TCP, the open
record of kernel TLS, and UDP over IPv4. `splice(2)` from a pipe makes one message of 16 pipe
buffers, with `MSG_MORE` if the pipe holds more of what was asked for or with
`SPLICE_F_MORE` (`pipe::splice_to_socket`).
Where a socket that blocks has no room for the rest, both wait for it in the call
(`copy_and_wait`, `sk_stream_wait_memory`). They return less than was asked for only at the
end of the input, or after a signal, an error or the time of `SO_SNDTIMEO`; if nothing was
moved, a signal makes the call again, or ends it with `EINTR` where `SO_SNDTIMEO` is set, and
the time ends it with `EAGAIN`. Another error of the socket is that of send(2).
`copy_file_range(2)` likewise serializes and commits implicit positions through
the pinned descriptions. Explicit `loff_t` imports and write-backs use guarded
user copies, so an unmapped or concurrently protected offset word returns
`EFAULT` rather than silently supplying zero or reporting success.
`splice(2)` returns zero for zero length before inspecting flags, descriptors,
or offsets. Nonzero calls reject bits outside `SPLICE_F_ALL`, resolve input
then output, reject a pipe-side offset with `ESPIPE` before user access, import
`off_out` then `off_in`, and only then validate read/write modes and the
one-pipe-required shape. Explicit non-pipe offsets are advanced only by the
accepted prefix and are written back after a nonnegative result. Endpoint
`O_NONBLOCK` implies `SPLICE_F_NONBLOCK`; empty/full live pipes park or return
`EAGAIN`, while a closed sink raises `SIGPIPE` and returns `EPIPE`. Pipe moves
are transactional: a short sink consumes only the accepted source prefix.
Anonymous pipes and named FIFOs share page-buffer storage. Capacity and
`F_SETPIPE_SZ` admission count occupied buffer slots, including partially
consumed pages; only a mergeable tail accepts the write's page remainder.
`tee` duplicates page references and clears the destination merge flag.
`splice` moves whole buffers or shares a partial buffer reference, preserving
packet flags and leaving append rights with only the source of a split.
Ordinary writes own page metadata inline. Tee and partial splice allocate
shared-reference metadata only when a unique page first becomes shared;
allocation failure leaves that source page intact and reports `ENOMEM` if no
prefix was transferred. Whole-buffer splice moves ownership without promotion.
Scalar and vector pipe writes guarded-copy directly into raw owned RAM. Fresh
full pages skip pre-zeroing; they become readable only after every byte was
initialized. Faulted incomplete pages are discarded, while earlier complete
page buffers remain committed. Partial pages retain initialized backing and
the user-copy trap fixups, packet atomicity, and error ordering are preserved.
Scalar/vector syscalls resolve the concrete pipe endpoint once from the retained
file reference and reuse it across capacity waits. Scalar pipe dispatch follows
the common access/range/zero-count checks and precedes socket-family probes.
Two-pipe operations acquire their sleepable mutexes in address order. Payload
ownership first tries the mutex directly, then a single bounded optimistic
wait before normal sleepable acquisition. Optimistic admission defers to queued
waiters and never trusts the queue's busy hint as proof of ownership. Payload
copies and allocations hold no pipe IRQ spinlock. Poll, FIONREAD, and endpoint
closure use atomic queue snapshots; a per-pipe short publication lock orders
readiness updates. First readiness activation and the inactive-publication
decision use that same publication lock, so neither can miss the other's
completed queue state. Descriptor-table locks are released before pipe resizing
or transfers can wait. `splice` and `tee` flags use the low unsigned 32 bits.

Linux `vmsplice(2)` preserves the kernel entry-point's observable validation
order: unknown flags are rejected before descriptor lookup; descriptor and
access-mode errors precede iovec import; a valid descriptor's iovec copy and
per-segment range errors precede the non-pipe and full-pipe checks. A NULL
zero-segment iovec and any imported zero-total vector return zero before pipe
identity or readiness is sampled. A valid nonblocking transfer into a full
pipe returns `EAGAIN` only after those validations have succeeded. `O_PATH`
remains part of the stored open-file status and represents neither readable nor
writable mode, so `vmsplice` returns `EBADF` before importing its iovec. Both
anonymous-pipe and named-FIFO read ends commit each successfully copied page
buffer. User-to-pipe vmsplice retains resident user pages, including their
in-page offsets, rather than copying payload into owned buffers. Imported
buffers are nonmergeable and do not inherit O_DIRECT packet mode. References
are `FOLL_GET` ones (`AddressSpace::get_user_page`): after a fork the pipe keeps
a base page of a private mapping as it was, and the source's next write there
goes to a copy; a write to a shared mapping goes into the page. They
survive source unmap and descriptor closure and use the backing owner's
matching release operation; special/device mappings cannot be pinned as RAM.
Kernel reads of pinned user memory use guarded assembly copies, never Rust
references over concurrently writable user bytes.
Native `getdents(2)` and `getdents64(2)` resolve the descriptor before touching
the output range and distinguish `EBADF` from `ENOTDIR`. They snapshot a bounded
directory batch per call, including the synchronous iterator fallback, so both
wire formats retain linear full-directory traversal. Backend failures retain
their Linux errno instead of becoming a false end-of-directory. A first record
that cannot fit returns `EINVAL`; a first copy fault returns `EFAULT`; after any
complete record, a later size, allocation, or copy failure returns the completed
byte prefix and advances the directory cursor only through that prefix. The
unsigned `count` argument is truncated to its native 32-bit ABI width.
`d_ino` is `DirOps::entry_ino` of the entry where the directory answers it
(devpts), otherwise a cursor placeholder. A listing appends the directory's
immediate child mounts after the filesystem's own entries — mount points are
dentries in the parent on Linux, so `ls /` shows `proc`, `sys`, `dev`, … — with
a mount's type where its name collides with an underlying entry, and no
duplicate. The NARF-native `listdir` path-keyed readdir shares this
enumeration: async first, with the synchronous fallback, so both surfaces
agree entry for entry.
Every directory lists `.` at position 0 and `..` at position 1 (`DT_DIR`), as
Linux's `dir_emit_dots` and the on-disk entries of ext2 and FAT
subdirectories do, whatever the filesystem enumerates; the filesystem's own
entries follow from position 2, and a `.` or `..` it lists itself is not
reported again. `.` carries the inode `fstat` reports for the descriptor,
`..` the inode of the directory above it, or the directory's own at the root
of a mount of a filesystem's root, whose dentry is its own parent; at a bind
of a subdirectory it is the directory above that one in the filesystem. Positions are what `d_off` reports, so
`lseek(fd, 0, SEEK_SET)` lists from `.` again and `seekdir` to a `d_off`
resumes after the entry that reported it.
`ioctl(master, TIOCGPTPEER, flags)` returns a slave descriptor that has a
path like one from `open(2)`, as `ptm_open_peer` opens the devpts dentry:
`<mnt>/<N>` when the master was opened on that devpts mount's own `ptmx`,
else `<dir>/pts/<N>` for a `c 5:2` node in `<dir>`. `/proc/<pid>/fd/<n>`
therefore reads `/dev/pts/<N>`, which glibc `ttyname` (and sshd's
`pty_allocate`) requires of an `openpty` slave.
System V semaphore operations use Linux's default 500-operation `SEMOPM`
boundary and validation order: `E2BIG`/zero-count validation precedes sembuf
import, import faults are `EFAULT`, and `semtimedop(2)` imports its timeout
first but validates its fields after the sembufs. Multi-operation changes are
atomic. An imported `sem_num` outside the selected set returns `EFBIG` before
the permission check. Only `SEM_UNDO` and `IPC_NOWAIT` affect `sem_flg`; Linux's
other extension bits are accepted and ignored. A first `SEM_UNDO` flag,
including on a zero operation, fallibly prepares the complete per-set
adjustment array after set-id lookup but before member and permission checks;
allocation failure therefore returns Linux's `ENOMEM` precedence. Blocking operations park
interruptibly unless their blocking sembuf has `IPC_NOWAIT`; relative timed
waits retain one absolute deadline across park/re-execution. Imported operation
arrays and message payloads remain
kernel-owned across that wait, so later user-memory mutation cannot alter an
in-flight operation. A single-operation semaphore wait retains its six-byte
`sembuf` inline, matching Linux's stack-resident common case without changing
the imported snapshot. Repeated semid lookup uses sequence-bearing,
cache-line-isolated per-CPU direct slots backed by the authoritative namespace
table, so CPUs contending on one semaphore array do not first contend on a
second global cache lock. The complete sequence-bearing id prevents a removed
entry from aliasing a replacement, so removal may leave one bounded stale
reference in each CPU cache until normal replacement; every operation still
checks the cached set's `removed` state under its mutation lock. The semop fast
path borrows the cache-owned reference for the duration of the locked update,
avoiding a shared reference-count write just as Linux's RCU lookup does. Wait
records and completed-wake queues are partitioned by semaphore object into
cache-line-isolated shards, while every waiter for one object remains under the
same lock as its FIFO links. Semaphore waiters are appended and evaluated in
queue order after each relevant mutation, but an older operation that remains
unsatisfied stays in place and is skipped as on Linux. Exact linked and complex
waiter counts provide Linux's no-restart decision after a simple decrement; a
decrement reaching zero still revisits wait-for-zero operations. Eligible
operations commit their semvals, `SEM_UNDO`, `sempid`, timestamp, and terminal
result while the semaphore-state lock is still held; task wakeups occur after
unlocking. Each task owns one
replaceable durable waker, so repeated polls are deduplicated, a completion
that precedes waker registration is observed on the registration recheck, and
scheduler migration is transparent. Infinite waits have no polling deadline;
timed waits return `EAGAIN`, signals return `EINTR`, and removal returns
`EIDRM`, with the first terminal transition winning. A wait ends before a signal
handler runs, for `semop`, `msgsnd` and `msgrcv` alike: the task leaves the
queue, and an operation that was completed first returns its result instead of
`EINTR`. The exception is a handler that runs after a wake without a handler,
before the task has executed the one instruction that enters its call again: the
wait goes on when the handler returns. A task waits on at most one set.
`SEM_UNDO` adjustments are
accumulated per process, atomically committed with the operation, shared by
`CLONE_SYSVSEM`, cleared by `SETVAL`/`SETALL`, and reversed when the final
sharing process exits. Exit applies every adjustment for one semaphore set
before scanning its wait queue, so no operation observes a member-wise
intermediate state.
Semaphores retain Linux's per-member `sempid`: successful `semop` entries,
including zero waits, `SETVAL`, every member of `SETALL`, and exit-time undo
publish the responsible process, which `GETPID` translates into the querying
task's PID namespace. `GETNCNT` and `GETZCNT` count retained operations by only
the first blocking sembuf from their most recent atomic evaluation;
interruption, timeout, successful retry, task exit, or set removal retires that
waiter state. The counts are exact per-set integer state updated with queue
linkage, so reads are O(1); they are not approximate per-CPU telemetry. System V
message send imports the type and payload before queue lookup, reports copy
faults as `EFAULT`, and reports payload or queue-record allocation failure as
`ENOMEM` without partial publication. Queues enforce
Linux's default 16-KiB byte and zero-length-message count limit; full blocking
sends park, while `IPC_NOWAIT` returns `EAGAIN`. Receive supports Linux type
selection, `IPC_NOWAIT`, `MSG_NOERROR`, `MSG_EXCEPT`, and `MSG_COPY`; an
oversize receive without `MSG_NOERROR` returns `E2BIG` without dequeueing.
Normal receives select and unlink the exact record in one locked queue
transaction before copying the type and payload to userspace in Linux order;
an ordinary `EFAULT` therefore consumes the selected message, while `MSG_COPY`
retains it.
Message queues and their sender/receiver wait records share one publication
transaction: an operation is linked before its observed condition can change,
and removal publishes `EIDRM` before the id disappears. Queue changes retain a
recheck edge beside one replaceable task waker, so completion before waker
registration, repeated polls, and scheduler migration are lossless without the
generic 1-ms I/O polling deadline; wakers fire only after the state lock is
released. Queue removal wakes staged semaphore, sender, and receiver waits with
`EIDRM`.
Native `semctl(2)` and `msgctl(2)` implement architecture-correct IPC-64
`IPC_STAT` layouts and full-structure-before-lookup `IPC_SET` import ordering;
owner, creator, mode, supplementary-group, queue-limit, metadata timestamp,
message count/byte count, and last-sender/receiver fields follow Linux.
`semctl(2)` also implements `IPC_INFO`, `SEM_INFO`, `SEM_STAT`, and
`SEM_STAT_ANY`: information calls report Linux's default SEMMNI/SEMMSL/SEMMNS,
SEMOPM, SEMVMX, and undo limits together with namespace-local live usage;
indexed-stat returns the full semaphore-set id, and `SEM_STAT_ANY` alone
bypasses ordinary read-mode checks. Semaphore creation accepts 32,000 members
per set, admits at most 32,000 live sets and 1,024,000,000 members per
namespace, and reports `ENOSPC` at the resource boundaries.
`msgctl(2)` also implements `IPC_INFO`, `MSG_INFO`, `MSG_STAT`, and
`MSG_STAT_ANY`: information calls snapshot only the caller's IPC namespace and
return its highest internal queue index, indexed-stat returns the full queue id,
and `MSG_STAT_ANY` alone bypasses ordinary read-mode checks. Queue information
uses Linux's native 32-byte `msginfo` layout and default MSGMNI/MSGMNB/MSGMAX
limits. Creation admits at most 32,000 live queues per namespace and reports
`ENOSPC` at that boundary. Last-sender and last-receiver identities are retained
as outer process ids and translated into the querying task's PID namespace at
copyout.
Shared-memory, semaphore, and message identifiers and key lookups are scoped
to the caller's current IPC namespace. Ordinary clone/fork inheritance shares
the same namespace object and tables; `CLONE_NEWIPC` creates fresh empty tables
with independent per-family id allocation, so equal numeric ids in different
namespaces never alias. `CLONE_NEWIPC|CLONE_SYSVSEM` is rejected with `EINVAL`.
The final task/ns-fd reference removes semaphore and message objects and wakes
their waiters with `EIDRM`; shared-memory ids disappear at namespace teardown
while already-attached VMAs retain their backing until final detach.
System V shared-memory attachment follows Linux's native 64-bit ABI and
validation order. `shmat(2)` validates signed ids and address shape first,
rounds `SHM_RND` addresses to `SHMLBA`, requires a non-null address for
`SHM_REMAP`, ignores otherwise unknown attach bits, and checks the requested
read/write/execute permission before mapping. A fixed attach rejects overlap
with `EINVAL` unless `SHM_REMAP` is present, then an address below the lowest
one `mmap` gives (`USER_FIXED_FLOOR`) with `EPERM`; replacement, registration, and
materialization maintain exact rollback and backing-lifetime accounting. Like
a `MAP_FIXED` `mmap`, `SHM_REMAP` retires the file-mapping owner rows (§3.2)
of what it replaces in the same VMA transaction, and with them the lifetime
they hold (a perf ring's last mapping closes the ring); it refuses with
`EINVAL` to cut an unsplittable mapping in two.
`SHM_RDONLY` and `SHM_EXEC` produce the corresponding shared VMA permissions.
Attachments retain their detach address, where the first byte of the segment is or would
be, across VMA splits, partial replacement and a move of a part. A single mm-level transaction serializes SysV VMA creation,
fixed-range punching, attachment publication/removal, and `shm_nattch` changes
across `CLONE_VM` siblings. SysV VMAs carry an internal provenance marker;
ordinary `munmap(2)` inspects the affected range under the mm-level VMA
transaction and bypasses SysV owner/attachment registries when none overlap,
so a first concurrent attach cannot race an unaccounted unmap. `munmap(2)`,
`MAP_FIXED`, `SHM_REMAP`, and an
`MREMAP_FIXED` destination replacement update `shm_nattch`. It counts VMAs, as
`shm_open` and `shm_close` do, and an attachment keeps a list of its own of them, by
Linux's rules for what is one VMA (`vma_modify`). `mprotect`, `mlock`, `mlock2`,
`munlock`, `madvise`, `mseal`, `mbind` and `set_mempolicy_home_node` on a part cut the
VMA at the ends of the range (`with_shm_modify`), and each new VMA sets `shm_atime` and
`shm_lpid`. A part that is then like the VMA beside it goes to that one instead. VMAs
that become alike stay as many, as they have a `close`. A range that goes sets
`shm_dtime` and `shm_lpid`, also when it is only a part of an attachment, and
`shm_atime` too if a VMA was cut for that. `mremap` moves each VMA of its range, lengthens
only one (`EFAULT`), and a part that comes back beside a like one is one VMA with it. A
later `shmdt(2)` removes the lowest VMA that fits its address, whatever its length, and
those of the same `shmat` that fit and end within the segment. What `mremap` added past
the end of the segment stays if `mprotect` made VMAs of its own of it. Fork duplicates each inherited attachment and its count,
in the VMA transaction that copies the mappings (`fork_address_space_shm`), with the VMAs
that a change of another thread has made until then, since
the child finds the segment's pages through its attachments; `shmat` prepares the
attachment before the mapping and publishes both in one such transaction.
`CLONE_VM` processes share one mm-level attachment; exec and final
process exit close the old address space's attachments. Segment backing belongs
to the IPC object rather than its creator process. A segment has a
creator until that task exits (`shm_creator`): writing 1 to
`shm_rmid_forced` destroys the unattached ones whose creator is gone
(`shm_destroy_orphaned`), and while it is set a task's exit destroys those of
its own that nobody has attached (`exit_shm`). `IPC_RMID` removes the public id and key immediately but
defers backing destruction until the final attachment closes. Native
`shmctl(2)` imports the complete `shmid64_ds` before an `IPC_SET` lookup,
resolves and permission-checks `IPC_STAT` before copyout, and reports owner,
mode, size, creator/last-operation pids, attach count, and timestamps at their
architecture ABI offsets. `IPC_INFO` reports the configured
SHMMAX/SHMMNI/SHMALL limits, by default Linux's. A segment can be as long as `shmmax` and
`MAX_LFS_FILESIZE` allow, and takes memory for the pages that were touched; with
`SHM_NORESERVE` only these count in `vm_committed_as`. `SHM_INFO` aggregates namespace-local live ids and
the pages that are in memory and in swap, which `/proc/sysvipc/shm` shows for each segment; `SHM_STAT` returns the full indexed id, while `SHM_STAT_ANY`
alone bypasses the read-mode check. `SHM_LOCK` and `SHM_UNLOCK` enforce Linux's
owner/creator rule and `RLIMIT_MEMLOCK` error classes, retain per-user charges
until delayed backing destruction, expose `SHM_LOCKED`, keep the pages of the segment out of
swap in between, and make registry
frames ineligible for explicit NUMA migration. A segment is a
`narf_memory::shmem_object::ShmemObject`: `shmat` maps it without a page, and a fault gets
each (`shm_fault`, `ShmemSyscallVtable::fault`) with a reference for the mapping. A page that
is to move to another node is given to nobody new from `begin_move` on until
`replace_frame` or `end_move`. `ShmemSyscallVtable` exposes
the backing limit, per-frame lock query, and whole-handle charged lock/unlock
operations needed to keep those semantics coupled to backing lifetime.
`frame_refs` reports the mapping references that the registry holds for a frame,
a creator's included and 0 for one it does not own, which `move_pages(2)`
compares with the mappings it found. `frame_position` is the page's place in an
interleave cycle, the handle plus its index in the segment. It also
exposes unnamed-object creation with one creator reference per returned page;
per-frame retain/release operations report ownership so anonymous shmem can be
dispatched before the shared-file cache without scanning either registry. Every
page of the registry is charged to the memory cgroup of the task that allocates
it, as Linux charges shmem.
A region of the native `ShmemCreate` call belongs to the calling process: all its
threads can map and destroy it, no other process can, and it ends with the
process, while mappings keep its pages. Its bytes count against the user's
`RLIMIT_MEMLOCK` together with those of `SHM_LOCK`, with the same capability
to go past it, from creation until the last page is freed; a region over the
limit is refused.
The native framebuffer calls take their handles in the same way:
`FbSyscallVtable` gets the calling process with every handle and treats that of
another process as a bad one, commands read only regions of the process whose
ring they are in, and one pass over a ring takes at most as many commands as it
holds. `FbConnect` is for a caller with `CAP_SYS_ADMIN` or one that can open
`/dev/fb0` (character device 29:0) for reading and writing, in its own mounts
and with every check of `open(2)`. A connection ends with its process, which
gives the screen back to the kernel console as `FbDisconnect` does; the ring's
page is freed with the last mapping of it.
AF_UNIX listeners likewise advance a readable token whenever `connect(2)`
queues an accept-ready endpoint. Accepting the final pending endpoint followed
by a new connection before the next epoll scan remains a deliverable
`EPOLLIN|EPOLLET` edge even though both sampled masks contain `POLL_IN`.
Readable and writable tokens are independent and epoll correlates each token
only with its matching ready bit; a hidden receive-and-drain cycle cannot
manufacture `EPOLLOUT` on a continuously writable socket.
Eventfd advances the same directional tokens on zero-to-nonzero and
saturated-to-writable transitions. A counter drain/refill between epoll scans
therefore remains a deliverable `EPOLLIN` edge.
Anonymous pipes advance readable and writable tokens on empty-to-nonempty,
full-to-space, and peer-close transitions. Timerfd advances its readable token
when an armed deadline creates the first pending expiration.
Inotify and fanotify wake for every event that is queued, and not for one that
joins an event that waits, as `fsnotify_insert_event` does: that is an edge for an
`EPOLLET` consumer each time.
Signalfd uses a per-task pending-set generation that advances only when the
set changes from empty to nonempty, including the allocation-free IRQ raise
path.
Process-directed signals retain a group-shared pending set, while a per-thread
delivery notification selects which runnable thread may enter a handler.
Syscall and interrupt returns do not let an unnotified busy sibling consume
the signal before the selected interruptible sleeper resumes. Mask changes
retarget pending work or notify a thread that unblocks it; SIGKILL/SIGSTOP
remain unblockable. Explicit sigwait and signalfd consumers still inspect and
dequeue shared pending independently of handler selection.

On x86_64, `signalfd` (282) takes three arguments and ignores the flags
register. `signalfd4` (289 on x86_64, 74 on AArch64) also takes flags.
Both check the eight-byte sigset size, read the mask, then validate flags
and the descriptor. Only fd -1 allocates a new descriptor. Replacing a
mask wakes waiters. Neither mask includes SIGKILL or SIGSTOP.

Handlers, ptrace signal stops, sigwait and signalfd atomically select and dequeue each pending
instance with its queued payload. A stale selection does not manufacture an
SI_USER delivery. Queue locks are released before writing a user signal frame;
the dequeued instance cannot be consumed by another thread during that write.
Trap code writes and reads that frame with `signal_frame::{write, write_bytes,
read, read_bytes}`, which refuse a range that is not all user memory.
If frame construction fails for a pending signal, or for one that a tracer put
in the place of another, the instance remains consumed and the task takes
forced SIGSEGV, matching Linux `signal_setup_done` / `force_sigsegv`. A blocked
or ignored SIGSEGV is reset to default and unblocked; failure to construct a
SIGSEGV frame resets its disposition to default rather than retrying it. A
tracer may replace that SIGSEGV by a signal whose frame fails as well, any
number of times; each forced SIGSEGV is then a round of a loop, on a kernel
stack that does not grow.
Ptrace captures queued siginfo from that owned instance and preserves later
private/shared instances. Synchronous fault and forced seccomp stops carry
their supplied siginfo without consuming an unrelated pending signal.
`signal_mask_for_delivery() -> u64` gives frame writers the interrupted mask,
including the original mask of a suspended wait without consuming its record.
Restorer-based Linux frames contain that mask in `uc_sigmask`; `rt_sigreturn`
reads it with guarded user access before register restoration and honors
handler edits, always stripping SIGKILL/SIGSTOP. Compact non-restorer frames
retain their recorded kernel mask.
Successful synchronous CPU-fault delivery performs the same mask and disposition
bookkeeping as queued signals and forced seccomp signals: `SA_NODEFER` suppresses
auto-blocking, `SA_RESETHAND` resets the shared disposition before entering the
handler, and sigreturn restores the interrupted mask. A returning one-shot fault
handler therefore takes the default action if the faulting instruction retries.
A synchronous CPU fault's signal is forced, as Linux `force_sig_fault` →
`force_sig_info_to_task(.., HANDLER_CURRENT)`: when the task blocks or ignores
it, the disposition is reset to default and the signal unblocked before ptrace
sees it, so the task takes the default action instead of re-running the
faulting instruction. The fault is charged to the user task running on the
faulting CPU, whatever current-task lookup is installed.
Every exception an x86_64 program can raise has Linux's signal: #BR and #TS
SIGSEGV, #NP and #SS SIGBUS, #MF and #XM SIGFPE with the `si_code` of the
exception the FPU holds (a spurious one retries the instruction). A handler,
entry point or restored RIP that is not canonical is a SIGSEGV at that address.
`rt_sigreturn` takes the arithmetic flags, TF and DF from the frame, not IF.
Queued-signal syscalls import the complete native kernel `siginfo` prefix before
publishing pending state. `rt_sigqueueinfo` and `rt_tgsigqueueinfo` require a
readable non-null info pointer and preserve Linux's `EFAULT`-before-argument
validation ordering; invalid targets and signals report `ESRCH` and `EINVAL`
respectively without delivery. `pidfd_send_signal` rejects an unknown flag or two
scopes before fd resolution, validates non-null `si_signo`, checks that the pidfd
still names a live target (including signal 0 probes), and never queues a payload
or pending bit after a failed import or validation. `PIDFD_SIGNAL_THREAD`,
`PIDFD_SIGNAL_THREAD_GROUP` and `PIDFD_SIGNAL_PROCESS_GROUP` choose whom it
signals. Without one the pidfd does: the thread for one opened with
`PIDFD_THREAD`, or made by a `clone` with `CLONE_THREAD`, and else the process.
`PIDFD_SELF_THREAD` and `PIDFD_SELF_THREAD_GROUP` stand for the caller, here and
in `process_madvise` and `process_mrelease`. A pidfd stays with the process it was
made for: when that is reaped, every use is `ESRCH` (`ECHILD` in `waitid`), also
while another process has the number.
`kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` and
`pidfd_send_signal` need the permission to signal their target
(`check_kill_permission`), for signal 0 too: the caller's effective or real user
is the target's saved or real one, or the caller has `CAP_KILL` in the target's
user namespace. Threads of one process may always signal each other, and SIGCONT
may go to any process of the caller's session. Without it the call fails with
`EPERM`, which is reported after a missing target (`ESRCH`) and a bad number
(`EINVAL`). `kill` of a process group succeeds if it reached one member, and
`kill(-1)` passes over the processes that the caller may not signal. A parent
that exits needs the permission for the `PR_SET_PDEATHSIG` of its children, whose
`siginfo` names it. Signals from the kernel itself are not checked.
The init process, pid 1 of the system or of a pid namespace, gets no signal that
it has no handler for (`SIGNAL_UNKILLABLE`); the sender sees success. SIGKILL and
SIGSTOP reach the init of a namespace only from the kernel or from a process that
the namespace does not have, and the init of the system never. Debugging init
makes an exception for all but SIGKILL, as far as the tracer. A fault that init does
not handle still ends it, and `CLONE_PARENT` in init is `EINVAL`. The kernel panics
(`Attempted to kill init!`) when the last thread of the system's init exits.
The children of a process that exits go to its nearest ancestor in the same pid
namespace that is a child subreaper, or else to the namespace's init. When that init
exits, every process of the namespace is killed, and init is not a zombie before they
are gone. No process can be created there any more (`ENOMEM`). After a `reboot` in
the namespace, init dies of SIGHUP (restart) or SIGINT (halt and power-off).
A child whose parent ignores SIGCHLD, or set `SA_NOCLDWAIT` for it, with a handler or
without, is reaped as it exits, and a wait that has no child left to wait for ends with `ECHILD`. A zombie
whose tracer exits without waiting for it goes to its parent.
A signal that interrupts wait4(2) or waitid(2) restarts the call under `SA_RESTART`, as
does a stop and a continue; another handler makes it `EINTR`. A handler runs with its
`sa_mask` blocked, and its own signal unless it has `SA_NODEFER`.
A child tells its parent of its exit with the signal that clone(2) named, or
with SIGCHLD once the parent has executed another program since then
(`parent_exec_id` and `self_exec_id`); `__WCLONE` still selects by the signal
that clone(2) named.
A queued signal is charged to the real user of the task it is sent to
(`sigqueue_alloc`), and so is each POSIX timer for as long as it exists.
`RLIMIT_SIGPENDING` of the target limits the charges of the whole user, whose
number is the first in `SigQ`. A standard signal from `kill` or from the kernel
is queued over the limit. Otherwise `timer_create` and a real-time
`rt_sigqueueinfo` fail with `EAGAIN` there, and any other signal becomes
pending without its `siginfo`. SIGKILL is never queued. A standard signal that is already pending is dropped and the first
one's `siginfo` is kept (`legacy_queue`); real-time signals queue in order. A
signal the kernel itself sends carries `SI_KERNEL`, an interval timer's too;
those three are not counted in `SigQ`. Everything else names its sender:
`si_pid` and `si_uid` are the sending process and its real user, or the child
of a `SIGCHLD` and of `waitid`, as the receiver's namespaces see them.
Job-control stop and continue transitions remain waitable through
`wait4(WUNTRACED|WCONTINUED)` and `waitid` even when the parent installs
`SA_NOCLDSTOP` or ignores `SIGCHLD`. As in Linux `do_notify_parent_cldstop`,
those dispositions suppress only generation of the stop/continue `SIGCHLD`;
they do not suppress the child-state publication or wake a blocked waiter less
promptly. Taking a default stop preserves the interrupted user register file
verbatim, including when delivery occurs on an interrupt return rather than at
a syscall boundary.
Stops and traps follow Linux's `task->jobctl` (`jobctl.rs`). A stop of the
process makes it pending in every thread; the last thread to stop makes the
process stopped and tells the parent. SIGCONT takes back pending stop signals and
ends the stop whether the process blocks, ignores or handles it, and the next
thread of the process to look at its signals tells the parent
(`SIGNAL_CLD_MASK`). A stopped thread takes no signal but SIGKILL, which ends
any stop or trap, and which a thread takes before every other pending signal
(`get_signal`). A stop signal other than SIGSTOP does not stop a process of an
orphaned process group. A thread that exits while its process stops counts as
stopped, a thread created then stops too, and an exec ends the stop.
Tracing is per thread: `ptrace(2)` takes any thread id, a thread's tracer waits
for it by that id (`__WALL` for a thread that is not the leader), and the other
threads of its process are not traced. `PTRACE_SEIZE` attaches without stopping
the thread; `addr` must be 0 and `data` hold only option bits, or it fails with
`EIO`, and `PTRACE_O_SUSPEND_SECCOMP` needs `CAP_SYS_ADMIN` (`EPERM`).
`PTRACE_SETOPTIONS`, on x86_64 also by its old number `PTRACE_OLDSETOPTIONS`,
is `EINVAL` with an unknown bit. A process of the same user can be traced only
if the tracer has every capability it has, in the same user namespace; otherwise
it takes CAP_SYS_PTRACE in the user namespace of the tracee, and also in that of
its program (`mm->user_ns`) if that is not dumpable (`__ptrace_may_access`,
`cap_ptrace_access_check`). `PTRACE_TRACEME` asks the same about the parent.
What a later exec of the tracee and the tracer's access to its memory go by is
the credential of whoever made the link, at that time (`ptracer_cred`).
`PTRACE_ATTACH` sends
SIGSTOP. A traced thread does not stop with its process: it traps. A thread of
`PTRACE_SEIZE` reports that trap as `PTRACE_EVENT_STOP` with the stop signal, or
with SIGTRAP when the process is not stopped (any more); one of `PTRACE_ATTACH`
reports the stop signal alone, without siginfo (`PTRACE_GETSIGINFO` is
`EINVAL`). The tracer's `wait4` reports a trap as `(code << 8) | 0x7f`; `waitid`
reports `CLD_TRAPPED` with the whole code in `si_status`. When the tracer is a
thread of the parent's process, the parent gets one SIGCHLD, but its wait still
finds the process stopped, unless it traces the leader as well.
`PTRACE_INTERRUPT` (only for `PTRACE_SEIZE`, else `EIO`) makes the thread trap
wherever it is: on its way back to user mode, or out of a system call it sleeps
in, which is then restarted as after a signal. A thread already in a trap stays
there and traps once more after it. `PTRACE_LISTEN` in a `PTRACE_EVENT_STOP`
keeps the thread stopped but not in a trap the tracer can use, until the group
stop changes, which traps it again. A child that a thread of `PTRACE_SEIZE`
creates while its tracer asked for the event (`PTRACE_O_TRACEFORK`, `VFORK`,
`CLONE`) is seized too and traps with `PTRACE_EVENT_STOP` before it runs; with
`PTRACE_ATTACH` it gets SIGSTOP instead. A new task takes whatever is pending for
it before its first instruction in user mode (`interrupt_first_entry`). A signal that the tracer resumes a
thread with which is blocked by then, or while SIGKILL is pending, goes back to
the pending set it came from, with its siginfo. When the tracer exits, or
detaches, the thread leaves its trap, takes part in a stop of its process, and is
killed if the tracer had set `PTRACE_O_EXITKILL`. The continue of a stopped
process is the process's: its parent, or the tracer of any of its threads under
that thread's id, takes it once with `WCONTINUED`; SIGCHLD tells only the parent
and the leader's tracer, as on Linux. `PTRACE_DETACH` resumes it
with the signal in `data`, which must be 0 to 64 (`EIO`).
Lock order: `TASKLIST`, then the reports of stops and continues that wait for a
parent (`PENDING_STOPCONT`), the ptrace registry (`PTRACE_STATE`), the stop lock
of the process (`siglock`), and the sets of pending signals. A report is made,
or taken back, and a thread is woken, only after the registry is unlocked.
`PTRACE_GETSIGMASK` and `PTRACE_SETSIGMASK` take the size of a sigset, 8, in
`addr` (`EINVAL`). A thread in sigsuspend, ppoll and the like shows the mask that
it goes back to, and a new mask, without SIGKILL and SIGSTOP, replaces that one.
`PTRACE_SETSIGINFO` replaces the siginfo of a trap that has one (`EINVAL`). The
kernel keeps 48 bytes of it, and a code it does not know may not use more
(`E2BIG`). Those 48 bytes are what the handler, a sigwait or the next trap
gets, whatever the layout, and a signal that goes back to the pending set keeps
them all (a fault's `si_addr_lsb`, bounds and `si_pkey`, `si_errno`). `PTRACE_PEEKSIGINFO` copies the siginfo of queued signals, the
thread's or with `PTRACE_PEEKSIGINFO_SHARED` the process's, in the order they
were queued, without taking them. `PTRACE_GET_SYSCALL_INFO` describes the system
call of a syscall-entry, syscall-exit or seccomp stop, copies what fits in `addr`
bytes, and returns the size of the whole description; like Linux it knows a
syscall stop only by `PTRACE_O_TRACESYSGOOD`'s code.
Syscall stops come on every way into the kernel: the x86_64 `syscall`
instruction, `int 0x80` of an i386 program (`AUDIT_ARCH_I386`, with the
arguments in ebx, ecx, edx, esi, edi and ebp), and the arm64 `svc`. Each call
has one entry and one exit stop: a call that sleeps and runs again inside the
kernel shows neither twice, while one that a signal interrupts shows at its
exit stop the restart errno (`-ERESTARTSYS` and the like) with the instruction
pointer past the call, and its restart is a new call. `PTRACE_SYSEMU` (and
`PTRACE_SYSEMU_SINGLESTEP`) stops each call at its entry and does not make it,
with no exit stop; `PTRACE_SET_SYSCALL_INFO` changes the call and its arguments
at an entry or seccomp stop, or the return value at an exit stop, for a
`struct ptrace_syscall_info` of the stop's op with `flags` and `reserved` 0
(`EINVAL`) and a number that is an int (`ERANGE`). A step over a system call
traps at its exit, as the hardware's trap is lost in the kernel: SIGTRAP
`TRAP_BRKPT` at the next instruction on x86_64 (not under `PTRACE_SYSEMU`), a
kernel SIGTRAP (`SI_USER`) on arm64. `PTRACE_SECCOMP_GET_FILTER` returns a
filter's program as it was given (filters counted from the oldest, `ENOENT`
past the newest, `EINVAL` without filter mode) and `PTRACE_SECCOMP_GET_METADATA`
its `filter_off` and `SECCOMP_FILTER_FLAG_LOG`, in at least 8 bytes; both need
`CAP_SYS_ADMIN` and a tracer with no seccomp of its own (`EACCES`).
`PTRACE_GET_RSEQ_CONFIGURATION` is `EIO`, as on a kernel without rseq, which
NARF's `rseq(2)` (`ENOSYS`) is.

Syscall user dispatch (`prctl(PR_SET_SYSCALL_USER_DISPATCH)`, x86_64 only, as
Linux has it only with the generic entry that arm64 does not use: `EINVAL`
there) is per thread and ends at exec and in a new thread. With it on, a call
made from outside the allowed range while the selector byte is BLOCK (or with
no selector) is rolled back and becomes SIGSYS `SYS_USER_DISPATCH` (address,
number, arch), before ptrace and seccomp see it and with no exit stop; an
unreadable selector kills with SIGSEGV, a value other than ALLOW or BLOCK with
SIGSYS. `PTRACE_{GET,SET}_SYSCALL_USER_DISPATCH_CONFIG` read and set it through
`struct ptrace_sud_config` of exactly 32 bytes (`EINVAL`).

PTRACE_GETREGSET and PTRACE_SETREGSET use the regsets of the view of the mode
the thread trapped in (`task_user_regset_view`): a regset not in the view, or a
length that is not a whole number of its elements, is `EINVAL`; a longer one is
cut to the regset, and the length used goes back to `iov_len`. The x86_64 view
has `NT_PRSTATUS`, `NT_PRFPREG` (the 512-byte legacy region),
`NT_X86_XSTATE` (the standard-format XSAVE image of the enabled components,
XCR0 at byte 464, components not in use at their init state; a write must be
the whole image, `EFAULT`, with a standard header naming only enabled user
components, `EINVAL`) and `NT_386_IOPERM` (`ENXIO`, no `set`:
`EOPNOTSUPP`). An i386 thread's view has `user_regs_struct32` for
`NT_PRSTATUS`, the i387 `NT_PRFPREG` (108 bytes, written whole),
`NT_PRXFPREG`, `NT_X86_XSTATE`, `NT_386_TLS` and `NT_386_IOPERM`. A legacy
region written must have an MXCSR the CPU has (`EINVAL`; the CPU's own mask
decides, not the one in an image). PTRACE_GETFPREGS and
PTRACE_SETFPREGS are the 64-bit legacy region; PTRACE_GET_THREAD_AREA and
PTRACE_SET_THREAD_AREA a TLS descriptor (`EIO` for a negative slot, `EINVAL`
out of 12..14), which also sets the FS or GS base a selector names;
PTRACE_ARCH_PRCTL the FS and GS bases (a set makes the selector 0, `EPERM`
past user space, other options `EINVAL`). There is no `NT_X86_SHSTK`: NARF has
no user shadow stacks. The thread loads its TLS descriptors, PKRU and FP/SIMD
image as the tracer left them when it leaves the stop.

The arm64 view has `NT_PRSTATUS`, `NT_PRFPREG` (`user_fpsimd_state` of the
FP/SIMD state the trap frame holds, written back into the frame when the
thread leaves the stop), `NT_ARM_TLS` (TPIDR_EL0 and a zero TPIDR2_EL0),
`NT_ARM_SYSTEM_CALL` (the system call the thread makes, an int),
`NT_ARM_PAC_MASK` (bits 48..54, no `set`) and `NT_ARM_PAC_ENABLED_KEYS` (no
key: NARF enables none for EL0, and refuses to enable one, `EINVAL`), both
`EINVAL` on a CPU without address authentication. `NT_ARM_SVE`, `SSVE`, `ZA`,
`ZT`, `FPMR`, `POE` and `GCS` are `EINVAL`, as on a CPU without them; NARF has
no tagged-address ABI and no per-task PAC keys, so `NT_ARM_TAGGED_ADDR_CTRL`
and the key regsets are `EINVAL` as in a kernel built without them.
`PTRACE_PEEKMTETAGS`/`POKEMTETAGS` are `EIO` without MTE; with it, the iovec
is read (`EFAULT`), a range of no bytes or past user space is `EFAULT`, and
any other is `EIO`, as NARF makes no `PROT_MTE` mapping.

A core dump has the dying thread's regset notes after the process notes, as
`fill_thread_core_info` and `write_note_info` write them: on x86_64
`NT_PRFPREG` ("CORE") and `NT_X86_XSTATE` ("LINUX"); on arm64 `NT_PRFPREG`,
`NT_ARM_TLS`, `NT_ARM_HW_BREAK`, `NT_ARM_HW_WATCH`, `NT_ARM_SYSTEM_CALL`
(`NO_SYSCALL`, as `do_signal` leaves it) and, with address authentication,
`NT_ARM_PAC_MASK` and `NT_ARM_PAC_ENABLED_KEYS`.

x86_64 `PTRACE_PEEKUSER`/`POKEUSER` reach `u_debugreg` (offsets 848..=904):
DR0..DR3 are the thread's ptrace breakpoint addresses, DR6 its virtual DR6 in
the CPU's polarity (`0xffff0ff0` at rest), DR7 what its tracer last wrote; DR4
and DR5 read 0 and are `EIO` to write. A breakpoint is checked as
`hw_breakpoint_arch_parse` checks a ptrace one: a user address, aligned to its
length, one byte for an instruction breakpoint, no I/O type (`EINVAL`); a DR7
write that fails is undone. The breakpoints are the thread's until exec or
exit, tracer or no, and the scheduler arms them on the CPU that runs it and
takes them off when it stops; an NMI and a kernel-mode #DB run with DR7 clear.
They share the four registers with perf events (§3.1): one for which none is left
is `ENOSPC`.
A #DB from user mode reads and resets DR6 and raises SIGTRAP as `exc_debug_user` does: `TRAP_TRACE`
for a step, `TRAP_HWBKPT` for a breakpoint (its bit in the virtual DR6, RF set
for an instruction breakpoint), `TRAP_BRKPT` for an icebp, `si_addr` the
instruction pointer. A data breakpoint the kernel hits on a user address is
recorded in the virtual DR6 and the kernel carries on. `PTRACE_SINGLEBLOCK`
steps to the next branch (`DEBUGCTL.BTF`, switched with the thread); any other
resume and `PTRACE_DETACH` end it, and `PTRACE_DETACH` ends single stepping. A
thread its tracer detaches from, or whose tracer exits, at a stop takes the
registers the tracer wrote there.

arm64 `NT_ARM_HW_BREAK` and `NT_ARM_HW_WATCH` are `user_hwdebug_state`
(`hw_break_get`, `hw_break_set`): `dbg_info` is the debug architecture
(`ID_AA64DFR0_EL1.DebugVer`) over the CPU's slot count, then 16 slots of
address and control as the hardware takes them. A set gives each slot its
address and then its control, as `ptrace_hbp_set_addr` and
`ptrace_hbp_set_ctrl` do: a slot the thread has not becomes a disabled 4-byte
one, `ENOSPC` past the slots that perf events leave it; a control of the other regset's type or of
no length, a kernel address, or a slot cut in its address is `EINVAL`, and the
slots before keep what they were given. An A64 breakpoint is 4 bytes whatever
its length; a watchpoint's address is aligned to 8 with its byte select moved
up. The thread's enabled ones, all EL0-only, are its until exec or exit; the
scheduler arms them on the CPU that runs it (`MDSCR_EL1.MDE`, the OS Lock
cleared) and takes them off when it stops, and arms `MDSCR_EL1.SS` the same way
for a thread PTRACE_SINGLESTEP resumed. A breakpoint or watchpoint exception
from EL0 raises SIGTRAP `TRAP_HWBKPT` at the PC or the address the access was
to, a software step SIGTRAP `TRAP_TRACE` at the PC. The kernel does not step
over a ptrace breakpoint or watchpoint (Linux does not either): the debugger
disables it to step past. It does step over those of perf events (§3.1).

Registers that a tracer writes in a trap (`PTRACE_SETREGS`, `PTRACE_POKEUSER`,
`PTRACE_SETREGSET`) are the ones the thread goes on with: it loads them into
the frame it returns through as it leaves the trap, on its own kernel stack or
through the saved user state alike. At a syscall-entry stop the number the stop
shows (`orig_rax`; arm64 `x8`) is the call that is made, and -1 makes none, the
call returning what the tracer left in `rax` (`x0`); at a syscall-exit stop
`rax` (`x0`) is what the call returns. On x86_64 a write is checked as Linux's
`putreg` checks it: a data selector must be null or a user one, `cs` and `ss`
may not be null nor change the thread's mode, `fs_base` and `gs_base` stay
below `TASK_SIZE_MAX`, and only the flags of `FLAG_MASK` change (a trap flag
that `PTRACE_SINGLESTEP` set is hidden from reads and kept by writes). The
first word refused ends `PTRACE_SETREGS` or `PTRACE_POKEUSER` with `EIO`, the
words before it kept. `fs_base`, `gs_base` and `ds`, `es`, `fs`, `gs` read the
thread's own, and what a tracer writes there the thread loads as it leaves the
trap. On arm64 a `pstate` that is not EL0t with D, A, I and F clear is
`EINVAL`, RES0 bits are cleared, SS follows `PTRACE_SINGLESTEP`, and x7, which
a syscall stop shows as 0 at the entry and 1 at the exit, keeps its value.
`PTRACE_SETREGSET` takes whole registers (`EINVAL`), no more than the regset
has, and writes back the length it used. `PTRACE_EVENT_EXEC` shows the new
program's registers (on x86_64 with execve in `orig_rax` and -ENOSYS in `rax`,
as Linux's `elf_common_init` leaves them), and the program starts with what the
tracer leaves there.
Explicit stream shutdown publishes the same readiness notification as final
descriptor close; a peer parked in an infinite poll/epoll wait wakes to
`POLL_IN|POLL_HUP` and can consume EOF.
Connected unnamed AF_UNIX peers, including `socketpair(2)` endpoints, report a
minimal `sockaddr_un` containing only `sa_family` from `getpeername(2)`;
truncated output still reports the full address length.
`open(2)`/`openat(2)`/`execve(2)` reject an empty pathname with `ENOENT` before cwd
normalization; an empty path never aliases the current directory. Linux path
and descriptor failures return their specific errno rather than a bare `-1`:
in particular `openat(2)` reports `EFAULT`, `EMFILE`, and mapped filesystem
errors. Descriptor allocation precedes path lookup and creation, so `EMFILE`
publishes neither a file descriptor nor an `O_CREAT` inode. The path walk holds
no parent lock across the filesystem call, as Linux's `lookup_open` and
`do_renameat2` hold `i_rwsem`, so a name another task makes in between reaches
the filesystem, which decides under its own lock. An `O_CREAT` open without
`O_EXCL` whose create finds the name taken walks again and opens that file
(at most twice, then `EEXIST`); with `O_EXCL` it is `EEXIST`.
`renameat2(RENAME_NOREPLACE)` hands the flag to the filesystem's `rename_to`,
whose refusal (`AlreadyExists`, or `Busy` from memfs, overlayfs and FUSE) is
`EEXIST`; a filesystem without flags keeps the walk's check and a plain
rename. `RENAME_WHITEOUT` goes to `rename_whiteout`, with the owner that a file
made in the old directory has, and is `EINVAL` where the filesystem has none.
Making a whiteout, by a rename or by `mknod(2)` of the character device 0/0,
takes no CAP_MKNOD, and in a Landlock domain `LANDLOCK_ACCESS_FS_MAKE_REG`. `newfstatat(2)`
distinguishes `EFAULT`, `ENOENT`, `EBADF`,
`ENOTDIR`, and invalid flag `EINVAL`.
`execve(2)`/`execveat(2)` reject directory images (including the installed-root
mount itself) and other non-regular images with `EACCES`, and so a file that the
caller may not execute (`do_open_execat`'s MAY_EXEC): its mode or ACL decides,
and a capability overrides that only for a file with at least one x bit. This
holds for the interpreter of a script, for `PT_INTERP`, and for an image named by
a descriptor, which must not be on a `noexec` mount either. A memfd has mode
0777, or 0666 with `MFD_NOEXEC_SEAL`. Executable lookup
preserves `ENOENT`, `ENOTDIR`, `ELOOP` and mapped filesystem errors; a directory
reported as `InvalidPath` by the file-only resolver must not become `EIO`.
Executable paths follow absolute and intermediate symlinks through the caller's
mount namespace, restarting absolute targets at the process root rather than
the owning filesystem's mount root. `NOEXEC` and set-id `NOSUID` policy use the
resolved executable mount, including a script's selected interpreter; a symlink
on another mount does not supply that policy. Set-id bits and file capabilities
count only when that mount — for a descriptor's own file, the one it was opened
on — is in the caller's mount namespace and its superblock belongs to the
caller's user namespace or one above it (`mnt_may_suid`). `AT_EXECFN` retains
the caller's spelling. `execveat(2)` retains its explicit `AT_EMPTY_PATH` descriptor semantics.
With `AT_EXECVE_CHECK` it only answers whether the caller may execute the file
(0 or the errno), without a look at what the file holds. With
`AT_SYMLINK_NOFOLLOW` a path that names a symlink, one of procfs too, is `ELOOP`;
a descriptor of a symlink itself always is.
An image's `PT_INTERP` is opened the way `open_exec` opens it: under the
caller's root, with its symlinks expanded through the caller's mounts, so an
absolute link such as bubblewrap's `/lib64 -> /usr/lib` restarts at the process
root and reaches a separately mounted `/usr`. An interpreter that cannot be
resolved fails the `execve` with `ENOENT`; one on a `noexec` mount fails it
with `EACCES` (`do_open_execat`'s `path_noexec`), and a walk to it that is refused
or cannot be carried out with its own errno (`EACCES`, `ELOOP`, `EIO`, `ENOTCONN`).
The chmod/chown syscall families resolve relative `*at` paths through a real
directory fd, reject invalid flags and dirfd shapes with Linux errnos, and
follow the final symlink unless `AT_SYMLINK_NOFOLLOW` selects the link inode.
Intermediate symlinks can cross mounts in the caller's mount namespace.
The resolved inode's mount supplies the read-only check.
`openat2` with `RESOLVE_IN_ROOT` walks from the dirfd as its root — a leading
`/` and a `..` at the top both stay at the dirfd — whatever the caller's own
(chroot or pivoted) root.
The optional `pressure_ns_diag` boot token admits at most 32 cold kernel-log
records per boot for an already-failed `ENOENT` whose final pathname component
is exactly `memory.pressure`. Open/scoped-open, statx/component lookup, mount
target, bind and remount failure sites identify their stage, existing flags,
normalized path and already-decoded related anchor; the record also marks the
default `/run/systemd/mount-rootfs/` staging prefix. Paths are capped at 384
bytes on a UTF-8 boundary. The helper performs no additional filesystem walk,
changes no errno or namespace, and decodes no arguments, environment, mount
options or file contents. Successes and syscall dispatch have no diagnostic
hook; without the token no record is emitted. Normal console `Writer` stores
records in kmsg for the existing persistent host/journal capture. This is
failure evidence, not a claimed repair for the unresolved Polkit namespace
failure. Linux semantic references: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
`fs/namei.c::path_openat`, `fs/stat.c::vfs_statx`, and
`fs/namespace.c::{do_mount,path_mount,__do_loopback,do_reconfigure_mnt}`;
NARF implements the bounded diagnostic itself, without copying Linux code.

Every new inode, symlinks included, belongs to the creator as Linux's
`inode_init_owner` assigns it: the filesystem UID, and the filesystem GID or
the parent directory's group when that directory is setgid. A filesystem that
keeps no per-inode owners (devtmpfs links) leaves its own. A symlink has
its owner from the moment it has a name (`DirOps::symlink_with_owner`); if it
cannot have it there is no link, and the error is reported.
Legacy `fchmodat` always uses zero flags; `fchmodat2` supports
`AT_EMPTY_PATH`, including `AT_FDCWD` naming cwd. Chmod stores all `07777`
mode bits, except setgid for a caller who is neither in the file's group nor
holds `CAP_FSETID` over the file (`setattr_prepare`); where a FUSE server decides
it gets the mode as asked. Chown preserves a field requested as `(uid_t)-1` and
clears setuid and setgid on non-directories; a setgid bit without group execute
stays on a disk filesystem for a member of the old group or a `CAP_FSETID` holder
(`setattr_should_drop_sgid`). `mknod(2)` of a name that exists is `EEXIST`,
whatever is there; what it makes is born with its owner and mode, as a file of
`open(2)` and a directory of `mkdir(2)` are, and what the filesystem refuses it
with is its errno (`EDQUOT`, `ENOSPC`, `EROFS`; `EPERM` for a kind of node that
it does not have). `S_IFSOCK` makes a socket inode. An access ACL that follows
from the parent's default ACL is stored before the call returns, and until then
the inode is its owner's alone; if it cannot be stored, the inode goes again and
the call fails. Successful disk-backed metadata calls return
only after persistence; failures do not emit an attribute notification.
Credential-based authorization of these mutations is not yet enforced by the
Linux-compatibility shim; capability-based filesystem authority remains the
security boundary.
`clock_gettime(2)` accepts realtime/monotonic coarse clocks and process/thread
CPU clocks. Coarse clocks currently use the precise source; CPU clocks use the
calling task's accumulated user and kernel accounting. CLOCK_MONOTONIC,
CLOCK_BOOTTIME and CLOCK_REALTIME are the NTP-steered clock
(`narf_time::monotonic_ns`, plus `offs_boot` or the wall offset) and
follow `adjtimex`'s frequency and slews; CLOCK_MONOTONIC_RAW is the counter
clock (`narf_time::local_clock`) and never does, as Linux's `tkr_raw`. perf
timestamps and `time_enabled` / `time_running` are in `local_clock` too.
CLOCK_TAI is CLOCK_REALTIME plus the offset that `ADJ_TAI` sets.
`clock_settime` and `settimeofday` set the wall offset against CLOCK_MONOTONIC.
Every timer and every timeout (sleeps, futex, poll, select, epoll, timerfd, POSIX
timers, ITIMER_REAL, `sigtimedwait`, sockets) runs on an hrtimer, whose clocks
are those programs read. An absolute `clock_nanosleep` on CLOCK_REALTIME,
CLOCK_BOOTTIME or CLOCK_TAI is on that clock's base
(`user_task::note_clock_park`): a step of the clock moves it, and its monotonic
deadline is derived again after every wake. A relative sleep on CLOCK_BOOTTIME or
CLOCK_TAI is one to that clock's time at the call plus the request; one on
CLOCK_REALTIME is on CLOCK_MONOTONIC, which no step moves. The vDSO's vvar page
publishes the steered timekeeper — `mult`/`shift` (16/20), `cycle_last`
(40), `base_ns` (48), `base_frac` (64, the sub-nanosecond rest of `base_ns`
in `2^-shift` ns, Linux's shifted `xtime_nsec`) — and the counter's
`raw_mult`/`raw_shift` (56/60),
republished on every NTP re-anchor and clock step
(`steer::set_vsyscall_notifier`), and the
vDSO reads the counter inside its seqlock section.
Time namespaces (`CLONE_NEWTIME`, `time_ns.rs`, container builds) follow
`kernel/time/namespace.c`. Each moves CLOCK_MONOTONIC, its `_RAW` and `_COARSE`
forms, and CLOCK_BOOTTIME with its `_ALARM` form by a constant. The kernel keeps
the host's clocks: `clock_gettime`, `sysinfo`, `/proc/uptime`, `btime` and
process start times add the offset for the caller, and an absolute time that a
program gives to `clock_nanosleep`, a timerfd, a POSIX timer or a futex has it
taken off (`time_ns::ktime_to_host`). Relative times are left alone. A task has
the namespace whose clocks it reads and one for its children, which
`unshare(CLONE_NEWTIME)` replaces; `clone3` gives the child a new one
(`clone` cannot, as the flag lies in `CSIGNAL`). A child without CLONE_VM, and a
program started by `execve`, enter the one for children. `setns` changes both,
and is `EUSERS` for a caller whose memory another task uses. The offsets are
written to `/proc/<pid>/timens_offsets` with CAP_SYS_TIME over the namespace's
owner, `EACCES` once a task has entered it, `ERANGE` if the clock would go below
zero or above half of `KTIME_MAX`. For the vDSO, a namespace has a page of its
own (`vdso::join_time_ns`): `seq` is 1 for good, a mark is at 72 and the offsets
are at 80 (monotonic) and 88 (boottime). It is mapped where the vvar page
otherwise is, and the vvar page then lies one page below. `mremap` of the vvar
page beforehand keeps a program's vDSO on the clocks it had, and is `EFAULT` for
the namespace's page.
A periodic timer's expiry does not restart it, so that a program asking for a
period shorter than the interrupt takes cannot hold a CPU there. A timerfd
restarts when it is read or queried (`timerfd_gettime`), a POSIX timer or
ITIMER_REAL when its signal is taken from the pending set, by delivery,
`sigtimedwait`, signalfd or a tracer; the periods that passed are added to the
expiry count or overrun. A SIGEV_NONE timer never interrupts.
POSIX timers belong to the process: any of its threads can use one by its id,
and it outlives the thread that made it. Each has one entry of its own in the
queue of the pending set its signal goes to, also for a standard signal, so
that two timers with the same signal give two deliveries. The siginfo is
`SI_TIMER` with the timer id, `si_overrun` and `sigev_value` (the timer id, if
the sigevent was NULL). The queue's order covers what senders queue and what
timers do (`PendingQueue`), and whoever takes a signal does so under its lock,
which comes before the timer table's and the pending bits'.
`timer_settime` and `timer_delete` take a queued signal back. A periodic timer
whose signal is ignored stops, with nothing queued, until the disposition
changes. `SIGEV_THREAD` sends the signal as `SIGEV_SIGNAL` does; starting a
thread is libc's part. `execve` deletes the process's POSIX timers and takes
back their signals; `setitimer` timers carry over.
The timers of `setitimer` and `alarm` belong to the process as well. Any thread
reads, replaces or stops what another one set, they outlive that thread, a child
of `fork` has none, and they end with the process's last thread
(`posix_timer::release_process_timers`). ITIMER_REAL is one hrtimer a process;
while its SIGALRM waits to be taken a periodic one does not run and reads 0, and
one that expires while SIGALRM is ignored stays so until another is taken.
ITIMER_VIRTUAL and ITIMER_PROF are in `ProcessCputime::timers` and count the CPU
time of all threads (§3.5).
`timer_create` takes CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_TAI
and the CPU-time clocks: those of the calling thread and process, of another
thread of the process, and of any other process. A timer on a CPU-time clock
has no hrtimer. It waits in a queue that the thread (`Task::cpu_timers`) or the
process (`ProcessCputime::timers`) has for its clocks, ordered by expiry, and
the timer tick of a thread that advances the clock takes what is due, at most 20
timers a queue and tick (`posix_timer::cpu_timer_tick`). Nothing but the tick
does, except that `timer_settime` expires a timer whose time has passed. Once
the thread or process is gone, `timer_settime` is `ESRCH` and `timer_gettime`
reports zeroes.
CLOCK_REALTIME_ALARM and CLOCK_BOOTTIME_ALARM are CLOCK_REALTIME and
CLOCK_BOOTTIME, whose time and resolution they show, except that a suspended
machine wakes for their timers, timerfds and sleeps (`HrtimerMode::ALARM`;
`power/` §3.3). Unless an RTC can wake the machine
(`rtc_class::alarmtimer_rtcdev`), `clock_gettime` and `clock_getres` are `EINVAL`
on them and `timer_create` and `clock_nanosleep` `EOPNOTSUPP`. With one,
`timer_create` and `clock_nanosleep` need CAP_WAKE_ALARM (`EPERM`), which is the
last check of `timer_create`. `timerfd_create` and `timerfd_settime` need the
capability and no RTC. A task that is frozen during such a sleep counts for the
suspend as well (`user_task::note_frozen_park`).
A relative value on CLOCK_REALTIME puts a timer or a timerfd on CLOCK_MONOTONIC,
so that setting the clock does not move it; on an alarm clock it stays on that
clock. TFD_TIMER_CANCEL_ON_SET puts an absolute timerfd on CLOCK_REALTIME or its
alarm clock on a list that each step of the clock walks
(`io_mux::timerfd_clock_was_set`): its waiters wake with `EPOLLIN` (never
`EPOLLERR`, as in `timerfd_poll`), and the next read, `timerfd_settime` or
TFD_IOC_SET_TICKS is `ECANCELED`, once.
`clock_nanosleep` takes the same clocks (`posix_timer::sleep_clock_of`), except
the calling thread's own CPU-time clock, which stands still while it sleeps:
CLOCK_THREAD_CPUTIME_ID is `EOPNOTSUPP` and the same clock by id `EINVAL`.
CLOCK_MONOTONIC_RAW, the coarse clocks and a file descriptor's clock are
`EOPNOTSUPP`, and unknown ids `EINVAL`, before the request is read. A sleeper on
a CPU-time clock waits in that clock's queue like a timer (`cpu_timer::nanosleep`)
and the tick wakes it; the clock alone decides whether the sleep is over. If the
thread or process of the clock exits, only a signal ends the sleep. An
interrupted relative sleep on any clock reports the time left and, if no handler
ran, goes on to its first expiry.
The scheduling-policy syscalls (`sched_setscheduler`, `sched_setparam`,
`sched_setattr`, getters and `sched_rr_get_interval`) publish accepted policy,
nice, RT priority and custom fair slice to the live scheduler before committing
the ABI record. Credential and rlimit validation retains Linux error ordering:
`EINVAL` for invalid arguments, `ESRCH` for absent tasks, `EFAULT` for bad
buffers, and `EPERM` for denied ownership, `CAP_SYS_NICE`, `RLIMIT_RTPRIO` or
`RLIMIT_NICE` checks. `RLIMIT_RTPRIO` defaults to `{0, 0}`. FIFO and RR use
priorities 1..99; RR reports and enforces a 100 ms CPU quantum. Normal, batch
and idle policies and nice changes also affect dispatch. Linux `SCHED_BATCH`
and `SCHED_NORMAL` project to the same normal fair scheduling class, as Linux's
`__setscheduler_class` selects `fair_sched_class` for both. The stored Linux
policy remains distinct for getters and inheritance, and nice is retained.
Linux batch workers do not enter NARF's native strictly lower `Batch` class.
Desktop builds select the existing `sched_policy=eevdf` backend so fair work is
ordered by CPU service rather than the legacy Class backend's strict nice
priority. The scheduler core
owns queue position, safe preemption and shared bounded RT runtime; boot
explicitly delegates existing CPU-budget capabilities to this service.
Fork/clone inherit actual policy, authority and explicit affinity requests
before making the child runnable; native bootstrap placement pins remain local.
`SCHED_RESET_ON_FORK` resets policy, negative nice and custom slice as required.
Exec retains scheduling state; exit releases its control. `RLIMIT_RTTIME` counts
RT CPU service in microseconds since actual blocking, sends `SIGXCPU` at its
soft limit (re-armed every second), and `SIGKILL` at its hard limit. Preemption
and `sched_yield` do not reset the watchdog. Limits remain process-shared and
service accounting thread-local.
Valid privileged `SCHED_DEADLINE` requests return `EOPNOTSUPP` after parameter,
credential and bandwidth validation: EDF/CBS execution is not implemented.
Util-clamp also returns `EOPNOTSUPP`; `sched_attr` remains VER0. `SCHED_EXT` is
recognised by priority-range queries and rejected as a settable policy.
`ioprio_set(2)` rejects undefined classes and `IOPRIO_CLASS_NONE` with a
level (`EINVAL`), and applies `set_task_ioprio`'s owner check (`EPERM`).
`sched_yield(2)` returns success and then uses the common completed-syscall
return path to deliver any pending signal; it is not interrupted with
`EINTR`. An own-stack task yields when another runnable task, deferred wake,
due timer, or staged cross-CPU wake can use the CPU. An eligible same-CPU peer
may be entered through the scheduler's bounded direct-transfer path; every
failed claim falls back to executor selection. When the caller is the sole
runnable task it returns directly because an executor round could only select
that same task. Queue contention conservatively preserves the transfer.
Anonymous pipes implement `FIONREAD` on both ends and report the shared
immediately-readable byte count. Transfers and final endpoint closure follow
Linux `fs/pipe.c` wake rules (`narf_filesystem::pipe_queue::Transfer`): a write
wakes readers only when the pipe was empty, a read wakes writers only when it
freed a slot of a full pipe, and poll/select/epoll registration sets
`poll_usage`, after which every transfer notifies those observers. A write after the final reader closes raises `SIGPIPE` and
returns `EPIPE`. Blocking pipe reads and writes use FIFO exclusive readiness
waits: one consumable transition wakes one blocked syscall, while all ordinary
poll and persistent epoll observers still wake. This mirrors Linux's
`wait_event_interruptible_exclusive` pipe queues and avoids a reader or writer
thundering herd without changing readiness or errno semantics. Final endpoint
closure uses the corresponding wake-all path so every blocked peer runs to
observe EOF or `EPIPE`. A normal pipe event wakes the exact exclusive blocker
selected by the readiness cell with a synchronous wake and no preemption request,
after the locks of the pipe are released (`narf_scheduler::SyncWakes`),
for every transfer size: Linux's `WF_SYNC` pipe wakeup does not preempt the
waker while `NEXT_BUDDY` is off, so a streaming writer keeps the CPU and fills
the ring before the reader runs. A blocked read or write does not set
`poll_usage`. A reader or writer that blocked during the syscall relays one
exclusive waiter on its own side when work remains (`wake_next_reader` /
`wake_next_writer`); one that leaves its park for a signal restart without
transferring passes the wakeup on (`Endpoint::pass_on_wakeup`), since Linux's
selected exclusive waiter would have consumed it.
A blocked `read`, `write`, `readv` or `writev` on an anonymous pipe waits
with the task's own wait entry (`handlers::park_on_wait_entry`, `Endpoint::wait_owner`), as
the AF_UNIX stream waits below do: queueing allocates nothing, and the wake
that selects the entry takes it off the pipe, so a later transfer finds no
waiter and wakes nobody (Linux `wait_event_interruptible_exclusive`,
`autoremove_wake_function`). Named FIFOs, the splice family and a write that
has already moved bytes keep their keyed exclusive registrations.
Readiness wakeups are being consolidated behind a single durable per-descriptor
cell (`narf_lib::readiness::Readiness`): registering a waiter and checking the
current readiness are fused under one lock, so a `poll`/`epoll` waiter can never
register after the edge it was waiting for — the lost-wakeup race is
unrepresentable rather than merely guarded by a re-checked generation and a
fallback tick. Every readiness change wakes all intersecting ordinary waiters
and the oldest intersecting exclusive waiter intrinsically (there is no
per-source "does this notify" flag to drift out of sync). Persistent exclusive
epoll observers rotate to the queue tail after selection; one-shot blocking
syscall waiters remain logically dequeued until re-arm. The level mask and the
edge sequence advance together under that same lock. The wake this delivers is
required to be durable end-to-end: a readiness
source firing from IRQ context re-queues the stable, task-id-addressed run slot
with a lossless atomic, never an allocation-bearing waker drop deferred through
a bounded queue — so a readiness edge is never dropped and then recovered only
by a coarse fallback tick.
Legacy `clone(2)` honors `CLONE_PIDFD` by installing a pidfd in the parent and
writing its descriptor through the overloaded `parent_tid` pointer argument.
Both legacy `clone(2)` and `clone3(2)` create resumable user tasks on x86_64
and aarch64 through the same architecture-neutral process/lifecycle path; the
architecture boundary is limited to Linux's register ordering, saved return
register/stack fields, and the user TLS register (`IA32_FS_BASE` or
`TPIDR_EL0`). The child resumes after the syscall with zero while the parent
receives its PID/TID. `clone3` enforces Linux's 64-byte v0 minimum, one-page
maximum, zero-only unknown tail, paired stack fields, valid exit signal, and
flag dependency rules before allocating or publishing a child. These failures
surface as Linux `EINVAL`, `EFAULT`, or `E2BIG`; task exhaustion is `EAGAIN`
and address-space construction failure is `ENOMEM`. Requested `set_tid[]`
values are interpreted innermost-first across the active PID namespace and
each ancestor, up to Linux's 32-level limit. Every explicitly requested level
requires `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN` in that namespace's owning
user namespace. Collisions and exhaustion preserve Linux `EEXIST`, `EAGAIN`,
and `ENOMEM`, and partial allocation is rolled back atomically. PID-namespace
`unshare` and `setns` affect future children; `setns` accepts the active
namespace or one of its descendants. `CLONE_INTO_CGROUP` needs what a write to
the target's `cgroup.procs` would, whatever its descriptor was opened for:
write permission on that file and on the one of the common ancestor with the
caller's cgroup, else `EACCES`. `CLONE_INTO_CGROUP | CLONE_THREAD`
performs per-thread placement within the same threaded domain and returns
`EOPNOTSUPP` for a cross-domain move.
What a task killed during its `fork` or `clone` was making, and what was being
made in a cgroup when `cgroup.kill` was written, is killed before it runs.
`fork` and `clone` first let the caller take its pending signals, and are made
again afterwards (`ERESTARTNOINTR`). A signal that goes to a process group or to
everybody while one of the processes forks reaches the child too.
On both architectures, each user task enters and resumes EL0/CPL3 with a
dedicated scheduler-owned kernel stack. Timer preemption retains the complete
trap continuation, FP/SIMD image, address space, and TLS value; a TLS value of
zero is restored explicitly rather than treated as an unpublished sentinel.
Each live `Task` also owns atomic user/kernel CPU-time counters. The current
own-stack task folds scheduler slices and syscall spans directly through its
published task pointer, while compatibility ledgers remain only as a fallback
for legacy/test contexts and are included in read/reset operations. A task
never charges another task through this pointer: an expected TID must match.
Every new task, a `CLONE_THREAD` sibling as much as a process child, is placed
by the scheduler's non-blocking allowed-queue load snapshot, including running
and staged-wake work (Linux `wake_up_new_task` passes `WF_FORK` for both).
A per-parent cursor rotates the CPU at which that search starts across the
allowed mask, which decides between equal CPUs, so a burst of siblings stays
distributed even if earlier children park during setup, and helper forks
cannot consume another parent's sequence. The same rotation is the fallback if
no queue snapshot is available. `execve` places the task once more, without its
own load, before it loads the new image (Linux `bprm_execve`, `sched_exec`).
Fork/clone children inherit the parent's live FP/SIMD image on both
architectures. On x86_64 this includes x87 control/data plus the boot-enabled
XMM/YMM/ZMM xstate, matching Linux `fpu_clone`; fork also snapshots live
`IA32_FS_BASE` with `RDFSBASE` when the executing CPU has enabled FSGSBASE and
the architectural MSR fallback otherwise, matching Linux `current_save_fsgs`
even after a direct userspace `WRFSBASE`. Successful x86_64 exec resets all
user xstate to architectural initial state before entering the replacement
image, matching Linux `fpu_flush_thread`. On aarch64 the inherited image is the
complete FPSIMD state. On aarch64, switch-out also reads live `TPIDR_EL0`
because EL0 may update it without a syscall, fork/clone inherit that live value,
and exec clears both TLS and FPSIMD in line with Linux arm64
`copy_thread`/`flush_thread` semantics.
Private futex wait queues are keyed by `(address-space identity, user address)`;
`CLONE_VM` threads share wakes, while unrelated processes that map the same
virtual address cannot consume one another's `FUTEX_WAKE_PRIVATE` events.
Shared futex file/object identity is supplied in `MappingOwnerRegistration`,
captured by its caller before the VMA/shared-mapping transaction. Private and
PFN mappings supply no key. Fork, split and remap inherit the identity with the
adjusted file offset. Repeated key lookups use RCU snapshots containing scalar key ranges and
weak owner-table references; they take neither mapping-owner lock and do not
clone or invoke FileOps. Writer transactions invalidate their range view before
publishing VMA changes; mutable owner-table access also invalidates before
exposing the rows. Readers revalidate both publications and leave
RCU before releasing owned handles, faulting or scheduling. Cold/invalidated
views and IRQ access use the authoritative locked rows; allocation failure
disables the optional view without failing the futex operation. Retired views
cannot retain mapped-file or device lifetimes. VMA backing/guard validation and
private-futex keying remain independent of this optional lookup view.
A word in System V shared memory is keyed by the segment and the offset in it,
through every attachment: `move_pages` may give the segment's page another frame,
and the futex stays the same one.

Classic `FUTEX_WAIT` returns `EAGAIN` when the user word no longer equals the
expected value; a stale wait is never reported as a successful wake.
Classic `FUTEX_WAKE` and `FUTEX_WAKE_BITSET` interpret the low 32 count bits as
signed and, like Linux's dequeue-before-limit check, wake at most one matching
waiter when that count is zero or negative. The separate futex2 `futex_wake`
syscall keeps its strict zero-count no-op after address and mask validation;
a negative count still selects at most one matching waiter.
By default, matching waiters are selected in queue order, independent of task
IDs. As in Linux (`__futex_queue`), tasks with a real-time policy wait in front,
by priority, all others behind them, and equals in the order in which they came.
What counts is the task's own priority when it goes to sleep, without what a PI
futex lends it; a change after that does not move the waiter. This holds for
every wait: `FUTEX_WAIT`, `FUTEX_WAIT_BITSET`, `futex_wait`, `futex_waitv`, the
PI operations, and the i386 entry points. The priority is read from the task
itself, without a lock (`futex_pi::normal_priority`).
Refreshing a queued waker keeps its position; cancellation unlinks that
registration. Bitset filtering preserves
the order of skipped waiters. Each hash bucket owns one list in a reusable
slot arena, without per-key or per-task waiter trees. Links are direct slot
indexes. Enqueue is amortized O(1) for a task without a real-time policy, and
for others a walk over the real-time waiters in front of it. Removing a known
handler-driven waiter is O(1); wake selection scans matching keys and bitsets
within one bucket.
Legacy park-loop registration/refresh searches that bucket by task identity.
Requeue merges a duplicate legacy registration for the same task/key in place.
Generation-checked handles prevent stale cancellation from removing a reused
slot. Aligned 32-bit loads read each futex word in one instruction. An ordinary
requeue holds both bucket locks in ascending order for the optional comparison,
wake selection and move. A missing page releases the locks for fault service
and the comparison repeats under the locks. A failed comparison leaves both
queues and their wake generations unchanged. Notification follows publication
of the new locations and release of both locks. Unqueue revalidates the
location after locking. A cross-bucket mover goes where
its priority belongs, behind its equals; same-bucket movers keep their
positions, matching Linux. The
single-word wait stores its location inline; vector waits allocate a location
array. Bucket arenas retain their high-water capacity for reuse. Wait storage,
bucket growth and wake batches use fallible allocation outside bucket and cache
locks. The locked operation checks space again before changing the queue.
Each bucket numbers its arrivals. A PI requeue that sleeps between two waiters
moves only waiters present when it compared the word.

An absolute timeout of any futex wait belongs to its clock: when
`CLOCK_REALTIME` is set, the deadline moves with it (Linux `futex_setup_timer`).
A timed `FUTEX_WAIT` that a signal without a handler interrupts goes on to the
same expiry on the same clock (`futex_wait_restart`).

`narf_userspace::futex_policy::FutexWakePolicy` supplies an optional ordinary
wake ordering: `name() -> &'static str` and
`rank(FutexWaiterInfo { task_id, wait_index }) -> i64`. Higher ranks are selected
first, with ties in queue order. IDs are kernel task IDs; `wait_index` is `None` for a
legacy park registration and the zero-based wait-vector index otherwise.
Ranking runs only on exact-key, bitset-eligible registrations under the bucket
lock, with IRQs disabled. Implementations must be bounded, allocation-free and
nonblocking; they must not enter scheduler, futex, or configuration operations.
Policies may read their own immutable/atomic metadata. Cross-CPU raw virtual
runtime is not a comparable rank; a lag policy needs normalized scheduler
metadata. A selected policy takes precedence over the real-time priorities, and
the PI operations do not ask it.

`register_policy(&Cap<SchedPolicy, Grant>, impl FutexWakePolicy)` registers a
kernel implementation; `select_policy(&Cap<SchedPolicy, Grant>, name)` selects
one at runtime. Both validate the capability through `invoke`. Names are unique
1–32 character lowercase ASCII letters/digits/underscores/hyphens; `fifo` is
reserved for the built-in default. Registrations persist for the kernel lifetime.
No custom policy is registered by default. `current_policy_name()` reports the
selected name. Userspace reads/writes `/proc/sys/kernel/futex_wake_policy` (0644)
and reads `/proc/sys/kernel/futex_wake_policies` (0444) to list registered names.
Writes require `CAP_SYS_NICE` in the initial user namespace, including writes
through an already-open file. Unknown names return `EINVAL` without changing
the active policy. Userspace selects kernel implementations, not executable code.

Configuration writers serialize a rolling publication across bucket locks.
Each locked dequeue batch sees one stable policy; after selection returns all
buckets have the replacement. Wakers already dequeued may be delivered later.
No queued entry, cancellation handle, or FIFO position is changed by selection.
The wake portions of requeue and WAKE_OP use the policy; requeue movement keeps
FIFO source order and the existing same-bucket position/destination-tail rules.
Each WAKE_OP key is a separate dequeue batch. The default path adds no registry
lookup, policy lock, allocation or Arc clone to wake/enqueue. Custom single-wake
scans the eligible registrations without allocation; custom multi-wake ranks
each once, sorts O(m log m) with O(m) temporary storage, and removes the selected
handles under the same lock. The core retains matching, cancellation, generation
checks and delivery after unlocking under every policy.

`FUTEX_WAKE_OP` applies the same signed count rule independently to each wake
queue. Its comparison codes are Linux's EQ, NE, LT, LE, GT, GE over the signed
pre-operation value. An unknown comparison returns `ENOSYS` after the atomic
word update but before waking either queue. `FUTEX_REQUEUE` and
`FUTEX_CMP_REQUEUE` return the sum of woken and moved waiters and reject negative
counts before resolving either address.
The read-to-queue lost-wakeup guard uses one permanent atomic generation per
hash bucket, occupying a fixed 4 KiB across all 64 buckets. Sampling and
bumping a generation are O(1), allocation-free operations; no per-address
wake history survives thread or mapping teardown. Waiters acquire-sample the
generation before reading the word and recheck after locked queue insertion;
wakers release-increment it before locked dequeue. Collisions can require an
extra word validation but never consume another key's wake. Handler-driven
waits succeed only when an exact-key queue entry was dequeued; PI retries and
the legacy park retain their existing spurious-recheck behavior.
After dequeuing one real waiter, a futex wake passes its owned scheduler waker
to `wake_preempt_task`. A local eligible waiter may use the scheduler's bounded
direct-handoff path without losing its exact parked owner; remote wakes retain
ordinary placement. The helper does not change futex-key matching, successful
wait completion, or generation ordering. Multi-wakes and exit-path spread
wakes keep their ordinary fan-out behavior.
Handler-driven waits publish an explicit completion under the bucket lock
after wake removal and before scheduler notification. An acquire observation
lets a successful unqueue avoid both the location and bucket locks. Requeue
and cancellation do not publish completion. The sleeper checks its own wait
record on every park iteration and clears its own deadline; wake delivery
does not resolve a task ID or write another syscall's park state. A delayed
notification retains the scheduler's ordinary spurious-wake semantics. Vector
waits retain per-entry completion and the highest completed-index result.
Single-word wait storage is cached in the task. It is reset only with unique
Arc ownership; detached wake notifications retain their old record and force
a fresh allocation if they overlap the next wait. Interruptible parks retain
their precise signal waker in the task as well, avoiding a per-park map entry.
Signal delivery consumes that handle and falls back to the task-lifetime
scheduler handle between registrations. Callers without a registered task
retain the signal registry fallback.

Linux NUMA compatibility reports live topology rather than a structural
single-node stub: `getcpu(2)` returns the current logical CPU and its
SRAT proximity node. The x86_64 vDSO CPU-only fast path reads the logical CPU
cookie from `IA32_TSC_AUX`, while node queries and aarch64 use the syscall until
their vDSO topology cookies exist; libc `sched_getcpu()` therefore agrees with
the syscall after migration. `move_pages(2)` walks the caller's page tables,
reports physical placement, and can replace resident private backing on
another node. What is wrong with one page is its status (`-EFAULT` without a
mapping and for the zero page of KSM, `-ENOENT` without a page, `-EACCES` when others map it too and
`MPOL_MF_MOVE_ALL`, which needs `CAP_SYS_NICE`, is not given, `-EBUSY`) and no
failure of the call. A node without memory ends it with `ENODEV`, one outside
`cpuset.mems` with `EACCES`, and a page that found no memory there with the
number of pages left (`do_pages_move`). A private page that several mappings have after a
fork, or because KSM merged it, counts as mapped by others, also while they have not
touched it, and `MPOL_MF_MOVE_ALL` moves it for all of them. A query without nodes finds
such a page too (`do_pages_stat_array`). `migrate_pages(2)` moves
the caller's resident private pages between node masks. There, and in `mbind(2)`, such a
page stays without `MPOL_MF_MOVE_ALL`, which is no failure
(`migrate_folio_add`); `migrate_pages(2)` has that with `CAP_SYS_NICE`. The kernel's own
page of the vDSO stays too, and is `-EBUSY` for `move_pages(2)`. A page that others have too
since NUMA balancing sampled it moves for all of them at the fault (`do_numa_page`).
`set_mempolicy(2)` and `mbind(2)` placement
is intersected with the task's cgroup-v2 `cpuset.mems.effective` mask. It
covers private anonymous pages, pages read back from swap, copy-on-write
copies, the pages a private mapping of a file keeps, pages that `mlock` fills,
and shared anonymous and tmpfs pages (the mapping's policy, else the task's),
and page-cache pages (the task's own policy only, as in Linux). `mmap` fills
`MAP_POPULATE` pages by the task's policy, since a new mapping has none, unless
the mapped tmpfs file has one of its own. When every node a binding or
`cpuset.mems` allows is full, the allocation asks the reclaimer of the policy's
nearest node for room: a page fault, a copy-on-write break, a write to tmpfs or
ext2 and `fallocate` wait for it and try again until there is some. When reclaim
gets nowhere there, a task is killed whose own `MPOL_BIND` policy, or whose cpuset,
has one of the full nodes. A range
policy on tmpfs, memfd or shared anonymous memory is kept on the file, by page
(`shmem_set_policy`): every process that maps the file follows it, reads it
with `get_mempolicy` and shows it in `numa_maps`, and it lasts as long as the
file. An overlay hands the policy to the file it shows. `mbind` is `ENOMEM` for
a file with 65536 ranges of different policies, the mappings before it bound.
A file of a tmpfs mounted with `mpol=` starts with that policy. Each page of a
System V segment is made at its first touch, by the policy that an `mbind` in any process
gave the segment there (`shm_set_policy`), else by that of the task which touches it.
An interleaved segment starts its cycle at its own number, as tmpfs files do.
A private or cached file mapping read at `mmap`, `mlock`, `mlockall`
and the pages that `MCL_FUTURE` locks wait for a full node as a fault does.
Below the limit of a memory cgroup they give up after 16 waits:
`mmap` is `ENOMEM`, `mlock` is `EAGAIN`, and the others go on without the page.
`get_mempolicy(MPOL_F_MEMS_ALLOWED)` reports the effective `cpuset.mems`.
Until either a task policy/range binding or restrictive cpuset mask has ever
been published, monotonic gates prove the default fault placement without
entering the corresponding IRQ-safe global maps. Each writer raises its gate
before table publication and the gates are never lowered, so this optimization
can add conservative slow-path lookups but can never hide live policy state.
`get_mempolicy(2)` rejects unknown/conflicting flags, undersized nodemask
buffers, and addresses supplied without `MPOL_F_ADDR`; address+node
queries fault in valid lazy pages and report their actual SRAT node. An
address without a policy of its own answers `MPOL_DEFAULT`, not the task's
policy. The mask it writes is the user's own under the static and relative
flags, else the nodes in use; words past the kernel's are cleared
and a failed copy is `EFAULT`.
A node mask is read as Linux `get_nodes` does: `maxnode` is one more than its
bits, it may be up to a page long if every id the kernel does not have
(`MAX_NUMNODES`, 16) is clear, and an id without memory is left out of the
policy rather than refused.
`MPOL_F_STATIC_NODES` preserves physical node identities across cpuset
changes; `MPOL_F_RELATIVE_NODES` maps user-mask ordinals into the current
`cpuset.mems.effective` set and folds oversized ordinals as Linux does.
Both use Linux UAPI bits 15 and 14. `MPOL_PREFERRED_MANY` chooses the
nearest member of its preferred set by SLIT distance and falls back only
after preferred nodes are exhausted.
`MPOL_WEIGHTED_INTERLEAVE` distributes new base-page and hardware-huge-page
allocations according to the global per-node weights, while still intersecting
the policy mask with `cpuset.mems`. Both interleave modes only name the node to
try first: when it is full, the page comes from the nearest node of the cpuset,
in the policy's mask or not (`policy_nodemask` gives them no mask). Weights are configured through Linux's
`/sys/kernel/mm/mempolicy/weighted_interleave/nodeN` ABI.
Automatic mode consumes real local-node HMAT access-bandwidth coordinates,
reduces them to bounded integer ratios, and is controlled by the sibling
`auto` attribute. A manual node-weight write disables automatic mode.
A page fault under ordinary or weighted interleave takes its position in the
placement cycle from the page's place in its mapping, as Linux
`get_vma_policy` does: the page number for private anonymous memory, the page
offset in the file for a file mapping (moved on by the inode number for
tmpfs), so every mapping of a file agrees. Neither the order of the faults
nor a fault that finds its page already there changes the pattern, and a page
read ahead from swap takes the position of its own address. A hugetlb mapping
takes each huge page's index in the mapped file, from the offset given to
`mmap` on (`huge_node`), and a part cut off keeps its pages' places. The task-owned
sequence position (`il_prev`), which survives CPU migration and is reclaimed
with the task, is for pages without a mapping. CPU-local allocator state does
not determine a process's placement cycle.
`MPOL_F_NUMA_BALANCING` is accepted only with `MPOL_BIND` or
`MPOL_PREFERRED_MANY`. A bounded periodic scan protects one eligible base page
per task every 256 running timer ticks. Its next access restores the mapping
and, when the accessing CPU's node is inside the effective policy/cpuset mask,
migrates the private page there. Shared, locked, lazy, and policy-ineligible
pages are not sampled; allocation failure restores the original mapping.
`mbind(MPOL_MF_MOVE)` immediately conforms resident private pages in the
range: an interleaved page goes to the node its place in the mapping names,
by weight under weighted interleave, any other to the policy's nearest node,
and the rest of the binding, or of the cpuset for any other mode, is the
fallback (`alloc_migration_target_by_mpol`). `MPOL_MF_STRICT` reports what stays
outside the mask as `EIO`; without a MOVE flag one page outside it is enough,
and then nothing is bound (`strictly_unmovable`). `MPOL_MF_MOVE_ALL` needs `CAP_SYS_NICE`; with it a
System V page that other processes map moves too, for all of them, where
`MPOL_MF_MOVE` only moves one with a single mapping. LINUX-GAP: the pages of
tmpfs, memfd and shared anonymous memory do not move, and count for
`MPOL_MF_STRICT`.
A range policy is Linux's `vma->vm_policy` and lives as long as the VMA
under it: `munmap`, `shmdt`, a `brk` shrink and a `mremap` shrink drop the
policy of what they unmap; every new mapping (`mmap`, including a
replacing `MAP_FIXED`, `shmat`, `brk` growth) starts without one; `mremap`
carries a moved VMA's policies to the new place (`copy_vma` →
`vma_dup_policy`), keeps the source's under `MREMAP_DONTUNMAP`, and gives
the grown part of a VMA the policy of its old end (`vma_expand`), as a stack
gives its lowest VMA's to what it grows by (`expand_downwards`); a fork
child gets no policy of a `VM_DONTCOPY` mapping. Neighbouring ranges with one
policy are one range, and an address space has at most `vm.max_map_count` of
them: one more is `ENOMEM`, as splitting the VMA is, and a fork without the
memory to copy them fails. The `mseal(2)` seals of an address space are kept and
limited in the same way (`userspace/src/range_map.rs`), and a fork child's
mappings are sealed as the parent's are, and a sealed stack stays sealed where
it grows. Those changes are made under
the VMA transaction of the change, or right after an `mmap` that publishes
outside it. `mbind` leaves a range whose policy `mpol_equal` finds equal to
the new one unchanged, which matters for a mapping that refuses splits:
`__mpol_equal` compares the mode, the mode flags, the home node, the user's
nodemask under `MPOL_F_STATIC_NODES` or `MPOL_F_RELATIVE_NODES`, and, for
every mode but `MPOL_LOCAL`, the nodes in use (the user's mask against the
caller's cpuset, its first node for `MPOL_PREFERRED`); `MPOL_PREFERRED`
without nodes is `MPOL_LOCAL`. Whatever its flags, `mbind` of a range with a
hole is `EFAULT` and binds nothing; a return to `MPOL_DEFAULT` only needs one
mapping in the range (`queue_pages_test_walk`).
`set_mempolicy_home_node(2)` updates the distance anchor of existing
MPOL_BIND or MPOL_PREFERRED_MANY ranges and returns `ENOENT` when no
eligible policy overlaps. As Linux's VMA walk, it stops with `EOPNOTSUPP` at
the first range with another policy, and with `EINVAL` at a mapping that
refuses splits (a perf ring) that the range cuts and whose home node would
change (`mbind_range`; see "Unsplittable mappings" in §3.2), the ranges
before it changed; the check and the change run under the VMA transaction.
`move_pages(2)` migrates registry-owned shared-memory base pages by revoking
every live address-space alias on every CPU, copying the page and rebinding
the aliases under one transaction, and committing the shared-object backing
last. It moves nothing and reports `-EBUSY` when the registry counts a mapping
that no live address space holds, such as that of a fault which is about to map
the page. Device/DMA shared mappings remain
non-migratable without an owner-specific quiesce protocol.
Removing a shared-memory handle rejects new attachments immediately but keeps
each already-mapped backing page registered and movable until its final
address-space alias is unmapped. Alias release occurs only after leaf teardown
and cross-CPU TLB invalidation; the final release returns the frame to the
allocator.
Anonymous private `mmap(MAP_HUGETLB)` supports Linux's default/explicit
2 MiB and explicit 1 GiB encodings when boot-reserved backing is available.
Mappings use hardware PD/PDPT leaves on x86_64 and L2/L1 block descriptors
on aarch64; allocation honors the effective task/range mempolicy and
`cpuset.mems`. A multi-leaf mapping precomputes the per-leaf policy sequence
and acquires the huge pool once; exhaustion rolls back the complete vector
before `mmap` returns `ENOMEM`. `move_pages`, `migrate_pages`, and
`mbind(MPOL_MF_MOVE)`
migrate complete hardware leaves between per-node pools while preserving
contents; `mprotect` operates at the selected hugepage granularity, `munmap`
returns backing to its per-node pool, and `fork` eagerly copies private huge
mappings on their original nodes. File-backed hugetlbfs and shared huge
mappings fail explicitly because NARF has no hugetlbfs or shared-huge refcount
contract.
Userspace resolves procfs network table opens to the calling thread or named
outer PID/TID and retains its network namespace for the open file. A named
task that has exited cannot supply a new table view. The raw socket providers
snapshot live AF_INET and AF_INET6 raw endpoints through weak references.
`socket::{tcp4_loopback_snapshot_in,tcp6_loopback_snapshot_in}(net_ns_id)`
snapshot local ring-backed TCP listeners and connected endpoints through that
same weak registry, releasing the registry lock before inspecting sockets.
Rows carry the socket UID, sockfs inode, endpoint names, state and receive
queue. They exclude merely-bound streams and endpoints already represented
by the network stack. Queued local children retain their connection's network
namespace even when the connecting task has since changed namespaces.
Multicast providers read per-device IPv4 and IPv6 membership counts keyed
by network namespace and interface index.

The procfs task snapshot includes both base-page and hardware huge-page
regions with effective policy and per-node residency for
`/proc/<pid>/numa_maps`.
Basic procfs task snapshots obtain virtual size, resident pages, writable data,
and stack size from allocation-free address-space aggregates. Per-region VMA
materialisation is query-gated to `/proc/<pid>/maps` and `numa_maps`, so a
metadata or liveness read cannot require contiguous kernel memory proportional
to the target's VMA count.
`Identity` snapshots stop after PID validation and comm/effective credential
lookup; `Statm` stops after the shared mm counters and exec-time text extent.
Neither constructs argv, signal dispositions, fd metadata or a thread census.
`ProcTaskOps::nonleader_tgid` maps an outer Linux TID to its group after
checking the registered task and both TID bindings. Leaders and unknown
numbers return `None`. The `ThreadStat(visible_tid)` query resolves the TID
in the reader's PID namespace, checks membership and reports the member's
CPU time and faults alongside the group's child counters. A process
`Stat` query continues to sum the group.

The per-task initialization installs memory's demand-page waiter. A fault
competing with a live page claim parks its own-stack continuation, without
holding mm locks, until that claim is published or cancelled. SIGKILL ends
the wait without cancelling the owner's I/O; a caller without a parkable
task fails explicitly instead of spinning the executor.
Linux `readlink(2)` and `readlinkat(2)` stage at most `min(bufsiz, PATH_MAX)`
bytes; they never treat `st_size` as the target length.
This is required for procfs magic links, whose Linux-compatible stat metadata
has a zero size even when `readlink` returns a non-empty target.
Every system call that takes a path needs search permission on every directory
its walk looks a name up in, symlinks included, and answers `EACCES`, for a name
that is not there too (`walk_path`, `walk_path_at`; `resolve_dir_from_pin_searchable`
for `chdir(2)` and `chroot(2)`). The walk records the directories
(`PinnedSearch`) and the syscall checks mode, ACL and capabilities
(`dir_permitted`). A FUSE directory is searched by the rules of its mount: the
walk ends with `EACCES` at one that does not admit the caller, without a request
to the daemon, also where it goes on from a `CheckedPath`; and where the daemon
is gone, the walk fails with `ENOTCONN` and not with `EACCES`. `access(2)`
without `AT_EACCESS` searches with the caller's real ids and what capabilities go
with them, and follows another process's `/proc/<pid>/fd/N` by them, at the end of
a symlink as well. A name that ends in `/`, `/.` or `/..` is followed first and
then has to be a directory, so that `ENOTDIR` or `ENOENT` is told only to a caller
who may go where a symlink leads. `execve(2)` checks the way to a `#!` interpreter
and to a `PT_INTERP` one alike. Nothing above the directory of `dirfd`, the working directory or the
target of a `/proc` magic link is checked, since Linux does not walk there; NARF
reaches a `dirfd` and a magic link's target by name, and a working directory too
once the dcache has let go of its dentry or one above it (`search_by_name`), and
leaves the way unchecked only when the name leads to the object held. A copied
mount namespace takes the root and the working directory of the task that made it
along to the copies of their mounts (`move_fs_paths_into_copy`), so that its walks
start there. Walks that the kernel makes for itself (usermode helpers, the program started at boot, core files) are not
checked here.
The result is a `CheckedPath`: the path, and the directory and last component
the walk ended at, listed under the task while the value lives. Lookups by name
(`current_resolve_absolute`, `current_resolve_parent_absolute`,
`resolve_parent_dir_async`, `resolve_dir_absolute`) find it there and go on from
that directory, so that a directory or symlink that is put in the way after the
check is not used; a path whose middle was missing stays missing, and a directory
found in the place of the one walked to is refused (`HeldInode::is_another`).
The flags, id, filesystem and superblock reference of the mount
(`current_mount_flags_at`, `current_mount_identity_at`, `current_fs_arc_at`,
`mount_reference_at`) are those of the one the walk ended on, with the flags it
has now; whether something is mounted on a last component that is no directory
only the mount table says. Landlock finds the directories above by a walk of its
own, which has to end at the inode that the call uses. The calls that change the
mount table, which is keyed by path, keep the path alone: the value holds a
reference on the superblock, whose shutdown would wait for it.
Where a followed `/proc/<pid>/fd/N` or `exe` link leads to a file that no name
leads the caller to, the open file is the place (`End::OpenFile`), listed under the
path of the link. `resolve_file_absolute_ext`, `resolve_dir_absolute`, the path
`stat` and the functions that ask for the mount answer for it, so `chmod`, `chown`,
`utimensat`, `truncate`, `statfs`, `access`, `stat`, `file_getattr`, `file_setattr`,
the xattr calls, `inotify_add_watch`, `fanotify_mark`, `swapon` and `quotactl` act on the
file as on one with a name: its mode, the flags of the mount that it was opened on
(`FileName::mount_flags`, also once that is mounted nowhere), and
Landlock's rules for the directory that it is or was in count. A call that needs a name
(`CheckedPath::follow`: the source of a `mount`, `umount2`, `open_tree`, a `#!`
interpreter) is `ENOENT`. A mount on a file that has one on it already goes on top
of that (`mount_point_of`), and a remount by the link of such a file is `EINVAL`. A
handle is made for such a file as for any other (`name_to_handle_at`), if it is on a
mount.
A link is known by the directory it is in. What only has the form of one, in a root
whose `/proc` is no procfs, is the file or directory that is there (`is_on_procfs`),
also in the middle of a path, and a link in a procfs mounted elsewhere is one all the
same.
`linkat(2)` checks the directory that gains the name alike for a source named
by path and by descriptor (`AT_EMPTY_PATH`, `/proc/<pid>/fd/N`): an existing
name, a read-only mount, a source on another mount, write and search
permission on the directory itself, then an immutable, append-only or
directory source. Both link in the caller's mount namespace. A descriptor
source must still have a name, or be an `O_TMPFILE` file that never had one
and was not opened with `O_EXCL` (`FileOps::forbid_first_link`); on FUSE the
daemon decides about a file whose names are gone. With `AT_EMPTY_PATH` the
caller must also be the file's opener (`OpenFileDescription::opener`, Linux's
`f_cred`) or hold `CAP_DAC_READ_SEARCH` in the opener's user namespace. A
directory named by `newdirfd` is looked up again by path, so two descriptors
kept from a mount namespace the caller has left are `EXDEV`; Linux links them. `open(O_TMPFILE)` needs write and search permission on
its directory and a writable mount.
Opening a directory other than with `O_PATH` needs read permission on it
(`dir_read_permitted`: mode, ACL and capabilities; `EACCES`), except for the
caller's own `/proc/<pid>/fd`. `O_CREAT` of a name that is not there is `EROFS`
on a read-only mount, before write permission on the directory is asked, and
an existing file still opens there for reading. `bind(2)` of a pathname
`AF_UNIX` address asks for its node what `mknod(2)` does: the walk to the
directory (`ENOENT`, `ENOTDIR`, `EACCES`), `EADDRINUSE` for a name that is taken,
`EROFS` on a read-only mount, then Landlock, then write and search permission on
the directory (`EACCES`), all before the socket's own `EINVAL` for one that is
bound already. A filesystem that does not make the node fails the bind with its
own error, `EPERM` if it has no socket nodes; the bind goes on without a node on
the initramfs alone, which nothing can be added to. The socket is registered
under the inode (`InodeKey`) of the node that was made there, on the filesystem
of the directory it was made in, whatever its pathname leads to by then, and has
that inode until it is closed, also once it is unlinked. A node without an inode
number is registered under its name; if something with a number is mounted there
by then, the bind is `EADDRINUSE`. LINUX-GAP: a bound socket does not keep the
filesystem mounted; `umount(2)` is `EBUSY` in Linux. The name is its own from
`bind(2)` on: `listen(2)` looks at no other socket, whatever `sun_path` that is
bound to. `connect(2)` and `sendto(2)` to a pathname need write permission on
what is there as well (`EACCES`), ahead of `ECONNREFUSED`, which is also for
what is no socket (a directory included), and `EPROTOTYPE`. The inode that was
checked is the one whose socket is looked for. A send without an address looks
nothing up: it reaches the connected peer alone, by a pathname or an abstract
name, and is `ECONNREFUSED` once that is gone. A core file is not written to a
read-only mount.
`fchmod`, `fchown`, `futimens`, `FS_IOC_SETFLAGS`, `FS_IOC_SET_ENCRYPTION_POLICY`
and `file_setattr` on a descriptor are `EROFS` when the mount it was opened on is
read-only by now (`mnt_want_write_file`), as they are by path. A policy that is
wrong or an inode of somebody else comes first, and an id without a mapping
(`EINVAL`) last, for `fchownat` too.
With `fs.protected_hardlinks` (0 at boot, as in Linux) `link(2)` gives another
user's file a name only when it is an ordinary file without set-user-ID or
executable set-group-ID that the caller may read and write (`may_linkat`,
`EPERM`).
With `fs.protected_symlinks` (0 at boot, as in Linux) a symlink that is the last
component of a path is followed in a sticky directory that everybody may write to
only by its owner, unless it belongs to the owner of the directory
(`may_follow_link`, `EACCES`, for the superuser too). There, `open(2)` with
`O_CREAT` takes an object that is there already only if it is the caller's or the
directory owner's (`may_create_in_sticky`, `EACCES`): a FIFO with
`fs.protected_fifos`, a regular file with `fs.protected_regular` (both 0 at boot),
any other type always. With 2 in either of them that also goes for a sticky
directory that its group may write to. The link to an open file in `/proc` leads
to that file past its directory, and is exempt.

The handle of a file on cgroupfs is its 64-bit id with the type `FILEID_KERNFS`
and nothing else, however large the buffer is (`kernfs_encode_fh`); a buffer
under 8 bytes is `EOVERFLOW` with the size and the mount id written, and one over
`MAX_HANDLE_SZ` is `EINVAL`. `open_by_handle_at` on a directory of a cgroupfs
mount opens the cgroup or the file in one with that id, `ESTALE` once it is removed.
Any other handle (`file_handle::FileHandle`) is the inode number and what tells the
inode from others with that number, as `FILEID_INO64_GEN` or, where that has no room
for it, a type of NARF's own. It names the inode whatever path it was made by, and is
what fanotify and `fdinfo` report. A filesystem whose files Linux cannot find by a
handle (`file_handle::exports`) has one with `AT_HANDLE_FID` alone (`EOPNOTSUPP`
otherwise), and so do pipes, sockets and anonymous inodes. The mount id is the one in
`mountinfo`, with `AT_HANDLE_MNT_ID_UNIQUE` the 64-bit one that `statmount(2)` takes.
A pidfd, a namespace and a memfd are on a mount that only the kernel has
(`PseudoFs::mount_id`), which `statx(2)` and `fdinfo` tell too.
With `AT_HANDLE_CONNECTABLE` the type of the handle has `FILEID_IS_CONNECTABLE`, and
`FILEID_IS_DIR` for a directory (`EOPNOTSUPP` on tmpfs, nsfs and pidfs, which have no
`fh_to_parent`).

`open_by_handle_at` checks the header of the handle (`EFAULT`, `EINVAL`, also for an
unknown flag in its type), then `mount_fd` (`EBADF`, also for an `O_PATH` file), then
the caller. It finds the inode on the mount of `mount_fd` and is `ESTALE` if it is not
there, if it is no directory where the handle has `FILEID_IS_DIR`, or if it is not at
or below `mount_fd` where the handle has `FILEID_IS_CONNECTABLE`. A filesystem cannot
be asked for an inode by number, so the last 1024 places of inodes with a handle, the
open files, and then all of the mount are looked through, but not a FUSE mount whose
server does not offer that (`FUSE_EXPORT_SUPPORT`). A file without a name is
found while it is open on that mount, and is opened again as one that a
`/proc/<pid>/fd` link leads to.
`open_by_handle_at(2)` needs `CAP_DAC_READ_SEARCH` in the initial user
namespace. Without it, a caller with that capability in its own user namespace opens
directories with `O_DIRECTORY` if it is privileged over the filesystem, or over the
mount namespace that `mount_fd` is of with nothing locked in place there; in the
second case only directories below `mount_fd`. Its user namespace has to map the
owners of the directory and of those above it (`may_decode_fh`,
`vfs_dentry_acceptable`).
A handle of a namespace or a process is looked up from nsfs or pidfs, by
`FD_NSFS_ROOT`, `FD_PIDFS_ROOT` or a descriptor of such a file, with their own rule:
a namespace that the caller is in, or any for who sees all of them, and a process that
the caller's PID namespace has and that is not reaped. A pidfd takes `O_NONBLOCK`,
`PIDFD_THREAD` and `O_CLOEXEC`, `EINVAL` for another flag.
Following `/proc/<pid>/ns/<type>` takes ptrace access to the process
(`proc_ns_get_link`, `EACCES`), in `open`, the `stat` family and `access`. So do
the `PIDFD_GET_*_NAMESPACE` ioctls of a pidfd, after `ESRCH` for a process that
is gone or has exited and `EINVAL` for an argument that is not 0.
`/dev/fd` and `/dev/{stdin,stdout,stderr}` are devtmpfs symlinks into procfs.
When a followed `open(2)` reaches `/proc/self/fd/N` (including through those
aliases), it reopens descriptor `N`; path-backed descriptors restart normal
open permission and flag handling, while anonymous descriptors retain a live
reference to their object. A regular file, directory or device node whose name
is gone, or that never had one, is reopened as an object too, and is asked for
its inode permissions, a writable mount, the device controller and its inode
flags like any other open. `O_NOFOLLOW` preserves the final devtmpfs link and
`RESOLVE_NO_MAGICLINKS` rejects the proc-fd jump with `ELOOP`, and
`RESOLVE_BENEATH`, `RESOLVE_IN_ROOT` and `RESOLVE_NO_XDEV` with `EXDEV`, also
where the link is not the last component and where the open may create a file.
The jump ends at the open file: one that is a symlink itself, opened with
`O_PATH | O_NOFOLLOW`, is not followed further and fails a plain open with
`ELOOP`.
A followed proc-fd link lands on the descriptor's file for the path `stat`
family and `access(2)` too (`stat("/dev/stdin")` with standard input a pipe
describes the pipe), and a proc-fd link that is NOT the last component is
jumped by every path syscall: `resolve_from_pin` and friends rewrite
`/proc/{self,thread-self,<pid>}/fd/N/<rest>` to `<the file's path>/<rest>`
(`..` in `<rest>` climbs from that file's real directory), so Bun's
`openat("/proc/self/fd/N/name", O_CREAT|O_EXCL)`, `rename` and `statx`
through the link reach the directory `N` names. A descriptor with no name
(a pipe, a socket, a removed directory) is left as written and the walk's
errno is Linux's (ENOTDIR for a non-directory, ENOENT under a dead one).

Path resolution starts at the process pins, not at strings (Refs #3177).
`FsPath { dentry, mount_id, active }` is one pinned directory (a `Dentry`
plus the mount it is on); `FsPaths { root: Option<FsPath>, pwd: FsPath }`
is a task's pair, kept in `FS_PATH_TABLE` and read through `pwd_pin(task)`
/ `root_pin(task)`. `chdir` / `chroot` / `fchdir` install pins (dual-written
with the user-view string, which stays only as a diagnostic mirror until
the strings are deleted); every other syscall path resolves through
`resolve_from_pin(task, path)` — relative paths walk from the pwd pin,
absolute paths from the root pin (or the initial root mount when `root`
is `None`), with `..`, mount crossings and symlinks decided by dentry
in `narf_filesystem::resolve_pinned_async`, never by lexical collapse
or string joins. `resolve_from_pin_user` renders the same resolution in
the caller's view. `resolve_at_path(task, dirfd, path)` anchors a relative
name on the directory the pinned walk reaches for `dirfd` and also answers
in the caller's view, because its callers re-root the result; a directory
outside the caller's root comes back marked host-anchored instead.
`openat2`'s `RESOLVE_*` scope checks are dentry / mount-id comparisons against the scope root pin (`ResolveScope.root_pin`):
BENEATH / IN_ROOT is dentry ancestry, NO_XDEV is the mount id unchanged
from the dirfd's mount. A pin whose mount was unmounted falls back to
the legacy string funnel (`resolve_cwd_path`). Downstream VFS calls take host
strings; for a `CheckedPath` they start where its walk ended (see above).
Executable magic-link stat follows Linux's retained `mm->exe_file` object
(`kernel/fork.c::get_task_exe_file`, `fs/proc/base.c::proc_exe_link` and
`proc_pid_get_link`, `fs/namei.c::nd_jump_link`; reference HEAD
`b90c984d615e8ce2af96f5b1411a962d83fed2ad`). Exec publishes the opened
executable object together with the name it was started by only at image commit. The
selected mount ID and mount-root fact are captured in the same namespace lookup
as the normal executable inode; a pathless fd image pins its FileOps and shared
open-description metadata in the same fd-table lookup before copying bytes.
Closing or reusing that fd cannot change the retained image. Fork
shares that reference, replacement retires it outside the identity lock, and
exit releases it. A followed stat through an actual procfs `exe` inode
therefore retains the executable's identity after rename, unlink, or a later
chroot, including lookup relative to a proc directory fd opened before chroot.
Ordinary pathname lookup still obeys the current root; a proc-shaped fake
symlink cannot acquire this behavior. Ptrace filesystem-credential access
checks apply to the target, and `AT_SYMLINK_NOFOLLOW` still describes the
procfs symlink itself.

The retained executable is an open file description of its own
(`proc_identity::ExecutableFile::opened`), which no descriptor leads to and which
sends no close event. It is named like any file opened by path (`fd::names`): the
name follows a rename, is relative to the reader's root and reads
` (deleted)` once it is gone, and `umount(2)` of the mount finds it busy, until
the process exits or runs another program.
`readlink("/proc/<pid>/exe")` and the core pattern's `%E` read it, and
`/proc/<pid>/maps` has the name of the time of the exec. An `exe` link of any mounted procfs is an `OpenLink`
like those in `/proc/<pid>/fd`: the walk stops at it (`PinnedTarget::MagicLink`),
and following it needs ptrace access to the process, by the filesystem ids
(`proc_fd_access_allowed`: EACCES), and lands on the retained file
(`nd_jump_link`). `execve(2)`, `open(2)` and `access(2)` go on by its name while
that leads the caller to the same inode on the same mount, and otherwise take the
file itself: when the name is gone, was given to another file, is mounted over, or
is in another mount namespace. Its mode and the flags of the mount it is on count
either way, and so do Landlock's rules, except that a file whose directory the
caller has not at that path gets none of the handled rights. A descriptor opened
from a file that its name does not lead to shows that name but is never followed
by it (`FileName::covered`). `O_TRUNC` empties such a file as any other. The
attributes of a descriptor (`f*xattr`) are its own file's. Opening the link for
writing is ETXTBSY. The link of a task without a program, such as a kernel thread, is
ENOENT, and so is that of one which runs an image built into the kernel. `linkat(2)`
with `AT_SYMLINK_FOLLOW` gives the running file another name. The link is told by the
directory that the walk ended in, so a file of that name in an ordinary directory is
only a file.

A regular file is not written to and run at once (`inode->i_writecount`): the second
of the two is `ETXTBSY`. Each open description that was opened for writing holds a
`narf_filesystem::write_count::WriteCount` (`fd::get_write_access`), and each mapping
made from one holds the description, until the last of them is gone; `truncate(2)` and
an `O_TRUNC` open take one while they last. The open description of a running program holds the
opposite (`fd::deny_write_access`). `execve` takes it for the program, for a `#!`
script until its interpreter was opened, and for the ELF interpreter until that was
loaded; `finit_module` takes it for the module. A `fork` shares it with the
description. An exit gives it back before the parent is told
(`proc_identity::clear`, and `AddressSpace::release_unused` for the mappings), so a
program may be replaced as soon as it was waited for. A usermode helper of the kernel
is held to the same. A memfd counts from when it is opened again, not from
`memfd_create`, and an active swap file does not run. A file of an overlay stays the
same one when it is copied up while it is in use.

`statx` uses the retained executable's mount facts
alongside its inode, including when the proc node is bound at another filename;
unknown retained facts stay unknown instead of being filled from the proc
pathname. These are retained metadata snapshots, not a complete live Linux
`struct path`: mount topology does not become a live object reference.

The remaining `/proc/{self,thread-self,<pid>}/{root,cwd}` fallback, and that for
an `exe` link without a retained executable, uses
its rendered target pathname. Following one through `open(2)`, or through a
path `stat` without a retained executable object, restarts the walk at that pathname, so `open("/proc/<pid>/root",
O_DIRECTORY)` yields the task's root directory and `stat("/proc/self/cwd")`
describes a directory. The filesystem-local resolver cannot do this on its
own: it restarts an absolute symlink target at the owning filesystem's mount
root, and procfs has no `/`, so the walk runs out of components and reports
ENOENT. The target is read from the procfs node itself, which keeps
pid-namespace translation and reader-root rendering in procfs (see
`filesystem/` §3.9). `RESOLVE_NO_MAGICLINKS` rejects the jump with `ELOOP`,
`O_NOFOLLOW` and a trailing slash keep their existing meanings, and a target
that would re-enter as the same path is `ELOOP` rather than a loop.
This is load-bearing for the desktop audio stack: PipeWire's access module
opens `/proc/<peer-pid>/root` to look for `.flatpak-info` and treats a failed
open as "this client is sandboxed", parking the connection until it is
disconnected, so without it no PipeWire client inside a container can
connect.
The `container` Cargo feature enables namespace support in both userspace and
`narf-filesystem`; procfs must therefore never publish zero namespace limits
in a build where the namespace syscalls are enabled.
Opening a followed `/proc/<pid>/ns/<flavour>` magic link installs an `NsFd`
that retains the named namespace and is accepted by `setns(2)`. A pidfd is
accepted too, with the `CLONE_NEW*` flags of at least one namespace and no other
flag (`EINVAL`): the caller joins those of the process, all of them or none
(`validate_nsset`, `commit_nsset`). It needs `PTRACE_MODE_READ_REALCREDS` access
to the process (`EPERM`) and what each namespace asks for by itself, except that
the user namespace joined counts as the caller's own for the others. A process
that has exited is `ESRCH`. An
`O_PATH|O_NOFOLLOW` open retains symlink-node semantics. Initial UTS, network,
IPC, PID, mount, user, and enabled cgroup namespaces have stable nonzero
identities even before a task unshares them.
A user namespace whose level is above 32 has no children: creating one is
`ENOSPC`. So is one more than `user.max_user_namespaces` for the user who
creates it, or for the owner of a namespace around, whose count it is in too; a
namespace counts until its last reference goes. A creator whose effective uid or
gid has no mapping in its own namespace gets `EPERM`, and so does one whose root
is not the root of its mount namespace (`current_chrooted`): the topmost mount
where the first process, a `pivot_root` or a mount moved over `/` put it.
User namespace creation grants capabilities only in the new namespace. Every
other namespace created by the same `clone(2)`, `clone3(2)`, or `unshare(2)`
call — mount, UTS, IPC, PID, network, and cgroup — is owned by that new user
namespace, as Linux `copy_namespaces` and `unshare_nsproxy_namespaces` pass
the new credential's namespace to every constructor. A
`clone(CLONE_NEWUSER | CLONE_NEWNS)` child therefore holds `CAP_SYS_ADMIN`
over its own mount namespace and may change propagation and mount there.
Creating any non-user namespace through `clone(2)` or `clone3(2)` requires
`CAP_SYS_ADMIN` over the child credential's user namespace — the caller's own
unless the same call creates a user namespace, in which the child holds every
capability — and otherwise fails with `EPERM` before a PID is allocated, as
`unshare(2)` already does. Real,
effective, saved, filesystem IDs and supplementary groups retain their
kernel-global identity across `clone(CLONE_NEWUSER)`, `unshare`, and `setns`.
Credential getters and inode stat results translate to the caller's namespace;
unmapped outputs use 65534. ID setters and chown translate mapped inputs to
kernel IDs and reject unmapped inputs (the `-1` no-change/query convention is
preserved). Capability transitions compare against the mapped namespace root.
Namespace-owner authority requires the caller to belong to the direct parent;
sharing an owner UID with a sibling's descendant confers no authority.
A
rootless writer may install one uid mapping for the namespace owner, and one
gid mapping for the owner's primary group after writing `deny` to
`/proc/<pid>/setgroups`. Map writes reject zero or wrapping ranges, overlap,
unmapped parent ranges, writes by unrelated namespaces, and second successful
writes. Mapping parent uid 0 additionally requires CAP_SETFCAP in the parent
namespace (or that capability at child creation); this prevents a namespaced
root from gaining host-root file capabilities. `setgroups(2)` requires
CAP_SETGID in the current user namespace, an installed gid_map, and an
allow-state that has not been disabled.
The capability bounding set is per thread and only shrinks:
`PR_CAPBSET_DROP` needs CAP_SETPCAP in the caller's own user namespace, leaves
the held sets alone, and bounds what execve and a raise of the inheritable set
can grant from then on. Entering a user namespace (`CLONE_NEWUSER`,
`unshare`, `setns`) starts over with a full one and default securebits.
`setns` into a user or a mount namespace is `EINVAL` while another task shares
the caller's root and working directory (`CLONE_FS`), as a thread does.
LINUX-GAP: with a pidfd, a mount namespace and any other but the user namespace,
Linux takes those tasks along instead.
A superblock belongs to the user namespace it was made for (`sb->s_user_ns`):
the mounter's, or for proc and mqueue the owner of the PID or IPC namespace they
show; sysfs, the cgroup filesystems and every type that only the host may mount
belong to the initial one. Reconfiguring it (`mount(MS_REMOUNT)` without
`MS_BIND`, `fsconfig(FSCONFIG_CMD_RECONFIGURE)`) takes `CAP_SYS_ADMIN` over that
namespace, beside the one over the mount namespace, and is `EPERM` without.
Landlock (`landlock_create_ruleset`, `landlock_add_rule`,
`landlock_restrict_self`; ABI 9, as in Linux 7.1) is a stack of at most 16
layers in the task's credential, so fork, clone and exec keep it and no change
of ids removes it. An action has to be allowed by every layer that handles it.
File rules are kept by superblock and inode key and are looked up for the
object and every directory above it, across mounts: opens, `O_TRUNC`,
`truncate(2)`, exec and its interpreters, making, removing, linking and
renaming names, and connecting to a Unix socket by path. `TRUNCATE` and
`IOCTL_DEV` are decided by the open and stay with the open file description.
The path is walked again for the check and has to end at the inode that the
call acts on; the rename and link that follow act on the directories that were
checked, and look the name up in them once more. A file that lost its name, or
never had one, keeps the directory it was in (`fd::names` follows that
directory when it moves) and is opened again or executed through its
descriptor with the rights from there; once the directory is removed no rule
applies. A file that does not say where it is cannot be opened again. What `fsmount` and `open_tree` return is an
`O_PATH` descriptor. A rule holds its inode, not the superblock. A domain with
file rules may not mount, unmount, remount, move a mount or pivot the root
(`EPERM`). Port rules cover `bind(2)` and `connect(2)` of TCP sockets. The
scopes keep signals, `SIGIO` included, and connections to abstract Unix
sockets inside the domain, and a tracer has to be in the tracee's domain or an
outer one. `LANDLOCK_RESTRICT_SELF_TSYNC` gives the domain to every thread of
the process. Denials are not written to the audit log, and the `LOG_*` flags
change nothing.
Exec honours file capabilities (`security/commoncap.c::get_file_caps`): the
`security.capability` value of the file being mapped (v1/v2/v3; a v3 root id
must map to uid 0 in the caller's user namespace or an ancestor) sets
`pP' = (X & fP) | (pI & fI)`, its effective bit raises pE', and a set-user-ID
root binary run by non-root with file capabilities gets no root sets. A legacy
(effective-bit) binary the bounding set cannot satisfy fails the exec with
`EPERM`, a malformed value with `EINVAL`. A nosuid mount or the
`no_file_caps` boot parameter disables them; `/sys/kernel/fscaps` reports the
switch.
An exec gets no other user's ids and no more capabilities than the caller has
while another process shares the caller's root, working directory and umask
(`LSM_UNSAFE_SHARE`), unless the caller holds CAP_SETUID in its own user
namespace, which keeps it the ids. The caller's threads are no such process.
Until those are gone or the exec has failed, `clone(CLONE_FS)` by one of them is
`EAGAIN` (`fs->in_exec`).
Procfs map descriptors pin their target namespace and opener credentials.
Map authorization checks the opener's target CAP_SYS_ADMIN; privileged ranges
require both opener and current writer CAP_SETUID/GID in the parent. The
unprivileged one-ID exception uses the opener's effective UID/GID. Offset must
be zero and the write shorter than a page. The map's second column is rendered
in the opener's namespace, or the target's parent when opened from the target.
Writable `setgroups` opens require target CAP_SYS_ADMIN and capture that grant.
A `setgroups` write is then refused only by the namespace's state — `allow`
after `deny`, or `deny` once a gid_map exists — so in the initial namespace
`allow` succeeds and `deny` is `EPERM`. Opening an id-map file with
`O_CREAT|O_TRUNC` (Python `open(path, "w")`, a shell `>` redirect) is accepted
and behaves as a plain write-only open.
Sysfs exposes Linux memory blocks under `/sys/devices/system/memory/memoryN`
and each block's `nodeN/memoryN` membership from allocator RAM ranges
classified by SRAT; CPU topology is never used to infer memory membership.
Runtime hotplug creates newly discovered `memoryN` objects after allocator
commit. Offline blocks retain their identity and node membership, while
`state` and `online` query live topology across offline/online cycles.
Only CPU- or memory-bearing `nodeN` directories are instantiated; unused
architectural slots remain advertised through `possible` without appearing as
phantom nodes to Linux perf's directory-based topology reader. Membership is a
Linux-compatible `nodeN/memoryM -> ../../memory/memoryM` symlink.

With `native-ring`, an explicit Bootstrap call allocates the calling task's
submit/completion ring pairs and read-only config page. Fork/clone do not
implicitly establish a native session or grant native capabilities.

**Maximum ring pairs per process: 64 (default; system-wide tunable).**
Exhaustion fails subsequent allocations with `Err(RingPairBudget)`.

The stack-daemon launcher keeps `StackAttachReply::admin` in kernel memory and
may bind it to an `AF_NETLINK`/`NETLINK_ROUTE` fd owned by the current task.
The fd is resolved through that task's table and the typed `SocketFile`; no raw
`AdminHandle` or capability slot is accepted through the Linux syscall ABI.
A public native cap-bearing operation remains unavailable until submissions
are validated against a real per-task capability table.

### 3.1 Linux perf-event compatibility

With `linux-compat`, the slow syscall table exposes Linux
`perf_event_open(2)`. The returned fd implements the counting subset of the
Linux perf-event ABI: `read(2)` according to `attr.read_format` and
`PERF_EVENT_IOC_{ENABLE,DISABLE,RESET,ID}`. A read with `PERF_FORMAT_GROUP` and
an ioctl with `PERF_IOC_FLAG_GROUP` are about the whole group from its leader on,
whichever member they are made on (`perf_read_group`, `perf_event_for_each`). A
member is on or off for itself, and counts only while its leader is on too.
`enable_on_exec` events are registered weakly by target task and the first
successful `execve`/`execveat` commit enables them, once
(`event_enable_on_exec`); failed exec attempts enable none. This is a
compatibility adapter over `observability/` PMU authority, not an independent
counter subsystem.

The open flags are Linux's `PERF_FLAG_ALL`: `PERF_FLAG_FD_OUTPUT` sends the
new event's records to the ring of the event `group_fd` names, as
`PERF_EVENT_IOC_SET_OUTPUT` would before the fd exists (its refusals are
`EINVAL`), and `PERF_FLAG_FD_NO_GROUP` keeps the new event out of that
event's group; `group_fd` must still be a perf event (`EBADF`).
`PERF_FLAG_PID_CGROUP` with `pid` or `cpu` -1 is `EINVAL` among the attr
checks. Otherwise `perf_cgroup_connect` takes `pid` as the descriptor of a
cgroup directory (`EBADF` if it is none, `ENOENT` once the cgroup is removed),
and `PERF_SAMPLE_CGROUP` samples the id of the task's cgroup. A kernel built
without the `cgroup` feature answers as Linux without `CONFIG_CGROUP_PERF`: both
are `EINVAL`. A member that names a cgroup must name its leader's (`EINVAL`);
one that is an event of the CPU joins the group of a cgroup event and counts
with it, though its `time_enabled` is that of the CPU and goes on while no task of
the cgroup runs (`perf_event_time`). A member must inherit as its leader does
(`EINVAL`).

An event of the root cgroup is an event of its CPU: every task and the idle task
are in the root. An event of another cgroup is on while a task of that cgroup or
of one below it runs on the event's CPU. The task-switch hook switches it, and
so does the CPU's mux timer, at once, when a running task is moved to another
cgroup (`perf_cgroup_attach`) and when the event is enabled from another CPU.

The overflow handler takes no lock for the cgroup id. Each task holds a copy of
the id of its cgroup (`Task::cgroup_id`), which every move of the task renews,
and the handler reads that of the task its CPU executes. For a kernel task, or
between two tasks, it leaves the id open and the drain looks it up; a kernel
task is in the root. `attr.cgroup` asks for a `PERF_RECORD_CGROUP` with the id
and the path of each cgroup as it is made (`perf_event_cgroup`), on the events of
the CPU that makes it and on those of the task. `name_to_handle_at` on a cgroup
directory gives the same id in an 8-byte handle, by which perf finds the cgroups
that exist already.

Errors come in Linux's order. First what `perf_copy_attr` and the syscall
check on the attr alone (size, reserved words, `sample_type` past
`PERF_SAMPLE_MAX`, `read_format`, the user registers and stack, the weight
union, `inherit_thread` without `inherit`, `remove_on_exec` with
`enable_on_exec`, `sigtrap` without `remove_on_exec`, the sample rate, a
period with bit 63 set). Then the descriptor is reserved
(`get_unused_fd_flags`, `EMFILE`), and the open installs at that number;
every later failure gives it back. Then the group fd (`EBADF`, or `ENODEV` for
an event whose task has exited), the task
(`ESRCH`), a leader that inherits differently, the CPU, `sigtrap` without a
task, the event's memory (`ENOMEM`), and what the event's PMU refuses
(`perf_event_alloc`): `ENOENT` if no PMU takes the event, `EOPNOTSUPP` for a
branch stack and for a `precise_ip` above the PMU's (0), and `EINVAL` for a
period or config that it cannot have. Registers past the ordinary ones, sampled
or not, are looked at when the PMU has taken the event (`perf_try_init_event`):
`EOPNOTSUPP`, or `EINVAL` from a core PMU (`x86_pmu_hw_config`). Then the
clock, the cgroup, the right to profile the task (`EACCES`), a task that has
given up its events (`ESRCH`), a CPU that is off
(`ENODEV`), the group (`EINVAL`) and the size of its reads (`E2BIG`). Of the
paranoid levels, `perf_allow_kernel` and `perf_allow_cpu` answer `EACCES` and
`perf_allow_tracepoint`, for the raw samples of a tracepoint other than a task's
system calls, `EPERM`. No NARF PMU has an AUX area: `aux_output` and
`aux_start_paused` are `EOPNOTSUPP` (`perf_event_alloc` without
`PERF_PMU_CAP_AUX_OUTPUT`/`AUX_PAUSE`), and `aux_sample_size`, `aux_pause`
and `aux_resume` find no AUX event to use (`perf_get_aux_event`, `EINVAL`);
the rest of the `aux_action` word is reserved. `use_clockid` selects the
event's record clock as `perf_event_set_clock` does: CLOCK_MONOTONIC,
CLOCK_MONOTONIC_RAW, CLOCK_REALTIME, CLOCK_BOOTTIME or CLOCK_TAI, the last
three only on the software PMUs (the ones with `PERF_PMU_CAP_NO_NMI`), else
`EINVAL`. The clock stamps samples (`PERF_SAMPLE_TIME`, read at the overflow
for counter events) and side-band and `sample_id_all` times; a group shares
one clock, and `PERF_EVENT_IOC_SET_OUTPUT` refuses to mix clocks, the default
`local_clock` and CLOCK_MONOTONIC_RAW counting as two. Linux's
`security_perf_event_read` hook on `read` and `mmap` has no counterpart:
NARF's LSMs are the capability checker and Landlock (`lsm.rs`), and like
Linux's commoncap and Landlock neither implements it, so Linux too returns 0
for that set.

For task targets, `PERF_COUNT_SW_CPU_CLOCK` and `PERF_COUNT_SW_TASK_CLOCK` derive
exact time from the target's user and syscall CPU-time ledgers. For per-CPU
targets both are the time that passed on the CPU while the event was on, idle or
not (`cpu_clock_event_update`, `task_clock_event_update`). Matching
Linux, privilege exclusion flags do not split software CPU/task clocks:
`cpu-clock`, `cpu-clock:u`, and `cpu-clock:k` (likewise `task-clock`) count the
same scheduled time. Hardware `exclude_kernel` and
`exclude_user` selectors program x86 USR/OS or aarch64 PMCCFILTR/PMEVTYPER
P/U exclusions on allocation and preserve them across overflow rearming.
Software CPU/task-clock sampling uses pinned hard hrtimers independently of
PMU overflow support. Frequency requests convert once, at open, to a period in
nanoseconds (`1_000_000_000 / Hz`, `perf_swevent_init_hrtimer`). The timer goes
on by that period or 10 microseconds, whichever is longer, while
`PERF_SAMPLE_PERIOD` reports the period of the open as it was given. A start
runs the timer for what was left of the interval at the last stop, or 10
microseconds when the timer was late then (`perf_swevent_start_hrtimer`).
Task timers stop off-CPU and retain each task's remaining interval across
migration; inherited descendants have independent intervals. Per-CPU timers
remain attached to the requested CPU. Timer callbacks capture the interrupted
IP, privilege, CPU, registers and bounded resident user stack into the existing
deferred sample queue; callbacks without an interrupted context never invent
one. Privilege exclusions and `exclude_idle` filter samples, while clock counts retain the
scheduled-time semantics above. Disable and final close cancel timers before
their stable storage is freed. `PERF_EVENT_IOC_PERIOD` on a clock takes
nanoseconds, also when the event was opened with a frequency, and works on a
running one: its timer starts a whole interval of the new period at once.
Page faults, context switches, migrations, alignment faults and cgroup switches
count and sample (`perf_swevent.rs`, Linux `perf_swevent_event`): an occurrence in
a mode that the event excludes is not counted, every period of them makes a
sample with the registers and the address of the fault, and a frequency adjusts
the period as `perf_adjust_period` does. `EMULATION_FAULTS` and `BPF_OUTPUT` open
and stay 0: NARF emulates no instruction, and an event for output has only the
samples that BPF programs write to it (§3.13).

`PERF_TYPE_BREAKPOINT` events use the debug registers (`perf_breakpoint.rs`),
shared with ptrace. A breakpoint is checked as
`hw_breakpoint_parse` does; a kernel address is always `EINVAL`, as for one on
Linux's lists of addresses that must not trap. The register is reserved at open
and given back at close: `ENOSPC` when a CPU's own breakpoints and those of the
task, ptrace's included, would be more than four on any CPU that the event can be
on (`max_bp_pinned_slots`). A child has a register of its own reserved for each
breakpoint that it inherits, until it exits (`inherit_event`); there is always
one, since its parent has as many. ptrace's breakpoints find the same count, and
`ENOSPC`. A hit counts, samples by period with the breakpoint's address as
`PERF_SAMPLE_ADDR`, and with `sigtrap` raises SIGTRAP before the task goes on; it
is no SIGTRAP otherwise. `PERF_EVENT_IOC_MODIFY_ATTRIBUTES` changes the address,
type, length, `disabled` and `sig_data` of such an event and nothing else;
`sig_data` changes even if the rest is refused (`perf_event_modify_copy_attr`).
The registers of a CPU change only while none of its breakpoints is armed and its
#DB handler is not going through them. They hold the breakpoints of the CPU's own
events and of those of the task that runs there, are empty while the CPU is down,
and are loaded again when it is back (`debugreg::restore`, Linux
`hw_breakpoint_restore`). With `inherit`, each task's hits count for it when it
leaves the CPU.
On aarch64 (`perf_breakpoint_arm64.rs`, `narf_arch::aarch64::debug`) breakpoints
and watchpoints have registers of their own, as many as `ID_AA64DFR0_EL1` says,
and are counted apart; `PERF_EVENT_IOC_MODIFY_ATTRIBUTES` that makes one the other
needs a free register of that kind (`modify_bp_slot`). An instruction breakpoint
is four bytes, and a watchpoint one to eight within an aligned eight
(`hw_breakpoint_arch_parse`). Both stop the instruction before it is done: after
the hit is counted the task makes a single step with all of that kind off, those
of its tracer too, and they are on again after it (`do_breakpoint`,
`do_watchpoint`, `try_step_suspended_breakpoints`), wherever the task runs then. A
hit of its tracer's own is left to the tracer. What the kernel accesses for the
task is not counted, as Linux steps over it without an event.

Pinned task groups are scheduled atomically before flexible groups and are
never multiplexed; failure to place the complete group enters Linux's
observable error state, for which `read(2)` returns EOF. Only a group leader
may select `pinned` or `exclusive`. An exclusive hardware group runs only
while no hardware event outside that group owns a counter on the CPU.

Perf event descriptors have read/write access (`O_RDWR`), allowing the
shared writable mapping that consumers use to advance `data_tail`.
A shared mapping of a perf fd exposes one Linux-shaped
`perf_event_mmap_page` metadata page followed by a data area of zero or a
power-of-two number of pages, up to Linux's own `rb_alloc` limit of 2^18
(`ENOMEM` past it). `MAP_PRIVATE` is `EINVAL`, and so is any mapping of a
per-task event (`cpu == -1`) that children inherit (`perf_mmap`: "all
children writing to the same rb"). Past offset 0 is the AUX area
(`perf_mmap_aux`): no NARF PMU has one, so such a mapping fails with Linux's
errors for that request, `EINVAL` without a ring or for a shape the user
page's `aux_offset`/`aux_size` do not describe (below the data area, another
offset or size, not a power of two, a ring with no mapping left), `EPERM` past
the limits below, and `rb_alloc_aux`'s `EOPNOTSUPP` otherwise.
The metadata seqlock publishes the count and enabled/running times; `index`
is 0 while user space cannot read the event's counter (below).

An open event costs its descriptor (`RLIMIT_NOFILE`) and its memory: the
event, its scheduling state for every CPU id the firmware reported and, for a
sampling software clock, one timer for each of those, are charged to the memory
cgroup of the opener for as long as the event exists
(`narf_memory::KernelCharge`), and an open past `memory.max` is `ENOMEM`. Linux
charges an event to no cgroup and bounds it by the descriptor alone. A sibling
takes no siblings of its own (`EINVAL`), and a group takes no sibling with which
a read of one of its events would pass 16 KiB (`perf_event_validate_size`,
`E2BIG`).

The first `mmap` of an event allocates its ring and charges it to the caller
(`perf_mmap.rs`, Linux `perf_mmap_rb`/`perf_mmap_calc_limits`/
`perf_mmap_account`): the user's `locked_vm` (Linux `user_struct`, one per
kernel uid in every namespace, `locked_vm.rs`) takes pages up to
`kernel.perf_event_mlock_kb` KiB for each online CPU, and the mapping address
space's `pinned_vm` the rest, shown as `/proc/<pid>/status` `VmPin:`. While
`kernel.perf_event_paranoid > -1`, a caller without `CAP_IPC_LOCK` whose
`pinned_vm` would pass `RLIMIT_MEMLOCK` gets `EPERM` and nothing is charged.
Admission and charge are one step under one lock. `mmap` of an event,
`PERF_EVENT_IOC_SET_OUTPUT` on both of its events and the close of the
ring's last mapping hold the event's `mmap_mutex` (a sleeping lock, Linux
`event->mmap_mutex`). That close runs after the unmap has let go of the VMA
transaction and of the owner rows (§3.2), or where an address space's last
reference drops and nothing may sleep, so it only tries the mutex; when it is
held, the holder takes the ring off before it lets go, as Linux's close waits
for the mutex and then takes it off. `poll` does not take the mutex: it counts
a ring without mappings as gone, which is what Linux's finds after that close. A
later `mmap` of
the event maps the same ring: the same size or `EINVAL`, and no charge (Linux
since v6.14 charges every repeat again but gives back once; NARF keeps the
pre-v6.14 behaviour). An event sent to another's ring with
`PERF_EVENT_IOC_SET_OUTPUT` may not map it: `EBUSY` at its size, `EINVAL` at
another. The first mapping's protection decides the ring for good: without
`PROT_WRITE` it is an overwrite ring (no `RING_BUFFER_WRITABLE`), which
overwrites the oldest records and never reads `data_tail`. Every mapping of the ring holds one shared owner as its §3.2
lifetime (`event->mmap_count`); after the last mapping goes, that owner's
drop is `perf_mmap_close`: the ring comes off the event (a new size may then
be mapped), events redirected into it by `PERF_EVENT_IOC_SET_OUTPUT` stop
writing, and the charge goes back to the user and the address space recorded
when it was made (Linux takes the pinned part from the closing VMA's mm). The
mapping is `VM_IO | VM_PFNMAP | VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP` and
refuses every split (`FileOps::mmap_vm_flags`, Linux `perf_mmap`, its
`remap_pfn_range` and `perf_mmap_may_split`; `VM_IO | VM_PFNMAP` is described
with the private PFN mappings of §3.2): a
fork child neither maps nor holds the ring, so an address space's `pinned_vm`
dies with it; a core dump leaves its contents out whatever `coredump_filter`
says; `mremap` growth is `EFAULT` and `MREMAP_DONTUNMAP` `EINVAL`; and any
`munmap`, `mprotect`, `mremap`, `madvise`, `mbind`, `mseal`,
`shmat(SHM_REMAP)` or `MAP_FIXED` `mmap` that would cut it in two is `EINVAL`
and leaves it whole (see "Unsplittable mappings" in §3.2).

The ring's first page is Linux's `struct perf_event_mmap_page`. A new ring
gets `cap_bit0_is_deprecated` and `size` = 96 (`perf_event_init_userpage`);
every rewrite carries the clock perf keeps its times in (`local_clock`), as
`arch_perf_update_userpage` does once the counter is calibrated:
`cap_user_time`, `time_mult` / `time_shift` (the counter's scale, a shift
past 31 halved down as Linux does), `time_zero` (the clock at counter value
0, `cap_user_time_zero`; on x86 not for an event with `use_clockid`), and
`time_offset` = `time_zero` less the moment `time_enabled` / `time_running`
were taken; on aarch64 also `cap_user_time_short` with `time_cycles` (the
counter value where the clock is 0) and an all-ones `time_mask`. The page is
rewritten under its `lock` sequence when context time starts for a mapped
event (`event_update_userpage`: the task context switching in, whether or
not the event's counter goes on), at enable, disable, reset,
`mmap`, and whenever the event's counter goes on or off a CPU (Linux
`x86_pmu_start` / `x86_pmu_del`), with the event's scheduling lock held so
that no switch comes between the page and the counter it names. On x86_64 a
core-PMU event opened while the core PMU's `rdpmc` attribute is not 0 has
Linux's `PERF_EVENT_FLAG_USER_READ_CNT`, decided once at open as
`x86_pmu_event_init` does (NARF has no PEBS): its page has `cap_user_rdpmc`,
`pmc_width` is the counter width (`x86_pmu.cntval_bits`, on every page), and
while a counting event is ACTIVE, `index` is its `RDPMC` index plus one and
`offset` is the folded count less the counter's raw value at its last fold
(`event->count - hw.prev_count`); otherwise `index` is 0 and `offset` the
count. A topdown metric event's `index` is `INTEL_PMC_FIXED_RDPMC_METRICS`
(bit 29) plus one with `offset` its count, and a topdown slots event's is
fixed counter 3's with `offset` its count less the slots value its group
saved (Linux sets no `prev_count` for either). A sampling event's page names
no counter: NARF reloads it in the PMI without the page update
`x86_perf_event_set_period` makes there. Each `mmap` of such a ring is one VMA owner (`perf_mmap.rs`
`VmaRef`) whose making is `pmu->event_mapped` and whose drop, once its last
piece is unmapped, is `pmu->event_unmapped` (`perf_rdpmc.rs`): they count
the mapping address space's `perf_rdpmc_allowed`, and while that is not
zero a CPU running the address space has CR4.PCE set, so user `RDPMC` reads
the counter instead of faulting. The counts live in an RCU-published table
sorted by address-space identity, each count an atomic shared by every
version of the table; an entry goes when its address space is dropped.
The switch hook reads the identity the scheduler publishes for the CPU's
active address space (`narf_scheduler::active_user_as_identity`) and
decides again only when it differs from the one the CPU last decided for
(Linux `cr4_update_pce_mm` in `switch_mm_irqs_off`, which runs only when
`prev != next`), as does `execve` for the new address space; a decision
takes no lock. On a 0 -> 1 or 1 -> 0 change every CPU that has the address
space published or last decided for it (`mm_cpumask`) is interrupted to
decide again, and the change waits for each, so no CPU keeps PCE for an
address space whose count is zero; the first count anywhere going up asks
every CPU, since a switch with no count anywhere decides nothing. Setting
PCE first zeroes the counters other events left (`perf_clear_dirty_counters`).
While any count is held the switch hook stays on after the last event
closes.

Each core PMU's sysfs directory (`cpu`, or `cpu_core` and `cpu_atom`) has
Linux's `rdpmc` attribute, mode 0600, which the filesystem crate serves
through hooks userspace installs (`narf_filesystem::install_perf_rdpmc_hooks`,
`set_attr_rdpmc` / `get_attr_rdpmc`): reading gives the mode and a newline;
writing parses with `kstrtoul` base 0 (`EINVAL` for junk, `ERANGE` past 64
bits) and refuses a value above 2 with `EINVAL`. 0 never allows `RDPMC`, 1
allows it to an address space holding a mapped user-readable event, 2
always; a change makes every CPU decide again. Events opened after a write
of 0 have no `cap_user_rdpmc`; events opened before keep it. Where the
counter can refuse user `RDPMC` by itself (Intel with
`CPUID.(7,1):EAX[8]` and `CPUID.(0x23,0):EBX[2]`), a counter is put on with
`RDPMC_USER_DISABLE` (event select bit 37, or bit 33 of the fixed counter's
`IA32_FIXED_CTR_CTRL` field) unless the mode is 2, or the mode is 1 and the
event belongs to a task (`intel_pmu_update_rdpmc_user_disable`).

On arm64 a task event is user-readable if its `config1` has the `rdpmc` bit
(`__armv8_pmuv3_map_event`; `EINVAL` for a CPU event, `EOPNOTSUPP` with the
`long` bit where the counters are 32 bits wide, except for CPU cycles). Its page
has `cap_user_rdpmc` and a `pmc_width` of 32, or 64 for a `long` event. While
`kernel.perf_user_access` is 1, `index` is the counter's number plus 1 from when
the event gets a counter until it gives it back, and `offset` plus the counter,
sign-extended, is the count. The PMU interrupt that programs the counter again
brings the page up to date before it returns to user space
(`armpmu_event_set_period`), or, when another CPU has the list of the CPU's or
the task's events, has the CPU's mux timer do it.
`time_zero` is the clock at a user counter value of 0 for either sign of the
distance between the counter user space reads and the kernel's
(`user_time_zero`).

On x86_64, sampled hardware events arm the owned GP counter for
interrupt-on-overflow and route LVT-PC through the normal IRQ dispatcher. The
hard-IRQ handler acknowledges/reloads the counter and captures task, IP, time,
the interrupted registers, the call chain, the block of user stack that a
`STACK_USER` event asks for, counter identity, and the overflow's exact period
into a bounded 64-entry per-CPU ring without allocation or user faults
(`perf_callchain.rs`). A slot holds chains of up to 127 kernel and 127 user
frames itself; longer ones and stack copies take a buffer (8 to 64 KiB, 512 KiB
of each size per CPU, allocated by the first event that can need the size and
kept). A sample for which no buffer is free is lost and counted. All of it is
captured before the counters go on, where the PMU has a global control. The locks
involved, those of the running address space, are only tried, in the clock and
PMI interrupts as in an NMI: when one is held, the user chain is the interrupted
address alone and the stack copy is empty. A dedicated task is
woken through an IRQ-safe readiness cell; timer and PMI callbacks do not call
the allocating global I/O-waiter wake hook. A release/acquire CPU mask limits
its drain to queues with published work and preserves arrivals racing a drain.
Ordinary syscall dispatch does not scan perf queues. The consumer retains event
references under the registry lock, then releases it before record encoding,
readiness callbacks, refresh expiry or reference destruction. It emits
`PERF_RECORD_SAMPLE`/`LOST`, advances `data_head` with release ordering, and wakes
poll/epoll readers.
If that IRQ ring is full, or no buffer is free, loss is aggregated by the event
ID active on each overflowed physical counter, so later counter reuse cannot
transfer loss to a different event; 256 events can lose records on one CPU
between two drains and have each loss counted. Staged samples are written
oldest first, to the event that took them even if it was disabled or its task
has exited since: `PERF_EVENT_IOC_DISABLE`, `PERF_EVENT_IOC_REFRESH`, an enable
of an event that is on, and the close of an event's descriptor have them in the
ring before they return. An exiting thread's events leave its CPU first, then
what they took goes to the ring, and only then its `PERF_RECORD_EXIT` and its
events' `POLLHUP` (`perf_event_exit_task_context`). This is the first step of a
thread's exit, before the wake of who joins it (`mm_release`) and before
`exit_files`, so a process that is killed closes its perf
events and every other file, with what a wait in `poll`, `select` or
`epoll_wait` held, before it is a zombie. From that step on
`perf_event_open` on the thread is `ESRCH` (`TASK_TOMBSTONE`): the exit marks the
task and then looks for its events, and an open publishes its event and then
reads the mark. No tracepoint that the thread hits after that step counts for
its own events.
A tracepoint hit counts in the events it is for right where it happens
(`perf_trace.rs`, `perf_tp_event`): the events of its CPU, a cgroup's only while
the task is in that cgroup or one below it, and those of the running task; the
events of the task that a wakeup is about count too, and make no sample. A hit
can come with a run queue locked. So it masks interrupts, allocates nothing,
wakes nobody, and finds its events in lists that never change and that a writer
frees only once no hit can look at them. A hit within a hit on the same CPU is
dropped (`perf_swevent_get_recursion_context`). Samples are staged in a ring of
512 KiB per CPU. A task writes them to the events' rings 10 ms after the first
one, or the CPU itself does when its ring is a quarter full and it holds no lock
any more (`deferred_wake::Work::TraceRecords`, or the exit of a system call).
Reading the samples makes no reason to read again. A sample that finds the ring
full is counted as lost for its event.
What one CPU does to a counter of another (`perf_cross_cpu.rs`: a read, a
disable, a close, and the check of an event at open) goes there with
`narf_lib::smp_call`, Linux `smp_call_function_single`, in both x2APIC and
xAPIC mode. The function runs with interrupts masked and maybe on top of a wait
that has a lock, so it takes each lock that such code can hold only if it is
free and otherwise changes nothing and has the caller call again.
Committed exec, comm-change, fork/clone-process, mmap, and thread-exit paths
emit Linux `PERF_RECORD_COMM`, `MMAP`/`MMAP2`, `FORK`, and `EXIT` records as
`perf_iterate_sb` sends them: to the CPU-wide events of the CPU the record is
made on and to the current task's events whose CPU is -1 or that CPU, each
only while its state is at least INACTIVE (`perf_iterate_ctx`): enabled, and
not a pinned group in ERROR. `execve` enables its `enable_on_exec` events
and ends its `remove_on_exec` ones before it makes the COMM record and then the
MMAP records of the new image (`perf_event_exec`). An event that ends so keeps
its count, polls `POLLHUP`, leaves its group and leads none any more
(`perf_event_exit_event` with `DETACH_GROUP`); the siblings of a leader are then
events of their own. A program that is not dumpable, like one that gives
its user other ids, ends every event on the task as its exit would
(`perf_event_exit_task`): each keeps its count. `FORK`
and `EXIT` (one per exiting thread; the thread of an exec that goes on as the
main thread does not exit) go to every event that asked for COMM,
MMAP, MMAP2, MMAP_DATA or TASK records (`perf_event_task_match`).
The other side-band records are in `perf_records.rs`. `context_switch` gives a
task's event a `PERF_RECORD_SWITCH` each time the task leaves a CPU, with
`MISC_SWITCH_OUT` and, if it was preempted, `MISC_SWITCH_OUT_PREEMPT`, or comes to
one; a CPU's event gets `PERF_RECORD_SWITCH_CPU_WIDE` with the ids of the task on
the other side, 0 for the idle task. The record of a task that left the CPU is
made when the next one is known or the CPU goes idle, with the time at which it
left. These records are staged in a ring of the CPU that has nothing else
(`perf_switches.rs`), so that they take no room from the samples, and the drain
merges both by time. `namespaces`
gives `PERF_RECORD_NAMESPACES` at fork, `unshare` and `setns`. `ksymbol` and
`bpf_event` give a record for each BPF program that is loaded or goes. With
`inherit` and `inherit_stat`, a thread that inherited the event leaves its own
count in a `PERF_RECORD_READ` when it exits, or its counts for the whole group
with `PERF_FORMAT_GROUP`. `text_poke` gives a `PERF_RECORD_TEXT_POKE` with the
address, the old and the new bytes of kernel code that is about to be patched in
place; in NARF that is a probe site that `narf_tracing::arm` or `disarm` changes.
As in Linux, only x86 has these records, and code that is loaded has none, for
which there is `ksymbol`.
All of them name tasks by their numbers in the pid namespace of the task that
opened the event (`perf_event_pid`, `perf_event_tid`), 0 for a task outside it.
Variable records are eight-byte aligned;
`sample_id_all` appends the selected TID/TIME/ID/STREAM_ID/CPU/IDENTIFIER
identity fields in Linux order. A record wakes the ring's readers as
`perf_output_put_handle` does: each time the head passes `rb->watermark`
more bytes (half the data area, or with the `watermark` attribute its
`wakeup_watermark`, at most the data area), and for an event without
`watermark` whose `wakeup_events` is set, every that many samples. A wakeup
sets `rb->poll` to `POLLIN | POLLRDNORM` and wakes every event attached to
the ring (`ring_buffer_wakeup`); a `poll` or `epoll_wait` that returns it takes
`rb->poll` (Linux `atomic_xchg`), so it reports one `POLLIN` per wakeup, not a
level. A wait looks at its files more than once before it returns, and a look
takes nothing (`FileOps::acknowledge_poll_readiness`). An event
polls `POLLHUP` while no ring is attached (none mapped yet, or its last
mapping gone) and once its task has exited with no task still inheriting it
(`is_event_hup`), and `POLLERR` when pinned and in error. The O_ASYNC owners
of an event get the SIGIO its `pending_kill` names: `POLL_IN` for each
overflow and each wakeup, `POLL_HUP` for the overflow that uses up a
`PERF_EVENT_IOC_REFRESH` budget, `POLL_ERR` for a pinned event that could not
go on. Records go in as Linux's `__perf_output_begin`
puts them (`perf_mmap.rs`): the kernel keeps its own head (`rb->head`) and
publishes it as `data_head`; a writable ring never fills its last byte
(`CIRC_SPACE`); an overwrite ring is never full; a `write_backward` event
(`attr.write_backward`) moves the head down and writes each record at it.
A record that finds no room, or a paused ring with data pages, is lost: the
ring's `rb->lost` and the writing event's `lost_samples` count it, and the
next record into the ring carries a `PERF_RECORD_LOST` (with that record's
`sample_id_all` trailer) ahead of it in the same space. Reads selecting
`PERF_FORMAT_LOST` return the event's `lost_samples`, which only grows.
Samples a full per-CPU staging queue dropped before the ring are counted the
same way. `PERF_EVENT_IOC_PAUSE_OUTPUT` pauses or resumes the event's ring
(`event->rb`, shared by every event sent to it), leaving the events enabled;
a ring with no data pages is paused from the start, takes nothing and counts
nothing, and pausing it, or an event with no ring, is `EINVAL`.
`PERF_EVENT_IOC_SET_OUTPUT` is Linux `perf_event_set_output`: an argument of
-1 sends the event's records back to its own ring, anything else that is not
a perf event's descriptor is `EBADF`, and `EINVAL` refuses the event itself,
another CPU, another task when the target is per-task (`cpu == -1`), a
different record clock (`use_clockid`), opposite `write_backward`, a source with an active mapping of its own (for
-1 too), and a target with no ring or whose ring has no mapping left. A target
that was itself sent elsewhere passes its ring on. The redirect lasts while
that ring stays attached to the event it belongs to; after its last mapping
records go nowhere and the event may map a ring of its own.
`PERF_EVENT_IOC_SET_BPF` gives an event one program for as long as it is open:
`EEXIST` for a second one, `EBADF` for a number that is no descriptor (-1 too),
`EINVAL` for what is no program or one of a type that the event does not take
(§3.13).
`PERF_EVENT_IOC_REFRESH` is accepted only for non-inherited sampling events.
Its argument adds real-overflow credits (`event_limit`) and enables the event;
each hardware overflow or admitted timer sample consumes one credit. The
overflow that takes the last one stops the counter or timer at once, in the
interrupt; the drain then disables the event and leaves `POLL_HUP` for the
SIGIO of its O_ASYNC owners (`poll` does not report it, as in Linux). A later
refresh adds a new budget. A zero argument retains Linux's effectively
unlimited behavior.
`PERF_SAMPLE_READ` appends the event's authoritative counter snapshot using
the same standalone or group `read_format` layout as fd `read(2)`, including
enabled/running scaling times, IDs, and loss fields when selected. The counts of
the event and its group are read when the overflow happens, on its CPU
(`perf_reads.rs`), with locks that the interrupt or NMI only tries. The drain
reads them when it writes the sample if a lock was taken, if the reads of all
events of the overflow have more than 71 words, and for the metrics of
`PERF_METRICS` and what a tracepoint counted for one inheriting task, which are
behind locks that may be waited for.
Sample records also serialize `ADDR`, `CALLCHAIN`, `RAW`, `REGS_USER`,
`STACK_USER`, `WEIGHT`, `DATA_SRC`, `TRANSACTION`, `PHYS_ADDR`,
`DATA_PAGE_SIZE`, and `WEIGHT_STRUCT` in Linux
field order. In particular, `ID`, `STREAM_ID`, `CPU` and `PERIOD` precede the
variable-length `READ` and `CALLCHAIN` blocks, regardless of sample-bit order.
`RAW` is a 32-bit size and the data, and the size takes in the padding to a
multiple of eight; a sample without raw data has the size 4 and four zeros.
Counting PMUs provide no sampled memory address or load/store
metadata, so those fields carry Linux's unavailable value: `PERF_MEM_NA` for
`DATA_SRC` and 0 for the others.
A call chain is Linux's `get_perf_callchain`: for a sample of the kernel,
`PERF_CONTEXT_KERNEL`, the interrupted IP and the return addresses that
`narf_scheduler::unwind::walk_kernel` finds; then, for every task that has a user
mode, `PERF_CONTEXT_USER`, its user IP (of the entry into the kernel, for a
sample of the kernel) and its callers by frame pointer. The addresses of both
parts together are at most `sample_max_stack`, the marks at most
`kernel.perf_event_max_contexts_per_stack`. User frames are read in the
interrupt, two words each, up to the first that cannot be read; x86 follows RBP
wherever it points, 32-bit tasks with the bases of their CS and SS, and aarch64
follows X29 only upwards and strips pointer authentication codes. The register
and stack payload also gives upstream perf the real input needed for offline
DWARF and symbol unwind; mapping records name the corresponding ELF images.
A `sample_max_stack` of 0 is `kernel.perf_event_max_stack`, and one above it is
`EOVERFLOW` for an event that samples call chains; such an event keeps both
limits from being changed (`PerfCallchainUser`). The kernel's part of a chain,
like a physical address, needs what sampling the kernel needs, also for an event
that excludes the kernel. With `defer_callchain` on x86, the user's part is
`PERF_CONTEXT_USER_DEFERRED` and a cookie, which count as marks, and its frames
follow when the task goes back to user mode, exits or is about to get a signal
(`perf_deferred.rs`, Linux `kernel/unwind/deferred.c`). All samples of one stay in
the kernel share a cookie. The stack is walked once for it, with page faults, as
`unwind_user` does: up to 510 frames, only upwards and aligned. One
`PERF_RECORD_CALLCHAIN_DEFERRED` with the cookie and the frames goes to each event
with `defer_output` of the task, and of its CPU if the event is one that hears
other side-band records (`is_sb_event`). It comes after the samples that the CPU
which gave the cookie and the current one had staged (`flush_samples_of`). aarch64 accepts both flags as Linux does
without `CONFIG_UNWIND_USER`: the user's frames are in the sample itself.
The exporter translates the compact x86 trap register image to Linux indices:
AX..SS at 0..11, R8..R15 at 16..23 (mask `0xff0fff`); DS/ES/FS/GS and XMM
registers remain unsupported. Register records carry Linux's
`PERF_SAMPLE_REGS_ABI_64` tag (2), or `ABI_32` (1) for a task in 32-bit code and,
as x86's `perf_reg_abi` goes by the user CS, for an x86 kernel thread.
`REGS_USER` of a kernel sample are the registers the task entered the kernel
with; a task without a user mode has `ABI_NONE` (0) and no register words.
`REGS_INTR` are the interrupted registers, the kernel's too. An event that
excludes the kernel but whose interrupt arrives there reports IP 0 and
`ABI_NONE` for them.
Callchain user/kernel exclusions suppress only the selected callchain context,
independently of register/stack collection and counting exclusions. In
particular, DWARF's `exclude_callchain_user` keeps the requested user register
and stack payload. `sample_stack_user` is a multiple of 8 below 65535, else
`EINVAL`. The dump has that size, less what lies past the end of the address
space or does not fit a record's 16-bit size; bytes past `dyn_size`, which could
not be read, are zero. An empty dump omits the `dyn_size` word, as in Linux.
Sample headers identify user versus kernel context through `misc`, and their
CPU field identifies the captured source CPU even when another CPU drains it.
Records export Linux process/thread IDs;
private scheduler TaskIds remain internal to event matching and memory lookup.
`PHYS_ADDR`, `DATA_PAGE_SIZE` and `CODE_PAGE_SIZE` are looked up when the sample
is taken, in the interrupt or NMI (`perf_pages.rs`, `perf_virt_to_phys`,
`perf_get_page_size`): for a user address in the running program's region tables,
if their lock is free, for a kernel address in the kernel's page tables, if their
lock is free or the address is of the direct map or the image. A size is
that of the page that maps the address, 4 KiB, 2 MiB or 1 GiB. A physical address
is that of readable RAM of the program, of the direct map or of the kernel's
image. All are 0 for an address that is not mapped, for none, and for what cannot
be looked up at once.
The two weight union views are mutually exclusive.
`PERF_EVENT_IOC_PERIOD` (`_perf_event_period`) works on any sampling event,
disabled or running on whatever CPU, where a call on that CPU
(`smp_call::call_on_cpu`) starts a whole period at once and ends a throttle; a
counter that the event leaves meanwhile keeps nothing of the old period. An
event with a frequency takes a new frequency, up to
`kernel.perf_event_max_sample_rate`; any other a new period. `EINVAL` is for an
event that does not sample, 0, a frequency above the limit, a period with its
top bit set, and one that the CPU's `limit_period` hook would lengthen; `EFAULT`
for a bad pointer.
On aarch64 an event is one of an `ArmPmu` (`armpmu_event_init`,
`__armv8_pmuv3_map_event`). `perf_event_open` finds it by the PMU's own type, by
the type in the upper half of a hardware or cache `config`, or, as
`perf_init_event` does, by asking every PMU, the last registered first.
Hardware and cache events come from Linux's maps, those of the CPU model
included, and are `ENOENT` when PMCEID does not name them; numbers out of range
are `EINVAL`; a raw event is taken as given except CHAIN (`EINVAL`). An event of
a CPU that is not the PMU's is `ENOENT`, one with a branch stack `EOPNOTSUPP`,
sampling on a PMU without an interrupt `EOPNOTSUPP`, a threshold above
`threshold_max` `EINVAL`, and a group that the counters could never hold at once
or that mixes two PMUs `EINVAL` (`validate_group`). `exclude_user`,
`exclude_kernel` and `exclude_hv` become the U, P and NSH filters;
`exclude_host` counts guests, of which there are none.
An open takes no counter. Every event of a CPU or a task is given one by the
scheduler of the CPU it counts on, and a failed open, a disable or a close
leaves none behind. Disabling, reading, resetting, closing and
`PERF_EVENT_IOC_PERIOD` act on the counter where it is, on another CPU through
a synchronous call. The counter's own 64-bit count has every period, so a
sample adds none. The PMU interrupt has its handler from the first open on
(`arm_pmu.c` requests it when it registers the PMU). It is an ordinary
interrupt, as on Linux unless booted with `irqchip.gicv3_pseudo_nmi=1`: an
overflow while interrupts are masked, which in NARF includes system calls, is
sampled where they are unmasked. Periods, frequencies, the throttle and their
records are those of x86_64 below: any period from 1 to 2^63 - 1 is taken, and
`armpmu_event_set_period` loads a long one in parts. The page of an event that
user space reads is brought up to date after every interrupt, tick or new period
that programmed its counter.
Successful `mmap(2)` commits emit `PERF_RECORD_MMAP` or `MMAP2` for executable
and/or data VMAs selected by `mmap`, `mmap2`, and `mmap_data`, and so does an
`mprotect(2)` for each mapping whose protection it changed
(`perf_event_mmap` in `mprotect_fixup`). The record of a mapping that is not
executable has `MISC_MMAP_DATA`. File mappings
carry the path, device and inode that `/proc/<pid>/maps` has; anonymous mappings
are named `//anon`. With `build_id`, an MMAP2 of an ELF file that has a GNU build
id carries that in their place (`MISC_MMAP_BUILD_ID`). The generation is zero
because the VFS does not version inode
identities. Request-only controls such as `MAP_FIXED` are not leaked as VMA
flags. The ELF loader retains the exact committed PT_LOAD address, rounded
length, file offset, protection, and PIE/interpreter bias until the shared
exec commit emits initial program and interpreter records. The committed
main-stack VMA is emitted as `[stack]`; kernel-private TLS mappings
are not exposed.
Unsupported sample layouts and platforms without a routed PMU overflow IRQ
fail explicitly.
An absent PMU returns `ENOENT`, permitting upstream perf record/top to retry
legacy cycles with software CPU/task clocks. So do a type that is no PMU's and a
software event past `PERF_COUNT_SW_MAX`, since `perf_init_event` ends with it when
no PMU takes an event. Unsupported layouts retain `EOPNOTSUPP`. No event fails
open for lack of a free counter: it multiplexes.

Hardware events are scheduled the way Linux `kernel/events/core.c` schedules
perf contexts. Each event keeps, under its scheduling lock (Linux
`ctx->lock`), the counter it owns on each CPU with its last folded raw value
(`hwc->prev_count`), the CPUs its task context is switched in on, and its
enabled/running intervals (`perf_event_sched.rs`, pure and unit-tested).
Task-scoped x86_64 and aarch64 hardware events are scheduler-attributed: the
switch hook switches the task context in (`perf_event_context_sched_in`), then
schedules its pinned groups and, in the context's rotated order, its flexible
groups (`merge_sched_in`: the first flexible group that cannot get counters
stops further hardware additions and marks the context `rotate_necessary`).
Switch-out folds the final delta (`counter_delta`, modulo the counter width)
and releases every counter (`perf_event_context_sched_out`), so migration
carries the accumulated value while never reusing an origin CPU's MSR identity.
PMU slot allocation, sampling overflow state, and LVT-PC routing are per
logical CPU; the switch-in path installs the shared PMI vector in each
destination CPU before arming its first sampled counter. `pid == -1` events
form the CPU context of their CPU: they hold no counter from open, are scheduled
by that CPU, and multiplex like task events, whether they count or sample.
Rotation is Linux `perf_mux_hrtimer_handler`: one pinned hard-IRQ hrtimer per
CPU, armed when a context on it has a waiting flexible group and ticking every
`perf_event_mux_interval_ms` of its core PMU (`PERF_CPU_HRTIMER`, 1000/HZ = 1 ms,
unless changed) while one does. Each tick schedules the
flexible groups of the CPU context and of the task context switched in there
out, moves the first to the tail (`rotate_ctx`) and schedules them in again,
independently of user-mode returns, so a task running in the kernel also
rotates. The same timer, started with no delay, is how another CPU asks this
one to schedule an event in: an open or an enable publishes the event, drops
every lock, starts the timer of each CPU that has the event's context, or runs
one of its tasks, and waits up to a millisecond until the pass is over
(`perf_install_in_context`, `perf_event_enable`). A task that runs gets an event
opened on it there and then (`perf_task_install`): the open makes every CPU pass
a barrier and then looks at what each runs, so a task that is not found running
sees the event at its next switch in. A CPU that is asked between two tasks looks
again a millisecond later.
The scheduler's hooks, which also make the switch records and load the debug
registers, the software events and the timer find events by context
(`perf_context.rs`), as Linux does in the CPU's `cpuctx` and in
`task->perf_event_ctxp`. Each CPU has a list of its own events and those of its
cgroups, under its own lock. The events that track a task, opened on it or
inherited by it, are in one of 256 lists, by a hash of the task's id, each with
its own lock. A context switch takes the lock of its CPU and of its task, and so
waits only for a CPU that changes or walks the same two; it walks the events of
that task and the cgroup events of that CPU. No occurrence of a software event
is passed over because a lock is taken. An entry holds no reference: an event
leaves the lists, waiting for their locks, before any of it goes, so a hook or
an interrupt never has the last reference to an event and never runs its
destructor. The locks go in the order registry, CPU, task, event; none is taken
in an NMI, and no list's is held while memory is allocated.
What an open, a close, an `mmap`, a fork, an exec, an exit or the sample drain
does goes by the registry of all events (`EventRegistry`), which lists them by
the same contexts under one lock of its own. They walk the events of the task
that made them and those of its CPU. How many a hook walks is bounded by the
events on the task, each of which holds a descriptor and charged memory, and by
the CPU and cgroup events of its CPU, which need `CAP_PERFMON` while
`kernel.perf_event_paranoid > 0`. A task that no event can concern (none tracks
it, by `PERF_TASK_FILTER`, and there is none of a CPU or a cgroup) takes no lock
at all, except when a thread that is not the main one execs.
A CPU that stops folds and gives back every counter first and gets none until it
runs again (`perf_hotplug.rs`, which the kernel calls through
`narf_lib::perf::cpu_down` and `cpu_up`). A CPU that is unplugged, as each
secondary CPU is in a suspend to RAM or to disk, also ends its own events and
those of its cgroups (`perf_event_exit_cpu`): they are off, leave their context
and their group for good, keep their count, and count nothing if they are
enabled again. An event of a PMU that several CPUs share, and with it its group,
goes on at another online one of those, if there is one, with the count and the
times it has (`perf_pmu_migrate_context`). An event of a task counts again as
soon as its task runs, there or elsewhere. The events of the boot CPU only pause.
Suspend-to-idle takes no CPU down, and perf does not see it. An event for a CPU
that is down is `ENODEV`. On
aarch64 the PMU of a CPU that runs again is reset before any event gets a
counter there (`cpu_pm_pmu_notify`, `arm_perf_starting_cpu`).
`time_enabled` advances while the event is enabled and its context is
switched in (for a task event: only while a tracked task runs; a sleep adds
nothing) and `time_running` while it owns a counter (`__perf_update_times`);
inherited descendants running concurrently add their own intervals, as Linux
sums child events. A child inherits a group as `inherit_task_group` says: by the
leader's `inherit`, only as a thread with `inherit_thread`, and not a `sigtrap`
event when the clone clears the signal handlers. All tasks of an inherited event
share it, and it also keeps what each task counted (`TaskCounts`): for a
`PERF_SAMPLE_READ`, which holds the sampled task's own count and so needs
`PERF_SAMPLE_TID` (`EINVAL`), and for the `PERF_RECORD_READ` that a child leaves
after its `PERF_RECORD_EXIT` with `inherit_stat`. When the parent exits its
children go on counting, and the event polls `POLLHUP` with the last of them.
`PERF_EVENT_IOC_RESET` zeroes the count of the event and of its live children;
the times and what exited children counted (`child_count`) stay.
`enable_on_exec`, `inherit`, `PERF_FORMAT_TOTAL_TIME_{ENABLED,RUNNING}` and
`PERF_FORMAT_GROUP` (the leader's times) follow from this. `read(2)` first
folds every counter the event (and, for a group read, each sibling) owns on
another CPU there (`__perf_event_read`). `PERF_EVENT_IOC_DISABLE`, a close and
an exit stop the event's counters on every CPU, with a disabled leader's whole
group, before they return (`__perf_event_disable`, `__perf_remove_from_context`).
If a CPU does not answer, its counter belongs to no event from then on, and its
mux timer gives it back; on aarch64 the counter is free at once, and the next
event that gets it stops it first. A leader's list of siblings holds no reference: a
sibling leaves it before it goes away, so no interrupt drops the last one.
Sampling events carry the exact hardware `period_left` across rotation
and migration; the first overflow after resume reports that shortened period,
then reloads the configured full period.

Other PMUs register with `narf_lib::perf_pmu` once all CPUs are up
(`perf_pmus.rs`, `register_perf_pmus`), and `perf_event_open` finds them by
`attr.type` as `perf_init_event` does; a type that no PMU has is `ENOENT`.
`cpu_clock` and `task_clock` are there on every machine, each with the one
software event of its name.
An event of such a PMU gets its count from a counter that the CPU's scheduling
pass gives it (`extra_sched_in`), like a counting core event. The open refuses
what the PMU's `event_init` does, then for every PMU alike: `exclude_*` that the
PMU cannot honour and an uncore event of a task or a cgroup (`EINVAL`), sampling
without an interrupt (`EOPNOTSUPP`), and a group with events of two PMUs that
compete for counters (`EINVAL`); events of a PMU in the software context join any
group. An exclusive group excludes only others of its own PMU.

`ibs_fetch` and `ibs_op` (`amd/ibs.c`) exist on an AMD CPU whose CPUID has IBS and
whose firmware gave it an interrupt, with the formats and caps of its
capabilities. Each CPU has one unit of each kind and each unit one event at a
time, so events wait for turns on it like others for counters, and a group can
have one of each. They always sample: without a period the event's own MaxCnt is
one. The unit's NMI goes through the same steps as a counter's overflow, so that
frequency, throttle and `PERF_EVENT_IOC_REFRESH` apply. What the unit says of the
sampled instruction goes with the staged sample (`perf_pmu_sample.rs`): its exact
address, which decides the mode of the sample and carries
`PERF_RECORD_MISC_EXACT_IP`, while the call chain stays that of the interrupt; its
memory access for `ADDR`, `PHYS_ADDR`, `DATA_SRC`, `WEIGHT` and `WEIGHT_STRUCT`; and
the registers of `struct perf_ibs_data` for `RAW`, the physical address blanked for
an opener that may not see the kernel. Of a sample by another PMU these say what
`perf_prepare_sample` gives them, `PERF_MEM_NA` for the data source. An op unit
that knows the linear but not the physical address leaves `PHYS_ADDR` to the
lookup of any other sample.
A sample that `swfilt`, `ldlat` or `fetchlat` leaves out counts towards the throttle
and not as a sample.

`PERF_SAMPLE_BRANCH_STACK` needs a CPU PMU that records branches, which among the
supported ones AMD's from Zen 4 on is (`amd/lbr.c`); any other event with it is
`EOPNOTSUPP`. `branch_sample_type` goes through `perf_copy_attr`: an undefined bit or
no branch kind is `EINVAL`, the event's privilege levels apply if it names none,
and branches of the kernel need `perf_allow_kernel` (`EACCES`). Transactions, the
call-stack mode and leaving out flags or cycles are `EOPNOTSUPP` on AMD. The
overflow interrupt reads and filters the records before the sample is staged; the
record has the last branch first, at most `sample_max_stack` of them, after an index
of 0 with `PERF_SAMPLE_BRANCH_HW_INDEX`. A branch whose instruction cannot be read
at that moment is left out, and so are those from kernel modules and compiled BPF
programs.

On x86_64 there is also `msr` (`msr.c`): `tsc`, and of `aperf`, `mperf`, `pperf`,
`smi`, `ptsc`, `irperf` and `cpu_thermal_margin` those that the machine has. It
does not sample and takes no `exclude_*`. The thermal margin's count is what the
register shows at the last look, not a sum.

`power` (`rapl.c`) has the energy counters of the package or die that the CPU's
model has, `power_core` on AMD that of each core. Their events are of a CPU, do not
sample (`EINVAL`), take no `exclude_*`, and count 2^-32 J. `cpumask` names one online
CPU for each package, die or core. The registers have 32 bits and no interrupt, so
a timer of each CPU with such an event looks at them at the interval of
`rapl_timer_ms`, and at least once a minute.

`amd_df`, `amd_l3` (before family 17h `amd_nb` and `amd_l2`) and `amd_umc_<n>`
(`amd/uncore.c`) have the counters of AMD's data fabric, of each last cache, and
with PerfMonV2 of each memory controller in use, as CPUID counts them. An event is
of a CPU, does not sample and takes no `exclude_*`; it is counted by the first
online CPU that reaches the same counters, whichever was asked for (`event->cpu`).
A CPU that does not reach the controller is `ENODEV`, a group with more events than
the PMU has counters `EINVAL`. The timer that `power` has looks at these too, and
sets a memory controller's counter back before it reaches its end. Groups of
different PMUs do not wait for each other's counters. When the CPU that counts is
unplugged, its events go to another one that reaches the same counters
(`amd_uncore_ctx_move`), as do those of `power` and `cstate_*`
(`perf_event_clear_cpumask`).

`cstate_core`, `cstate_pkg` (`cstate_die` with several dies in a package) and
`cstate_module` (`intel/cstate.c`) have the idle-state residencies that an Intel CPU
of the model counts, on the machine itself and not under a hypervisor. The rules
are those of `power`.

On x86_64 the core PMUs come from `pmu_hybrid::topology()`: `cpu` on a
non-hybrid part, `cpu_core` (`PERF_TYPE_RAW`) and `cpu_atom` (its dynamic
type) on a hybrid one. `perf_event_open` routes `PERF_TYPE_HARDWARE` and
`PERF_TYPE_HW_CACHE` configs by the extended type in bits 63:32 and raw
configs by `attr.type` (`perf_init_event`), resolves them through the
`pmu_events` tables (Intel per microarchitecture and core type, AMD per
family), and reports resolution failures as `ENOENT`, `EINVAL` or
`EOPNOTSUPP`. An event bound to a CPU its PMU does not cover is `ENOENT`
(`x86_pmu_event_init`); a group mixing hardware events of two PMUs is
`EINVAL`; an event the counter layer cannot place even on an idle PMU of its
type is `EINVAL` (`validate_event`, checked on a CPU of that PMU; a busy PMU
is not an error). `precise_ip` of a core event is `EOPNOTSUPP` without IBS (NARF
has no PEBS); with it, cycles and micro-ops at the levels 1 and 2 become events of
`ibs_op`, others `ENOENT` (`forward_event_to_ibs`). Software events and the arm64
PMU take any level and sample as ever. The slots and metric events are those of
`cpu_core`, and of `cpu` on an Ice Lake, Sapphire Rapids or Granite Rapids whose
IA32_PERF_CAPABILITIES has PERF_METRICS. A topdown metric
event must not sample and needs a non-sampling `slots` group leader
(`EINVAL`, `intel_pmu_hw_config`). A topdown group reads TOPDOWN.SLOTS and
PERF_METRICS once per fold and adds each event's value relative to the saved
pair (`icl_update_topdown_event`): a read then resets both registers, a
schedule-out saves the pair and the next schedule-in restores it, and enable
or `PERF_EVENT_IOC_RESET` restarts the group from zero. A task event of one
PMU stays INACTIVE while its task runs on the other core type
(`intel_pmu_filter`): `time_enabled` advances, `time_running` does not.
Opening a counting event reserves no counter.
`inherit` extends
that task set at every process or thread clone and removes the child at its
thread-exit callback; concurrently running descendants therefore receive
independent per-CPU slots whose counts feed the original event. Software CPU
and task clocks normalize the architecture's slice and syscall ledgers into
scheduled time, sum every live descendant, and retire each final value before
the exit sweep removes those ledgers, so short-lived threads remain in the
terminal count. Live reads include the current un-folded slice
and syscall span; timer preemption folds the slice and pauses the syscall span
across the off-CPU interval. Frequency mode, the throttle and the refresh budget work in the overflow
interrupt itself (`perf_sample_rate.rs`, Linux `__perf_event_account_interrupt`),
from per-CPU atomics that the scheduling code fills before a counter starts; the
handler refers to no event. An event with a frequency starts with the period 1.
At each overflow less than two ticks after the last, and once a tick
(`perf_event_task_tick`, called from the timer interrupt before the preemption
point), its period goes an eighth of the way to
`count * 10^9 / (nsec * sample_freq)` (`perf_adjust_period`). Nothing else bounds
it: a period may be as short as asked for, because an event that has
`max_samples_per_tick` overflows in a tick is throttled. Its whole group stops
until the next tick, or until its leader is scheduled in again or gets a new
period: its counters, the timers and the counts of its clocks, and its software,
breakpoint and tracepoint events (`perf_hold.rs` for those that read a clock or
what their CPU counts). A clock that children inherit counts on, and so does an
event when a lock that the interrupt only tries is taken. The leader gets a
`PERF_RECORD_THROTTLE` and then a `PERF_RECORD_UNTHROTTLE` (`time`, `id`, `stream_id`, the `sample_id_all`
trailer) in the order of the samples. The tick is `TICK_NSEC`: aarch64, whose
periodic timer is slower, has a pinned hard-IRQ hrtimer for it on each CPU, which
runs from an overflow there to the next tick, and on while an event is throttled
or one with a frequency has a counter there. A tick that comes late does not put
off the next one. `max_samples_per_tick` is
`kernel.perf_event_max_sample_rate` over the tick rate, and
`perf_sample_event_took` lowers both when the overflow interrupts take more of
the CPU than `kernel.perf_cpu_time_max_percent` allows; the drain prints
Linux's line about it. `perf_event_open` refuses a frequency above the limit
with `EINVAL`. `PERF_SAMPLE_PERIOD` reports the period
that caused that overflow, not the next adaptive period.
`PERF_TYPE_TRACEPOINT` takes in `config` the id that tracefs gives an event of
`narf_lib::tracepoint` (another id below 0x1_0000 is `EINVAL`), or one of
`narf-tracing`'s typed events and named probes, whose ids are above and which
the perf tool finds as the PMU `narf_trace`. `PERF_SAMPLE_RAW` holds the record
as the event's `format` file describes it.
Which hits make a sample follows `perf_swevent_event`: none for an event
without a period, each one (with the period 1) for an event that samples its
period and has no frequency, else every `sample_period`th. More than
`max_samples_per_tick` in a tick throttle the event.
`perf_trace_event_perm` decides who may open one: a caller without `CAP_PERFMON`
gets `EPERM` for `PERF_SAMPLE_RAW` while `kernel.perf_event_paranoid` is above
-1, except for the system call events of a task.
`task_events.rs` makes the events of this layer. A system call from user mode
makes `raw_syscalls:sys_enter` and `syscalls:sys_enter_*` after syscall user
dispatch, ptrace and seccomp let it through, and the exit events before the
tracer's exit stop, also when it was skipped. A call that slept and is entered
again to go on is the same call; one that a signal ends returns `-ERESTARTSYS` or
its siblings, and what follows is another call. A new task returns 0 from the
call that made it, and a new program 0 from `execve`. Calls by `int 0x80` have the
raw events alone. `signal:signal_generate` tells what became of each signal that
is sent (`TRACE_SIGNAL_*`), and `signal:signal_deliver` which action is taken.
`task:task_newtask`, `task:task_rename` and `sched:sched_process_fork`, `_exec`,
`_wait`, `_exit` and `_free` follow a task's life. All pids are of the first pid
namespace.
`PERF_EVENT_IOC_SET_FILTER` takes the filter language of
`kernel/trace/trace_events_filter.c` (`EINVAL` for what is no tracepoint, since no
PMU has address filters, `EEXIST` for a second one). `PERF_EVENT_IOC_SET_BPF` attaches a program to the event's
tracepoint: a hit is counted and sampled only if bit 0 is set in what each of
the tracepoint's programs returns for it.
`PERF_EVENT_IOC_QUERY_BPF` lists the programs' ids. A tracepoint event in a group
is on only while the group's leader is. What each task of an event that children
inherit has counted is kept with the place where its hits find the event, until
the task leaves the event (`trace::untrack`).
Linux's kprobe and uprobe PMUs do not exist here, as in a kernel without
`CONFIG_KPROBE_EVENTS` and `CONFIG_UPROBE_EVENTS`.
`sigtrap` sampling requires a task target plus `remove_on_exec`; each overflow
queues SIGTRAP with `TRAP_PERF` and the exact `sig_data`, and
`TRAP_PERF_FLAG_ASYNC` in `si_perf_flags` if the task has SIGTRAP blocked
(`send_sig_perf`).
`exclude_guest` is accepted because NARF never executes nested guest context.
The adapter must not synthesize plausible values for an unavailable hardware
event. The audited command matrix and remaining gaps live in
`observability/PERF_LINUX_COMPAT_AUDIT.md`.

DRM ioctl handling that creates process descriptors remains in the syscall
layer even when request validation and submission are driver-owned.
PRIME HANDLE_TO_FD exports preserve `DRM_RDWR` as the dma-buf's `O_RDWR`
access mode independently of `DRM_CLOEXEC`/`FD_CLOEXEC`. Without `DRM_RDWR`
the exported description is read-only. `F_GETFL`, duplication, and writable
shared mmap use that description's access mode.
VirtIO-GPU
`EXECBUFFER(FENCE_FD_OUT)` reserves a descriptor before submission, installs
a sync-file description backed by the driver's exact asynchronous submission
fence with `FD_CLOEXEC`, and then copies the descriptor number to the ioctl
structure. `FENCE_FD_IN` resolves and type-checks the supplied description
first; same-context/ring dependencies rely on device queue ordering, while
foreign contexts wait responsively with the GPU hang bound. Negative or
non-sync-file descriptors return `EINVAL`, and descriptor-table exhaustion
returns `EMFILE` without submitting work. Installation precedes the final user
copy, matching Linux's observable lifetime if that copy faults.
Device-backed sync-file poll publishes a bounded 1 ms completion-reap deadline
until the fence signals, because the VirtIO control queue has no userspace
waker. Time-backed sync files continue publishing their deadline after expiry
until readiness is observed, preventing a due-between-scan-and-park lost wake.

Linux perf wire definitions are owned by the separate
`narf-linux-perf-uapi` crate, transcribed through `PERF_ATTR_SIZE_VER9` from
Linux `include/uapi/linux/perf_event.h`. Defining a UAPI value does not admit
it: userspace accepts only implemented attribute bits and exact event
backends. Software events count for real: `PERF_COUNT_SW_DUMMY` (specified
zero), `PERF_COUNT_SW_CPU_CLOCK` / `PERF_COUNT_SW_TASK_CLOCK` (scheduler
ledgers), and `PERF_COUNT_SW_PAGE_FAULTS`, `PERF_COUNT_SW_CONTEXT_SWITCHES`,
`PERF_COUNT_SW_CPU_MIGRATIONS`, `PERF_COUNT_SW_PAGE_FAULTS_MIN`,
`PERF_COUNT_SW_PAGE_FAULTS_MAJ`, `PERF_COUNT_SW_ALIGNMENT_FAULTS`,
`PERF_COUNT_SW_CGROUP_SWITCHES` (per-CPU counters in `narf_lib::perf` for
CPU-wide events, direct attribution to task-bound events, and to CPU-wide ones
with `exclude_user` or `exclude_kernel`, through the `note_sw_event` hook — fault
entry for page faults, trap-handler heal sites for minor/major, the switch hook
for context switches, migrations and cgroup switches). A cgroup switch is a context switch between tasks of different
cgroups, counted for the outgoing one; the idle task is in the root, and moving
a task counts nothing (`perf_event_task_sched_out`). A migration is the
scheduler's own: the first switch-in after the task's slice began on another CPU
than the last one counts it, on the new CPU (`perf_event_task_migrate`). All
seven sample too (§3.1).
A minor or major fault is counted once demand paging has resolved it, with the
registers and the address of the fault (`mm_account_fault`): the task keeps them
meanwhile, since the resolution may sleep and end on another CPU
(`perf_event::with_fault`). So `exclude_user` and `exclude_kernel` hold for it,
and its sample has both.
`PERF_COUNT_SW_EMULATION_FAULTS` has
no countable source (no instruction-emulation path in the tree) and
`PERF_COUNT_SW_BPF_OUTPUT` is a sink, not a counter; both open and stay 0.
Hardware events require a real programmable PMU. Task-scoped events follow
scheduler execution across CPUs; per-CPU events count on their named CPU.

### 3.2 Shared file-mapping lifetime

A successful file/device-backed `MAP_SHARED` mapping retains an
`TcbArc<dyn FileOps>` independently of the descriptor table. Closing the fd does
not invalidate mapped frames. The owner reference is keyed by a stable
address-space incarnation rather than PID: a real fork copies the bucket,
`CLONE_VM` processes share it without duplication, and task migration is
irrelevant. It mirrors `MAP_FIXED` region splitting and is released by
`munmap(2)` or at the end of `exit_mmap`, with the address space's last user,
after leaf invalidation. An operation only puts the owner rows it takes off
aside while it holds its locks, and lets go of them (`remove_vma`: the file, a
driver's buffer, a perf ring) after it released them and before it returns
(`mapped_file::release_retired`). `munmap` and `mremap` make the room for them
before they change memory (`ENOMEM`). The rows of a bucket are in the order of
their addresses and in blocks, since `vm.max_map_count` mappings may be files,
and what looks at many of them takes the lock for one at a time or copies them
into room made before (lib spec §3.1). An `exec` leaves the unmapping of the old
image to a worker, unless it maps something that a driver takes back. This
registry lives in userspace compatibility code so address-space regions do not
gain a filesystem dependency.

Fork clones this VMA-level owner bucket through memory's fork hook before the
parent VMA transaction is released. A concurrent `munmap` therefore cannot
drop the final backing `Arc` between the child's memory snapshot and owner
publication. `MAP_SHARED|MAP_ANONYMOUS`, vVAR, huge shared mappings, and
kernel-owned rings do not probe per-frame owner registries; mappings whose
cache, shmem, or device owner maintains alias counts carry the separate
`EXTERNAL_REFS` provenance bit and retain/release only those frames.

When `FileOps::mmap_lifetime` returns a per-object owner, the same registry
retains it beside the file reference and clones it across fork and VMA splits.
This permits a multiplexed device such as DRM to remove a closed GEM handle
and quiesce its host resource immediately while deferring DMA-page reuse until
the final mapping disappears.

A `MAP_PRIVATE` mapping of a file whose `FileOps::mmap_private_pfn` returns
`Some` is a read-only private PFN mapping (Linux `remap_pfn_range` into a VMA
without `VM_MAYWRITE`/`VM_MAYEXEC`, as `xe_oa_mmap` builds). After
`validate_mmap`, `sys_mmap` refuses with ENODEV a provider whose request or
`mmap_max_prot` admits write or exec, then maps the `mmap_backing` frames as a
borrowed `SHARED | LOCK_EXEMPT` region with the same owner row (file plus
lifetime) as a shared device mapping; nothing is copied through `read`. The
owner row records the flags and keeps them across splits and moves:

- `mremap` returns EINVAL for `MREMAP_DONTUNMAP` and for an `old_len` of 0 (a
  private duplicate). Growth returns EFAULT (`VM_DONTEXPAND`). Shrinking and
  same-size moves proceed, as in `check_prep_vma`.
- The mapping is `VM_IO | VM_PFNMAP | VM_DONTDUMP`, as `remap_pfn_range`
  makes it, and with `dont_copy` `VM_DONTCOPY` (see below).
- mprotect stays bounded by `mmap_max_prot` (EACCES). A shared futex on it
  is EFAULT (`get_futex_key`'s `get_user_pages_fast` fails on `VM_PFNMAP`).

The driver's VMA flags are an owner-row field (`MappingOwner::vm_flags`, a
`narf_filesystem::MmapVmFlags`), recorded at `mmap` and kept across splits and
moves: a private PFN mapping is `VM_IO | VM_PFNMAP | VM_DONTEXPAND |
VM_DONTDUMP` and takes `VM_DONTCOPY` from `PrivatePfnMap::dont_copy`, a shared
device mapping takes them all from `FileOps::mmap_vm_flags(offset)` (perf
rings set them all, as Linux `perf_mmap` and its `remap_pfn_range` do), and
every other mapping leaves them clear. `VM_DONTEXPAND` and `VM_PFNMAP` give a
shared mapping the same `mremap` refusals as a private PFN one. `VM_DONTDUMP`
and `VM_IO` make the core dump's PT_LOAD for the mapping carry no bytes,
whatever `coredump_filter` says (`vma_dump_size`). `/proc/<pid>/smaps` prints
the flags (`pf io dc de dd`, and `sr rr hg nh` from the `madvise` bits an
unsplittable row keeps), and keeps `sd` on a `VM_PFNMAP` mapping that
`clear_refs` skipped.

`VM_IO | VM_PFNMAP` rows refuse `get_user_pages`, as `check_vma_flags` does.
Remote access stops at their first page: ptrace's PEEK/POKE and
`/proc/<pid>/mem` give `EIO` when nothing moved and `process_vm_readv`/`writev`
`EFAULT` (the memory crate's `access_remote` refuses every `SHARED |
LOCK_EXEMPT` region whose frames are not RAM, which these are); `vmsplice`
cannot pin their pages (`EFAULT`); a shared futex is `EFAULT` while a private
one needs no page; `MADV_POPULATE_READ`/`WRITE` is `EINVAL` there. A
`VM_PFNMAP` row also makes `MADV_DONTNEED`, `MADV_DONTNEED_LOCKED`, `MADV_FREE`,
`MADV_COLD` and `MADV_PAGEOUT` `EINVAL` (`madvise_dontneed_free_valid_vma`,
`can_madv_lru_vma`) after the VMAs before it were acted on. `mlock` succeeds
and leaves them unlocked and uncharged (`VM_SPECIAL`: `LOCK_EXEMPT`).
`move_pages` reports `-ENOENT` for their pages and refuses to move them with
`-EFAULT`, not counted as a failed migration (`do_pages_stat_array`,
`vma_migratable`).

Unsplittable mappings. A row with `no_split` (a driver `vm_ops->may_split`
that refuses every address, Linux `perf_mmap_may_split`) is never cut in two.
`mapped_file::unsplittable_cuts` names the rows an operation on a range would
cut (the one its start falls strictly inside, then its end's), and each
operation refuses as Linux's VMA walk does, with `EINVAL` and nothing changed
past the refusal: `munmap`, a destructive `MAP_FIXED` `mmap` (before the new
mapping's driver is asked for anything) and `shmat(SHM_REMAP)` refuse any cut;
`mremap` refuses a `MREMAP_FIXED` target that cuts one, a shrink whose freed
tail does, and a move of part of one; `mprotect` and `pkey_mprotect` change
the range up to such a row, then refuse it if its protection or key would
change (after its own `EACCES` checks) and otherwise leave it whole and go
on; `madvise`'s flag-changing advice (`MADV_NORMAL`, `MADV_SEQUENTIAL`,
`MADV_RANDOM`, `MADV_HUGEPAGE`, `MADV_NOHUGEPAGE`) is kept on the row
(`MappingOwner::madvise`) so that only a change to part of one is refused,
ahead of any hole's `ENOMEM`; `mbind` binds the range up to a row whose policy
would change (a strict `EIO` still wins); `mseal` seals the range up to an
unsealed one. Linux asks and splits under one `mmap_write_lock`; here each
check runs where nothing can put a `no_split` row in the range between it
and the change. `munmap`, `shmat(SHM_REMAP)`, `mremap`, `mbind` and `mseal`
check under the VMA transaction they change in, and a destructive `MAP_FIXED`
`mmap` checks again under the transaction it publishes in, since it prepares
the new backing between the two. `mprotect` cannot hold the transaction,
which the address space takes inside each change (with the check of
`RegionPerms::may`), so it holds
`mapped_file::with_unsplittable_lock` (a per-address-space lock ordered after
a SysV mapping transaction and before the VMA transaction) from its check to
its last change; every publication of a `no_split` row (an `mmap` of a file
whose `mmap_vm_flags` set it) and every `mremap` that may move one take that
lock around their VMA transaction. A destructive `MAP_FIXED` holds the
address space's SysV mapping transaction, a spinlock, only around its
publication and the SysV attachment punch it commits, never while its backing
is prepared (`mmap_shared_backing` may sleep: perf's takes the event's
`mmap_mutex`; a huge backing is allocated and zeroed).

Memory's fork hook withholds a `dont_copy` owner row, and with it the
mapping's lifetime owner, from the child and records the range. Every `clone_for_fork` caller that publishes a child
(`sys_fork`, non-`CLONE_VM` clone) calls
`mapped_file::finish_fork_address_space` before the child can run. It punches
those ranges from the child's region copy, as `dup_mmap` clears the VMA; the
punch frees no borrowed frame. A failure refuses the fork with ENOMEM, and a
child dropped first discards its record.

Generic filesystem mappings that cannot expose page-cache frames retain one
canonical fallback page per filesystem device, anchored file identity and offset, plus an
exact clean-byte snapshot: the bytes last read from, or written to, the file.
A page is dirty when it differs from its snapshot. Writeback writes each
changed canonical page once even when it has overlapping aliases, and advances
the snapshot to the bytes it WROTE — never to the page as it stands when the
write completes — so a store that lands while the page is being written is
still owed to the file. Clean pages perform no filesystem write; the comparison
is byte-exact rather than hash-based so collision cannot suppress persistence.
Filesystem device identity namespaces retained anchors and generation counters:
a different filesystem cannot reuse idle pages when an anchor address is recycled.

**Writeback of shared file pages** follows Linux: the store changes a page of
the file cache and nothing else, and the data reaches the file later, from
whoever's job that is.

- *Ownership.* A dirty page belongs to its FILE, not to the address space that
  stored to it. Every file with a mapped or unwritten cached page has one cache
  entry, and the entry holds the file open. The last `munmap`, the last
  `close`, an `execve` and the death of every process that mapped the file
  therefore leave a dirty page in the cache, listed as idle-dirty, until it is
  written; the entry — and its hold on the file — goes when the file has no
  mapped and no unwritten page left. A page is written through an open whose
  descriptor was open for writing when a mapping of it reached the page (the
  first open of a file may be read-only, and on 9p or FUSE could not commit it).
- *Never discarded.* A dirty page is not discarded by cache retirement, by a
  publication losing a race, or by retention-cap eviction, which reclaims
  clean idle pages only. It leaves the cache written, truncated away, or
  dropped after repeated write failure (below). A dirty idle page whose
  generation a filesystem can no longer vouch for is adopted as canonical by
  the next publication rather than replaced by a stale read of the file.
- *Recorded state, not comparison, on every path but writeback.* A page
  records whether a mapping that can store to the file — a shared mapping
  of a descriptor open for writing, Linux `VM_SHARED | VM_MAYWRITE` — has
  held it since it was last known clean. Fault, `mmap`, `munmap` and
  teardown consult that bit; none of them compares a page's bytes or walks
  the cache. A page no such mapping has held is clean by record: its last
  unmap lists it as idle-clean (or frees it), writeback never visits it,
  and a read of the file skips it. A page one has held is listed for
  writeback at its last unmap, and only writeback — outside every lock, a
  batch at a time — compares it, writes it if it differs, and marks it
  known clean again.
- *What bounds the cache.* Mapped pages are bounded by the mappings that
  hold them. Idle-clean pages are kept for reuse on a list capped at 1,024
  pages; listing one past the cap evicts one other from the list, so
  eviction is O(victims) and independent of the cache's size. Pages
  waiting for writeback are not capped by eviction — they are the only
  copy of their data — but by the dirtier throttle below; past it,
  `mmap` of a writable shared file mapping and `munmap` wait for the
  flusher.
- *Nothing is written at `munmap`, `execve`, `exit` or a fatal signal*, and
  none of them waits for the filesystem (`zap_pte_range` only moves the PTE
  dirty bit to the folio). Address-space teardown runs wherever the last
  reference drops — the executor thread, for an exit — and does no I/O at all.
  A `fork` child inherits its parent's mappings and costs nothing for them
  when it exits or execs.
- *Who writes.* One kernel task, the flusher (`wb_workfn`), woken every 5 s
  (`dirty_writeback_centisecs`) or by a kick from `munmap`, teardown or a
  throttled dirtier. Each pass writes every idle-dirty page — it can change no
  further and is memory the cache cannot release until it is clean — and every
  still-mapped page that has been dirty for 30 s (`dirty_expire_centisecs`).
  `fsync`/`fdatasync` write the whole file's dirty pages first, whoever
  dirtied them, then call the filesystem's own fsync; `msync(MS_SYNC)` does
  the same for the file range each VMA covers; `sync`, `syncfs` (every file on
  the descriptor's device), an unmount and the forced power-off's emergency sync write every
  file's, including files nothing has open any more. The flusher is an
  ordinary task that may run on any CPU; it exists from the first writable
  shared file mapping, or from the first time reclaim meets dirty pages,
  until no user task is left and nothing unmapped is
  waiting for writeback, and teardown restarts it when pages were left.
  Oldest unwritten store with no sync: an unmapped page is written by the
  next pass (at most 5 s); a still-mapped page by the first pass after it
  has been seen dirty for 30 s (about 40 s from the store, Linux about 35 s,
  because the clock starts when a pass first sees the page, not at the
  store), longer when more writable mapped pages exist than one pass's
  16,384-page sweep covers. When reclaim meets dirty pages alone, a mapped page does
  not wait for its 30 s. Reclaim unmaps the oldest pages itself, here and in a
  filesystem's own cache, except those of a locked mapping, and frees the clean ones.
- *One batch.* Every writer runs the same engine. Per batch it takes the
  file's writeback lock; pins up to 256 pages (1 MiB) under the cache lock
  without comparing or copying anything; with the cache lock released
  compares each with its snapshot and copies the dirty ones, joining
  neighbours; writes each run of neighbours with ONE filesystem operation,
  clamped to the file's current size; then installs the written bytes as the
  new snapshots and unpins. A clean page between two dirty runs is not
  written to bridge them: its snapshot is the last content the cache saw,
  not proof of what the file holds, and rewriting it could put stale bytes
  over newer ones. Between batches the file lock is released and there is a
  scheduling point in every context: the flusher returns to the executor,
  and a syscall (`fsync`, `msync`, `sync`) yields its CPU to the tasks
  queued behind it and reports an RCU quiescent state (`cond_resched`). A
  filesystem whose writes complete inside one poll would otherwise turn a
  long flush into one uninterrupted run. The mapped-page sweep examines at
  most 16,384 pages per pass and resumes where it stopped.
- *Size changes.* `ftruncate`, `truncate`, `O_TRUNC` and `fallocate` take the
  same per-file lock around the filesystem operation and the invalidation that
  follows (Linux `invalidate_lock`, and the writeback wait in
  `truncate_inode_pages_range`): cached pages past the new EOF are dropped,
  dirty or not, and the tail of the page the EOF falls in is zeroed;
  `PUNCH_HOLE`/`ZERO_RANGE` zero the range in the cache; `COLLAPSE_RANGE`/
  `INSERT_RANGE` write the file's dirty pages out first, then take every
  page from the offset on out of every mapping and drop it
  (`unmap_mapping_range`, `truncate_pagecache_range`). Bytes a mapping stored past EOF in the last page
  never become file data: writeback writes that page only up to EOF and
  clears the tail (`folio_zero_segment`), and a `write(2)` starting past EOF,
  `ftruncate` up and `fallocate` first clear what a mapping stored between
  the old EOF and the new end (`pagecache_isize_extended`); bytes a
  `write(2)` put there are kept. A batch therefore completes before a size change
  starts or begins after its invalidation, and can neither write a page the
  truncate discarded nor extend the file again. Bytes past the EOF the
  filesystem reports are never written; an unmapped page that owes only such
  bytes for three passes running is dropped — not on first sight, because a
  reported size can lag a write that has just extended the file.
- *`write(2)`.* `write`/`writev`/`pwrite64`/`pwritev*` write and report to
  the cache as one operation under the file's writeback lock, when the file
  has a cache entry (Linux `inode_lock` across `generic_perform_write`): no
  batch of the file runs between the filesystem write and the cache update,
  so the bytes join each overlapped page and its snapshot together and file,
  page and snapshot agree on the last writer. The wait for the lock is
  killable like the write itself; a killed write finishes, lock and report
  included, in the background. An AIO `io_submit` PWRITE/PWRITEV is the same
  operation. The out-of-lock transfers — the `copy_file_range` fallback and
  the `sendfile`/`splice` sink — fold their bytes in afterwards with a stamp
  taken before the write: the bytes join the snapshot unless a batch held or wrote
  the page after the stamp, in which case the page is left dirty and is
  written again; and while such a write is in flight, a batch that completes
  does not settle a page it wrote (call it clean, list it for reuse, free it)
  until no stamp older than that batch is still alive, so the write always
  finds the page to report to. A stamp newer than a page's last batch does
  not hold the page, so a writer that never pauses cannot keep it unsettled.
  All of this applies only to an object that can have cached pages. A
  stream (pipe, FIFO), a socket and an anon-inode file (eventfd, timerfd,
  signalfd, epoll and the like) cannot: Linux gives none of them an
  `address_space` that `generic_perform_write` serves. A write to one
  registers no stamp, counts no content change and takes neither the
  writeback lock nor the cache lock (`mapped_file::holds_file_pages`).
- *Lock order.* The file's writeback lock (an async mutex) is outermost:
  `write(2)`, a writeback batch, and the size changes take it before the
  filesystem's own locks and before the cache lock; nothing that holds a
  filesystem lock or the cache lock takes it. The cache lock is taken before
  the in-flight-stamp lock. Memory's VMA and shared-mapping transactions may
  be held when the cache lock is taken (the release hooks); nothing drops a
  file reference under them — an entry that may hold a file's last
  reference is parked and dropped at the next point that holds no lock
  (`munmap`, teardown, the flusher, every sync).
- *Coherence.* `read`/`pread64`/`readv`/`preadv*`, kernel AIO reads, a
  private file fault, an eager private mapping and the `execve` image reads
  take, for every cached page in range, the bytes that differ from its
  snapshot, so they see a `MAP_SHARED` store that has not been written back.
  Each samples a writeback epoch before its filesystem read; a page a batch
  wrote after that epoch is copied whole, since the filesystem may have
  returned the bytes from before that write and the page no longer differs
  from its snapshot to say so. A second `MAP_SHARED` mapping gets the same
  page. `sendfile`/`splice` and `copy_file_range` write the source's (and
  the latter also the destination's) dirty pages out before they start.
- *`mprotect`.* A `MAP_SHARED` file mapping whose descriptor was not open for
  writing cannot be given `PROT_WRITE` (EACCES; Linux clears `VM_MAYWRITE`
  on it), so no store can land in a page writeback never looks at.
- *Bounded dirty memory.* Idle-dirty pages are counted. Above an eighth of
  memory a task creating a writable shared file mapping, or returning from
  `munmap`, waits killably for the flusher (`balance_dirty_pages`), for at
  most two seconds per call. Teardown and the flusher never enter that wait.
  Exit, fork and `execve` create no dirty page, so they need no throttle.
- *Errors.* No unwritten page is dropped on a timer. A transient error
  (ENOSPC, EDQUOT, ENOMEM, EAGAIN) keeps the page dirty and the file is
  retried after a back-off of 1, 2, 4 … up to 12 passes, logged once per run
  of failures (Linux `redirty_page_for_writepage`). Any other error is hard:
  the page is marked clean with the bytes that were attempted, as btrfs
  `extent_writepage` leaves a folio after `-EIO` — its dirty bit already
  cleared by `folio_clear_dirty_for_io`, writeback ended with the error set
  on the mapping, the data still in the page cache. Either way the error is
  recorded on the file and reported once, with its own errno, by the next
  `fsync`/`msync`; a failed write in `fsync`/`msync` itself is that call's
  result. No memory for a batch is ENOMEM from `fsync`/`msync`, never
  success with pages unwritten; the pages stay dirty. `syncfs` returns a
  mapped page's write failure on its filesystem (`sb->s_wb_err`).
- *Unmount.* `umount` writes the dirty pages of that filesystem's files
  (by device number; every file when the filesystem reports none), is
  EBUSY while one of them is still mapped (a mapping holds the mount), and
  after a successful non-lazy unmount drops every cached page and entry of
  that filesystem, logging pages that could not be written — Linux evicts
  the inodes after `sync_filesystem` whatever it returned. A lazy detach
  leaves the filesystem alive for its users, with its cached pages.

`LINUX-GAP`s of this design, with the intended fix:

- What is recorded is that a page MAY be dirty (a writable mapping held it);
  that it IS dirty is still found by comparison, in writeback only: a 4 KiB
  compare for every page of a writable shared mapping the sweep visits, and
  a second copy of every cached page. The store itself should be recorded,
  from the page tables: map a clean shared file page read-only even in a
  writable mapping, mark it dirty in the write fault
  (`page_mkwrite`/`folio_mark_dirty`), and write-protect it again when
  writeback starts (`folio_clear_dirty_for_io` → `page_mkclean`). That needs
  a write-protect and a write-notify fault for `SHARED | EXTERNAL_REFS`
  regions in `memory/` — a per-PTE permission below the VMA's, a fault hook
  that upgrades it, and a way for the cache to write-protect every alias of
  a frame (the reverse map this change adds finds the address spaces) —
  after which a clean page costs nothing and the snapshot goes away.
- `mtime`/`ctime` move when writeback writes the page, not at the first store
  (Linux `file_update_time` from `page_mkwrite`). Fixed by the same fault.
- A background write error is reported to the first `fsync`/`msync` caller of
  the file, not once to every open file description (`errseq_t` keeps a
  cursor per `struct file`).
- The out-of-lock write paths (`copy_file_range` fallback,
  `sendfile`/`splice` sink) are not ordered against a batch, a truncate or a
  hole punch of the same file. Their bytes are never lost (a racing batch's
  older image is rewritten by the next pass), but the file may hold the
  older bytes until then, and a race against a truncate or punch of pages
  one of them maps can leave such a page holding the loser's bytes while it
  counts as clean. The fix is taking the file lock there too, once those
  paths stop holding other locks across their write.
- The cache's index inserts (`BTreeMap`/`BTreeSet`, a file entry's `Arc`)
  abort on allocation failure: the allocator offers no fallible insert.
  Every other allocation on the writeback path is reserved fallibly before
  a batch pins anything.
- `syncfs`/`umount` find a filesystem's files by device number; a
  filesystem that reports device 0 cannot be told apart, so `umount` of one
  writes every file and drops none.

Unlocked generic `MAP_SHARED` publication is lazy like Linux
`generic_file_mmap`: it publishes empty Region and writeback prefixes rather
than allocating one absent slot per virtual page, then resolves a
generation-valid canonical fallback page on first access. Missing tail entries
have FILE_DEMAND absent-page semantics; both prefixes grow fallibly only
through a touched page. The fault path drops the per-address-space owner lock
before filesystem I/O, then revalidates the owner and records writeback backing
before returning the retained page to the memory fault transaction.
`MAP_LOCKED` and blocking `MAP_POPULATE` preserve eager backing; `MAP_NONBLOCK`
suppresses prefaulting. Shared mremap slices and transfers only the materialized
writeback prefix, so an untouched grown or relocated tail remains allocation
free.

Private generic file faults use the same owner transaction but never enter the
shared fallback-page cache and never retain a file-owned frame. Filesystem I/O
runs only after the page-scoped memory ticket and Region prefix are reserved;
publication either transfers the fresh frame to the live private VMA or frees
it after cancellation. A block-backed read may park the own-stack task from
the page-fault continuation; the scheduler runs the executor IRQ-enabled while
preserving the interrupt-gate continuation's masked state.

Files which advertise `supports_mmap_fault` bypass the generic copy cache:
each fault aliases the filesystem's own page-cache folio. The filesystem
fault answer has already acquired the external alias reference that memory
releases on failed publication, `munmap`, replacement, or address-space
teardown. `msync(MS_SYNC)` drives the mapped file's `fsync`, which writes
dirty direct folios before returning. On shrink, the filesystem calls the
installed truncation bridge. Every mapping-owner row is enrolled in its
file's reverse map (Linux `address_space->i_mmap`): the bridge visits only
the address spaces that map the file and, under VMA → shared-owner ordering,
unmaps every complete page beyond the new EOF before the filesystem can
evict that folio. A file nobody maps — every `open(O_TRUNC)` of an ordinary
file — is decided by one atomic load: no address space is looked at and no
lock is taken. The partial EOF page remains aliased and is zeroed by the
filesystem.

`LINUX-GAP`: a mapper's VMA transaction is an interrupts-off spinlock held
for the whole of each VMA operation in that address space (`memory/`), so a
truncate of a file still waits, spinning, for a mapper that is in the
middle of a long `munmap` or population. Linux takes `i_mmap_rwsem` and the
page-table locks, which no VMA operation holds across unbounded work.

The equivalent internal bridge for `AF_NETLINK`/`NETLINK_NETFILTER` accepts
only a live `NetfilterAdminHandle` whose immutable namespace id equals the
socket creator's network namespace. It rejects other netlink protocols,
cross-namespace replay, revoked handles, and insufficient operation rights;
no raw capability slot crosses the Linux socket ABI.
A socket without such a handle goes by capabilities: each datagram needs
CAP_NET_ADMIN over the socket's network namespace from its opener and its
sender, listings included, and is one `EPERM` otherwise (`nfnetlink_rcv`,
`netlink_net_capable`).

A UDP datagram to an address of the host itself goes from socket to socket
without a packet on `lo`, but meets the netfilter hooks that the packet would
(`udp_passes_loopback` of `narf-net`): dropped on its way out, the send is
`EPERM`; dropped on its way in, it is lost and the send succeeds.

A TCP connect to a listener of the same host joins the two sockets only when the
netfilter hooks let the handshake through as it would pass `lo`
(`loopback_handshake_passes`). Otherwise the socket is connecting, as if nobody
answered: `EINPROGRESS` where it does not block, and `ETIMEDOUT` in the end.

`SO_ORIGINAL_DST` (80) of `SOL_IP` says where the first segment of a connection went,
as connection tracking has it, whatever its destination became
(`socket/original_dst.rs`, `getorigdst`), and of `SOL_IPV6` for an IPv6 connection
(`ipv6_getorigdst`). An AF_INET6 socket with an IPv4 connection asks `SOL_IP` and gets
a `sockaddr_in`. Neither UDP nor any other protocol but TCP and SCTP has the option
(`ENOPROTOOPT`); `EINVAL` when `optlen` does not hold the whole address, which is left
as it was; `ENOENT` when the connection is not tracked. Both ends of a connection
within the host have the address of the end that accepted, while its namespace tracks
connections of that family.

AF_INET and AF_NETLINK sockets retain the creator's network-namespace object,
not only its numeric id. Accepted sockets inherit that same object.
Task exit removes the task-table reference, while namespace fds and sockets
keep the namespace live; kernel network teardown runs only after the final
reference closes. Per-namespace IPv4 loopback TCP/UDP delivery uses
namespace-keyed endpoint tables, so identical loopback endpoints coexist and
cannot exchange traffic across namespaces.

A connected TCP socket has both names (`inet_getname`/`inet6_getname`).
For a connection on the kernel TCP stack `getsockname`, `getpeername` and
the address `accept(2)` returns are the TCB's four-tuple
(`tcp_stack::endpoints`/`endpoints6`). A loopback connect keeps a bound
address and port, otherwise takes the route's source (127.0.0.1 for 127/8,
else the local destination itself; an unspecified destination is loopback)
and a port of `ip_local_port_range` (`EADDRNOTAVAIL` when none is free). That
port may serve connections to different destinations at once, and is never one
that a `bind` took. The accepted
socket carries the mirror image. The local port stays reserved until the
socket is released or its connection ends (a failed connect,
`connect(AF_UNSPEC)`). A port and an address that `bind` named are kept beyond
that (`SOCK_BINDPORT_LOCK`, `SOCK_BINDADDR_LOCK`).

`socket/tcp_port.rs` holds the TCP ports that sockets of either family are bound
to. `bind` is `EADDRINUSE` when another socket has the port, an address that
overlaps and a compatible device, unless both set `SO_REUSEPORT`
and have one uid, or both set `SO_REUSEADDR` and the other one does not listen
(`inet_bind_conflict`). Two addresses overlap when a packet can come to both
(`inet_rcv_saddr_equal`, `BindAddr::overlaps` in `socket/inet_port.rs`), for
which an AF_INET6 socket is an IPv4 one on a v4-mapped address, and one of
either family on `::` without `IPV6_V6ONLY`. A socket that was on `::` and has
an IPv6 peer keeps AF_INET ones off `0.0.0.0` still (`LOOPBACK4_IPV6`). With
`IP_BIND_ADDRESS_NO_PORT`, `bind` to port 0 takes the address alone, and
`connect` or `listen` the port. Connections count like sockets that do not
listen, for as long as they have the port: the ones a closed listener has
accepted, the ones `connect` gave a port, and those in TIME-WAIT, whose uid no
longer matters. `listen` asks for the port once more by the same rule
(`inet_csk_listen_start`): it is `EADDRINUSE` when another socket that shares
the port by `SO_REUSEADDR` listens already, or after `shutdown` while a
connection that the socket accepted is open and does not set `SO_REUSEADDR`.

`/proc/sys/net/ipv4/{ip_local_port_range, ip_local_reserved_ports,
ip_unprivileged_port_start, ip_autobind_reuse}` (`local_port_files.rs`) are
`net.*` sysctls with a value for each network namespace (`net_sysctl.rs`, 0644,
owned by root of the user namespace that owns it). Bounds that are out of order
or reach below `ip_unprivileged_port_start` are `EINVAL`, and so is a start
above the range's lower bound. A port below the start needs
`CAP_NET_BIND_SERVICE` over the socket's network namespace (`EACCES`). The range
and the reserved ports govern every port the kernel picks for a TCP, UDP, SCTP,
DCCP or MPTCP socket of either family (`narf_net::local_ports`), and
`IP_LOCAL_PORT_RANGE` narrows it for one socket.

`/proc/sys/net/ipv4/tcp_*` and `somaxconn`, `txrehash`, `txq_reselection_ms`,
`tstamp_allow_data` and `bypass_prot_mem` of `/proc/sys/net/core` (`tcp_sysctl.rs`) are
such sysctls too, over `narf_lib::sysctl::tcp`, but `tcp_mem` and `tcp_max_orphans`,
which the machine has once. Each takes what Linux's `proc_handler` for it takes, by
`proc_get_long`; anything else is `EINVAL`. `tcp_congestion_control` is `ENOENT` for
an algorithm that there is not. `tcp_available_congestion_control`,
`tcp_ehash_entries` and, outside the initial namespace,
`tcp_allowed_congestion_control` are 0444, for root too
(`net_sysctl::Writers`, `EACCES`). An algorithm that the latter does not name takes
`CAP_NET_ADMIN` over the socket's network namespace (`TCP_CONGESTION`, `EPERM`). A
TCP socket starts with the buffers, the congestion control and the `SO_TXREHASH`
(also for -1) of its namespace, and
`TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `TCP_SYNCNT`, `TCP_LINGER2`,
`TCP_RTO_MAX_MS` and `TCP_RTO_MIN_US` read as its sysctls until they are set.

A followed pathname permission probe of `/proc/<pid>/ns/<flavour>` resolves
the retained nsfs object, rather than treating its rendered
`<flavour>:[inode]` text as an ordinary symlink target. `AT_SYMLINK_NOFOLLOW`
continues to operate on the procfs symlink itself. This lets service managers
use `access("/proc/self/ns/net", F_OK)` as the Linux namespace-support probe
before creating a private network namespace.

Two AF_INET stream sockets can bind and listen on the same wildcard address
and port when `SO_BINDTODEVICE` names distinct interfaces. Each listener
accepts connections arriving on its own interface. An unrestricted bind
overlaps both device reservations. The same holds for AF_INET6 stream sockets,
whether bound before or after `listen`. Of AF_INET6 stream sockets that all set
`SO_REUSEADDR`, any number binds one port while none listens, and then one can
listen. An IPv6 connection to `::1` arrives on
`lo`, and one to another address of this host on the interface that has the
address; a client bound to a different interface has no route there
(`ENETUNREACH`), and without a listener for it the connection is
`ECONNREFUSED`.

An AF_INET6 stream or datagram socket binds to an address of this host only
(`EADDRNOTAVAIL`, unless `IPV6_FREEBIND` or `IPV6_TRANSPARENT` is set; a
datagram socket also to a multicast one). `connect`
keeps the bound address and port and uses the routes of the bound interface. A
link-local address in `bind` or `connect` needs an interface: a nonzero
`sin6_scope_id` binds the socket to it, and with none, or in `connect` with
another than the socket is bound to, the call is `EINVAL`. A tentative address
cannot be bound yet. After a failed `connect` or `connect(AF_UNSPEC)` an AF_INET
or AF_INET6 stream socket is still bound to what `bind` gave it. `getsockname`,
`getpeername` and `accept` report that interface as the `sin6_scope_id` of a
link-local address. `SO_BINDTODEVICE` on a connection to another host moves it
to that interface.

An AF_INET6 stream socket also carries IPv4 (`socket/inet_connect.rs`). `connect`
to `::ffff:a.b.c.d` opens an IPv4 connection as an AF_INET socket does
(`tcp_v6_connect`, `ipv6_mapped`): the packets, the routes, the netfilter hooks
and the port that it takes are IPv4's, and a bound v4-mapped address is its
source. With `IPV6_V6ONLY`, which a bind to an IPv6 address sets, it is
`ENETUNREACH`; from a v4-mapped address to an IPv6 one it is `EAFNOSUPPORT`, and
to `::` it goes to 127.0.0.1. A listener on `::` without `IPV6_V6ONLY` takes IPv4
connections too, from this host and from others, and one on a v4-mapped address
those to that address (`tcp_v6_mapped_child`). Of the listeners on one address an
AF_INET one takes an IPv4 connection before an AF_INET6 one, and one on the
address before one on any (`compute_score`). The accepted socket has the family
of its listener, whatever that of the connecting one; `accept`, `getsockname`,
`getpeername`, `/proc/net/tcp6` and `sock_diag` give the addresses of an AF_INET6
socket v4-mapped. Both list the ends of a connection within the host as those of
any other, in the state that `TCP_INFO` gives (`socket/tcp_diag.rs`).

Two stream sockets share a port, for AF_INET and AF_INET6 alike, when they are
bound to distinct interfaces, when both have `SO_REUSEPORT` and one uid
(`sk_uid`), or when both have `SO_REUSEADDR` and the other one does not listen
(`inet_bind_conflict`, `socket/tcp_port.rs`). The options count as they are
at the time of the test, for both sockets. A port that the kernel picks is shared
with none of them (`inet_csk_find_open_port`). `listen` asks again: `EADDRINUSE`
when another socket began to listen on the port since the bind
(`inet_csk_listen_start`); the socket stays bound. A connect within the host takes
its port first and then looks for its listener as a SYN of another host does
(`narf_net::reuseport`). `socket/reuseport.rs` keeps the `SO_REUSEPORT` group of a
TCP or UDP socket and its place in the chain. `SO_ATTACH_REUSEPORT_CBPF` and
`SO_ATTACH_REUSEPORT_EBPF` (a `BPF_PROG_TYPE_SOCKET_FILTER`) give the group a
program and `SO_DETACH_REUSEPORT_BPF` takes it away, with the errnos of
`reuseport_attach_prog` and `reuseport_detach_prog`. A listener
holds one connection more than its backlog (`sk_acceptq_is_full`), those of other
hosts and those of this one together (`narf_net::tcp::backlog`). The SYN of a further
connect within the host is dropped, and the socket is in `SYN_SENT` with a TCB of the
stack whose timer sends the SYN again (`socket/syn_wait.rs`, `ConnectOptions::on_syn`): a
blocking `connect` waits, a non-blocking one is `EINPROGRESS`, `TCP_SYNCNT` ends both with
`ETIMEDOUT`. Each SYN looks for a listener anew. One that finds none is refused, one that
finds a full queue counts as `ListenOverflows` and `ListenDrops`, and for one that finds
room the socket gets the two rings of a connection within the host in place of its TCB,
with the epoll registrations that this had (`Readiness::move_persistent`).
The window of an end begins as what its receive buffer gives, 64 KiB by default, and grows up
to half of `tcp_rmem[2]` while its reader takes more in each round trip, unless `SO_RCVBUF`
was set or `tcp_moderate_rcvbuf` is 0 (`socket/tcp_window.rs`, `tcp_rcv_space_adjust`).
`TCP_WINDOW_CLAMP` lowers it. The ring takes as much, and never less than 64 KiB: past a
smaller window that is what waits in the send buffer of the other end. The segments that are
counted hold half of the largest window at most.
The first send to an end that has closed the connection succeeds and brings a reset,
which is `EPIPE` (`socket/loopback_end.rs`). Once both ends have sent a FIN, or one a
reset, `getpeername` is `ENOTCONN`. The end that sent the first FIN is in TIME-WAIT then, or
in FIN-WAIT-2 while its socket is closed and the other end is open: the listings have it
without a socket, and it holds its port as one with another host does
(`SocketFile::left_within_host`, `narf_net::tcp::tw`). A socket that lets go of its connection with
connect(2) to AF_UNSPEC has an `ECONNRESET` itself (`tcp_disconnect`), until a call takes
it or the next connect.
With `TCP_DEFER_ACCEPT` the listener's end of such a connection is half-open at
first (`socket/accept_queue.rs`), as with one from elsewhere (`narf_net::tcp::defer`):
the client is connected, and `accept` returns the connection when data or a FIN has
come, in that order, or when the timeouts that the option stands for are over. Until
then it counts against the SYN queue, with the half-open ones of other hosts. An
overflow drops the SYN of any connection within the host or, with SYN cookies, has
it accepted at once. Data does not establish a connection while the accept queue is
full: `accept` does when it has made room, or with `net.ipv4.tcp_abort_on_overflow` the
connection is reset. Each time that there is none counts as `ListenOverflows` and
`ListenDrops`, and after as many timeouts as a SYN-ACK is sent again (`TCP_SYNCNT`,
`tcp_synack_retries`, `SynAckTimer`) the listener forgets the connection: a client whose
data nobody took is reset then, another one when it sends some. One that waits counts as young until its first timeout, and
`/proc/net/tcp` shows it as `SYN_RECV`. If the listener closes first, the client learns
of that when it sends. One that its client resets is gone, and `accept` does not return
it.
An end of a connection within the host that closes with unread data or an `SO_LINGER`
of 0 seconds, or disconnects (`connect` to AF_UNSPEC), resets it, and so does a listener
that stops, for the connections it has not accepted. The other end then has the error of
`tcp_reset` (`RingBuf::reset_peer`): `ECONNRESET`, or `EPIPE` after a FIN. The first call
that comes upon it returns it, once: a receive after the data that came before the reset,
a send or `SO_ERROR` at once. Until then `poll` has `POLLERR`.

The TCP socket-option compatibility surface validates and round-trips Linux
`TCP_SYNCNT`, `TCP_LINGER2`, `TCP_DEFER_ACCEPT`, `TCP_WINDOW_CLAMP`,
`TCP_THIN_LINEAR_TIMEOUTS`, `TCP_THIN_DUPACK`, `TCP_FASTOPEN_NO_COOKIE`,
`TCP_NOTSENT_LOWAT`, `TCP_INQ`, and `TCP_TX_DELAY`; ordinary TCP sockets report
zero for `TCP_IS_MPTCP`. Unknown protocol options return `ENOPROTOOPT` and are
never accepted without effect.
`getsockopt(TCP_INFO)` returns the current Linux UAPI `struct tcp_info` size,
honors short-buffer truncation, and fills transport metrics from the live TCB,
with the segments and bytes that it sent and received, and its losses and timeouts
(`narf_net::tcp::traffic`). The time since data was sent or came in last counts from
when the connection opened if there was none, and without a connection from the start of
the clock (`tcp_jiffies32` less 0).
`narf_net::tcp::delivery` has the delivery rate, by a mark on each segment that is sent
(`tcp_rate_gen`), and the times for which the connection was busy, or limited by the
peer's window or by the send buffer (`tcp_chrono_start`). A socket without a connection
shows what one begins with (`tcp_init_sock`). A listener has the number of
connections that wait for `accept` in `tcpi_unacked` and its backlog, as `listen` limited
it, in `tcpi_sacked`. The ends of a connection within the host have what they counted
(`narf_net::tcp::within_host::End::info`): the segments and bytes sent and received, the
times since the last ones, what is not acknowledged or not sent yet, the windows and the
round trip of the handshake. No segment is lost and few are on the way, so that the
congestion window stays what it is at first. `tcpi_snd_mss`, which is what `TCP_MAXSEG`
reads there too, is the least of the MTU of `lo` and the `TCP_MAXSEG` of both sockets, at
most half of the window. The delivery rate is that of what was acknowledged, for which an ACK
is taken to need the round trip of the handshake (`tcp_rate_gen`). The end was busy while
something waited to be sent or acknowledged, and limited by the window while the other one
had no room (`tcp_chrono_start`). There is no send buffer, and so no time for which one was
full. An end whose socket has chosen BBR runs its model for `INET_DIAG_BBRINFO`
(`End::set_congestion_control`).
TCP options configured before a wired `connect` or `listen` are applied when
the TCB is created. Accepted sockets inherit the listener's option state and
apply the transport-effective values to the accepted child TCB.
The pre-connect `TCP_SYNCNT` value is passed into active-open TCB creation.
`TCP_NOTSENT_LOWAT`, `TCP_DEFER_ACCEPT`, `TCP_WINDOW_CLAMP`, and
`TCP_THIN_LINEAR_TIMEOUTS` are forwarded to live TCBs and control write
backpressure, accept readiness, the largest window offered, and RTO backoff
respectively. A connection reads its own `TCP_WINDOW_CLAMP`, which is at most its
receive buffer; one that is opened later starts with it and with `SO_RCVBUF`, so
that its SYN offers no more. `TCP_THIN_DUPACK` matches current Linux as an
accepted no-op that reads back zero.

The TCP socket-option compatibility surface validates and round-trips Linux
`TCP_SYNCNT`, `TCP_LINGER2`, `TCP_DEFER_ACCEPT`, `TCP_WINDOW_CLAMP`,
`TCP_THIN_LINEAR_TIMEOUTS`, `TCP_THIN_DUPACK`, `TCP_FASTOPEN_NO_COOKIE`,
`TCP_NOTSENT_LOWAT`, `TCP_INQ`, and `TCP_TX_DELAY`; ordinary TCP sockets report
zero for `TCP_IS_MPTCP`. Unsupported options return Linux's option-specific
errno rather than succeeding silently.

SCTP, DCCP and MPTCP endpoints (`socket/alt.rs` over `narf_net::alt_proto`)
have their (address, port) names in the socket's network namespace, and reach
local addresses of that namespace only: any other destination is
`ENETUNREACH`, a local one without a listener `ECONNREFUSED`. AF_VSOCK has one
set of names for all namespaces whose `net.vsock.ns_mode` is "global", and one
of its own for each "local" one. A new namespace gets the `child_ns_mode` of the
one it was made from, which can be set once (`EBUSY`), and to "global" from a
"global" one only (`EPERM`); it is written in the namespace itself, a `net.*`
sysctl like `ip_local_port_range`. AF_VSOCK ports below 1024 need
CAP_NET_BIND_SERVICE (`EACCES`).

An AF_INET6 one of SCTP, DCCP or MPTCP on `::` takes connections over IPv4 too
unless `IPV6_V6ONLY` is set, opens them to v4-mapped addresses, and has v4-mapped
names for them (`socket/alt_addr.rs`, `alt_proto::place`). Who shares a port is as for
TCP (`inet_rcv_saddr_equal`); for SCTP 0.0.0.0 is any address to an AF_INET6 socket
(`sctp_inet6_cmp_addr`). DCCP and MPTCP take and refuse addresses as TCP does, and
have the address of the connection as their own afterwards. SCTP keeps the one it was
bound to, takes a `sockaddr_in` on an AF_INET6 socket that is not IPv6-only, and
says `EINVAL` of every sockaddr that it cannot use (`sctp_sockaddr_af`,
`sctp_verify_addr`). The name of a peer stays when the peer closes.

What waits at a receiver is limited. An MPTCP stream holds half of the
receiver's `SO_RCVBUF` and the sender's `SO_SNDBUF`; an AF_VSOCK stream the
smaller `SO_VM_SOCKETS_BUFFER_SIZE` of its ends, at most 256 KiB
(`VSOCK_DEFAULT_BUFFER_SIZE`). A send queues what fits, and a blocking `send`,
`sendmsg`, `write` or `writev` waits for the rest. An AF_VSOCK `SOCK_SEQPACKET`
message is queued whole when there is any room, and is `EMSGSIZE` above that
size; a receive gets one message and drops what does not fit. An SCTP or DCCP message is in
the send buffer of its sender until the receiver has room for it; a send waits,
or returns `EAGAIN`, while that buffer is full, and is `EMSGSIZE` for a message
over `SO_SNDBUF`. `POLL_OUT` shows whether there is room. AF_VSOCK datagrams are
at most `VMCI_MAX_DG_PAYLOAD_SIZE` long and are dropped at a receiver whose
`SO_RCVBUF` is full. When the sender of a message closes, the receive buffer
takes it if it has room, and it is dropped otherwise; what the peer of a
connection sent stays.

A listener holds one connection more than its backlog. The next one is
`ECONNRESET` for AF_VSOCK, `ECONNREFUSED` for SCTP and `EAGAIN` for DCCP and
MPTCP. A socket that does not ask for a port gets one that nobody has.

AF_INET `SOCK_DGRAM` with `IPPROTO_ICMP` is a distinct unprivileged echo
endpoint rather than a UDP or raw-ICMP alias (`socket/ping.rs`). bind(2) names its
echo identifier as the port, or its first connect or send gives it one
(`ping_get_port`); it is the `sin_port` of the local address. `sendto` accepts Echo Request datagrams, derives the wire
identifier and checksum from that socket, and routes through the ICMP echo
path; Echo Replies that carry the identifier are returned as datagrams with
their peer address, and dropped while the unread ones fill `SO_RCVBUF`. When
no identifier is free, bind(2) is `EADDRINUSE` and connect(2) and the send
calls are `EAGAIN`. `MSG_PEEK`, readiness (`POLLIN` once a reply is queued and `POLLOUT`
while live), `FIONREAD`, connect/disconnect, and shutdown use the same durable
per-socket state. Other ICMP types and `listen`/`accept` are unsupported.
A disconnect gives back an address and an identifier that bind(2) did not name.

AF_INET6 `SOCK_DGRAM` with `IPPROTO_ICMPV6` is the same over IPv6
(`net/ipv6/ping.c`), and shares its identifiers with AF_INET. It is an IPv6-only
socket. bind(2) takes `::` and addresses of this host, a link-local one with its
scope; a group or a v4-mapped address is `EINVAL`. A send takes an Echo Request or
Extended Echo Request of code 0 to an IPv6 address, else `EINVAL`. The messages of
`ip6_datagram_send_ctl` count, but for a source and extension headers. A request to an
address of this host is answered before the send returns. `/proc/net/icmp` and
`/proc/net/icmp6` list the sockets with an identifier. `SO_REUSEADDR` is on at first
for ping and raw sockets (`INET_PROTOSW_REUSE`).

AF_INET `SOCK_DGRAM` (UDP) follows Linux `net/ipv4/{af_inet,udp,
datagram}.c` (`userspace/src/socket/inet_dgram.rs` cites each errno):
- `bind` requires a 16-byte `sockaddr_in` (`EINVAL`), `AF_INET` or
  `AF_UNSPEC`+`INADDR_ANY` (`EAFNOSUPPORT`), and a local, broadcast,
  multicast or wildcard address (`EADDRNOTAVAIL`); a second bind is `EINVAL`.
  Port 0 allocates a port of `ip_local_port_range`, searched from a random one
  (`udp_lib_get_port`), that no socket has whose address and device overlap,
  whatever options would let two share a port that both name.
  Bindings conflict (`EADDRINUSE`) when
  their addresses overlap (`INADDR_ANY` overlaps everything) and their
  devices are compatible, unless both set `SO_REUSEADDR`, or both set
  `SO_REUSEPORT` with one uid.
- `connect` and `sendto` autobind an unbound socket (exhaustion is `EAGAIN`).
  `connect` fixes an unbound local address to the route's source and makes
  the socket receive only from its peer; datagrams already queued stay
  queued. `connect(AF_UNSPEC)` disconnects, releasing an autobound port and a
  route-chosen address and clearing `SO_BINDTODEVICE`, including on a fresh
  socket with no binding to release. A bound `getsockopt(SO_BINDTODEVICE)`
  requires an `IFNAMSIZ` output buffer (`EINVAL` when short), returns the
  NUL-terminated name, and reports length zero once unbound.
  `setsockopt(SO_BINDTODEVICE)` truncates to `IFNAMSIZ - 1`, stops at the
  first NUL, resolves synthetic `lo` as ifindex 1, and returns `ENODEV` for
  any other name that cannot be resolved.
- `sendto` errors, in order: `EMSGSIZE` (`len > 0xFFFF`), `EOPNOTSUPP`
  (`MSG_OOB`), `EINVAL` (short address or port 0), `EAFNOSUPPORT`,
  `EDESTADDRREQ` (no destination, unconnected), `ENETUNREACH`, `EACCES`
  (broadcast without `SO_BROADCAST`), `EMSGSIZE` (payload > 65507), a pending
  socket error, `EPIPE` after `SHUT_WR` (no `SIGPIPE`). A broadcast is also
  delivered to every matching local listener.
- The checksum of a datagram of more than 76 bytes from another host is looked at when it is
  read (`socket/udp_rcv.rs`); until then it waits and is charged as any other. `recvmsg`, with
  `MSG_PEEK` too, drops wrong ones and gives the next that is right (`udp_recvmsg`,
  `udpv6_recvmsg`). So do `SIOCINQ` and, for a socket without `O_NONBLOCK`, `poll`
  (`first_packet_length`), which count them for UDP of IPv4. For a socket with a filter it is
  looked at on arrival. One without a checksum over IPv6 is for a socket with
  `UDP_NO_CHECK6_RX` (`UdpSum::Missing`).
- A UDP socket counts the datagrams that it drops: for a full `SO_RCVBUF`, its filter or a
  wrong checksum (`udp_drops_inc`). A raw one counts those for a full `SO_RCVBUF` and over
  IPv6 for a wrong checksum (`sk_drops_inc`), a raw ICMPv6 one in
  `narf_net::ipv6::icmp6_sock` (`SocketFile::all_drops`). `/proc/net/udp`, `udp6`, `raw` and
  `raw6`, `SO_MEMINFO` and, for UDP, sock_diag show how many, and with `SO_RXQ_OVFL` a datagram has a control message with the number of
  those dropped before it, if there were any.
- Receive-side socket selection is `__udp4_lib_lookup`: exact-address sockets
  before wildcard ones, connected sockets only for their peer and outranking
  unconnected ones, device-bound sockets only for their device, ties to the
  newest binding, `SO_REUSEPORT` groups split by flow. A full `SO_RCVBUF`
  drops the arriving datagram.
- `recv` supports `MSG_PEEK`, `MSG_TRUNC` (and sets it in `msg_flags`), and
  `MSG_DONTWAIT`; `MSG_ERRQUEUE` reads the error queue (`ip_recv_error`:
  ICMP errors with the payload they quote, local errors and timestamp reports),
  `EAGAIN` when it is empty. An empty queue is `EAGAIN` even when unbound, and `0` after
  `SHUT_RD`. A connected socket whose datagram reaches no local socket gets
  `ECONNREFUSED` once, from the next `recv`/`send`/`SO_ERROR`, and polls
  `POLLERR`. A soft ICMP error (host or network unreachable, time exceeded)
  reaches only a socket with `IP_RECVERR` / `IPV6_RECVERR`
  (`__udp4_lib_err`, `__udp6_lib_err`), and reading an error from the error
  queue makes the next one there the pending one (`sock_dequeue_err_skb`).
  With an ICMP error come the control messages that the socket asked for, about the
  packet of the error (`SocketFile::recv_error_cmsgs`): timestamps, `IPV6_PKTINFO`,
  `IPV6_HOPLIMIT`, `IPV6_TCLASS` and `IPV6_ORIGDSTADDR`, or over IPv4 `IP_PKTINFO`,
  `IP_TTL`, `IP_TOS` and `IP_ORIGDSTADDR`, and `IP_RECVERR` or `IPV6_RECVERR` last.
  `IP_RECVERR_RFC4884` puts where the extensions of the error begin into `ee_data`. A
  local error has none of them.
- An IPv6 message that is too long for one packet leaves a local error with the length
  that would do (`SocketFile::ip6_too_long`, `ipv6_local_error`), and with
  `IPV6_DONTFRAG` and `IPV6_RECVPATHMTU` the next receive returns 0 and an
  `IPV6_PATHMTU` message (`ipv6_recv_rxpmtu`).
- Raw and ping sockets hear of ICMP errors about what they sent (`socket/raw_err.rs`:
  `raw_err`, `ping_err`, `rawv6_err`): each with `IP_RECVERR` / `IPV6_RECVERR`, a
  connected one without of the hard ones. The entry holds the ICMP message, for
  `IP_HDRINCL` the whole packet; a ping socket is told of a source quench and a redirect
  as `EREMOTEIO`. A pending error is reported by the next send or receive and by
  `POLLERR`.
- An ICMP error that ends the handshake of a TCP socket is in its error queue too,
  whatever `IP_RECVERR` says, with the segment from its TCP header on (`opening4`,
  `opening6`; `tcp_v4_err`, `tcp_v6_err`), and so is that nobody answers for the next
  hop. To read it there takes it out of `SO_ERROR`.
- `IP_PKTOPTIONS` and `IPV6_2292PKTOPTIONS` of a stream socket are control messages in
  the buffer of `getsockopt` for what it asked to receive (`socket/pkt_options.rs`):
  with IPv4 how the segment arrived that opened an accepted connection, with IPv6 also
  what the last segment in order had, and its whole packet if that had extension headers
  or a flow label that the socket asked for (`narf_net::tcp::pkt_options`,
  `tcp_v6_do_rcv`), first the SYN. A connection that the socket opened begins with no
  device and a TTL of 1. Other sockets have `ENOPROTOOPT`.
- `shutdown` with an invalid `how` is `EINVAL`, and on an unconnected socket
  sets the bits but returns `ENOTCONN`. `listen`/`accept` are `EOPNOTSUPP`.
  `getsockname` on an unbound socket is `0.0.0.0:0`. Addresses are returned
  as full 16-byte `sockaddr_in`. `SO_PROTOCOL` for protocol 0 is
  `IPPROTO_UDP`.

AF_INET6 registers `SOCK_DGRAM` with protocol zero or `IPPROTO_UDP`; opening
one must not return `EAFNOSUPPORT` and thereby falsely advertise an IPv4-only
host to libc resolver probes. Native IPv6 datagram endpoints retain 128-bit
local and peer addresses, namespace-scoped bind tables, wildcard/exact
receive selection, connected-peer filtering, message boundaries,
`MSG_PEEK`/`MSG_TRUNC`, shutdown state, and Linux bind/connect/send address
validation. `::1` delivery uses this same endpoint table. IPv4-mapped address
and wildcard arbitration is controlled explicitly by `IPV6_V6ONLY`; it must
not arise from truncating an IPv6 address into the IPv4 table. The
`sin6_scope_id` supplied for a scoped peer is retained by connect/getpeername,
reported on received datagrams, and used as the outbound interface selector.
`IPV6_V6ONLY` requires a full integer option and may be changed only before
the socket owns a local port, matching `do_ipv6_setsockopt`'s `inet_num`
guard; connected stream sockets and raw sockets have one too. A new AF_INET6
socket has the value of `/proc/sys/net/ipv6/bindv6only` in its network namespace
(`inet6_create`), which starts with 0, and a
`bind` to an address that is neither `::` nor v4-mapped sets the option
(`__inet6_bind`). A datagram bind
reads the option, and looks whether the socket is bound, with
`INET6_DGRAM_BOUND` locked, and stores the port before it unlocks. The option is
checked and stored with that lock and `state` held, so neither comes in the
middle of the other. A connect autobinds first, and then checks the option
against a mapped peer. V6ONLY rejects a mapped bind with `EINVAL`, mapped
connect/send with `ENETUNREACH`, and a connect to an AF_INET address with
`EAFNOSUPPORT`.

`IP_MTU`, `IPV6_MTU` and `IPV6_PATHMTU` show the MTU of the route from a connected
socket to its peer (`SocketFile::dst_mtu`): of `lo` for an address of this host, for a
v4-mapped peer that of IPv4, for a TCP connection the one its segments go by. A socket
without a peer has none (`ENOTCONN`). An ICMP error about the size of a datagram changes it
(`narf_net::ip_pmtu`); `IP_PMTUDISC_DONT` is not told of the error. A new socket has
`IP_PMTUDISC_DONT` where `net.ipv4.ip_no_pmtu_disc` is not 0, else `IP_PMTUDISC_WANT`.

Without V6ONLY an AF_INET6 datagram socket carries IPv4 as an AF_INET one does.
It receives IPv4 datagrams, from this host and from others, on `::` and on a
v4-mapped address, and reports the peer as `::ffff:a.b.c.d`. `connect`, `sendto`
and `sendmsg` to a v4-mapped address or with an AF_INET `sockaddr` go the way of
an AF_INET socket (`udp_sendmsg4`, `ip4_datagram_route`): its routes, options
(`IP_TOS`, `IP_TTL`, `IP_MULTICAST_*`), control messages (`IP_PKTINFO`,
`IP_TTL`, `IP_TOS`), errors and in-host delivery. `IPV6_PKTINFO` names the
source then only as a v4-mapped address (`EINVAL`, `ip_cmsg_send`). What a
socket sends over IPv4 is from an address of this host, whether the socket is
bound to it or `IP_PKTINFO` names it (`ENETUNREACH`,
`ip_route_output_key_hash_rcu`), unless it has `IP_TRANSPARENT`; over IPv6
`IPV6_PKTINFO` names one of this host's, an anycast address too (`EINVAL`,
`ip6_datagram_send_ctl`), unless it may bind any. An AF_UNSPEC address counts as none, and `::` is this
host, 127.0.0.1 for a socket bound to a v4-mapped address, which reaches no IPv6
one (`EAFNOSUPPORT`). `socket/udp_demux.rs` decides for both families who gets a
datagram: the socket on its address before one on any, and of those a connected
one, one bound to the interface, an AF_INET one and one with `SO_INCOMING_CPU` for
this CPU first (`compute_score`), and the newest of equal ones. A packet for a socket
with a peer, UDP or TCP, sets that option to its CPU. A `SO_REUSEPORT`
group, the sockets of one uid, shares the flows, or goes by its program. A
connect that gives a socket its address takes it out of its group
(`udp_lib_rehash`). A datagram to
an IPv4 group or broadcast address goes to every matching socket of both
families (`__udp4_lib_mcast_deliver`), and an ICMP error to the one that would
get the answer.

With an IPv4 datagram `recvmsg` on an AF_INET6 socket gives `IPV6_PKTINFO` with
the v4-mapped destination, if asked for, and then the IPv4 control messages that
the socket asked for with its `IPPROTO_IP` options, but not `IPV6_HOPLIMIT`,
`IPV6_TCLASS`, `IPV6_FLOWINFO` and `IPV6_ORIGDSTADDR`, which come with IPv6 ones
(`udpv6_recvmsg`). `IPV6_FLOWINFO` has the traffic class and the flow label as they are in
the header, for a packet that has one of them. A raw IPv6 socket of IPPROTO_RAW with
`IPV6_ROUTER_ALERT` gets, whole, each packet that a router is to pass on and whose Router
Alert option has that value (`ip6_call_ra_chain`), of its device if it is bound to one and
of its own namespace if it has `IPV6_ROUTER_ALERT_ISOLATE`; the packet is not passed on.
A raw IPv4 socket with `IP_ROUTER_ALERT` gets those of its own protocol so
(`ip_call_ra_chain`). For a packet with options, `recvmsg` gives them as `IP_RECVOPTS`, and as
`IP_RETOPTS` those to set for an answer; if there can be none, it sets `MSG_CTRUNC`
(`ip_cmsg_recv_retopts`). An error about an IPv4 datagram, which the socket asks for
with `IP_RECVERR`, is an `IPV6_RECVERR` message with v4-mapped addresses
(`ipv6_recv_error`). A raw IPv6 socket gets what is behind all headers of the packets of
its protocol (`raw6_local_deliver`). It carries no IPv4 (`EADDRNOTAVAIL` from `bind`).

The `SOL_IP` and `SOL_IPV6` control messages of `sendmsg` count for the one
message of a datagram, raw or ping socket (`socket/send_ctl.rs`). They are read
once it is known where the message goes, those of the other version not at all.
Over IPv4 (`ip_cmsg_send`): `IP_TTL`, `IP_TOS`, which is its priority too,
`IP_PKTINFO`, `IP_RETOPTS` and `IP_PROTOCOL`. Over IPv6
(`ip6_datagram_send_ctl`): `IPV6_HOPLIMIT`, `IPV6_TCLASS`, `IPV6_DONTFRAG`,
`IPV6_FLOWINFO`, `IPV6_PKTINFO`, and the extension headers `IPV6_HOPOPTS`,
`IPV6_DSTOPTS`, `IPV6_RTHDRDSTOPTS` and `IPV6_RTHDR` of type 2, which need
CAP_NET_RAW (`EPERM`) but for the last; the RFC 2292 names do as well. Another
length, a value out of range, hop-by-hop options twice or an unknown message is
`EINVAL`. `SO_MARK` as a message is the mark of the send and needs CAP_NET_RAW or
CAP_NET_ADMIN.

With `MSG_CONFIRM` such a socket says that the other end has answered
(`dst_confirm_neigh`, `socket/confirm.rs`): the neighbour on the way there is known to be
there, as if it had said so itself, once the message is sent. `MSG_PROBE` looks up the way
and gives its error, but sends nothing and returns the length; with `MSG_CONFIRM` it
confirms the neighbour. Of a datagram that is put together with `MSG_MORE` or `UDP_CORK`
the flags of the first part count.

`IP_OPTIONS` gives every packet of such a socket options (`narf_net::ip_options`:
checked, `EINVAL`, and compiled as `ip_options_compile`), and the options with the
names of the extension headers give it those (`ipv6_set_opt_hdr`), unless a message
of the send has its own. The segments of a stream socket have its extension headers
(`narf_net::tcp::ext_headers`), and an accepted socket has those of its listener.
`IPV6_2292PKTOPTIONS` sets all of them at once from the messages in its value, at most 64 KiB
(`ipv6_datagram_send_ctl`), and an empty value takes them away. A stream socket checks `IP_OPTIONS` and
reads them back, and its segments have none. With
`IPV6_FLOWINFO_SEND` the flow label is that of the `sockaddr` of the send or of the
connect, for TCP too. A packet that is not bound to a device leaves by that of
`IPV6_PKTINFO`, then by `IPV6_MULTICAST_IF` or `IPV6_UNICAST_IF`.

An AF_INET6 socket stays one for good: `IPV6_ADDRFORM` is `ENOPROTOOPT`, to set and
to get, as in Linux 7.4 (`do_ipv6_setsockopt`).

An AF_INET6 socket that is no TCP socket joins multicast groups of a device
(`IPV6_ADD_MEMBERSHIP`, `MCAST_JOIN_GROUP`) and may name the sources that it
excludes there (`MCAST_BLOCK_SOURCE`) or those alone that it wants
(`MCAST_JOIN_SOURCE_GROUP`), or set and read all at once (`MCAST_MSFILTER`, a
`struct group_filter`): at most `net.ipv6.mld_max_msf`, and as many as its option
memory has room for. The last wanted source that goes, or a filter that wants
nobody, leaves the group. A datagram reaches the socket only from a source that it
hears (`inet6_mc_check`), and the device only one that some socket there hears.
`IPV6_JOIN_ANYCAST`, of a TCP socket too, shares an address of a subnet of the
host, or any on a router, and needs CAP_NET_ADMIN over the network namespace.
All of it ends with the socket, and an accepted connection has none of what its
listener joined (`socket/sockopt/mcast6.rs`).

The IPv4 groups of a socket are kept the same way, at most
`net.ipv4.igmp_max_memberships` with `igmp_max_msf` sources each, by the options
that name a device by its address (`IP_ADD_MEMBERSHIP`, `IP_BLOCK_SOURCE`,
`IP_ADD_SOURCE_MEMBERSHIP`, `IP_MSFILTER`) and by the `MCAST_*` options of level
IP. A datagram or raw socket hears a group that it has not joined on the device
while `IP_MULTICAST_ALL` is set (`ip_mc_sf_allow`, `socket/sockopt/mcast4.rs`).

IPv4 and IPv6 UDP bindings share one atomic port reservation space
(`socket/inet_port.rs`). This mirrors Linux's `udp_v4_get_port` and
`udp_v6_get_port` convergence on `udp_lib_get_port` and its primary
`udp_hslot::lock`: an IPv4 wildcard conflicts with a non-V6ONLY IPv6 wildcard,
while a V6ONLY reservation remains independent. Sockets that both set
`SO_REUSEADDR`, or both `SO_REUSEPORT` with one uid, or that are bound to
different interfaces share a port (`udp_lib_lport_inuse`), by the options that
they have at the time of the test. The uid is the one of the socket (`sk_uid`).
NARF's family demux lock may nest the reservation lock, but the reservation
layer never enters either family table, providing a fixed lock order without an
IPv4/IPv6 ABBA path.

**Lock order of a socket.** `lock_sock` of Linux is two spinlocks here. A
socket's `state` (what it is bound and connected to, its queues) is taken
before its `options` (what `setsockopt` stored), never with `options` held.
The bound UDP sockets of a family (`INET_DGRAM_BOUND`, `INET6_DGRAM_BOUND`)
come before both; TCP's listeners, and then its bind records, come after
`state` and before `options`, as the UDP port reservations do. A path that needs one lock after the other lets
go of the first. An option that goes by the connection, such as `TCP_INFO`,
`IP_MTU`, `IPV6_V6ONLY` or `TCP_WINDOW_CLAMP` with 0, looks at `state` first and
keeps it until the value is read or stored, so that no `connect` or `listen`
comes in between. An option that a TCB has a copy of is stored in `options`
first; then `state` is locked and the TCB that it names, if any, gets what
`options` says (`SocketFile::update_tcb`). A connect keeps `state` locked from
the copy of the options until the TCB is in it, so an option set meanwhile is in
that copy or finds the TCB. A listener's TCB gets its options the same way. A
kTLS context's transmit side is taken before its receive side.

`AF_INET/SOCK_RAW` transmits what the caller gives as the payload of an IPv4 packet of the
socket's protocol, whatever that is, on the selected IPv4 route. A raw UDP
probe supplies its own ports, length and checksum and can select its hop
limit with `IP_TTL`. With `IP_HDRINCL`
the caller supplies the IPv4 header, its protocol and its options, as always with
`IPPROTO_RAW`. Each matching raw socket
in the receiving network namespace obtains the complete IPv4 datagram with
the IPv4 header, filtered by protocol, bound address, connected peer and
bound device. A matching UDP datagram socket also receives the payload
after UDP validates the transport header.
An ICMP_FILTER mask can block selected ICMP types. An attached classic BPF
program sees the IPv4 header at offset zero and its return value limits the
bytes queued. A local ping delivers both Echo Request and Echo Reply to an
unfiltered receiver. Raw socket creation
requires `CAP_NET_RAW` in the network namespace's owning user namespace.

AF_INET6 registers `SOCK_RAW` with `IPPROTO_ICMPV6` (58) and other raw protocols;
opening one requires `CAP_NET_RAW` authority and must not return `EAFNOSUPPORT`.
The port in the local name of a raw socket is its protocol (`inet_create`).
The port of a destination is the protocol of the message, 0 for that of the socket. Only an
`IPPROTO_RAW` socket may name another one, else it is `EINVAL` (`rawv6_sendmsg`).
`IPV6_CHECKSUM` (`socket/raw6_options.rs`, `do_rawv6_setsockopt`) names the place of a checksum
over the message and the pseudo-header: the kernel puts it into what the socket sends, and
drops a packet for it whose checksum is wrong. It is on at 4 for mobility headers, and at 2
for ICMPv6, where only the level `IPPROTO_RAW` moves it or, with -1, takes it away
(`icmp6_sock::set_checks`). With `IPV6_HDRINCL`, which `IPPROTO_RAW` sockets have
from the start, a message begins with its own IPv6 header and is sent as it is to the address
of the send, up to the MTU of the device (`rawv6_send_hdrinc`,
`narf_net::ipv6::raw::send_whole`).
Those of other protocols than ICMPv6 send their payload in an IPv6 packet of the protocol,
without a checksum of the kernel's, and get what comes in for it from other hosts
(`narf_net::ipv6::raw`) and from this one, each matching socket its copy
(`inet6_raw::deliver`). A socket filter of a raw socket sees each packet, ICMPv6 too,
from its transport header on before it is queued, and says how much of it is kept
(`Icmp6Rx::kept_by`).
Native IPv6 raw sockets retain 128-bit local and peer addresses, link-local /
scope-id routing, and Linux RFC 3542 input filtering via `setsockopt`/`getsockopt`
with `IPPROTO_ICMPV6` level and `ICMP6_FILTER` (256-bit type mask where bit 0
passes and 1 blocks). Inbound ICMPv6 messages deliver via `narf_net::ipv6::icmp6_sock`
to the sockets of the network namespace they arrived in, with per-socket durable
readiness cells for poll and epoll. Each message carries its ingress
ifindex and IPv6 hop limit (`icmp6_sock::on_rx_on`); `recvfrom` gives
a link-local source that ifindex as `sin6_scope_id` (`rawv6_recvmsg`), and
`recvmsg` reports IPV6_PKTINFO (destination, ifindex) and IPV6_HOPLIMIT when
requested, as `ip6_datagram_recv_ctl` does — what NetworkManager's ndisc
(libndp) needs to attribute a Router Advertisement to its device.

A netlink socket hears the multicasts of its own network namespace. With
`NETLINK_LISTEN_ALL_NSID`, which needs CAP_NET_BROADCAST over that namespace
(`EPERM`), it also hears those of every namespace that its own has an id for and that
its opener has CAP_NET_BROADCAST over (`do_one_broadcast`). `recvmsg(2)` then tells
the id in a `SOL_NETLINK` control message of that type; a message of the own
namespace has none, unless the namespace has an id for itself. Route, generic, XFRM,
netfilter and user messages are covered, and the kernel's uevents: one about something that has
no network namespace comes once for each namespace that the initial user namespace
owns.

A message to the kernel on a NETLINK_KOBJECT_UEVENT socket is a uevent for the group-1
members of its network namespace (`uevent_net_rcv`). The sender needs CAP_SYS_ADMIN
over that namespace, and so does the socket's opener unless the message has an address
(`EPERM`); one that is too long is `EINVAL`. It comes from port id 0 with the ids of
its sender. A uevent of the kernel about a device of a namespace has the ids of root in
the user namespace that the namespace belongs to, and any other those of the host's.

Internet sockets implement the legacy network-device ioctl ABI for
`SIOCGIFNAME`, `SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFNETMASK`, `SIOCGIFMTU`,
`SIOCGIFHWADDR`, `SIOCGIFINDEX`, and `SIOCGIFTXQLEN`. The latter reports the
device transmit queue length in `ifr_qlen`. `SIOCGIFNAME` consumes `ifr_ifindex` and
writes the matching NUL-terminated interface name; an absent or nonpositive
index is `ENODEV`. The other getters consume the interface name. Each consumes
and returns the native
64-bit 40-byte `struct ifreq`, resolves the interface in the socket's network
namespace, returns `ENODEV` for an unknown name and `EFAULT` for an invalid
ifreq pointer, and reports the same registry fields used by rtnetlink.
`SIOCSIFFLAGS`, `SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOCSIFMTU`, and
`SIOCSIFHWADDR` (and `SIOCSIFNAME`, which needs CAP_NET_ADMIN and gives the device
`ifr_newname`) invoke the same typed
interface-control operations as rtnetlink. As in Linux `dev_ioctl`, they
require `ns_capable(net->user_ns, CAP_NET_ADMIN)` for the caller, checked
before the device lookup (a refused caller gets `EPERM` even for an unknown
name); a live, namespace-and-interface-matched delegated `AdminHandle` also
authorizes its one device. An invalid MTU, hardware type or IPv4 address is
`EINVAL`, a hardware address of zeros or of a group `EADDRNOTAVAIL`
(`eth_prepare_mac_addr_change`), and a request that the device does not have
`EOPNOTSUPP`. `SIOCSIFFLAGS` sets all the flags of `iface::flags` to those of
`ifr_flags`, and the listeners of `RTNLGRP_LINK` hear of those that changed.

The IPv4 setters take an `AF_INET` sockaddr with the address or contiguous
netmask in network byte order. `SIOCSIFADDR` assigns the Linux classful
prefix to a new address, preserves the prefix on a repeated address, and
removes the primary on `0.0.0.0`. `SIOCSIFNETMASK` changes its prefix and
connected route. Both getters report the configured binding. Reading either
field or setting the mask without an address returns `EADDRNOTAVAIL`.
A wrong sockaddr family, multicast address, or noncontiguous mask returns
`EINVAL` without changing the binding.

Device-backed MTU/MAC changes invoke the driver's `iface::DeviceControl`
callback before publishing new metadata. A busy hardware transaction returns
`EBUSY`, an unsupported device operation returns `EOPNOTSUPP`, and a hardware
failure returns `EIO`; rtnetlink preserves the driver's positive Linux errno
through `AdminError::DeviceError`.

`SIOCETHTOOL` implements Linux `dev_ethtool` for `ETHTOOL_GDRVINFO` and
`ETHTOOL_GLINK`, in its check order: copying the ifreq and the command word
(`EFAULT`); the device in the socket's namespace, the name cut at
`IFNAMSIZ-1` and at an alias colon (`ENODEV`; every namespace has `lo`); an
`ETHTOOL_PERQUEUE` sub-command (`EFAULT`); `CAP_NET_ADMIN` for any
(sub-)command outside `__dev_ethtool`'s unprivileged list (`EPERM`). A device
without driver information (`lo`) returns `EOPNOTSUPP` for GDRVINFO;
remaining commands use the bounded native codec described above, returning
`EOPNOTSUPP` for controls without an implementation. `GDRVINFO` reports the driver's name, its version or else the
kernel release, and its bus name (`e1000`: PCI name; `virtio_net` `1.0.0`:
`virtio_bus_name()`); `GLINK` reports `netif_running` and carrier.

### 3.3 BPF XDP program compatibility

`BPF_PROG_LOAD` accepts Linux program type 6 (`BPF_PROG_TYPE_XDP`) and records
that type as object identity distinct from tracing programs even though both
execute atomically. Only an XDP program may attach to `BPF_XDP`; tracing,
raw-tracepoint, and sleepable programs receive `EINVAL` on a valid XDP target.
The runtime context is kernel-constructed packet `data` / `data_end`, not a
caller-supplied `ctx_in`. `BPF_PROG_TEST_RUN` copies Linux `data_in` into a
kernel-owned frame and passes only that immutable slice to `BpfProg::run_xdp`;
non-zero `ctx_in`/`ctx_out`, flags, CPU selection, and batch mode are rejected.
Zero repeat means one run; packet size and repeat are capped at 64 KiB and 1024
so the synchronous privileged syscall remains bounded. The current read-only
XDP contract copies the unchanged packet to `data_out`, publishes the actual
size and average duration, and returns `ENOSPC` after copying a short output
prefix. Packet reads and their verifier/runtime contract are owned by
`bpf/specification/spec.md` §3.15.

### 3.4 PID allocation

Pids are allocated per pid namespace exactly as Linux `kernel/pid.c::alloc_pid`
does: `pid_idr::PidIdr` is one namespace's number space with Linux's
`idr_alloc_cyclic` cursor. The automatic allocation searches
`[pid_min, pid_max)` starting one past the last pid handed out, wrapping to
`pid_min`; `pid_min` is 1 until the cursor has passed `RESERVED_PIDS` (300)
and 300 afterwards. A released pid is therefore not reused until the space has
been cycled — a restarted daemon never inherits its predecessor's pid. A full
space is `EAGAIN` (`alloc_pid` returns `ProcessId::KERNEL`, which fork/clone
report as `-EAGAIN`).

```rust
pub const PID_MAX: u64;            // PID_MAX_DEFAULT, the boot pid_max
pub const PID_MAX_LIMIT: u64;      // 4 Mi
pub use pid_idr::RESERVED_PIDS;    // 300
pub fn pid_max() -> u64;           // live /proc/sys/kernel/pid_max (exclusive)
pub fn alloc_pid() -> ProcessId;   // root-namespace cyclic allocation
pub(crate) fn alloc_pid_specific(raw: u64) -> Result<ProcessId, u64>;
pub fn release_pid(pid: ProcessId);
pub fn root_ns_last_pid() -> i64;
pub fn set_root_ns_last_pid(last: u64);
pub fn ns_last_pid_for_current() -> i64;
pub fn set_ns_last_pid_for_current(v: &str) -> Result<(), FsError>;
pub fn pid_pool_in_use_count() -> usize;
// container: PidNamespace::{last_pid, set_last_pid}
```

clone3 `set_tid` is an exact allocation (`idr_alloc`): `EINVAL` when the
value is `< 1` or `>= pid_max`, `EEXIST` when it is in use; it does not move
the cyclic cursor. In a child pid namespace whose init has exited, allocation
is `ENOMEM` after the per-level `EINVAL`/`EEXIST`/`EAGAIN` checks, as Linux's
`PIDNS_ADDING` test is.

Two tables map a task to its pid namespace and to the one of its future
children (`task_active_pid_ns`, `nsproxy->pid_ns_for_children`). Each has a
spinlock, and neither is taken with the other one held. A task that has no
entry in the second table is looked up in the first after the second is
unlocked. A namespace that an entry held is let go of with both unlocked.

`/proc/sys/kernel/ns_last_pid` (mode 0666) reads `cursor - 1` of the caller's
active pid namespace; a write requires `CAP_SYS_ADMIN` or
`CAP_CHECKPOINT_RESTORE` in that namespace's owning user namespace (`EPERM`,
checked before parsing) and a value in `[0, pid_max]` (`EINVAL`), and sets the
cursor to `value + 1`. It is published in every build. `pid_max` is one global
value shared by all namespaces (Linux 6.14+ keeps it per namespace).

Userspace core dumps honor `RLIMIT_CORE` and, like Linux `vma_dump_size` for
`VM_IO`/`VM_PFNMAP`, write no bytes for device mappings (regions carrying a
non-write-back memory type, such as DRM VRAM BAR mappings): their `PT_LOAD`
keeps `p_memsz` with `p_filesz = 0`. The headers come from a snapshot of the
mappings, the contents from a look at each page when its turn comes
(`AddressSpace::read_dump_page`), which reads a swapped-out page back. A private mapping
is written up to its last page in memory or in swap. Shared memory
gives every page that it has, mapped here or not, as reclaim unmaps them: a page
that a task sharing the address space has unmapped since, that swap could not
give back, or whose frame is not System RAM, is written as zeros.
LINUX-GAP: the dump does not wait for those tasks to stop first
(`coredump_wait`). Core dumps emit ELF64
metadata with
`PT_NOTE` data immediately after the ELF header, before the VMA program-header
table. Metadata is prepared as one sequential buffer and emitted in at most 64-KiB
operations (retrying short writes), so a partial dump preserves process identity
and raw register notes before a large table or memory payload. A nonempty write
returning zero is a failure. Pending SIGKILL interrupts emission, including an
I/O wait whose filesystem never wakes: the core writer registers its own signal
waker before checking pending signals. Only its current operation may survive
cancellation. That operation owns its resolved file and copied buffer and drains
in executor context to terminal completion; it never borrows the dying process
or reports the unfinished dump as complete. A permanently stalled backend can
retain that one operation indefinitely rather than freeing possibly active I/O.
`NT_PRSTATUS` currently contains the architecture's raw `user_regs_struct`,
not Linux's full `elf_prstatus`; `NT_PRPSINFO` and optional `NT_AUXV` accompany
it. Full Linux `NT_PRSTATUS`, `NT_SIGINFO`, and `NT_FILE` remain unsupported.
Before optional core-file I/O, a fatal-path kernel record reports pid/tid,
executable, signal, instruction/stack pointers and diagnostic registers even
when `RLIMIT_CORE` disables the file. Ordinary traps and syscalls do not emit
that record.

Where a core goes is `kernel.core_pattern`, parsed as `fs/coredump.c`
`coredump_parse` parses it. A pattern starting with `|` is a helper (e.g.
systemd-coredump's): the pattern is split on spaces before `%` expansion,
each token is expanded the same way a file name is, and the helper is
spawned with the ELF core bytes on its stdin (fd 0) and an empty
environment; `%F` substitutes `3` and installs the crashing tgid's pidfd
at fd 3 in the helper. The helper's `RLIMIT_CORE` is set to `{1, 1}`
before spawn, so a helper that crashes while dumping is skipped by the
`cprm.limit == 1` recursion guard instead of recursing. For pipes the
limit is `RLIM_INFINITY`: `RLIMIT_CORE` does not truncate the stream.
`kernel.core_pipe_limit` (default 0 = unlimited) caps concurrent pipe
dumps; a dump over the limit is skipped, and when the limit is nonzero the
dumper waits for the helper to finish reading before the crashing task
exits. A helper that cannot be started (missing program, not an
executable) is reported on the console and skipped, as Linux skips one
whose helper cannot be started; a helper that exits early closes the pipe
and the dump is truncated and reported. A pattern starting with `@` (a
coredump socket) never creates a file; NARF cannot yet serve a coredump
socket, so such a dump is reported on the console and skipped. Any other
pattern is a file name template (`%%`, `%p`, `%P`, `%i`, `%I`, `%u`, `%g`,
`%d`, `%s`, `%t`, `%h`, `%e`, `%f`, `%E`, `%c`, `%C`; substituted names
have `/` replaced by `!`, and so has the first character of one that is `.`,
`..` or empty), relative to the crashing task's working
directory, with `.` and the `%p` id appended when `kernel.core_uses_pid` is set
and the pattern has no `%p`. `%p` and `%i` are the ids in the PID namespace of
the crashing task, `%P` and `%I` those in the initial one. A process that is not dumpable writes no core.
`PR_SET_DUMPABLE` is the process's, whichever thread asks. A system call that
gives a thread another effective or file system id, or a capability it did not
have, clears it and the thread's parent-death signal (`commit_creds`); an `execve`
sets it again.
The old file is unlinked and the new one created `0600`, owned by the task's
fsuid/fsgid, only where the task itself may delete and create in that
directory. `kernel.core_uses_pid` and `kernel.core_pipe_limit` are published
(0644). The wait status carries `WCOREDUMP` only if a core was begun and SIGKILL
did not end it (`coredump_finish`). LINUX-GAP: the `PTRACE_EVENT_EXIT` stop comes
before the dump, so the status it reports carries it for every core-dumping
signal.
A file name whose directory cannot be looked up from the crashing task's root
and working directory leaves no core: no other directory is tried.

**Killable filesystem waits** (`killable_wait`). A task parked on a
filesystem future is ended by a fatal signal (SIGKILL pending; no other
signal) in the classes Linux sleeps in `TASK_KILLABLE`:
`read`/`pread64`/`readv`/`preadv*` (`filemap_read`) and
`write`/`pwrite64`/`writev`/`pwritev*` (`generic_perform_write` and the
reservation and dirty-throttle sleeps under it) of stored file data (a
regular file whose `FileOps::can_poll` is false, i.e. one with no `->poll`),
`getdents*` (`iterate_dir`'s `down_read_killable`), file page faults
(`__folio_lock_or_retry` under `FAULT_FLAG_KILLABLE`), and the core writer's
unlink, create and writes (`dump_interrupted`). The handler returns `-EINTR`
(a fault fails and the trap handler delivers the pending signal) and the task
dies on its way out. The operation itself is never dropped: a polled
filesystem future may hold a device's shared DMA buffer with a request in
flight, the filesystem's operation lock or a half-staged transaction, so it
owns everything it touches and is handed to the scheduler to reach its own
completion — a killed write lands whole. A pipe, socket, FIFO, device node
or event descriptor is not waited for this way (a read finishing after its
reader died would consume the next reader's bytes or event); those block
through their readiness parks, which signals already end. Every other
filesystem wait stays uninterruptible, as on Linux:
`fsync`/`fdatasync`/`sync`/`syncfs` (a transaction commit), namespace changes
(`create`, `unlink`, `rename`, `mkdir`, `link`, `symlink`, ...), `truncate`
and `fallocate`, attribute and xattr changes, path lookup, and `execve`'s
image reads. Not yet Linux: `copy_file_range`, `sendfile` and `splice` wait
uninterruptibly for their file side, and `munmap`/exit write a shared
mapping's dirty fallback pages back synchronously and uninterruptibly, where
Linux leaves them to writeback.

AF_BLUETOOTH sockets exist only in the initial network namespace
(`EAFNOSUPPORT` elsewhere). On an HCI socket the capabilities are those of
`hci_sock.c`, asked for against the initial user namespace: `CAP_NET_ADMIN` to
bind `HCI_CHANNEL_USER` and `HCI_CHANNEL_LOGGING` and for `HCIDEVUP` /
`HCIDEVDOWN`, `CAP_NET_RAW` to bind `HCI_CHANNEL_MONITOR`. `HCI_CHANNEL_RAW` is
open to any user, but without `CAP_NET_RAW` the socket sends only the commands
and receives only the events of Linux's `hci_sec_filter`; a raw socket that set
no `HCI_FILTER` receives nothing. `HCI_CHANNEL_CONTROL` is open too: a socket
bound without `CAP_NET_ADMIN` stays untrusted and gets the read-only mgmt
commands and the adapter events. A mgmt socket gets no event for what it has
changed itself, and the late end of a command goes to its own socket alone. Every raw and user socket has its own queue of
at most 256 unread packets.

AF_BLUETOOTH L2CAP/RFCOMM sockets (issue #814) support the server side:
bind stores the local sockaddr (L2CAP psm + bdaddr + cid + address type;
RFCOMM bdaddr + server channel), listen registers the PSM with the pump's
Generic staging server (LE CoC when the address type is 1 or 2, BR/EDR
when 0) or the server channel with the pump and the socket layer's
RFCOMM registry (a peer's DLC opens only on a server channel with a
listener), each with the socket's security level and its backlog, clamped
to `net.core.somaxconn`; accept claims the oldest
peer-opened channel and returns a socket carrying it, send moves one SDU
(LE CoC: K-frame segmentation against the peer's MPS and credit budget,
all-or-nothing) or one RFCOMM UIH frame, recv drains the pump into a
per-socket queue once that is empty and returns one SDU (SEQPACKET/DGRAM) or a STREAM prefix
(a partial STREAM read leaves the remainder staged; MSG_PEEK does not
consume), getpeername reports the peer, and shutdown/drop disconnects the
channel (Disconnection Request / DISC) and unregisters the listener.
Errors stay honest: listen without bind is EBADFD, an unroutable local
bdaddr is ENODEV, a service PSM (SDP/RFCOMM) or a second listener on the
same PSM/channel is EADDRINUSE, accept/recv with nothing pending is
EAGAIN, send/recv without a channel is ENOTCONN, an oversize LE CoC SDU
is EMSGSIZE. `connect()` still has no backend — the outbound
channel-open exchange is #889's — and stays EOPNOTSUPP; SCO has no
transport (#817) and its listen/accept behavior is unchanged. Poll
reports POLL_IN on a listener with a pending channel and on a channel
socket with staged data (local queue or pump peek), POLL_OUT on a
channel socket while less than half of its SO_SNDBUF is in use (Linux
`sock_writeable`); the pump publishes a channel
event when a socket-claimable channel opens, data lands or a send buffer
drains, waking parked waiters. AF_BLUETOOTH sockets start with
`net.core.{w,r}mem_default`, RFCOMM ones with 50,800 bytes, and
SO_SNDBUF and SO_RCVBUF count for a connected one at once.

`SOL_BLUETOOTH`/`BT_SECURITY` (`struct bt_security`), `SOL_L2CAP`/`L2CAP_LM`
and `SOL_RFCOMM`/`RFCOMM_LM` set and read the level a link must have for the
socket's channels: LOW (the default) to FIPS on L2CAP, SDP to HIGH on RFCOMM,
anything else EINVAL. Listeners, connects and accepted sockets carry it. A
connected L2CAP socket reads its channel's level, which is what it asked for
last or what the link got since, and the link's key length. Asking it for
more with `BT_SECURITY` has the link secured again, and what the socket sends
waits until that is done (no POLL_OUT, EAGAIN; Linux `BT_SK_SUSPEND`);
`L2CAP_LM` only sets the level. While the socket is connecting `BT_SECURITY`
is EINVAL, though the level is kept. A listener with `L2CAP_LM_MASTER` or
`RFCOMM_LM_MASTER` has this side ask to be the central of the BR/EDR links that
come in, as `HCISETLINKMODE` (CAP_NET_ADMIN) does for a controller whatever
listens; HCIGETDEVINFO shows that mode. While a socket has the controller for
itself with `HCI_CHANNEL_USER`, `HCISETLINKMODE` and `HCIDEVDOWN` are EBUSY and
`HCIDEVUP` is EALREADY. A bind to that channel takes the controller
(`hci_sock_bind`): ENODEV without one, EBUSY while it is on or another socket
has it, EUSERS while another one is just taking it, ERFKILL while it is blocked.
The socket gets every packet of it and the native stack none, and it is off and
there for the others again when the socket is closed. A bound HCI socket is not
bound again (EALREADY) unless its controller has gone.
`BT_SECURITY` is EINVAL on an L2CAP `SOCK_DGRAM` socket.

### 3.5 Task and process CPU time

Each `Task` holds its thread's `narf_scheduler::TaskCputime` (`scheduler/`
§3.4.1, created by `alloc_user_task_id`) and a `ProcessCputime` shared by its
thread group (Linux `signal_struct`): `CLONE_THREAD` joins the group its pid
names, anything else starts one. Releasing a thread moves its final times into
the group's dead total under the group lock, so a thread is counted exactly
once. Reaping a child (`account_reaped_child`, called by every wait4/waitid
reap before the child is released) adds its `RUSAGE_BOTH` — the child group's
times plus its own children's — to the waiter's group children total.

```rust
pub fn handlers::thread_cpu_times(task: u64) -> TaskTimes;   // CLOCK_THREAD_CPUTIME_ID
pub fn handlers::process_cpu_times(task: u64) -> TaskTimes;  // times(), CLOCK_PROCESS_CPUTIME_ID
pub fn handlers::children_cpu_times(task: u64) -> TaskTimes; // tms_cutime/cstime
pub fn handlers::account_reaped_child(parent_task: u64, child_pid: u64) -> Rusage;
```

Context switches and page faults are counted in the same accumulator and
totalled the same way. `struct rusage` adds the block I/O of `io_accounting`,
in sectors, and the peak resident set: the highest of the address space the
process has and those it had before, which it records when it gives one up by
`execve` or exit. Children count with the highest of theirs. A tracer's wait for
a child whose parent still has to wait for it reports the usage and adds it to
nobody.

getrusage, times, wait4/waitid rusage, `/proc` stat fields 14-17, the CPU
clocks (`CPUCLOCK_VIRT` = utime, `CPUCLOCK_PROF`/`CPUCLOCK_SCHED` = utime +
stime), CPU itimers, RLIMIT_CPU (thread-group total) and the perf task clock
all read these. Off-CPU time of a parked or preempted task, interrupt time and
idle are never charged.

The CPU itimers (`ITIMER_VIRTUAL`, `ITIMER_PROF`) are one pair per process, on
the thread group's user time and user + system time. They are sampled by the
timer tick of any of its threads and nowhere else, in user and kernel mode alike
(Linux `run_posix_cpu_timers`), so each raises at most one signal per tick
however short its period; periods that a late tick finds over follow one a tick.
The first expiry comes a tick later than asked, as in Linux (`set_cpu_itimer`).

NUMA balancing (`MPOL_F_NUMA_BALANCING`) counts what it finds in
`Task::numa`, as `task_numa_fault` does: the sampled pages the thread touched, by
the node where the page then is and by whether the thread itself touched it last,
and the pages that were moved for it. Each pass of the scan over the address
space halves the counts and adds what it found; the node with the most is the one
the thread prefers. Threads that share writable pages form a group, whose counts
add up. `execve` forgets the counts, and a new thread inherits the node. The
passes and who touched which sampled page last belong to the address space
(`numa_faults::Scan`). The node that the thread ran on counts too, weighed by its
share of CPU time (`NUMA_CPU`); a group's tell on which nodes it is active, and a
shared fault within them is local. A thread samples a page once its CPU time has
grown by its `numa_scan_period` (`task_tick_numa`), and one thread of an address
space per period (`numa_next_scan`). The period starts at 1 s, and each pass makes
it longer when most faults were private or local and shorter when not, between
`task_scan_min` and `task_scan_max` (`update_task_scan_period`). No faults, or a
failed migration, double it. A new thread starts a little later than its parent
(`init_numa_balancing`). Linux protects a window of 256 MiB per period; NARF
samples one page.

`handlers::proc_thread_sched_snapshot(visible_tid)` resolves a thread in the
reader's PID namespace and returns the same `ProcSchedSnapshot` used by the
process scheduler files, using the thread's own TaskId. The cold
`/proc/<pid>/task/<tid>/stack` renderer can therefore name a running non-leader
syscall instead of reporting the group leader's wait. It reads existing
park/yield sites and in-syscall tracking; an operation already in flight before
on-demand tracking was armed may remain unnamed until the next syscall.

`handlers::narf_tasks_report` uses `scheduler::task_diagnostics` for all
queued/parked kernel tasks, including tasks without a userspace `Task`
registration. The read-only report aggregates existing utime/stime, outer
polls and stackful dispatches by origin/state, and prints home CPU/runnable
metadata for at most 64 tasks. Up to 40 groups and the task rows are ordered
by accumulated CPU time. Snapshot races may omit a currently running task;
no sampling hook, hot counter or device operation is added.

### 3.6 Process I/O accounting

`handlers::io_accounting_for_pid` binds the outer process and optional thread
number to a task instance. Thread I/O files sample only that task.
The process file sums live and released threads and inherits a child's whole
group totals when the child is reaped. Both views are mode 0400 and read
with the caller's ptrace filesystem credentials. Both syscall dispatch paths
account completed read/write-family calls. Block submission retains the
issuing thread and group storage counters across asynchronous completion.

Character and syscall counters (`rchar`, `wchar`, `syscr`, `syscw`) live on each
refcounted `Task`, start at zero for a new task (including a thread clone), and
follow it across CPU migration. Syscall accounting borrows the current task's
published owner and updates relaxed atomic counters without a shared lock,
registry lookup, allocation, or interrupt masking. Remote `/proc` readers pin
the task and sample each counter atomically; the fields are not one transactional
snapshot. Counters saturate at `u64::MAX`. Failed and zero-byte calls still count
as attempts; a parked call reissued by the kernel adds only transferred bytes.
Exec retains the task's counters, and the last task reference releases them.

### 3.6.1 Memory that a task has the kernel make

What Linux allocates with `SLAB_ACCOUNT` or `GFP_KERNEL_ACCOUNT` is charged here to
the memory cgroup of the task that has it made (`narf_memory::KernelCharge`), until
the last user is gone: tasks, credentials, mappings, open files and descriptor
tables, namespaces, contexts of `fsopen`, pipes and their buffer arrays, queued
signals, POSIX timers, semaphore sets and undo lists, message queues and messages,
shared memory segments, and the marks of inotify and fanotify. An event that waits
in a group of inotify or fanotify is charged to the cgroup of the group. When it
has no room the queue overflows, except with `FAN_UNLIMITED_QUEUE`, whose events
are charged past the limit.

Room is made before a lock is taken: `kmem::charge_first` keeps it ready on the
CPU, and the object is charged as it is made. Without room the call is `ENOMEM`,
before anything has changed, or has the errno that Linux has there: `ENFILE` for a
pipe, `EAGAIN` for a POSIX timer, `ENOSPC` for a memfd. The common calls that make
a file ask with `fd::room_to_open`; without a free descriptor they are `EMFILE`
first. A task that changes its CPU in between is charged past the limit instead, and
so are the files of other calls, credentials, undo lists, and mappings that a call
cuts in two. Keys, eventfd, timerfd, signalfd and epoll instances are
charged to nobody by Linux; an epoll watch is charged.

### 3.7 IA-32 compat ABI (x86_64)

NARF runs i386 Linux programs the way Linux does with `CONFIG_IA32_EMULATION`
(`fs/compat_binfmt_elf.c`, `arch/x86/entry/syscalls/syscall_32.tbl`).

**ELF32 images.** `elf::parse_from` accepts, on x86_64, an ELFCLASS32
little-endian image whose `e_machine` is EM_386 or EM_486
(`compat_elf_check_arch`), decoding the 52-byte `Elf32_Ehdr`, 32-byte
`Elf32_Phdr` (2048-entry cap) and 8-byte `Elf32_Dyn` (tag sign-extended) into
the same `ExecImage`. Its kind is `ExecKind::Elf32Exec` / `Elf32Dyn`;
`ExecKind::is_elf32`, `ExecKind::is_dyn` and `ExecImage::is_compat32` classify
it. x32 (ELFCLASS32 EM_X86_64) and every other 32-bit image is
`ElfError::Not64Bit`; an ELF64 header naming EM_386 is `WrongMachine`. An
ELF32 image's `PT_GNU_PROPERTY` is not decoded (Linux x86 parses no GNU
properties).

```rust
pub enum ExecKind { Elf64Exec, Elf64Dyn, Elf32Exec, Elf32Dyn }
impl ExecKind { pub const fn is_dyn(self) -> bool; pub const fn is_elf32(self) -> bool; }
impl ExecImage { pub const fn is_compat32(&self) -> bool; }
```

**The 32-bit layout.** `load_elf_bytes_file` gives an ELF32 image an
address space from `AddressSpace::new_for_user_compat32` (memory §3): every
kernel-chosen address lies below `TASK_SIZE_32` = 0xFFFF_E000, laid out
bottom-up from the compat mmap base `PAGE_ALIGN(TASK_SIZE_32 / 3)` plus a
random floor (Linux `mmap_compat_legacy_base`). An image is loaded only into
an address space of its own class (`load_elf_into_at_file` answers
`WrongMachine` otherwise — Linux's `-ELIBBAD` for a mismatched interpreter).

- ET_EXEC loads at its own vaddrs; a PIE at `ELF_ET_DYN_BASE` = 0x400000 plus
  the user-image slot, rounded down to its `max_align`; an ET_DYN with no
  PT_INTERP (`ld-linux.so.2` run as the program) at the mmap floor. A
  segment outside the compat window is `ImageWindowOverflow`.
- The interpreter must be ELF32 and takes the next span of the mmap cursor
  (`load_elf_interp` through `get_unmapped_area`). The kernel applies no
  relocation to an ELF32 interpreter (`Elf32_Rel` addends are in place).
- The stack ends at `COMPAT32_USER_STACK_TOP` = `TASK_SIZE_32`, or up to 8 MiB
  below it, and is as large as the 64-bit one of the same program. The startup block is `create_elf_tables` with `Elf32_Addr`
  words: 4-byte argc/argv/envp, 8-byte `Elf32_auxv_t`, AT_PHENT 32, AT_PLATFORM
  "i686", AT_EXECFN, `esp` 16-byte aligned. No vDSO is mapped and neither
  AT_SYSINFO nor AT_SYSINFO_EHDR is emitted (Linux with `vdso32=0`); no TLS is
  staged (`fs_base` None, FS/GS bases zero). `UserProcess::ia32` is set, so the
  first entry is in compatibility mode (frame §3.1).
- `compat32::mm` records, keyed by `AddressSpace::identity()`, the image's
  `start_brk` (end of its highest PT_LOAD, page-aligned, or 0x400000 for a
  loader run directly; randomized by the user-image slot) and whether it
  wants `READ_IMPLIES_EXEC` (no PT_GNU_STACK). Fork copies the entry and the
  address-space drop hook removes it. `brk(2)` on an IA-32 address space grows
  from `start_brk` up to the mmap floor; an image whose `start_brk` is below
  the lowest mappable address has no heap, and its break stays where it is.
- `MAP_FIXED`/`MREMAP_FIXED` in an IA-32 address space may name any address
  from `COMPAT32_MMAP_MIN_ADDR` (64 KiB, Linux's default `mmap_min_addr`).
- The same floors hold for the address of `shmat(2)` and for every nonempty
  PT_LOAD of a program or its interpreter at its load address: below them both
  are `EPERM` (`security_mmap_addr`).
- `MAP_FIXED`/`MREMAP_FIXED` in a 64-bit address space may name any address
  from `USER_FIXED_FLOOR` (64 KiB, Linux's default `mmap_min_addr`). The floor
  was 512 GiB while PML4[0] carried the kernel low identity map; e9011c1 left
  PML4[0] empty and address-space-private, so the floor is now the same
  low-address hardening Linux gets from `mmap_min_addr` (issue #3080).

```rust
pub const process::COMPAT32_USER_STACK_TOP: u64;  // 0xFFFF_E000
pub const process::COMPAT32_USER_STACK_BASE: u64;
pub mod compat32::mm {
    pub const ET_DYN_BASE: u64;                   // 0x400000
    pub struct CompatMm { pub start_brk: u64, pub read_implies_exec: bool }
    pub fn register(as_id: u64, mm: CompatMm);
    pub fn lookup(as_id: u64) -> Option<CompatMm>;
    pub fn fork(parent_id: u64, child_id: u64);
    pub fn drop_mm(as_id: u64);
    pub fn start_brk(image: &ExecImage, program_bias: u64) -> u64;
    pub fn brk_arena(as_ref: &AddressSpace) -> (u64, u64);
}
```

**The i386 table.** `compat32::dispatch` (frame §3.1) hands every call it
does not serve itself to `compat32::table::dispatch(nr, ctx)`, which maps
`syscall_32.tbl` numbers onto the native handlers: `forward` for a call
whose zero-extended registers are the native arguments, `compat32::ctx::
Ia32ArgsCtx` for one that needs signed arguments sign-extended
(`__SC_COMPAT_CAST`: `int dfd`, `pid_t`, `clockid_t`), other values, or a
captured return, and its own function where Linux has a compat entry point
(`sys_mmap_pgoff`, `compat_sys_ia32_mmap`, `compat_sys_ioctl`). A number
without an entry is -ENOSYS. Shared handlers choose the i386 layout from
`TrapContext::in_ia32_syscall()` (iovecs: `import_rw_iovecs_abi`) or, where
one handler serves several i386 entry points, from `TrapContext::ia32_abi()`
(`time32`: `clock_gettime32`'s `struct old_timespec32`). `uname` reports
machine "i686" to a task whose personality domain is PER_LINUX32, on either
ABI. `compat_sys_ioctl` passes the inode-flags pair (renumbered) and the
layout-compatible generic, tty and VT commands, and answers ENOTTY (after EBADF)
for every other command until its `compat_ioctl` conversion exists. i386
mmap keeps every result below `TASK_SIZE_32` (ENOMEM for a fixed range past
it; a mapping a 64-bit address space hands back above it is undone).

`dispatch_native` runs the read/write family under the same
`/proc/<pid>/io` accounting as `kernel_syscall_entry` (Linux counts in
`vfs_read`/`vfs_write`, below every entry point): `syscr`/`syscw` once per
call and the bytes it moved, where a call re-issued after it parked
(`syscall_parked_restarting` still set at entry) adds its bytes but not a
second call. Every context that wraps another to re-present its arguments or
watch its return — `Ia32ArgsCtx`, the accounting context, the reshape
proxies of chmod/chown/openat/xattr, `open_tree_attr`'s capture — forwards
the rest of the trait through `syscall::forward_trap_context!` (RIP, user
state, `returning_to_user`, signal delivery and sigreturn, `in_ia32_syscall`,
`in_compat_mode`, `ia32_abi`), so a call under it parks, restarts and is
interrupted exactly as one made directly. The sendmmsg/recvmmsg capture is
the one exception: it reports RIP 0 so its nested call cannot park, and
forwards only the ABI queries.

```rust
pub trait TrapContext { /* ... */ fn ia32_abi(&self) -> Ia32Abi { Ia32Abi::default() } }
pub struct Ia32Abi { pub time32: bool, pub flock: Ia32Flock }
pub enum Ia32Flock { Native, Compat, Compat64 }
pub mod compat32::table {
    pub mod nr;                                  // syscall_32.tbl numbers
    pub fn dispatch(nr: u32, ctx: &mut dyn TrapContext) -> Option<Syscall>;
    pub fn forward(ctx: &mut dyn TrapContext, variant: Syscall) -> Option<Syscall>;
}
```

Phase-1 coverage: exit, exit_group, read, write, readv, writev, open, openat,
close, pipe, pipe2, dup, dup2, dup3, ioctl, chdir, getcwd, umask, brk, mmap2,
mmap, munmap, mprotect, uname, personality, getpid, getppid, gettid,
getuid32, getgid32, geteuid32, getegid32, set_tid_address, sched_yield,
kill, tkill, tgkill, clock_gettime (time32), clock_gettime64.

Phase-2 coverage (dynamic glibc): stat64, lstat64, fstat64 and fstatat64
write the packed 96-byte `struct stat64` (`put_linux_stat` under
`in_ia32_syscall()`, `cp_stat64`); statx, getdents64, access, faccessat,
faccessat2, readlink, readlinkat, unlink, unlinkat, mkdir, mkdirat, rmdir,
rename, madvise, mremap, getrandom, getresuid32, getresgid32 pass through;
lseek sign-extends its `compat_off_t`; `_llseek` and `pread64`/`pwrite64`
assemble their 64-bit offsets from two registers; `fcntl64`/`fcntl` select
`Ia32Flock::Compat` (F_GETLK/F_SETLK/F_SETLKW, 16-byte `compat_flock`,
EOVERFLOW past `COMPAT_OFF_T_MAX`) or `Compat64` (F_*LK64 renamed to
F_*LK, F_OFD_*, packed 24-byte `compat_flock64`; EINVAL from plain
`fcntl`); futex reads an `old_timespec32` timeout (`Ia32Abi::time32`) and
futex_time64 the native one; set_robust_list accepts only the 12-byte
`compat_robust_list_head`, and the exit walk reads a list registered that
way with 32-bit pointers and offset; rt_sigaction reads and writes the
20-byte `compat_sigaction`; rt_sigprocmask passes through (8-byte sets);
prlimit64 passes through; sched_getaffinity accepts a length in 4-byte
`compat_ulong_t` units and copies `min(len, cpumask_size())`; the 16-bit
getuid/getgid/geteuid/getegid go through `high2lowuid` (65534 for an id
past 16 bits); arch_prctl serves the CPUID and XSTATE-permission options
and answers EINVAL for the rest; rseq is -ENOSYS.

**Exec.** An i386 `execve` (11) / `execveat` (358) reads argv and envp as
arrays of 32-bit pointers (`copy_user_strarr` with `compat` from
`in_ia32_syscall()`); the image it loads may be of either class, and a
64-bit task's `execve` of an i386 image loads it too (mixed exec). After a
successful load, `personality_exec_image` applies `SET_PERSONALITY` for the
image's class: a 64-bit image clears READ_IMPLIES_EXEC
(`set_personality_64bit`); an IA-32 one keeps the word and sets
READ_IMPLIES_EXEC when the image has no PT_GNU_STACK
(`elf_read_implies_exec`, from `compat32::mm`).

**Fork and clone.** i386 `fork` (2), `vfork` (190) and `clone3` (435) pass
through; `clone` (120, `compat_sys_ia32_clone`) is CONFIG_CLONE_BACKWARDS —
flags, newsp, parent_tid, tls, child_tid — and swaps tls and child_tid into
the x86_64 order; `waitpid` (7) is `wait4` with no rusage. Every fork/clone
child, of either ABI, starts as Linux `copy_thread` leaves it: in the
caller's mode (`UserProcess::ia32 = TrapContext::in_compat_mode()`) with the
caller's TLS descriptors and DS/ES/FS/GS (`UserProcess::segs =
compat32::tls::current_segments()`) and FS/GS bases. CLONE_SETTLS from an
i386 call (`in_ia32_syscall()`, `set_new_tls`) installs the `struct
user_desc` at `tls` through `compat32::tls::clone_settls` — an explicit
slot, no allocation — and fails the clone with its EINVAL/EFAULT before any
child state is built; from a 64-bit call `tls` stays the FS base, and one at
or above `TASK_SIZE_MAX` is EPERM.

**Events and nodes.** epoll_create (254), epoll_create1 (329), epoll_ctl
(255), epoll_wait (256), epoll_pwait (319), epoll_pwait2 (441), eventfd
(323), eventfd2 (328), mknod (14) and mknodat (297) pass through with their
`int` arguments sign-extended: `struct epoll_event` is packed on x86, and
epoll_pwait2's compat entry takes the 64-bit `__kernel_timespec`. (An
S_IFIFO node is created as NARF creates every non-directory node, as a
regular file.)

**System V IPC.** The direct calls semget (393), semctl (394), shmget
(395), shmctl (396), shmat (397), shmdt (398), msgget (399), msgsnd (400),
msgrcv (401), msgctl (402) and semtimedop_time64 (420), and the `ipc`
multiplexer (117, `compat_sys_ipc`) that an i386 libc built for kernels
before 5.1 uses. `ipc` decodes its version and call: SEMCTL reads the `union
semun` word through `ptr`, version-0 MSGRCV its buffer and type from a
`struct compat_ipc_kludge`, SEMTIMEDOP takes an `old_timespec32`
(`Ia32Abi::time32` in `sys_semtimedop`), and SHMAT stores the address as a
4-byte `compat_ulong_t` through `third` and returns 0. The control commands
strip IPC_64 (`compat_ipc_parse_version`). Those with an IPC_64 structure
move it in its compat layout through `sysvipc::ipc_ds_to_user` /
`ipc_ds_from_user` (`compat32::ipc`): `compat_semid64_ds`,
`compat_msqid64_ds`, `compat_shmid64_ds`, `compat_shminfo64` (shmmax
clamped to INT_MAX) and `compat_shm_info`. The same commands without IPC_64
mean the pre-2.4 layouts and answer EINVAL. msgsnd and msgrcv use `struct
compat_msgbuf`, whose `mtype` is a 4-byte `compat_long_t`
(`sysvipc::msg_long_bytes`).

**Sockets.** The direct calls socket (359), socketpair (360), bind (361),
connect (362), listen (363), accept4 (364), getsockname (367), getpeername
(368), sendto (369), recvfrom (371) and shutdown (373) pass through, since
`struct sockaddr` is shared. sendmsg (370), recvmsg (372), sendmmsg (345),
recvmmsg (337, `old_timespec32`) and recvmmsg_time64 (417) convert `struct
compat_msghdr` / `compat_mmsghdr`, their `compat_iovec`s and their
`compat_cmsghdr` control messages (`compat32::socket`):

- Going in, the conversion follows `cmsghdr_from_user_compat_to_kern`: the
  record lengths are read first, and native records for which the socket has no
  option memory left (`net.core.optmem_max`) are `ENOMEM`. `msg_controllen`
  alone allocates nothing.
- sendmmsg converts a message when the ones before it have been sent. For it and
  recvmmsg a message that cannot be converted ends the call, which returns how
  many came before, or the error if it is the first and the descriptor is a
  socket. After a recvmmsg that received something the socket keeps the error.
- Coming out, it follows `put_cmsg_compat`, narrowing the old SCM_TIMESTAMP*
  payloads, and `scm_detach_fds_compat`. A cut SCM_RIGHTS record sets
  MSG_CTRUNC, and the fds that did not fit are closed again.

setsockopt (366) and getsockopt (365) move the old SO_RCVTIMEO/SO_SNDTIMEO
as an `old_timeval32`, and the group options from `MCAST_JOIN_GROUP` to
`MCAST_MSFILTER` with the first address right behind the interface
(`struct compat_group_req` and its like). `socketcall` (102) reads its 32-bit argument words
(`nas[]`) and serves each call as its direct entry.

The native handlers read and write a `struct msghdr` through user pointers.
So these conversions build the native structures on the caller's own stack,
below its stack pointer, skipping a 64-bit caller's red zone
(`compat32::stage`, Linux's `compat_alloc_user_space` before 5.11). They run
the native handler against them and copy the results back. A call that
parks is re-staged when it is re-issued.

**Native entries.** Every other `syscall_32.tbl` row whose entry point is
the x86_64 one (the same `sys_*`, no compat entry) and has a NARF handler
passes through with its signed C arguments sign-extended. The masks are
generated from `include/linux/syscalls.h`. That covers the process,
scheduling, credential (`*32`), xattr, inotify, timerfd, timer and clock
`*_time64`, mount-API, pidfd, landlock, futex2 and *at families.

Twelve such rows stay -ENOSYS because Linux's native handler converts
internally under `in_compat_syscall()` and NARF's does not yet:

- quotactl (131) and quotactl_fd (443): `compat_if_dqblk` alignment.
- mbind (274), get_mempolicy (275), set_mempolicy (276) and migrate_pages
  (294): `compat_ulong_t` node masks.
- move_pages (317): a `compat_uptr_t` page array.
- vmsplice (316), process_vm_readv (347), process_vm_writev (348) and
  process_madvise (440): `compat_iovec`s.
- seccomp (354): `struct compat_sock_fprog`.

**Compat structures, 32-bit times, split offsets.** `compat32::misc` serves:

- Time: time (13, an `old_time32_t` returned and stored), gettimeofday /
  settimeofday (78/79, `old_timeval32`) and times (43, `compat_tms`).
- Limits and usage: ugetrlimit (191) and the old getrlimit (76)
  (`compat_rlimit`, clamped to `COMPAT_RLIM_INFINITY` / 0x7FFFFFFF);
  setrlimit (75, `COMPAT_RLIM_INFINITY` widened); getrusage (77) and wait4
  (114) (`compat_rusage`); waitid (284) (the `compat_siginfo` fields
  `compat_sys_waitid` writes, plus `compat_rusage`).
- Filesystem and system information: statfs / fstatfs (99/100,
  `compat_statfs` with `put_compat_statfs`'s EOVERFLOW); statfs64 /
  fstatfs64 (268/269, the packed 84-byte `compat_statfs64`, any other size
  EINVAL); sysinfo (116, `compat_sysinfo` rescaled through `mem_unit`).
- Split offsets: truncate / ftruncate (92/93, `compat_off_t`); the
  `sys_ia32_*` forms of truncate64, ftruncate64, fallocate, fadvise64,
  fadvise64_64, readahead and sync_file_range (193/194/324/250/272/225/314)
  and `compat_sys_fanotify_mark` (339), each 64-bit value as two registers.
- Vectored and offset I/O: preadv / pwritev / preadv2 / pwritev2
  (333/334/378/379, `compat_iovec`s and a split offset); sendfile (187, a
  `compat_off_t`).
- sigaltstack (186, `compat_stack_t`).
- Select and poll: select (82, `compat_sel_arg_struct`), _newselect (142),
  pselect6 (308) and pselect6_time64 (413), with 32-bit-word `fd_set`s.
  `ceil(n/32)` words are copied back. A 32-bit timeout gets the time left.
  pselect's `{ ss, ss_len }` sigset pack is widened. ppoll (309) takes an
  `old_timespec32`.

Native structures go through `compat32::stage`. ppoll_time64 (414),
rt_sigpending (176), rt_sigsuspend (179), signalfd / signalfd4 (321/327)
and sched_setaffinity (241) pass through: their compat sigsets and CPU
masks have the native bytes.

**32-bit times and 16-bit ids.** `compat32::legacy` serves the `*_time32` entries
by widening their `old_timespec32` / `old_timeval32` / `old_utimbuf32`
inputs and narrowing their outputs (a sleep's `rem` only when it was
interrupted, and not for an absolute `clock_nanosleep`): nanosleep (162),
clock_nanosleep (267), clock_settime (264), clock_getres (266),
timer_settime / timer_gettime (260/261), timerfd_settime / timerfd_gettime
(325/326), utimensat (320), futimesat (299), utimes (271), utime (30),
sched_rr_get_interval (161), io_getevents (247) and mq_timedsend /
mq_timedreceive (279/280). It also serves the 16-bit id calls of
`kernel/uid16.c` by widening ids with `low2highuid` (0xFFFF is -1) and narrowing
them with `high2lowuid` (65534 past 16 bits): chown (182), lchown (16), fchown (95),
setuid (23), setgid (46), setreuid / setregid (70/71), setresuid /
setresgid (164/170), setfsuid / setfsgid (138/139), getresuid / getresgid
(165/171), getgroups (80) and setgroups (81).

### 3.8 Kernel TLS (`TCP_ULP "tls"`, `SOL_TLS`)

`socket/ktls.rs` attaches Linux's `tls` upper-layer protocol to an
AF_INET / AF_INET6 TCP socket, loopback ring or kernel TCB alike.

- `setsockopt(IPPROTO_TCP, TCP_ULP, name)`: `optlen < 1` → `EINVAL`; any
  name but `tls` (or `espintcp`, §3.9) → `ENOENT`; an attached ULP →
  `EEXIST`; a socket that is
  not ESTABLISHED (fresh, listening, closing) → `ENOTCONN`.
  `getsockopt(TCP_ULP)` returns `min(len, 16)` bytes of the NUL-padded
  name, or length 0 with no ULP. A ULP cannot be detached;
  `connect(AF_UNSPEC)` is `EOPNOTSUPP`.
- `SOL_TLS` without the ULP is `ENOPROTOOPT`. With it: `TLS_TX` / `TLS_RX`
  take `tls12_crypto_info_{aes_gcm_128, aes_gcm_256, aes_ccm_128,
  chacha20_poly1305}` (and SM4 / ARIA when the crypto API has them) for
  TLS 1.2 and 1.3, with `narf_net::ktls::validate_conf`'s errnos; a TLS 1.3
  direction may be set again (rekey, same cipher). `getsockopt` returns the
  4-byte header or the whole struct with the live IV / sequence (`EBUSY`
  unset, `EINVAL` other lengths). `TLS_TX_ZEROCOPY_RO` (stored; reported
  in `TLS_INFO` for an offloaded TX), `TLS_RX_EXPECT_NO_PAD` (TLS 1.3 RX only),
  `TLS_TX_MAX_PAYLOAD_LEN` (64, or 63 on TLS 1.3, up to 16384; `EBUSY`
  with an open record) follow `tls_main.c`.
- Transmit (`send`, `sendmsg`, `write`, `writev`, `sendfile`, `splice`
  from a pipe): flags beyond `tls_sw_sendmsg`'s set → `EOPNOTSUPP`;
  `MSG_MORE` keeps the record open; `MSG_MORE | MSG_EOR` → `EINVAL`; a
  `SOL_TLS`/`TLS_SET_RECORD_TYPE` cmsg closes the open record and sends
  one record of that type (`EINVAL` with `MSG_MORE`, or when the control
  buffer has no valid `SOL_TLS` record). A wrapped sequence fails the send
  with `EBADMSG` and latches it. Sealed bytes TCP cannot take yet are
  pushed by later operations on the socket, including poll and close.
- Receive (`recv`, `recvmsg`, `read`, `readv`, `splice` to a pipe): one
  content type per call, reported as `SOL_TLS`/`TLS_GET_RECORD_TYPE`;
  a non-data record without room for that cmsg is `EIO`; `MSG_EOR` when a
  whole record was consumed; `MSG_PEEK`, `MSG_WAITALL` and `SO_RCVLOWAT`
  as `tls_sw_recvmsg`. Decrypt failure → `EBADMSG` (sticky); a bad header
  → `EMSGSIZE` / `EBADMSG` / `EINVAL` once, then the parser stays stopped;
  after a TLS 1.3 KeyUpdate → `EKEYEXPIRED` until `TLS_RX` is set again.
  Splice refuses non-data records with `EINVAL`. `POLLIN` needs a whole
  record. `recv`, `recvmsg`, `read` and `readv` run in passes
  (`handlers::sys_socket_recv::tls_recv` over `SocketFile::ktls_recv_pass`):
  each hands the records that are there to the user, and the receive goes on
  while another is ready, and sleeps for the next while short of its target
  (`MSG_WAITALL`, `SO_RCVLOWAT`). A signal or `SO_RCVTIMEO`, which starts anew
  with each record, ends it with what it got. A receive that cannot go on
  after a pass (`MSG_PEEK`, a message of a `recvmmsg`) consumes nothing when it
  must wait and parks until another whole record arrives. Decrypted records
  nobody read hold at most `SO_RCVBUF` bytes of kernel memory, or twice the size
  of such a receive; the rest stays encrypted, first in 64 KiB beside the
  socket and then in TCP's queue, whose window closes. A `MSG_WAITALL` receive
  that keeps records so small that they reach that bound first returns what it
  has. Consecutive empty data records are kept as one.
- `write(2)` on a TLS socket reports protocol errors through the generic file
  path, so `EBADMSG` surfaces as that path's errno; `read`, `readv`, `recv`,
  `recvmsg`, `send` and `sendmsg` carry them exactly.
- `/proc/net/tls_stat` renders `narf_net::ktls::stats` for the reader's
  network namespace.
- Device offload (`do_tls_setsockopt_conf`): on a kernel-TCP socket, the
  first `TLS_TX` / `TLS_RX` tries `narf_net::ktls::device` on the
  connection's egress device (`tls_sock_info`) before software; TLS 1.2
  AES-GCM on a device with `tls-hw-{tx,rx}-offload` and `TlsDevOps`
  offloads (`TLS_CONF_HW`, `TlsTxDevice` / `TlsRxDevice` counted), anything
  else falls back silently (`TLS_CONF_SW`). Offloaded TX sends plaintext
  records through the record list (`tx_push`); TCP's transmit hook
  (`set_tls_tx`) hands them to the device or the software fallback.
  Offloaded RX tracks the TCP sequence of each record and decrypts through
  `rx_record` (device-decrypted, mixed or encrypted). Close releases both
  device contexts after the last flush.
- Asynchronous AEAD (`async_capable`): TX records go through
  `async_crypto::TxQueue` and leave in order as completions arrive; the
  completion waker notifies the socket's readiness key and the next socket
  operation or poll transmits them (Linux's `tx_work`); close waits for
  them. TLS 1.2 RX submits the data records at hand as one
  `async_crypto::RxBatch` and waits for all of them; a failed completion
  stops the stream with `EBADMSG` (counted once). A failed asynchronous
  encryption latches its errno on the socket.
- `sock_diag`: a TCP dump asking for `INET_DIAG_INFO` from a socket opened
  with `CAP_NET_ADMIN` carries `INET_DIAG_ULP_INFO` (`"tls"` +
  `tls_get_info`: version, cipher, `TLS_CONF_*` per direction, zero-copy,
  no-pad, max payload) for TLS sockets.
  A request with the bit of `INET_DIAG_VEGASINFO` gets `INET_DIAG_BBRINFO` for
  a connection with another host that uses BBR (`bbr_get_info`).
- TLS and sockmap are mutually exclusive (Linux v7.3). On a socket some
  sockmap holds (`ktls_psock_attached()`, §3.10) `TLS_TX` / `TLS_RX` and
  TLS `recvmsg` are `EINVAL`, like Linux's psock checks in
  `do_tls_setsockopt_conf` and `tls_sw_recvmsg`; `TCP_ULP "tls"` itself
  still attaches. A socket with the TLS ULP cannot join a sockmap
  (`EINVAL`, `sk_psock_init`).

### 3.9 ESP-in-TCP (`TCP_ULP "espintcp"`)

`socket/ulp.rs` keeps a small registry of upper-layer protocols
(`tcp_ulp_ops`: name, attached, init, dispatch, release) consulted before
the kTLS hooks; `"espintcp"` is its one entry and `"tls"` can join it.

- `setsockopt(IPPROTO_TCP, TCP_ULP, "espintcp")` on a kernel-TCP
  connection attaches `narf_net::xfrm::espintcp` (RFC 8229, net spec
  §3.6c). Any attached ULP, kTLS included, → `EEXIST` (and `"tls"` on an
  ESP-in-TCP socket → `EEXIST`); a socket in a sockmap → `EBUSY`
  (`espintcp_init_sk`); not connected or listening →
  `ENOTCONN` (Linux attaches before `connect` too); an in-process
  loopback connection → `EOPNOTSUPP`. `getsockopt(TCP_ULP)` reads back
  `espintcp`. Close detaches.
- `recv` / `recvmsg` / `read`: one IKE message per call with its
  non-ESP marker, `MSG_PEEK`, `MSG_TRUNC` (full length), the parser's
  `EINVAL` once, 0 after the peer's FIN; blocking readers park until a
  message arrives. `send` / `sendmsg` / `write`: one message per call;
  flags other than `MSG_DONTWAIT` and any control message →
  `EOPNOTSUPP`; over 65533 bytes `EMSGSIZE`; while an earlier message is
  still going out a blocking sender waits, a non-blocking one gets
  `EAGAIN`. The syscall fast paths that read and write the TCB directly
  stand aside (`kernel_tcb_stream_id` is `None`).

### 3.10 Sockmap and sockhash (`BPF_MAP_TYPE_SOCKMAP` / `SOCKHASH`)

`bpf(2)` (`handlers/sys_bpf.rs`, `handlers/sys_bpf_sockmap.rs`) takes
`BPF_PROG_TYPE_SK_SKB` (14) and `BPF_PROG_TYPE_SK_MSG` (16) at load,
creates sockmaps and sockhashes (only `BPF_F_RDONLY` / `BPF_F_WRONLY`
map flags), and serves their elements with `sock_map_*`'s errnos:
`BPF_MAP_UPDATE_ELEM` reads a 4- or 8-byte socket fd (`EINVAL` past
`S32_MAX`, `EBADF`, `ENOTSOCK`, `EOPNOTSUPP` for a socket that is not an
ESTABLISHED or LISTENing AF_INET / AF_INET6 TCP socket, `EINVAL` past
`BPF_EXIST`, `E2BIG` past a sockmap's `max_entries` or a full sockhash,
`EINVAL` for a socket with an upper-layer protocol — `"tls"` or
`"espintcp"` — unless a map already holds it (`sk_psock_init`), `EBUSY` for a program
conflict, `EEXIST` / `ENOENT` for the flags); lookup returns the 8-byte
socket cookie (`ENOSPC` for a 4-byte value). `BPF_PROG_ATTACH`,
`BPF_PROG_DETACH`, `BPF_PROG_QUERY` and `BPF_LINK_CREATE` with the
attach types 4, 5, 7 and 38 take the map fd as target; `BPF_LINK_UPDATE`,
`BPF_LINK_DETACH` and `BPF_OBJ_GET_INFO_BY_FD` (`BPF_LINK_TYPE_SOCKMAP`,
`sockmap.map_id`, `sockmap.attach_type`) take a sockmap link fd.
LINUX-GAP: a sockmap link is not in the link id table and cannot be
pinned; `BPF_PROG_TEST_RUN` refuses both program types.

`socket/sockmap.rs` is a socket's side (`narf_net::skmsg`, net §3.9):
`SocketFile::psock_for_map` gives a socket one psock however many maps
hold it, and `SocketFile` implements `PsockSocket`. A send on a socket
whose psock has an SK_MSG verdict goes through `skmsg::sendmsg` from
`dispatch_op`, and the syscall fast paths that write kernel TCP directly
are closed to it (`SocketFile::tcp_fast_path_id`). On a loopback TCP
connection, the bytes a peer writes for a socket whose psock runs a
receive verdict go to that psock instead of its ring, and what the
verdict passes is written into the ring, so `recv`, `poll` and splice see
it as received data; a receive drains the socket's own backlog and the
backlog of the socket writing its ring. A peer's end of stream is seen by
`recv` and `poll` only when the psock has nothing left for the reader
(`RingPsock::eof_held`), and the peer can write while that psock has room
for more of its stream (`RingPsock::has_space`), whatever room the ring has.
A redirect out of the socket that fails for good is reported once, by
`recv`, a failing send or `SO_ERROR`, and as POLLERR (`sk_err`). On a
kernel-TCP connection
`narf_net::tcp_bpf` (net §3.9) judges the received stream and holds what
the verdict passes or another socket redirects here; `do_recv` asks it
first. A socket leaves every map when it is closed and when it reaches
TCP_CLOSE or TIME-WAIT while open (`sock_map_unhash`): a reset, both
ends' FINs, `connect(AF_UNSPEC)`, or `shutdown(SHUT_RD)` of a listener.
LINUX-GAP: UDP / AF_UNIX / vsock sockets cannot be added.

### 3.11 Swap areas (`swapon(2)`, `swapoff(2)`)

Numbers 167 and 168 on x86_64 (ia32 87 and 115), 224 and 225 on aarch64.

`swapon(path, flags)` checks in Linux's order: unknown flags (`EINVAL`),
`CAP_SYS_ADMIN` in the initial user namespace (`EPERM`), a free area (`EPERM`),
then the open of the path for reading and writing. The default priority is -1
for every area, as in current Linux (older releases count down from -2), and
areas of equal priority are used in turn. `SWAP_FLAG_DISCARD` discards the area
once and freed clusters later; `_ONCE` and `_PAGES` select one of the two.

`swapoff(path)` stops new pages, then reads every page back, those of shared memory into
their files first (`shmem_unuse`), where one that cannot be read is lost, and the others
into the address
spaces that own it, and takes those that have a slot only for the swap cache out of
that. A signal that would be acted on (`EINTR`) or a lack of memory (`ENOMEM`) puts
the area back into use. A page that the device cannot read does not: whoever has it gets
`SIGBUS` for it from then on. The pages of a process that exits meanwhile are
dropped with it. There can be 31 areas at a time.

### 3.12 Keys and keyrings (`add_key`, `request_key`, `keyctl`)

`crate::keyring` is the key retention service of `security/keys`. A `Key` has
a type (`keyring`, `user`, `logon`, and `.request_key_auth` for the kernel's
own use), a description, an owner, a permission mask with a byte each for
possessor, owner, group and other (`key_perm_t`), an expiry and a state. It
lives as long as a keyring, a credential or a running call refers to it;
nothing finds a key by its serial number after that. A key without a link is
gone at once, and `gc` removes the links to invalidated keys, and to expired
ones `gc_delay` seconds later.

**Keyrings of a credential.** `Cred::keys` holds the thread, process and
session keyrings, the assumed authority and the `KEYCTL_SET_REQKEY_KEYRING`
setting. A new process starts without the thread and process keyrings, a new
thread with one of its own if its maker has one, and `execve` drops both. The
thread keyring follows the fsuid and fsgid. `_uid.N` and `_uid_ses.N` are made
on first use, per user namespace, as are the persistent keyrings and the names
that `KEYCTL_JOIN_SESSION_KEYRING` joins. `KEYCTL_SESSION_TO_PARENT` takes
effect at the parent's next use of its keyrings, before anything can tell the
difference.

**Permissions.** A caller possesses a key that a search through its own
keyrings reaches (six levels down). `Key::permits` is `key_task_permission`:
one of owner, group and other, joined with the possessor's rights. A keyring
that would contain itself is `EDEADLK`, one nested too deep `ELOOP`.

**Quotas.** Each user has `kernel.keys.maxkeys` keys of `maxbytes` bytes in
all, and root the `root_` ones. A key counts its description, its contents and
4 bytes for each link in it; over the limit is `EDQUOT`.

**Making a key on request.** `request_key(2)` with callout information starts
`/sbin/request-key create KEY UID GID THREAD PROCESS SESSION` through
`umh::run_helper` (`UMH_WAIT_PROC`) with the authority to make that one key in
its session keyring, and waits for it. Any user can cause that, so a helper is
looked up in the initial mount namespace and root (`umh::walks_as_kernel`), not
in the caller's. The same goes for the `core_pattern` helper. `KEYCTL_INSTANTIATE`,
`KEYCTL_INSTANTIATE_IOV`, `KEYCTL_NEGATE` and `KEYCTL_REJECT` use the authority
up. Without an answer the key is a negative one for 60 seconds.

**Lock order.** The service's sleeping mutexes, then a keyring's lock, then
that of a key which is no keyring, then the serial index, the quota table and
the list of names. Two keyrings are locked together only by `KEYCTL_MOVE`, the
lower serial number first. No key is dropped with one of the last three held.

LINUX-GAP: the types and operations that Linux has behind configuration
options of their own (`big_key`, `trusted`, `encrypted`, `asymmetric`:
`ENODEV`; `KEYCTL_DH_COMPUTE`, `KEYCTL_PKEY_*`, `KEYCTL_WATCH_KEY`:
`EOPNOTSUPP`).

```rust
// for dm-crypt's `:<size>:logon|user:<desc>` keys: `request_key` as the
// calling task; errors are positive
pub fn keyring::kernel_key_payload(ktype: &str, desc: &str)
    -> Result<narf_block::dm_crypt::KeyPayload, i32>;
```

### 3.13 BPF programs and perf events

A `BPF_PROG_TYPE_PERF_EVENT` program is attached to an event that is no
tracepoint's, of hardware, software, a clock or a breakpoint, by
`PERF_EVENT_IOC_SET_BPF` or a link (`perf_event_set_bpf_handler`). An event has
one: `EEXIST` comes before the program's type, `EINVAL`. An event with
`precise_ip` takes a program that walks call stacks only if its samples have both
parts of the chain, `EPROTO` otherwise. Children that inherit the event have its
program.

The program runs where the overflow is handled (`bpf::allows`), on x86_64 for a
counter in an NMI: after the overflow was accounted for the throttle, and before
the event's budget (`PERF_EVENT_IOC_REFRESH`), its sample and its signal. If it
returns 0, none of these follows. It returns 0 too when a program runs already on
the CPU (`bpf_overflow_handler`). Its context has the interrupted registers, with
the address of the instruction from the PMU where that is exact, the period that
ended and the event's address. A program that walks the stack of an event which
samples its call chain gets that of the sample; with `defer_callchain` this ends
with the cookie of the record that will have the user's part. LINUX-GAP: the user's
part is `EFAULT` where nobody knows the registers of the task's user mode: for a
program of a software event that happens in the scheduler (context switches,
migrations, cgroup switches), where the address space may be the next task's
already, and at `sched_switch` for a task that has none or left without them. Linux
walks the stack of the task that leaves. The handler finds the program by the
event's id in a table that it reads without a lock; an event that goes away takes
its program out and waits for the last look.

`bpf_perf_event_output` takes an enabled `PERF_COUNT_SW_BPF_OUTPUT` event of the
array that is on this CPU (`EOPNOTSUPP`), for the running task or for any
(`EINVAL` for another kind of event). The sample is what the event's `sample_type`
asks for, about the place that the program was called about, with the data as
`PERF_SAMPLE_RAW`. It is staged on the CPU, in a ring of its own for programs in an
NMI, and written by the drain that writes the tracepoints' samples, which also
wakes the readers. The samples of one CPU keep their order, except between those
of an NMI and others. `ENOSPC` is for a ring that has no room at the time of the
call, or for a CPU whose staged samples leave none; both count as lost. LINUX-GAP:
`E2BIG` is for a sample that no record can hold, 64 KiB or more with all that
`sample_type` asks for; an event whose records go to another event's ring always
takes the sample, and a loss is told in that ring alone (`PERF_RECORD_LOST`).

`bpf_perf_event_read` and `bpf_perf_event_read_value` read an event of this CPU or
of the running task (`perf_event_read_local`): `EINVAL` for another one,
`EOPNOTSUPP` with `inherit`, `EBUSY` for a pinned event that is not on. LINUX-GAP:
also `EBUSY` when the program interrupted whoever schedules the event or, for a
task's software clock, whoever has that part of the task registry locked.

`BPF_LINK_CREATE` with `BPF_PERF_EVENT` (41) attaches a `PERF_EVENT` or
`TRACEPOINT` program to the event `target_fd`, with a `bpf_cookie`
(`perf_event::bpf_link`). The link holds the event; closing the last descriptor
or pin of the link detaches the program. Flags are `EINVAL`, a target that is no
perf event `EBADF`. `BPF_LINK_UPDATE` is `EINVAL` and `BPF_LINK_DETACH`
`EOPNOTSUPP`. `bpf_link_info` (`BPF_LINK_TYPE_PERF_EVENT`, 7) has the type, config
and cookie of an event, or the name and the cookie of a tracepoint, and fdinfo has
the same. These links are in the walk of link ids.

`BPF_TASK_FD_QUERY` tells the program and the name behind a tracepoint event or a
raw tracepoint's link. An event without a program is `ENOENT`, one with a
`PERF_EVENT` program `EOPNOTSUPP`, no descriptor `EBADF`, and every other file 524
(`ENOTSUPP`, which Linux lets out here). `PERF_EVENT_IOC_QUERY_BPF` is about
tracepoints, `EINVAL` for others.

`BPF_MAP_CREATE` makes perf event arrays (`BPF_F_PRESERVE_ELEMS`) and stack maps
(`BPF_F_STACK_BUILD_ID`); each flag is `EINVAL` for every other map, and so are the
flags of other maps for these. `BPF_MAP_UPDATE_ELEM` of a perf event array takes
the descriptor of an event: `EINVAL` for a flag, `E2BIG` past the end, `EBADF` for
no event, `EOPNOTSUPP` for one with `inherit`. Batches are 524.

## 4. Invariants & safety properties

- No ambient authority: a new process has only the caps explicitly granted.
- **PKU and PKS are entirely independent hardware mechanisms** that
  happen to share a numeric range (0..15). A user process holding
  PKU key 3 and a kernel driver in PKS domain 3 do **not** interact —
  the hardware enforces them on disjoint accesses (Ring 3 data vs.
  supervisor data). The earlier wording "user PKU matches kernel PKS
  domain IDs only where explicitly shared" was misleading. What is
  *actually* shared is memory: a region can be mapped with both a
  user-accessible PKU key and a kernel-accessible PKS key, granting
  both rings independent access. The keys themselves do not unify.
  The kernel-side shadow lives in `DomainId::USERSPACE_K` regardless
  of which user PKU key the user side uses.
- relibc never performs a syscall the kernel hasn't explicitly wired up.
- Synchronous syscall bridges poll async filesystem operations with the current
  stackful task's executor waker. `Pending` closes kernel-time accounting,
  sleeps the task, and resumes only after filesystem/I/O completion wakes it;
  the executor's durable runnable bit prevents a wake racing with sleep from
  being lost. Resume republishes the task's `UserTaskCtx` before continuing the
  syscall. Kernel-test contexts and architectures without own-stack user tasks
  retain a bounded spin-pump fallback, but the x86_64 runtime path has no poll
  count or repeated self-yield loop.

### 4.1 Stable user-space ABI promise

**NARF commits to the Linux "do not break user-space" principle.**
Once a syscall number lands in `Syscall` and is called by a binary
in narf-libc, its v0 wire ABI — argument shape, return semantics,
side effects observable to the caller — is stable indefinitely.

**Mechanisms for evolving the surface without breaking pre-existing
binaries:**

1. **Mint a new syscall number** when the new operation is
   conceptually distinct (e.g. `read` vs `pread64`).
2. **Mint a new version of an existing syscall** when extending the
   semantics of the same conceptual operation (e.g. tightening
   error reporting, broadening permitted argument values, adding a
   typed flag bits field). Versioning happens via the upper 8 bits
   of the 32-bit syscall number — see below.

**Wire format.** A raw syscall number is `(version << 24) | num`:

| bits   | field        | notes                                       |
|--------|--------------|---------------------------------------------|
| 0..23  | syscall id   | canonical number (16M slots; ~234 used)     |
| 24..31 | ABI version  | 0 = canonical wire ABI; 1..255 = overrides  |

`narf_userspace::{syscall_pack, syscall_number, syscall_version,
SYS_VERSION_SHIFT}` are the helpers. Pre-versioning binaries encode
`version=0` implicitly (the upper bits are zero), so they keep
dispatching to the v0 handler forever. New binaries opt in to a v1
ABI at compile time by packing `1` into bits 24..31; the kernel's
dispatch (`SyscallTable::dispatch_ctx_versioned`) probes the v1
handler first and falls through to v0 when no override exists for
the requested version.

**What's allowed under this promise:**

- Adding new syscall numbers (with reserved-zero argument fields
  the new path checks for).
- Adding new versions of existing syscalls.
- Adding new flag bits to existing typed flag arguments **only when
  zero is the prior caller's "I don't know about this bit" value**
  and the kernel rejects unknown bits (so a pre-existing caller
  that happens to set the bit gets a typed error instead of silently
  surprising behavior).
- Tightening reserved-zero fields to typed errors (callers that
  previously sent zero are unaffected).
- Loosening previously-rejected argument values (callers that sent
  the rejected values were already broken; loosening them turns
  failures into successes).

**What's not allowed:**

- Changing the meaning of an existing argument or return value at
  the same `(syscall, version)`.
- Removing a syscall number once published (it stays as a permanent
  no-op or tombstone if obsolete).
- Reusing a previously-published syscall number for a different op.

The `Syscall` enum is therefore append-only across the kernel's
lifetime; tombstoning an obsolete syscall is fine, removing the
number is not.

## 5. Architecture notes

### x86_64
- User CS/SS + `sysret` for slow-path return; rings bypass it on fast path.
- Stack red-zone honoured.
### aarch64
- EL0 entry; `eret`; TPIDR_EL0 for TLS.
- The scheduler owns TTBR0 context save/activation/restoration around each user
  future poll. Trap-back longjmp returns with the task's tagged TTBR0 still
  installed; `UserTaskFuture` does not rewrite or flush it before returning to
  the executor. This preserves lifetime-scoped process-ASID translations and
  leaves exactly one component responsible for restoring the incoming root.

## 6. Dependencies

- **Consumes:** `capabilities/`, `ipc/`, `memory/`, `scheduler/`, `abi/`,
  `arch/`, `frame/`, `net/` (stack-daemon attach protocol for a
  userspace network stack), `filesystem/` (per-task root caps).
- **Provides to:** everything running outside the kernel.

## 7. Stage assignment

Stage 4.

## 8. Resolved decisions

### 8.1 POSIX shim scope (resolved)

**Decision (was open):** **native-first ABI with relibc as a
thin compat layer**, not full POSIX compatibility.

The native NARF userspace ABI is the ring-pair model in §3.
relibc lives on top, translating POSIX calls (`read`, `write`,
`open`, `mmap`, …) into NARF submissions. Programs that link
against relibc compile from POSIX source unchanged; programs
that link against `narf-userspace-runtime` (a thin
typed-async crate) skip the POSIX layer entirely.

**Rationale:** full POSIX compatibility (every syscall, every
flag, every edge case) is the long-tail cost that has dominated
every "POSIX-on-microkernel" project. By making NARF-native
the primary ABI and relibc the bridge, we keep the surface
area honest. Production NARF code should target the native
ABI; relibc is for porting existing code.

### 8.2 Dynamic linking (resolved)

**Decision (was open):** **dynamic linker ships in v1.0** —
the `narf-ld.so` interpreter referenced via `PT_INTERP` (see
§8.4). Static-only would force every userspace binary to
re-include relibc + the runtime, multiplying image size; for
hundreds-of-applications scaling the dynamic linker is not
optional.

The dynamic linker is the same Shiva-style relocation engine
the driver framework's loader uses (`drivers/spec` §14). One
implementation, two consumers.

### 8.3 fork/exec semantics (resolved)

**Decision (was open):** NARF keeps `spawn_process(elf, caps)` as the preferred
native primitive and implements Linux-compatible `fork()`, `vfork()`,
`clone(2)`, and `clone3(2)` for compatibility workloads.

`fork()` creates a copy-on-write address space and copies the caller's
Linux-visible process state. `vfork()` shares the address space and parks the
parent until the child calls `execve` or exits. Clone flags select Linux's
per-resource copy/share rules for VM, files, filesystem context, signal
handlers, thread groups, credentials, namespaces, and SysV semaphore undo
state. Capability and domain objects remain governed by their explicit NARF
derivation rules; compatibility cloning does not manufacture authority.

A task's credential (Linux `struct cred`) is one immutable object: user and
group ids, supplementary groups, capability sets and user namespace. Every
task holds its own counted reference. A child, thread or process, starts with
its parent's object; a call that changes a credential builds a new one and
replaces the calling thread's reference alone, so nobody sees new ids with old
capabilities. The reference goes when the task is released, not when it exits:
a main thread that exits before the others answers for the process with the
credential it had, and keeps its prctl state until the process ends. A zombie
counts as one of its user's processes (`RLIMIT_NPROC`) until it is waited for.

Tasks and queued signals are counted per real user id and user namespace
(`ucounts`, Linux `kernel/ucount.c`), and a credential holds its user's counts.
A charge in a namespace also counts for the user that made the namespace, in
the namespace above, and so on up; there it is held against the limits that
user had at the time (`user_namespace::rlimit_max`). A new namespace is
therefore no way around `RLIMIT_NPROC` or `RLIMIT_SIGPENDING`. User namespaces,
inotify instances and watches, and fanotify groups and marks are counted there
too, for the effective user who made them, and at every level against the
sysctl. LINUX-GAP: that is one for all user namespaces, where Linux has one in
each.

The umask is part of the filesystem context: a child starts with a copy of
its parent's, and tasks cloned with `CLONE_FS` share one.

A POSIX record lock (`fcntl` `F_SETLK`, `F_SETLKW`) belongs to the descriptor
table it was taken through (Linux `fl_owner = current->files`), so the threads
of a process own its locks together and a forked child owns none of them. It is
attached to the file's device and inode, whichever open it came from. Closing
any descriptor of that file through the table drops the table's locks on it,
and the rest go with the table. An `F_OFD_*` lock belongs to the open file
description. Owner ids are never reused and are not kernel addresses: a
filesystem that implements locking (FUSE) sends them to its server, with each
lock and with the flush of each close. `F_GETLK` reports the process that took
the lock, as the caller's pid namespace sees it.

`flock`, record and `F_OFD_*` locks share one table (`fd::locks`, Linux
`fs/locks.c`). A lock is on the inode (`locks::FileKey`: `FileOps::inode_key` and what it is
unique in, `SuperActive::inode_identity` of the open file description's superblock), so a file of one overlay has nothing to do
with that of another on the same lower layer, and a copy-up changes nothing. Locking
a file of an overlay does not copy it up. A waiter queues on the lock that blocks it, or behind the waiter
that does, and sleeps until that one is gone: released, downgraded, closed or
exited. There is no retry timer. Before a record lock waits, the kernel follows
what its blockers wait for; if that leads back to the caller the request fails
with `EDEADLK` (`posix_locks_deadlock`). Locks of an open file description are
exempt, as they belong to nobody who could wait. `/proc/locks` lists the waiters
under their lock.

Every close of a descriptor calls the file's `flush` with the table's lock
owner (Linux `filp_close`): `close`, `dup2` and `dup3` onto an open descriptor,
`close_range`, the close-on-exec files of an `execve`, and the end of the last
task that uses the table. `close(2)` returns what `flush` returned, and the
descriptor is gone all the same. An `O_PATH` descriptor is not flushed.

`execve` replaces the program of the whole process (Linux `de_thread`). Once
the new image is loaded the other threads are killed, and the calling thread
waits until each has finished its exit; a failed `execve` kills nothing. The
first of several threads to exec, or to end the process, wins: an exec that
comes second ends its own thread, and a thread killed by an exec exits alone,
without a status for the process and without taking a signal from the shared
set. A SIGKILL ends the wait, and the process with it.

Two sleeping locks of the process (`exec_lock`) keep an exec and the
`ptrace_may_access` checks of others apart, as Linux's `cred_guard_mutex` and
`exec_update_lock` do. An exec holds the first from before it works out the new
credential, which depends on who traces the thread, until the new program is in
place or the exec has failed. `PTRACE_ATTACH`, `PTRACE_SEIZE` and
`PTRACE_TRACEME` take it (a signal ends their wait, and that of a second exec,
and the call is restarted: `ERESTARTNOINTR`), and so do the `TSYNC` forms of
seccomp and Landlock (killable). An exec holds the second one while its
credential, dumpable flag and address space change, once the other threads are
gone. `process_vm_readv`/`writev`, `pidfd_getfd`, `perf_event_open` on a task,
`get_robust_list`, `/proc/<pid>/io` and an open of a `/proc/<pid>/` file on the
memory of a process share it from the check until they have what they asked for,
which is then of the program they were checked against (`EINTR` if killed). So a
thread that waits for its tracer in the middle of an exec does not keep these
waiting, only an attach.
`kcmp`, `/proc/<pid>/{stack,syscall,personality}` and the descriptor links
check again once they have it instead. `PR_SET_DUMPABLE` shares the lock of
another process that runs in the caller's mm, and leaves one that an exec has
taken out of it alone.

The process keeps its identity whichever thread calls. Process groups,
sessions, terminals, the shared pending set, pidfds and parent links hang on
the TaskId of the group leader, so the new image always runs on the leader's
task. When another thread calls, the leader takes over what belongs to that
thread: credentials, capabilities, signal mask, private pending signals,
scheduling policy, nice, affinity, I/O priority, namespaces, filesystem
context, descriptors, seccomp and prctl state, perf events, children, and
tracer. The calling thread's task then ends and tells nobody. Perf events on
the old main thread ended with it and do not count the new program.

For this a leader that exits before its other threads stays on its kernel
stack. It is a zombie and has no user address space; it runs again when an
exec needs it, or leaves when the group is dead. The rows that belong to the
process (process group, session, terminal, start time, OOM adjustment, core
dump filter, prctl state) stay until the last thread is gone.

`/proc/<pid>/task/<tid>` lists it, with state `Z`, until then. In `status` there
the name, state, ids, capabilities, signal sets, tracer, seccomp state,
context switches and CPUs are those of the thread, and the rest is the
process's.

`proc_task::PROC_TASK_OPS` answers what else these files ask about a task
(`filesystem/` §3.17). What a process is given through them is part of the object
that its threads share, and a fork copies it:

- `oom_score_adj`, with the lowest value that it may take without
  `CAP_SYS_RESOURCE`: the last one that somebody with it wrote (`__set_oom_adj`).
  The old `oom_adj` file allows no lower value at all without it. A write
  reaches the other processes in the same address space too, except one in the
  middle of `vfork`.
- `coredump_filter`, which Linux keeps in the mm; a write reaches everyone in it.
  The core dump follows bits 0 to 4. NARF dumps no hugetlb mapping and has no DAX.

`oom_score` is the number by which the OOM killer picks (`oom::oom_badness`):
resident, swapped and page-table pages, plus `oom_score_adj` thousandths of all
memory, shown in Linux's range of 0 to 2000. With `vm.oom_kill_allocating_task` it
takes the process that asked for the memory instead, if that may be killed. `vm.panic_on_oom` asks for a panic
instead: with 1 when the machine is out of memory, with 2 at a memory cgroup's
limit too, and when only the nodes of a policy or a cpuset are full. With nobody left
to kill, for a task that waits for memory of the machine, the kernel panics whatever it
says (`out_of_memory`), but not while a process that was killed still has memory.
Before each of these, and with up to ten kills in five seconds, the log has who asked
for what, the stack and the state of memory (`dump_header`), in the lines of Linux
(`alloc_report`), and with `vm.oom_dump_tasks`, on at first, a table of the processes that
can be chosen (`dump_tasks`). It has all but that table of an allocation of the kernel
that fails or takes long.

A login (`loginuid`, `sessionid`) belongs to the task and is inherited. The
first write is free, and to change it needs `CAP_AUDIT_CONTROL`; each login gets
the next session number (`audit_set_loginuid`). `projid_map` of a user namespace
is written once, from the namespace or its parent, with no capability. A process
sets the `comm` of its own threads and of nobody else's (`EINVAL`).

A thread that exits, or replaces its program, first goes through the robust
futexes it registered (`set_robust_list`), while its address space is still
there (Linux `futex_exit_release`, `futex_exec_release`). A word that names the
thread by its `gettid()` gets FUTEX_OWNER_DIED, and one waiter is woken. The PI
futexes that it still owns go to their next waiter, on a robust list or not
(`exit_pi_state_list`). Then the child-tid word is cleared, if it is in a
mapping of the thread's that it may write to, and a waiter woken; an exec does
that only if somebody else uses the address space. All of it comes before a
vfork parent resumes.

A contended PI futex has a state in the kernel (`futex_pi`, Linux
`kernel/futex/pi.c`): its owner, and its waiters by priority and then by
arrival. The owner runs at least at the real-time priority of its first waiter
(`futex_pi::boost_of`), and so does whoever that owner waits for.
`SCHED_DEADLINE` has no part in this, because no task can have that policy:
`sched_setattr` refuses it (`EOPNOTSUPP`). Linux ranks such waiters in front of
all real-time ones, by absolute deadline, and lends the owner the waiter's
deadline entity (`dl.pi_se` in `rt_mutex_setprio`). For that the scheduler would
need a deadline class for user tasks, runtime, period and current absolute
deadline per task, their replenishment and throttling (CBS), and a pick by
earliest deadline. A lock request
that would close a circle of owners and waiters is `EDEADLK`. The word names the
owner whenever the state does: both change under a mutex of this one futex,
because a user access may sleep here, where Linux holds spinlocks with page
faults disabled. `FUTEX_WAKE`, `FUTEX_WAKE_OP` and the plain requeue operations,
futex2 included, are `EINVAL` when they meet a waiter of any PI operation.

`FUTEX_WAIT_REQUEUE_PI` and `FUTEX_CMP_REQUEUE_PI` (Linux
`kernel/futex/requeue.c`) are for a condition variable whose mutex is a PI futex.
A waiter names that mutex when it goes to sleep and can be moved nowhere else
(`EINVAL`). A requeue compares the first word (`EAGAIN`), takes the mutex for the
first waiter if it is free, and makes the others wait for it, as `FUTEX_LOCK_PI`
would have: from then on they lend the owner their priority, and the owner's
unlock or death hands them the mutex. The first waiter that is of another kind
(`EINVAL`), or would deadlock (`EDEADLK`), ends it; what was moved before stays
moved. The result is the number of waiters that were moved or got the mutex.
The wait returns 0 if it got the mutex, whatever ended its sleep
(`EFAULT` if the kernel could not write that into the word). Otherwise it is
`ETIMEDOUT`, `EWOULDBLOCK` for a signal after the requeue, or it starts again for
a signal before that (`-ERESTARTNOINTR`).
Every requeue to a PI futex, and every waiter that gives up, holds the mutex
under which that futex's word and state change (`PiFutex::word`). So a waiter
that gives up during a requeue learns where it ended up. Linux needs the states
of `futex_q::requeue_state` for that.

Of a shared futex that one of these two is going to write, the mapping has to be
writable (`EFAULT`; `get_futex_key` with `FUTEX_WRITE`).

The child becomes runnable only after fallible validation, PID/TID allocation,
namespace binding, pidfd installation, cgroup placement, and user-memory
writes complete. Failure rolls those preparations back without publishing a
partially initialized task. The child returns zero at the original syscall
continuation; the parent receives the Linux-visible PID or TID.

### 8.4 PT_INTERP capability bootstrap (resolved)

**Decision (was open):** **NARF ships `narf-ld.so`**, the
custom program interpreter referenced by every userspace ELF's
`PT_INTERP`. The interpreter is the Shiva-inspired model:

1. Kernel loads ELF, sets up address space, jumps to interp's
   entry point (not the program's).
2. Interpreter runs in user mode with bootstrap caps (provided
   via the kernel-mapped config page from `abi/spec` §3.1).
3. Interpreter resolves relocations against shared libraries
   (loaded via further bootstrap caps), populates the GOT,
   installs the program's cap table, allocates submission +
   completion rings.
4. Interpreter jumps to the program's `_start`.

This **moves the ABI bootstrap currently in `abi/spec` §3.1
into user mode**. The kernel's only role is loading the
interpreter and minting one bootstrap cap; everything else is
user code that can be debugged, traced, and updated without
kernel changes.

The interpreter is the same code path the driver loader uses
(see `drivers/spec` §11), just running in user mode instead of
kernel mode. One relocation engine, two callers.

## 9. ABI versioning

Syscall versioning per §4.1 is the canonical ABI-version
pattern across the kernel — all subsequent specs (`drivers/`,
`capabilities/`, etc.) mirror it.

`USERSPACE_ABI_MAJOR = 1`, `USERSPACE_ABI_MINOR = 0`.

The Syscall enum is **append-only** indefinitely (§4.1). Removed
entries become tombstones (returns `Err(ENOSYS)`) but keep
their number reserved.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
