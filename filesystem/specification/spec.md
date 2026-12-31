# filesystem — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> mount + node-cap surface; v1.0 locks the persistent-FS
> first target, the POSIX-semantics scope, xattrs, directory
> atomicity, encryption layer, and the system-caps tooling
> filesystem.

## 1. Purpose & scope

**Owns:**

- Path resolution (UTF-8 strings against a capability-rooted tree).
- Node abstraction — file, directory, symlink, special — as a typed
  capability.
- File operations (open, read, write, seek, stat, fsync, truncate).
- Directory operations (readdir, create, unlink, rename, link).
- Mount tree — a node can have another filesystem mounted over it,
  crossing boundaries requires a `Cap<MountPoint, Traverse>`.
- Page cache (by default enabled; per-fs opt-out).
- Filesystem driver interface — the trait concrete filesystems
  implement.

**Does NOT own:**

- Concrete on-disk formats (ext-like, btrfs, FAT, virtiofs) — those live in
  `drivers/fs/<name>/`.
- Block layer — `block/`.
- Process-scoped "current directory" — that's a `userspace/` concept
  (a task holds a cap to its working directory).
- Process namespace selection and syscall argument copying — these belong to
  `userspace/`. This crate supplies the shared procfs/sysfs/devtmpfs backends.

## 2. Assumptions

- `block/` supplies block devices for backing storage.
- `capabilities/` mints `Cap<FileNode, R>` tokens.
- `memory/` supplies cache storage and path-resolution working memory.
- `crypto/` provides hashing primitives for content-addressed or
  verified filesystems (e.g. dm-verity-style integrity, Stage 4+).
- There is no global root. Each task has a **root cap**
  (`Cap<FileNode, Traverse>`) that defines what it can reach.

## 3. Public interface

A `DrmFence` may provide a cancellable `completion_hint` with an absolute
monotonic deadline; the hint receives the fence's own
`&TcbArc<dyn DrmFence>` explicitly (a `TcbArc<Self>` receiver would break
dyn compatibility), and fence payloads are arena-backed `TcbArc`s. `IoctlContext::restart_on` optionally arms a hint before
an interruptible retry. The caller always samples the actual fence again and
bounds the park for a backend without interrupt notification or a lost IRQ.
DMA-buf CPU access waits use this contract for pending reservation fences.
FileOps::signal_eventfd raises a kernel eventfd notification, saturating at the
Linux overflow sentinel and publishing readable/error readiness.

The scheduler debugfs choice files (`sched/policy`,
`sched/quantum_unit`, `sched/steal_strategy`) print the live value
bracketed first among the fixed option set, Linux block-scheduler style
(e.g. `sched/quantum_unit` reads `[nanos] cycles instructions`), and
`sched/classes` lists the classes the installed policy dispatches
(`realtime interactive [default] batch idle` under the class, eevdf
and boost schedulers, which all dispatch `SchedClass`; `(none)` under fifo,
priority, or an external policy). The bracket is the default class an
unspecified kernel spawn gets; writing a class name sets it only where
the read lists classes — under a `(none)` policy the write fails with
`EINVAL` and changes nothing, and user tasks always keep their Linux
policy class rather than the kernel default. `sched/policy` is writable: writing one
of the five built-in names (`eevdf`, `boost`, `class`, `fifo`, `priority`) installs
that policy (Linux `sched_features` is likewise a writable name list that
rejects unknown names, `kernel/sched/debug.c::sched_feat_write`); any other
input fails with `EINVAL` and leaves the installed policy unchanged.
`quantum_unit` and `steal_strategy` stay read-only reflectors.
The Linux-named knobs NARF honours sit beside them: `sched/features`
(`NEXT_BUDDY` = `wake_next`, `WAKEUP_PREEMPTION` = `wake_preempt`,
`sched_feat_show`/`sched_feat_write`). `sched/base_slice_ns`,
`sched/migration_cost_ns` and `sched/nr_migrate` are 0644
`debugfs_create_u32` files over `narf_scheduler::tunables` (`%llu\n`;
writes parse as `simple_attr_write`: 23 bytes, `kstrtoull` base 0,
`EINVAL`/`ERANGE`, truncated to `u32`). `base_slice_ns` (default 2.5 ms) is the executor's
fair slice that `sched_getattr` and `sched_rr_get_interval` report
(`debugfs::sched_base_slice_ns()`); a write is clamped to 0.1–100 ms and
reads back clamped. `sched/tunable_scaling` (`0`, the slice does not scale
with CPUs) is 0444. `sched/llc_size_bias_pct` (0644, NARF's own) is
`tunables::llc_size_bias_pct`, 0 to 100; more is `EINVAL`.
`sched/boost/` has one 0644 file per value of the boost policy that can be tuned
(`narf_scheduler::BOOST_TUNABLES`: `name()`, `range()`, `get()`, `set(u64) ->
bool`). They parse as the `u32` files do, but a value outside the file's range
fails with `EINVAL` and changes nothing: none is truncated or clamped. The files
exist under every policy, and only the boost policy uses them. What each does is
in `scheduler/specification/scheduling-policies.md` §5.1.
`sched/llc_balancing/` is Linux's directory for cache-aware scheduling
(`narf_scheduler::cache_aware`): `enabled` (`%d`, `kstrtobool`) and the
`debugfs_create_u32` files `aggr_tolerance`, `epoch_period`,
`epoch_affinity_timeout`, `overaggr_pct` and `imb_pct`, all 0644.
`sched/fair_server/cpu<N>/runtime` and `period` (0644, for each online CPU) are the
parameters of the CPU's deadline server in ns
(`narf_scheduler::deadline::set_fair_server_params`). A write is a decimal number;
`EINVAL` for more runtime than period or a period outside of 100 us to 4.194304 s,
`EBUSY` when the CPUs have promised too much or the CPU is offline, and a runtime
of 0 switches the server off.
Instruction-mode admission and limits are defined in
`scheduler/specification/spec.md` §3.1.1.

Drivers build debugfs entries with the entry tree: `debugfs::DebugDir`
(`root()`, `create_dir(name)` — `debugfs_create_dir`, `AlreadyExists` when
taken; `dir(name)` — the shared get-or-create form several owners use for
one directory; `child`, `names`, `remove(name)` —
`debugfs_lookup_and_remove`, recursive; `create_symlink(name, target)`;
`mount(name, TcbArc<dyn DirOps>)` for a hand-written subtree) and
`debugfs_lookup_and_remove`, recursive, waits for running callbacks; `create_symlink(name, target)`;
`mount(name, Arc<dyn DirOps>)` for a hand-written subtree) and
`create_file(name, debugfs::DebugFile)` / `ensure_file(name, make)`, where
`DebugFile::show(mode, fn(&mut String))` and `show_async` are
`single_open` text files (rendered on a read at offset 0, later offsets
continue that rendering), `.store(fn(&[u8]))` adds a write handler (a file
without one refuses writes with `PermissionDenied`), and
`DebugFile::binary(mode, size, read_at)` / `.write_at(..)` are positioned
binary files. `DebugFile::capture(mode, fn())` is a binary file taken
whole and asynchronously on a read at offset 0 (an `.open` that fills a buffer);
later offsets continue it. An owner whose entries follow state that changes after boot
registers `DebugDir::set_refresh(owner, fn())`: the hooks run, with no
tree lock held, before the VFS looks up or lists that directory, and only
make idempotent builder calls. `debugfs::register_dir(name: &'static str,
dir: TcbArc<dyn DirOps>)` (Linux `debugfs_create_dir(name, NULL)`; a taken name
or `sched` or `tracing` is `AlreadyExists`) and `debugfs::unregister_dir(name)` keep
working for hand-written top-level directories. Every entry carries
`debugfs::attrs()` (the superblock identity) and an inode number from
`debugfs::alloc_ino()` / `alloc_ino_range(count)` (`get_next_ino()`), which
never collides with the fixed `sched/` tree.
`tracing/` shows `tracefs` (`tracefs::TraceFs`), which has one superblock and is
mounted at `/sys/kernel/tracing`, an empty directory of sysfs for that.
It describes the tracepoints of `narf_lib::tracepoint`: `available_events`,
`events/<system>/<event>/id` (`attr.config` of a `PERF_TYPE_TRACEPOINT` event)
and `format` (the text of its records' layout), and what `perf record` copies
into its file: `events/header_page`, `events/header_event`, an empty
`events/ftrace/`, `printk_formats` and `saved_cmdlines`. Directories are 0750,
files 0440 and the root 0700, as in Linux. `available_tracers` and
`current_tracer` say `nop`. There is no trace buffer, so no file that reads,
fills or filters one (`trace`, `trace_pipe`, `tracing_on`, `enable`, `filter`,
`trigger`, `set_event`), and there are no kprobes and uprobes, so neither
`kprobe_events` and `uprobe_events` nor their PMUs under
`/sys/bus/event_source/devices`. `tracefs::kernel_function(symbol)` is
`kallsyms_lookup_name` and `kallsyms_lookup_size_offset`, for event filters.
The DRM core fills `dri/` (see `drivers/gpu/specification/spec.md`).
`wakeup_sources` (0444) prints `narf_bus::wakeup::wakeup_sources_stats_text()`
(`wakeup_sources_stats_seq_show`'s table).
The wireless drivers fill `ieee80211/phy<N>/` (see
`wireless/specification/spec.md` §3.1.1).
The USB core fills `usb/devices` (`narf_drivers_usb::usb_devices_debugfs`,
see `drivers/usb/specification/spec.md`).
`block/` (`debugfs::blk_mq`, block/blk-mq-debugfs.c) has a directory per
registered whole disk, kept in step by a refresh hook; a disk with a
request queue gets the queue files (`state` with the `run` / `start` /
`kick` writes, `pm_only`, `poll_stat`, `requeue_list`, `zone_wplugs`),
`hctx<N>/` per hardware queue (`state`, `flags`, `dispatch`, `ctx_map`,
`tags_bitmap` from the block stage's numbered tags in
`sbitmap_bitmap_show` form, `sched_tags`, `sched_tags_bitmap` from its
scheduler tags, `active`, `dispatch_busy`, `type`) and `hctx<N>/cpu<M>/` (the three empty rq lists)
for the CPUs it serves (`cpu % nr_hw_queues`). With mq-deadline there is
`sched/` (`batching`, `starved`, `async_depth`, `dispatch`,
`owned_by_driver`, `queued`). `busy`, `tags` and the scheduler's request
lists are not published (no per-request records, no `sbitmap_queue`).
`dynamic_debug/control` (0644, also `/proc/dynamic_debug/control`) reads
and writes `narf_console::dynamic_debug`'s callsite table; a write over
4095 bytes is `E2BIG`, a failing query `EINVAL`. `dyndbg=` boot parameters
apply at `Stage::Early`.

Evdev registration publishes a stable `/sys/devices/platform/narf-input/inputN`
parent and `eventN` child, class links and the `13:(64+N)` device link, with
`N = DeviceId - 1` matching `/dev/input/eventN`. The input registry observer
is installed before the boot snapshot. Late registrations emit parent then
child ADD notifications after publication; removal emits child then parent
REMOVE notifications and removes discovery links. Refresh preserves existing
kobject identity and emits no duplicate ADD notifications.
A lookup of `/dev/input/eventN` returns the node without an evdev client;
`open(2)` creates one, so `stat` and `O_PATH` take no events and count as no
reader. Reads return whole 24-byte `struct input_event` records: `EAGAIN` (or
a wait on the client's readiness) while the client's queue is empty, `EINVAL`
below one record, `ENODEV` once the device is gone or the client revoked. The
`EVIOC*` ioctls follow `evdev_do_ioctl`, with `EINVAL` for an unknown request.
`EVIOCSFF` and `EVIOCRMFF` wait for the device's driver. The last close of the
open file erases the effects the client uploaded (`evdev_release`), in a task
of its own where the driver has to be told, or before the device's next upload
if that comes first. A write to a hardware `eventN` may
hold `EV_LED`, `EV_SND` and `EV_FF` records the device declares and the
`SYN_REPORT` behind them, nothing else.

`/dev/input/jsN` (13:N), `/dev/input/mouseN` (13:(32+N)) and
`/dev/input/mice` (13:63) follow `drivers/input/joydev.c` and `mousedev.c`
(`filesystem/src/devfs_input/legacy.rs`). `mice` is always there; the others
come and go with their devices, and with them their sysfs nodes beside
`eventN`, their class and `/sys/dev/char` links, their `-joystick` and
`-mouse` aliases and their `ADD` and `REMOVE` notifications. Numbers are used
again, so owner and mode (root, 0600 at first) belong to the device and a
looked-up node opens whichever device has its number then. A joystick read
below 8 bytes is `EINVAL`, one of exactly 12 the state in the 0.x layout, any
other whole events; an unknown request is `EINVAL`. A mouse has no requests
(`ENOTTY`). `/dev/psaux` is not there, as in a Linux without
`CONFIG_INPUT_MOUSEDEV_PSAUX`.

`/dev/uinput` follows `drivers/input/misc/uinput.c`. An open describes one
device (`UI_SET_*BIT`, `UI_DEV_SETUP`, `UI_ABS_SETUP`, or a written `struct
uinput_user_dev`), `UI_DEV_CREATE` registers it, and `UI_DEV_DESTROY` or the
last close removes it. Writes are the device's events; those of a type or code
it did not declare are dropped. Reads are what clients sent it: LED, sound and
`EV_FF` play events, and `EV_UINPUT` for an effect upload or erase the process
settles with `UI_BEGIN_FF_*` / `UI_END_FF_*` within 30 seconds. A read is
`ENODEV` without a device and would-block, never 0 bytes, while nothing is
queued.

`/dev/uhid` (misc 10:239, mode 0600, `filesystem/src/devfs_uhid.rs`) follows
`drivers/hid/uhid.c`: the process describes a HID device and plays its
transport. Each write is one `struct uhid_event`, zero where it is cut short.
`UHID_CREATE2` registers the device with `narf_input::hid_device` and binds a
driver (`HidDevice::bind`), so it has a hidraw node and the evdev nodes its
descriptor asks for; a second one is `EALREADY` (`FsError::AlreadyStarted`),
an empty descriptor or one above 4096 bytes `EINVAL`. The descriptor is
corrected as any transport's is (`narf_hid::fixup`). One that does not parse,
and a device that `narf_hid::quirks` says no HID driver is for, makes a device
no driver takes. `UHID_INPUT2` and the older
`UHID_INPUT` deliver a report, dropped when it is empty or its id is not an
input report of the descriptor. `UHID_DESTROY` or the last close removes the
device. Without one these are `EINVAL`, and an event that is not the
process's to send is `EOPNOTSUPP`. A read is one event, zero-filled to 4376
bytes and cut to the buffer (below 4 bytes `EINVAL`): `UHID_START` with which
report types have ids, `UHID_OPEN` / `UHID_CLOSE` for the first and the last
user, `UHID_OUTPUT`, `UHID_GET_REPORT` / `UHID_SET_REPORT`, `UHID_STOP`. The
queue holds 31 and loses the newest. A report request is one at a time, waits
at most 5 seconds for the `*_REPLY` with its id, and is `EIO` when that is
late, holds an error, or the device goes away.

`FileOps::write_refers_to(buf)` names memory of the caller that a `write(2)`
request points to; `sys_write` copies it in and calls `write_referring` in
place of `write`. The old `UHID_CREATE`, which holds its descriptor's address,
is the one user. LINUX-GAP: through `writev(2)` and the other write calls it is
`EFAULT`, Linux's `EACCES` for a writer whose credentials are not the opener's
is not checked, and a `writev(2)` or `readv(2)` of several segments is one
event, not one for each.

`FileOps::message_ops()` is `Some` for a device whose every read and write is
one whole message (`/dev/fuse`, `/dev/net/tun`). `MessageOps::read_message(max, copy)` gives the
next one of at most `max` bytes to `copy`, which puts it into the caller's
buffer, whole or in parts with the offset of each. `write_message(len, fetch)` takes one of `len` bytes or refuses it, and
has `fetch` copy the parts it wants; `write_message_parts(parts, fetch)` is the
same for a `writev(2)` with buffers of those lengths. All read and write calls use them in place
of `read` and `write`, also for a length of 0, and leave the position alone. A
blocking read waits for a message in each of them; LINUX-GAP: in `io_submit(2)`
it is `EAGAIN`. A blocking write that is `EAGAIN` waits for `POLLOUT` and is made
again.

`FileOps::hardware_clock()` optionally returns the retained precision-clock
interface for a dynamic clock fd, and `FileOps::ptp_clock()` its
`narf_time::phc::ClockHandle` (the registry state `clock_adjtime` needs:
the dialed frequency). `devfs_ptp` publishes registered `/dev/ptpN`
nodes (0600), PHC capability ioctls (GETCAPS with `adjust_phase` /
`max_phase_adj`) and bounded system/device offset sampling
(old and v2 layouts, at most 25 samples). Ioctl size/direction are validated;
user access uses `IoctlContext`. Open descriptors retain their clock object
across registry removal/index reuse. Driver removal determines whether that
object can still serve operations; an old fd never resolves a replacement.


The `/dev/fb0` proxy forwards the driver's complete `MmapBacking`, including
memory type and lifetime, instead of rebuilding it from `mmap_frames`.
Framebuffer device mappings request WC; the memory owner retains WB for
System RAM leaves, including RAM-backed virtual scanouts.


### 3.0a Filesystem type and device registration

`FileSystemType` describes a mountable type, separately from an instantiated
`FsInstance`. `lookup_fstype(name) -> Option<FileSystemType>` returns a copy
without calling filesystem code. `FileSystemType::init(&MountRequest)` builds
an instance; the caller attaches it with its namespace and mount flags.
`MountRequest` carries the requested type/subtype, resolved source, filesystem
options, creator uid/gid and whether this is the initial mount namespace.

- `register_fs_type(FileSystemType)` registers a contextual constructor.
- `register_fstype(name, FsBuilder)` adapts the existing source/options
  callback; `register_block_fstype` also records the block-device requirement.
- `check_disk_blocks(dev, most, complaint)` refuses (`InvalidData`, `EINVAL`)
  a disk whose logical blocks are above the `most` bytes that a type takes,
  with the line that Linux prints then on the console.
- Duplicate registration replaces the descriptor. Exact names precede
  explicitly enabled `name.subtype` matches. Aliases are separate entries.
- `FileSystemType::owner` (`MountOwner`, set with `owned_by`) says whose
  CAP_SYS_ADMIN a new instance takes, as Linux's `FS_USERNS_MOUNT` and
  `fc->user_ns` do: `Host` unless the type says otherwise, `User` (tmpfs, ramfs,
  devpts, bpf, binfmt_misc, overlay, fuse), `Pid` (proc), `Net` (sysfs), `Ipc`
  (mqueue) or `Cgroup` (cgroup, cgroup2). An alias has its type's. The mount
  system calls ask it; `init` does not, so a kernel caller may build any type.
- `FileSystemType::of_net(name, fn(net_ns) -> Arc<dyn FsInstance>)` is a type that
  shows a network namespace, and `FileSystemType::of_namespace(name, owner,
  fn(&MountRequest, &MadeIn))` one that shows an IPC namespace (mqueue), a PID
  namespace (proc: `procfs::view::ProcFsOf`, which shows it to every reader through a
  `PidView`, and that of the kernel's own mounts is the initial one) or a cgroup
  namespace (cgroup, cgroup2): `init_in(&MountRequest, &MadeIn)` makes the instance of
  the one that the context was made in, `init` that of the calling task's.
- `registered_fstypes()` snapshots this same catalog for `/proc/filesystems`,
  including unmounted types and the correct `nodev` classification.
- Registration and lookup never probe devices or construct instances. Callback
  execution must occur outside registry and syscall context locks. Builtin
  descriptors are installed lazily; driver registration happens at boot or
  Linux ABI installation before those syscalls are exposed.
- Root-device format detection retains its separate `FsType` factory map;
  that map chooses a driver from on-disk signatures, not a userspace type name.
- `FsInstance::always_read_only()` (default `false`) declares that every mount
  of the instance is read-only, as Linux `fill_super` setting `SB_RDONLY`
  does (squashfs; iso9660, whose read-write mounts Linux refuses). Every
  mount path ORs `mnt_flags::READONLY` into such a mount, so writes are EROFS
  at `mnt_want_write`, before any filesystem operation.

### 3.0a.1 Device-mapper activation

`device_mapper::Control` implements `/dev/mapper/control` (character device
10:236, mode 0600) using Linux's `dm_ioctl` ABI, as `dmsetup`, LVM and
`cryptsetup` drive it. Every request requires `caller_capable(CAP_SYS_ADMIN)`
in the initial user namespace (EACCES without it). The interface version is
Linux v6.8's, 4.48.0; a status asked for as an IMA measurement is EINVAL. The
targets are those of `narf_block::dm` (block spec §3.10): `linear`, `striped`,
`zero`, `error`, `crypt` and `verity`.

All 18 commands are implemented (`drivers/md/dm-ioctl.c`):

- DEV_CREATE makes a device with no table: zero capacity, I/O fails, not
  suspended. A name or UUID in use is EBUSY. With PERSISTENT_DEV the minor
  asked for is used.
- TABLE_LOAD builds a table of any number of targets beside the one in use;
  the first is also checked against its devices' limits (`dm_setup_md_queue`).
  It announces the disk (ADD) the first time. A table may not map onto its own
  device, directly or through others, nor make a stack of more than 17 mapped
  devices, and is refused (EROFS) for writing over
  a device that is read-only or that `narf.disks` protects.
- DEV_SUSPEND with the suspend flag holds back new I/O and waits for what is in
  the table; without NOFLUSH or SKIP_LOCKFS it first syncs the filesystems
  mounted from the device. Without the flag it switches to the loaded table,
  if any (a table its devices cannot hold is EINVAL and leaves the device
  suspended on the old one, as does one with another logical block size while
  something holds the device), lets I/O through, and emits CHANGE with
  `DM_COOKIE=<event_nr>` and, when the size changed, `RESIZE=1`. The queue
  limits, the size every open handle sees and the `slaves`/`holders` links
  follow the new table.
- DEV_REMOVE is EBUSY while an open, mounted filesystem or stacked mapping
  holds the device, or with DEFERRED_REMOVE is put off until the last holder
  is gone (looked for every 50 ms); `@cancel_deferred_remove` takes that back.
  REMOVE_ALL removes what nothing holds.
- DEV_RENAME sets a name, or the UUID of a device without one, and emits
  CHANGE.
- DEV_STATUS, TABLE_CLEAR, TABLE_DEPS, TABLE_STATUS (info and table lines,
  with BUFFER_FULL when the reply does not fit), LIST_DEVICES (event numbers,
  UUIDs, prefix filter), LIST_VERSIONS and GET_TARGET_VERSION report state;
  QUERY_INACTIVE_TABLE selects the loaded table.
- DEV_WAIT sleeps until the device's event number differs from the caller's or
  a signal arrives. A poll of the control file reports events after its open or
  its last DEV_ARM_POLL.
- TARGET_MSG goes to the target at a sector. DEV_SET_GEOMETRY sets what
  `HDIO_GETGEO` reports, until the size changes.

I/O of a suspended device sleeps, uninterruptibly as on Linux. Removal ends the
wait with an error. An async submitter sleeps in its own future
(`BlockDeviceSync::held_back`, block spec §3.10), so the task that will resume
the device can run. `sync(2)` sends no cache flush to a suspended device.

DEV_SUSPEND waits for the write-back and for the requests in the table under a
lock of the one mapping (`md->suspend_lock`), not under the lock the other
commands share: a request may be waiting for another mapping to be resumed. A
signal ends the wait for the requests (EINTR) and lets I/O through again.

Differences from Linux: the logical block size of a held device is fixed, since
requests are numbered in blocks and not in sectors; suspension syncs but does not freeze the filesystem, so
a snapshot taken under it is one a journal recovers; a crypt table is not
loaded over a live crypt table (below); the `@stats` messages, the crypt
target's key messages and IMA measurement are absent; a table's device paths
are registry names, `/dev/mapper/<name>` or `major:minor`, not arbitrary
symlinks.

`cryptsetup` performs LUKS parsing, key derivation and key authentication in
userspace. TABLE_LOAD hands the target line to `narf_block::dm_crypt::crypt_ctr`
(block `encrypted.md` §3.5): any cipher specification in either Linux syntax
whose transforms the crypto API has (`aes-xts-plain64`,
`capi:xts(aes)-plain64`, `aes-cbc-essiv:sha256`, `aes-cbc-lmk`, ...), a hex
key or a `:<size>:logon|user:<desc>` key from the caller's keyrings,
validated payload bounds and 512/1024/2048/4096-byte encryption sectors. The
ordinary single-segment LUKS1/LUKS2 activation path can therefore use the
existing Linux tool. `sector_size`, `iv_large_sectors`, and explicit
`allow_discards` are supported. The workqueue placement options are
accepted by the synchronous crypt engine and reported in the status.
Integrity profiles (`integrity:`, AEAD, the `random` IV) and unknown options
are rejected. A refused table logs Linux's `device-mapper: table: 253:<minor>:
crypt: <message>` and fails with its errno where the filesystem error set has
it (ENOENT, ENOMEM, ENODEV, EROFS, EACCES; otherwise EINVAL). The status
lists the features in Linux's fixed order and a keyring key by its
description.

Ioctl allocation is capped at 1 MiB. Copied table
buffers and decoded keys use zeroizing storage. SECURE_DATA requests clear
the user input buffer before processing; table status returns a zero-filled
key placeholder preserving key length, never the volume key. Loading a crypt
table over a live crypt table is refused (EBUSY), so this redacted status
cannot be used to replace a live key.
The mapped adapter retains guarded backing devices. Neither raw supplied
keys nor mapping creation confer authenticated encrypted-root write authority;
`narf.disks` continues to gate both the mapped view and its backing disk.

Each mapping owns a stable registered `/dev/dm-N` block node (major 253),
published at create, plus `/dev/mapper/<name>` as a devfs alias. The mapping
UUID/name, size, device number and backing dependency are projected into
sysfs; procfs reports the same major/minor. Node discovery is synchronous and
does not require udev. `/dev/mapper` also accepts symlinks, renames and
unlinks as devtmpfs does, so udev's own `mapper/<name>` link (a temporary
name renamed into place) replaces the synthesized one; such links are dropped
with their mapping. A resume, rename or removal that emitted its uevent sets the
UEVENT_GENERATED output flag, and udev's rules then complete the cookie.
`block_source_name` resolves mapper
aliases for named filesystem constructors, including Btrfs and ext4 mounts.
Linux's historical libdevmapper existence bit is preserved in successful
responses.
Block nodes implement `BLKROGET` using their effective read-only state, in
addition to the existing size and sector-geometry queries used by cryptsetup.
`BLKBSZGET` writes a four-byte C `int`, matching Linux's historical payload
ABI even though its command number encodes an eight-byte `size_t`; bytes
after that result remain untouched. `BLKCRYPTOIMPORTKEY`,
`BLKCRYPTOGENERATEKEY` and `BLKCRYPTOPREPAREKEY` go to
`narf_block::blk_crypto::ioctl` with the device's crypto profile (a
partition's is its disk's; `EOPNOTSUPP` without one).

`BLKRRPART` reads a disk's partition table again and `BLKPG` adds, deletes or
resizes one partition without looking at the table (block §3.5). Both need
`CAP_SYS_ADMIN` (`EACCES`) and a whole disk (`EINVAL` on a partition). A
partition to be removed must not be in use, and one to be added must not take
blocks or a number of another (`EBUSY`); a range that is empty, unaligned to
the logical block or past the end of the disk is `EINVAL`, and a partition
that does not exist `ENXIO`, as is a disk that another has replaced since it
was opened. A partition that is writable only by a `narf.disks` designation
cannot grow (`EPERM`). `BLKRRPART` is `EINVAL` on a device-mapper disk, and on a loop device without `LO_FLAGS_PARTSCAN`, which `BLKPG` does not need.
`sysfs::partitions_changed` then brings the tree up to date and emits `remove`
for the partitions that went, `change` for the disk when it was read again and
has a table, and `add` for those that came. Owner and mode set on a node in
`/dev` go with its partition (LINUX-GAP: not when a driver takes a whole disk
away, where the next one of that name has them).
LINUX-GAP: `BLKRRPART` does not look for an exclusive opener of the whole disk,
`BLKPG_RESIZE_PARTITION` past the end of the disk is `EINVAL`, where v6.8
accepts it, and `BLKPG` takes the 64-bit layout of its argument only.

A driver of another crate whose disks come and go on demand (`loop` and `nbd`
do it this way) uses `devfs_block`:

```rust
pub struct BlockMajor { major: u32, name: &'static str,
                        number: fn(&str) -> Option<(u32, u32)> }
pub fn register_blkdev(major: BlockMajor);        // numbers, /proc/devices
pub fn add_disk(name: &'static str, dev: TcbArc<dyn BlockDeviceSync>); // does not read
pub fn del_disk(name: &str);                      // its partitions first
pub fn disk_changed(name: &str, resized: bool);   // sysfs, uevent `change`
pub fn read_partitions(name: &str);               // reads the disk: may wait
```

`add_disk` returns without reading the disk, whose requests may need the very
task that adds it. The driver calls `narf_block::check_block_device(name)`, from
a task that can wait, as soon as the disk can be read: until then the write
policy knows the disk by its name alone.

`sysfs::register_disk_attrs(add: fn(&'static str, &Kobject))` lets it add
attributes to `/sys/block/<disk>/`; it is asked about every disk whenever the
tree is refreshed.

A target may announce a condition of its own in a CHANGE uevent of the mapping
(`EventSink::uevent`): `verity` names a corrupt block.

`sysfs::refresh_block_devices()` refreshes discovery links without emitting
uevents or completing cookies. DM nodes live at `/sys/devices/virtual/block/dm-N`
with `/sys/block`, `/sys/class/block` and `/sys/dev/block/253:N` aliases;
`dm/{name,uuid,suspended}` and size/geometry attributes reflect live state.
Identity-bound `slaves`/`holders` links describe the backing dependencies, one
pair per device of the active table.
`/sys/class/misc/device-mapper` and `/proc/misc` identify control device 10:236;
`/proc/partitions` and `/proc/diskstats` use the same block device numbers.

A mapping's `dm-N` uevent carries Linux's generic block variables only
(`MAJOR`, `MINOR`, `DEVNAME`, `DEVTYPE=disk`); its name and UUID are the
`dm/` attributes `10-dm.rules` reads.

```rust
pub mod device_mapper {
    /// DM_COOKIE of the boot activation's resume CHANGE: (DM_UDEV_PRIMARY_SOURCE_FLAG
    /// | DM_UDEV_DISABLE_LIBRARY_FALLBACK) << DM_UDEV_FLAGS_SHIFT, base 0.
    pub const BOOT_ACTIVATION_COOKIE: u32; // 0x600000
    pub fn activate_boot_root(name: &str, uuid: &str, backing_name: &str,
                              crypt: EncryptedBlockDevice) -> Result<&'static str, BlockIoError>;
    pub fn release_boot_root(registry_name: &str);
    pub fn boot_root() -> Option<(&'static str, TcbArc<dyn BlockDeviceSync>)>;
    pub fn take_activation_cookie(registry_name: &str) -> Option<u32>;
    pub fn luks_dm_uuid(version: LuksVersion, header_uuid: &str, name: &str) -> String;
}
pub mod sysfs {
    pub fn dm_activated(registry_name: &str);
}
```

`activate_boot_root` publishes a boot-unlocked root as an ordinary active
mapping, as the initrd's `systemd-cryptsetup` would have: `dm-<lowest free
minor>`, DM name `name`, DM UUID `uuid` (`luks_dm_uuid`: libcryptsetup's
`CRYPT-<LUKS1|LUKS2>-<header UUID without dashes>-<name>`), one `crypt`
target at sector 0 over the payload whose TABLE_STATUS is Linux's
`crypt_status` line with the key redacted, and the LUKS partition as its one
dependency. `crypt` must be an authenticated LUKS open of exactly the
registered `backing_name`; the entry is registered through
`narf_block::registry::register_encrypted_root`, so it keeps exactly that
partition's write authority and `narf.disks` gates it as before. Its table is
never replaced while registered: TABLE_LOAD and suspension of this mapping
return EBUSY, and so does DEV_REMOVE while the root is mounted.
No `allow_discards`, cryptsetup's default. DEV_STATUS reports it ACTIVE with
a nonzero open count while mounted, which libcryptsetup's `crypt_status`
reports as `CRYPT_BUSY`: the installed system's `systemd-cryptsetup attach`
then logs "Volume <name> already active." and succeeds.
`release_boot_root` withdraws it when the root then fails to mount;
`boot_root` names it.

The boot activation is announced as Linux announces a resume: the mapping's
coldplug ADD, then a CHANGE carrying `DM_COOKIE=BOOT_ACTIVATION_COOKIE`, once
(`take_activation_cookie`). `sysfs::emit_block_device_add_events` emits the
CHANGE after the mapping's ADD; `sysfs::dm_activated` emits both at once when
the boot block ADDs were already queued. On the CHANGE, `10-dm.rules` decodes
the cookie with `dmsetup udevflags` (`DM_UDEV_PRIMARY_SOURCE_FLAG=1`), creates
`/dev/mapper/<name>` and records the flag in the udev database;
`13-dm-disk.rules` probes the filesystem; `99-systemd.rules` leaves the device
ready; `95-dm-notify.rules`' `dmsetup udevcomplete` succeeds with no semaphore
for a base-0 cookie. Every later coldplug ADD (`udevadm trigger`) imports the
recorded flag and keeps the mapper link, as for a mapping activated in an
initrd. A first ADD without it is treated as Linux treats `dm_create`'s ADD:
`dm_disable`, `SYSTEMD_READY=0`.

`device_mapper::device_number(registry_name)` and
`device_mapper::mapping_info(registry_name)` supply non-secret discovery
snapshots. Dependency snapshots include the immutable backing registration IDs,
so removal/reuse of a registry name cannot relink a stale mapping to new media.

### 3.0d Random devices and the userspace CSPRNG floor

`/dev/random` (1:8) and `/dev/urandom` (1:9) are identical post-5.18 Linux
devices backed by `csprng`, a ChaCha20 pool that also serves `getrandom(2)`
and the ELF `AT_RANDOM` aux vector. The pool's entropy contract (issue
#1026) is part of this crate's public interface:

- The pool seeds from a three-class ladder (issue #1074): the
  key-material surface (`try_fill_key_material`, seed-grade RDSEED on
  x86_64 / RNDR-RNDRRS on aarch64, SP 800-90B health-tested) whenever a
  seed-grade source is present, else — x86_64 only — the protocol adapter
  over RDRAND, recorded as the pool's **Conditioned** seed class, else —
  when no architectural source exists at all — 256 bits credited by
  the hardware RNG core's feeder from a device source (virtio-rng,
  VirtIO 1.2 §5.4; a TPM; the SMCCC TRNG; an SoC RNG block; crypto
  spec §3.2), recorded as the pool's **HwRng** seed class. HwRng is
  device-provided entropy, not architectural
  entropy: it is explicitly labelled wherever the class is observable
  and is never permitted to seed key generation. No other source
  exists: there is no cycle-counter or timer fallback, and a
  present-but-refusing higher rung (starvation or health latch) is
  never routed around via a weaker draw.
- Every processor answers from a key of its own, drawn from the pool's after
  each seed (`crng_make_state`; processors beyond 64 share). Every request
  replaces that key (`crng_fast_key_erasure`), and its lock is held for one block
  of the cipher whatever the request's length. A work item reseeds the pool when
  the seed is a minute old (`crng_reseed_interval`: sooner in the first two
  minutes); a request that comes first does, and one after 1 MiB of output, of
  which every processor reports 128 KiB at a time. Reseeds draw from the pool's own class only and
  never downgrade it; a failed reseed leaves the pool serving from its
  existing key, counted in `PoolState::reseed_failures`.
- `csprng::add_vmfork_randomness(id)` is for a virtual machine that is a copy:
  it takes `id` in, seeds the pool again and calls whoever used
  `register_vmfork_notifier`. The VM Generation ID driver calls it.
- `csprng::pm_notification(resumed)` (`random_pm_notification`) runs before and
  after every suspend and hibernation: it mixes the moment in, and seeds the pool
  again after the sleep. `narf-power` registers it.
- `csprng::reseed()` (`crng_reseed`) does it at once: for `RNDRESEEDCRNG`, and
  for a machine that may be running from a copy of its memory. What is written
  to the devices or passed to `RNDADDENTROPY` is mixed into the input of the
  next seed (`csprng::add_uncredited`); it is never credited, so userspace
  cannot make an unseeded pool ready. The ioctls that change the pool need
  `CAP_SYS_ADMIN`, and an unknown one is EINVAL (`random_ioctl`).
- While unseeded, cryptographic fills fail: `csprng::try_fill` returns
  `CsprngError::EntropyUnavailable`, device reads fail with
  `FsError::WouldBlock`, `getrandom(2)` without `GRND_INSECURE` returns
  `-EAGAIN`, and `AT_RANDOM`
  is omitted from new processes. The in-kernel `csprng::fill`
  (`get_random_bytes`, the net stack's hook) always answers and returns
  whether the bytes are the pool's. While the pool is unseeded it answers
  from a hash chain over the clocks, the device timings and the CPU's
  random instruction, which is not credited and never reaches the pool:
  such bytes do for identifiers, hash seeds and backoffs, never for keys.
- The seed class is observable, never silent: `csprng::seed_class()`,
  the boot console line, and the kernel log announce a Conditioned or
  HwRng seed or an unseeded pool; `RNDGETENTCNT` and
  `/proc/sys/kernel/random/entropy_avail` report `entropy_avail_bits()`
  (4096 seeded, 0 unseeded) rather than constants. The read-only
  `/proc/sys/kernel/random/poolsize` reports that capacity in bits
  independently of readiness, so seedrng can size its saved seed.
- `/proc/sys/kernel/random/uuid` (a new version 4 UUID per read) and
  `boot_id` (one per boot, drawn at the first read) are pool output, as in
  Linux's `proc_do_uuid`, and always answer, by way of `csprng::fill`.

### 3.0b Inode timestamps

`InodeAttrs` carries `atime_ns`, `ctime_ns` and `mtime_ns`: exact wall-clock
nanoseconds as the filesystem stores them, 0 meaning "not tracked". `stat` and
`statx` prefer `mtime_ns` over `Stat::mtime_cycles`, whose ns→cycles→ns
round trip is not exact. A directory's mtime comes from
`DirOps::dir_mtime_ns()`. Disk filesystems report their on-disk times exactly
for files and directories, at the format's precision (ext4's `*_extra`
nanoseconds, btrfs nanoseconds, FAT 2 s, exFAT 10 ms with UTC offset, udf
microseconds with timezone, iso9660 recording date with GMT offset, whole
seconds for minix/squashfs/jffs2/9P2000, nanoseconds for ubifs). Times before the epoch clamp to 0.

`atime::touch_atime` moves the access time. The VFS calls it where Linux does
(read, splice, mmap, getdents, readlink, a followed link, exec), with the flags
of the mount: `noatime`, `nodiratime`, `relatime` (the default of every mount)
or `strictatime`. `O_NOATIME`, `chattr +A` and a read-only mount or superblock
keep it. A filesystem answers `FileOps::atime_needs_update` and
`update_atime`, and their `DirOps` twins, or has no access times. ext2/3/4 and
tmpfs do; `FileOps::read` alone never moves one.

`devfs::register_provider(DeviceProvider)` registers a named device family with
file lookup, directory lookup and enumeration callbacks. Replacement is
idempotent; `unregister_provider` removes the family from every devtmpfs view.
Callbacks run outside the provider lock. Builtin nodes have one descriptor
for type, construction and visibility; `iter` and `enumerate` expose the same
live entries, with duplicate names suppressed. Static names precede providers,
then the block registry. Existing USB serial,
video and RFCOMM installation wrappers adapt to this provider API.

What drivers and tables answer is a view, which programs see through a
`devfs::DynamicDirectory` (`devfs/tree.rs`), one for each directory. It has what
programs made there, and the names of the view's nodes that are gone. As in a
tmpfs, any name can be given, replaced, exchanged or removed, and any directory
takes any node. A name that a program gave comes before one of the view, except
that a device number that a program registers at the name of its device opens the
device. A device under another name finds its driver by its first one; when
the driver has it no more, the node stays and an open is `ENXIO`. A directory of a
view that is renamed takes along the nodes it has at that moment and shows no view
any more. `sysfs::kobject_emit_uevent` tells devtmpfs of each device that is added
or removed (`devtmpfs_create_node`, `devtmpfs_delete_node`): the device gets its
own name back, and the directories on the way are made if they are gone, but
nothing that a program put there is replaced. udev publishes an alias as a symlink
that it renames over the generated one. A
generated `by-label`, `by-uuid` or `by-partuuid` alias that several disks carry
names a built-in one before a removable one, as `root=` does.
`/dev/rtc0` ownership and permissions
persist across lookups so authorized udev metadata updates survive closing
the original fd; device identity and RTC operations remain fixed.
`rtc_class` ports the Linux RTC class core behind `/dev/rtc0`: exclusive
open, the `rtc_dev_read`/`poll` event word, the `RTC_*` alarm, update,
periodic and param ioctls, and `/sys/class/rtc/rtc0/{name,max_user_freq,
wakealarm}`. `rtc0/hctosys` is `narf_time::hctosys::hctosys_show`. A
driver registers its hardware with
`rtc_class::register_hardware(TcbArc<dyn RtcHardware>)`; without one the alarm
ioctls fail EINVAL and `wakealarm` is absent, as without
`RTC_FEATURE_ALARM`. `RTC_RD_TIME` and sysfs `date`/`time`/`since_epoch`
read the hardware clock (`ops->read_time`; the wall clock without
hardware), and `RTC_SET_TIME` writes it (`ops->set_time`, EINVAL without
hardware, the driver's ERANGE outside its range) without stepping the
system clock, as in Linux. `offset` is not published (no `set_offset`).
`RtcHardware::can_wake` is `device_can_wakeup` of the RTC's parent and
`RtcHardware::alarm_offset_max` how many seconds ahead its alarm reaches.

The alarm timers have a timer of their own on the same alarm (`rtctimer` in
`kernel/time/alarmtimer.c`). `rtc_class::alarmtimer_rtcdev()` is whether there
is an RTC that can wake the machine, which decides whether CLOCK_REALTIME_ALARM
and CLOCK_BOOTTIME_ALARM exist. `alarmtimer_start(min_ns)` programs it
(`rtc_timer_start`), rounded up to a second and bounded by `alarm_offset_max`
(`rtc_bound_alarmtime`), and `alarmtimer_cancel()` takes it back. Its expiry
raises no event for `/dev/rtc0`. `sysfs::add_alarmtimer_device(name)` publishes
the `alarmtimer` platform device below `rtc0`, with its bus, driver and
`power/wakeup*` entries, and `sysfs::add_rtc_device(name)` the RTC's own below
`devices/platform`, behind the `rtc0/device` link (where rtcwake reads
`power/wakeup`).

`sysfs::register_provider(SysfsProvider)` registers a named boot population
callback. `populate_all()` snapshots callbacks and invokes them without its
lock. Providers support explicit refresh after probes and use the existing
kobject/class registration API. Every sysfs mount shares that live graph;
mounting a new view never repopulates it or emits device ADD events.
`SysFs::for_mount(net_ns)` is the one superblock of the sysfs of a network namespace,
with its own `st_dev` and inodes; it shows that namespace's network devices and does
not keep the namespace.

A kobject, its notification state and the box of every callback are shared
memory, whichever protection domain publishes them, and so is a uevent on its
way to a socket. What a callback captured stays in the memory of its publisher:
a text attribute's `show` and `store`, a binary attribute's `read`, `write` and
`mmap`, a `firmware_attributes` device's pair and a `DebugFile`'s callbacks
record the domain that publishes them (`published.rs`), run in it for whoever
opens the file, and are dropped in it. The text of a `show` reaches the reader
as a shared copy; an asynchronous debugfs `show` is polled in that domain. A
debugfs refresh hook runs in the domain that set it. What the kernel itself
publishes (FRAME, or the kernel side of a system call) runs as its caller, and
so do the files of PCI functions, memory blocks and nodes, whichever driver has
them made: `populate_pci_function` and `refresh_memory_blocks` run as the kernel.
A callback that needs a further domain enters it itself.

`sysfs::kobject_remove_attr`, `Kobject::remove_child` (which removes everything
below the directory too) and `DebugDir::remove` and `clear` let no callback of the
files begin any more, and wait until those that run are over
(`narf_scheduler::callback_gate`, Linux `kernfs_drain` and `debugfs_remove`). After
that the driver may let go of what they work on. An open file of a removed sysfs
file answers `NoDevice`, one of debugfs `Io`, and mappings of a removed binary file
are taken from the programs that have them. A callback that removes its own file is
not waited for. Where the caller may not sleep or has a lock nobody waits, and what
a callback captured lives until its last run is over; who removes directories under
a publication lock makes a `sysfs::SettleRemovals` before it takes the lock, which
waits after that is released. The variables of a device's `uevent` file still go
into an event that its owner sends after the removal.

`sysfs::class_device_unregister(class, name)` removes a class device's
`/sys/class/<class>/<name>` entry (directory or link placement) at driver
teardown, returning whether an entry was removed; a second call is a
no-op, and readers holding the kobject keep it alive.
For network interfaces registered or updated after boot population,
`sysfs::sync_net_iface(key, emit)` publishes or reparents `/sys/class/net/<name>`,
its canonical `/sys/devices/.../net/<name>` kobject, and any wireless
`/sys/class/ieee80211/phy0` entry (emitting `ADD` for a new one when `emit` is set; a change of a device's state has no
uevent, as in Linux, but an `RTM_NEWLINK`),
and `sysfs::unpublish_net_iface(key)` tears them down with `REMOVE`. `key` is
`NetIfaceInfo::key`, which a device keeps when it is renamed: then its directory
moves, with a `move` event that has the old path in `DEVPATH_OLD`.
What is made below a network device's directory belongs to root of the user
namespace that the device's network namespace belongs to, as the maps of that one are
at the time (`net_owner::root_of`), and to the new namespace's root when the device
goes to another; `brif` and `bonding_slave` stay the host's root's. The network
layer tells of namespaces with `net_owner::{register, unregister}` and of the
caller's authority with `net_owner::install_administers(fn(net_ns) -> bool)`.

`sysfs::populate_power_supply()` creates the class without inventing an AC
adapter or BAT0. Driver-owned supplies, their live attributes and writable
uevents survive provider refresh. The power bridge owns hardware enumeration,
units, cached firmware snapshots and unavailable-value errors.

`sysfs::kobject_add_fallible_attr(kobj, name, show)` registers a read-only text
attribute whose callback returns `Result<String, FsError>`. A nonempty file
read propagates the callback error to the caller. Kernel callers can use
`Kobject::attr_show_result` to retain this error.

`sysfs::kobject_add_attr_mode(kobj, name, mode, show)` declares a text
attribute with a mode other than the default 0444 (0644 with a store)
(`sysfs::attr_mode::kobject_set_attr_mode` re-modes an existing one),
`sysfs::kobject_add_store_attr(kobj, name, mode, store)` one that can only be
written, and
`sysfs::kobject_add_sized_bin_attr(kobj, name, mode, size, read)` a binary one
with its `bin_attribute` mode and size, which `stat` reports
(`sysfs::bin_blob_read(bytes)` reads a fixed blob). sysfs nodes are owned by
the host's root unless they are a network device's, so the open path's mode check
keeps a 0400 attribute root-only. A symlink first belongs to whom the directory does
that it leads to. `chown` and `chmod` hold for as long as the entry is there. Nobody
opens an attribute for what no bit of its mode allows, or for writing if it has no
store (`EACCES`). A write
to an attribute whose declared mode has no write bit is `PermissionDenied`
even when it has a store, which is then the boot command line's alone.

A file that is open when `sysfs::kobject_remove_attr` removes its attribute answers
reads and writes with `NoDevice` from then on, also when an attribute of that name
comes back (`kernfs_get_active`).

`sysfs::publish_dmi(&RawTable)` projects an SMBIOS table as Linux's
`dmi-id.c` and `dmi_scan.c::dmi_init` do, and the built-in `dmi` provider
(`sysfs::populate_dmi`) publishes the boot table:
`/sys/devices/virtual/dmi/id` (linked from `/sys/class/dmi/id`) carries one
attribute per `DmiIdent` field the table has, "%s\n" of the saved bytes, with
`product_serial`, `product_uuid`, `board_serial` and `chassis_serial` 0400
and the rest 0444; `modalias` is `get_modalias`'s `dmi:bvn…:…:pfa…:` with each
value `ascii_filter`ed; the writable `uevent` carries `MODALIAS=`; and
`/sys/firmware/dmi/tables/{smbios_entry_point,DMI}` are the entry point and
the walked table, 0400 and sized as them.

`sysfs::firmware_acpi::publish_acpi_tables(xsdt_entries, dsdt, early)` (called by
`narf-power`'s `acpi-sysfs-tables` initcall with `narf_acpi`'s XSDT walk and
DSDT choice) rebuilds ACPICA's root table list — XSDT order, the FADT's DSDT,
FACS and X_FACS right after the FADT — and publishes
`/sys/firmware/acpi/tables/<SIG>[N]` as `acpi_table_attr_init` names them
(an instance number only when a signature repeats), 0400, sized to the table
and read live through the direct map (`direct_map_read` refuses ranges outside
the mapped window). `tables/data/{BERT,CCEL}` are the BERT error region and the
CCEL log area. Tables AML `Load` installed before publication (`early`, from
`narf_aml::table_load::subscribe`) are `tables/` entries numbered with the
firmware's; `firmware_acpi::table_installed`, the install handler, puts later
ones in `tables/dynamic/` (`acpi_sysfs_table_handler`), each numbered one past
every earlier table of its signature, read from the installed copy. `pm_profile` is the FADT `preferred_profile` ("%d\n", 0 for a FADT of
at most 132 bytes). `fpdt/` (Linux `drivers/acpi/acpi_fpdt.c`) follows the
first FPDT's FBPT and S3PT subtables: `FBPT` / `S3PT` are 0400 binary files
over them, and their records publish `boot/{firmware_start,bootloader_load,
bootloader_launch,exitbootservice_start,exitbootservice_end}_ns`,
`suspend/{suspend_start,suspend_end}_ns` and `resume/{resume_count,
resume_prev_ns,resume_avg_ns}` ("%llu\n" / "%u\n"), read live; any malformed
entry, subtable or record (or, on x86_64, an address above the CPUID
physical width) publishes no `fpdt/` at all. `bgrt/` (Linux
`drivers/acpi/bgrt.c`) is published for the BGRT `narf_boot::bgrt::accepted()`
kept: `version`, `status`, `type`, `xoffset`, `yoffset` ("%d\n" of the table
fields) and `image` (0444, the BMP, sized by its header), unless the image
cannot be read. The source is kept and republished by the `acpi-tables`
provider. `/sys/firmware/acpi/interrupts/` is published by
`narf_drivers_platform::acpi_interrupts` once the SCI handler is installed
(`acpi_irq_stats_init`): `gpe%02X` per FADT GPE, `ff_pmtimer`,
`ff_gbl_lock`, `ff_pwr_btn`, `ff_slp_btn`, `ff_rt_clk`, `gpe_all`, `sci`,
`sci_not` and `error`, all 0644. A read is `counter_show`'s `%8u` count of
`narf_acpi::events`, and for a GPE or fixed event its `  EN`, ` STS`,
dispatch-state (`invalid` without a handler or method or `_PRW` notify list,
`enabled`, `wake_enabled`, `disabled`) and `masked` / `unmasked` columns; a
GPE outside NARF's byte-port blocks reads -ENXIO. Writes follow
`counter_set`: `disable` / `enable` / `clear`, `mask` / `unmask` (GPEs), a
`kstrtoul` number sets the count, writing `sci` clears every counter, and
anything else, an event without a handler, or a write to `gpe_all`,
`sci_not` or `error` is -EINVAL.

The built-in `firmware` provider publishes the boot-handoff firmware views.
On x86_64, `/sys/firmware/memmap/<N>/{start,end,type}` is
`narf_boot::x86_64::firmware_memory_map()` (the bootloader's map with raw E820
types) sanitized as `e820__update_table` sanitizes it, one entry per range in
address order: `start` / `end` are "0x%llx\n" with `end` inclusive, and `type`
is the `e820_type_to_string` name.
When NARF booted from 64-bit EFI (`FirmwareHandoff::efi_system_table`), the
same provider publishes `/sys/firmware/efi/fw_platform_size` ("64"), `systab`
(0400; `ACPI20=`, `ACPI=`, `SMBIOS3=`, `SMBIOS=` from the configuration table,
a later entry for a GUID replacing an earlier one) and, on x86_64, `fw_vendor`,
`runtime` and `config_table` ("0x%lx\n"); aarch64 takes the system table from
the DT `/chosen` `linux,uefi-*` handoff and, like Linux, has no `memmap/`. Pointers the firmware converted in
`SetVirtualAddressMap` are mapped back to physical through the final EFI memory
map, so the values are the physical ones Linux reads before the switch. An
ESRT (`b122a263-3661-4f68-9929-78f8b0d62180`) that passes `efi_esrt_init`'s
checks (in one boot-surviving EFI region, version 1, at most 128 entries, header
and entries inside the region) and is not in RAM NARF's allocator owns (the
boot handoff reserves a boot-services-data ESRT first, `narf_boot::esrt`) appears
as `esrt/{fw_resource_count,fw_resource_count_max,fw_resource_version}` and
`esrt/entries/entry<N>/{fw_class,fw_type,fw_version,lowest_supported_fw_version,
capsule_flags,last_attempt_version,last_attempt_status}`, all 0400 and read
live.

With a boot Devicetree (`narf_bus::boot_dtb()`, version 16 or 17), the provider
builds `/sys/firmware/devicetree/base` as `of_core_init` does: the struct block
in pre-order, one directory per node named by `kbasename(full_name)` and one
binary file per property (0444, sized to the value; `security-*` properties
0400 with size 0). A node without a `name` property gets the one
`populate_properties` makes (the node name before its unit address, NUL
terminated). Names that collide in one directory are renamed `<name>#<N>`
(`safe_name`), properties after a node's first subnode are dropped as libfdt
drops them, and nodes 63 or more levels deep are skipped (`FDT_MAX_DEPTH`).
Property files read the reserved firmware blob on demand. `/sys/firmware/fdt`
(0400) is the whole blob (`of_fdt_raw_init`), created only when the blob's
`crc32_be(~0, ..)` equals the one the boot handoff recorded
(`narf_boot::dtb_crc`); otherwise the console gets Linux's
`OF: fdt: not creating '/sys/firmware/fdt': CRC check failed`.

`sysfs::kobject_notify(kobj, attribute)` publishes a text-attribute change
after its value changes. Each open has an independent event cursor (shared
by dup/fork): `poll`/`epoll` report `POLLPRI|POLLERR` until that open reads
the attribute again. Notification wakes registered waiters, including epoll
registrations interested only in the always-reported error bit. Poll delivery
alone does not consume the event. A logical VT activation notifies
`/sys/class/tty/tty0/active` after releasing the VT state lock, allowing logind
to update seat0's active session and transfer device ACLs.

`sysfs::attr_wait::kobject_set_attr_wait(kobj, attribute, Arc<dyn AttrWait>)`
makes a text attribute's read wait, as a Linux `show` that sleeps
interruptibly (`wakeup_count_show`): while `AttrWait::ready()` is false a read
at offset 0 reports `WouldBlock`, the read syscall parks on the file
(`arm_readiness_exclusive` registers with `AttrWait::arm`, register-then-check)
and runs again when woken; a signal ends it with `EINTR`. `poll` is unchanged.

### 3.0 Root-device orchestration

`root_mount::try_mount_root` and `try_mount_root_with` apply every explicit
`root=` selector strictly, including `UUID=` via immutable block-volume
metadata. For an identity (`UUID=`, `PARTUUID=`, `PARTLABEL=`) the built-in
disks are tried first and the removable ones (USB mass storage `usb-msc<N>`, SD
cards `sdhci<N>`, `mmcblk<N>` and `sd<N>`; not eMMC `emmc<N>`) after them,
whatever the probe order. A removable disk that carries the identity as well as
the built-in disk mounted is named on the console with the `root=/dev/<name>`
that selects it. A removable disk alone with the identity, or selected by name,
is the root. A selected LUKS1/LUKS2 container is opened through block's installed
credential provider, its inner filesystem is detected and mounted, and the
adapter is published as a device-mapper mapping (`device_mapper::
activate_boot_root`, §3.0a.1): registry entry `dm-<minor>` (the first, `dm-0`,
on a normal boot), DM name `root_mount::luks_mapping_name(args, header_uuid)`.
That is `systemd-cryptsetup-generator`'s name: the last `rd.luks.name=` or
`luks.name=` `<uuid>=<name>` naming the container (UUIDs compared
case-insensitively), else `luks-<uuid>` spelt as `rd.luks.uuid=` gave it, else
`luks-<lowercase header UUID>`. The root is mounted, and `/proc/self/mountinfo`
names it, from `/dev/mapper/<name>`; `MountReport::device_name` is the
registry name. Missing credentials and authenticated
unlock failures surface as `RootMountError::LuksUnlock`; they never fall
through to an unrelated disk.
Root classification checks the LUKS header before plaintext filesystem
signatures: ciphertext that resembles an ext or other superblock never skips
the credential provider. A required encrypted-root failure reports a bounded
inventory of registered block devices, their cached volume UUIDs and policy
eligibility, bus/probe counts and storage-controller bindings before panicking;
this diagnostic uses cached metadata and performs no further device I/O.
The panic message retains the inventory counts even when its backtrace scrolls
the detailed inventory off the display.
The decrypted view is registered before named filesystem construction so
`ro` and `rootflags=` work. Failed construction or attachment withdraws the
mapping. In root-ro/root-rw policy, selection uses the outer container UUID
and block verifies the exact backing registration before designation.
`RootMountError::LuksMapping(BlockIoError)` reports a name collision or a
backing registration that changed while the decrypted view was installed.
Selected ext4/Btrfs roots always use the named constructor, including a
default writable boot without `rootflags`, so a refused writable mount cannot silently
become a read-only root through the generic factory.
Opting into `rd.luks.key` or `rd.luks.prompt` requires an explicit valid root
selector; a failed selected-root mount is fatal, rather than returning to
the development initramfs login.

`try_mount_root_with_options` additionally accepts
`RootMountOptions::tmpfs_overlay`. When set (the explicit-`root=`
`init=/sbin/init`, `init=/sbin/openrc-init` or `init=/usr/lib/systemd/systemd` installed-distro boot path under `root-ro`), the selected filesystem is the
immutable OverlayFS lower and a Linux-compatible `TmpFs` upper becomes the
visible `/` before PID 1 starts. The selector-free installed-root fallback
uses the same wrapper at `/mnt` before PID 1 is rooted there.
The upper inherits the lower root's owner and mode, is limited by the normal
tmpfs policy (half of managed RAM by default), and is discarded at shutdown.
`RootMountError::TmpfsOverlay` reports failure to construct that session view.

Normal installed-root boots mount the real root read/write. Selecting an
installed init does not implicitly enable an overlay under the default
`narf.disks=all` policy. An explicit `ro` mounts the real root read-only;
`narf.disks=root-ro` selects the read-only lower with a session overlay.
Every selected root is checked for an ESP entry in `/etc/fstab`, including
under the default policy. When present, early boot leaves the installed
system's ESP mount to init instead of mounting over its `/boot`. The
installed init applies the remaining fstab mounts normally.

On a writable Btrfs or ext4 root, the kernel creates by default
a fresh mode-0600 `/var/log/narf-boot-NNNN.log` in the mounted subvolume.
`narf.rootlog=off` (also `0` or `false`) disables this; the historic bare
`narf.rootlog` flag remains accepted. Read-only roots and session overlays
never start the persistent writer.
It commits the filename and buffered kernel messages before returning from
the root mount. The optional bare `narf.rootlog` flag additionally checkpoints
the file before each remaining initcall and before publishing the installed
PID 1. A kernel task, which
may run on any CPU so the log outlives a stalled boot CPU, appends and
syncs new records once per second, up to 4 MiB per boot. The root must contain
the `var/log` directories. A logging failure is reported to the console and
boot continues. If the kernel stops before mounting the root, it cannot
create the file. The panic handler does not enter filesystem transactions.

### 3.0c System-wide sync

`all_mounted_filesystems() -> Vec<TcbArc<dyn FsInstance>>` lists every
filesystem mounted in the initial table or in any live private mount
namespace, and every superblock a lazy unmount detached while files on it
are still open (§3.5.2), one per superblock (`backing_identity`;
directory-rooted mounts win over file-rooted ones). `sync_all::sync_all() -> impl Future<Output =
SyncReport>` is Linux `ksys_sync`: wake every flusher
(`writeback::wakeup_flusher_threads(WbReason::Sync)`, §3.7a), `syncfs` each
of them — Linux `sync_filesystem(sb)`, which for a filesystem with buffered
writes is `writeback_inodes_sb`, `sync_inodes_sb` and its own `sync_fs` —
then `flush_block_devices()` — one flush per disk that has an entry the
`narf.disks` policy lets write (a read-only disk received no write from this
boot). `sync(2)` and the emergency sync of a forced orderly power-off
(`narf_power::orderly::emergency_sync`) use it; `reboot(2)` does not sync
(userspace has). `sync_all::runs()` counts the passes started.

`mount_flags_of(id: u64) -> Option<u64>` gives the `MNT_*` flags of the mount `id`
in whichever mount namespace it is. `None` means that it is mounted nowhere, also
where files on it are still open.

`/dev` block nodes (`BlockFile`) split a request into device calls of at
most `max_chunk_lbas(block_size)` LBAs (≤ 65 535, ≤ 1 MiB) and return the
short count when a later chunk fails. A write of a part of a logical block
reads the block first; the writes of one device that meet in a block take
turns, whatever node they come through, so neither undoes the other.
`FileOps::block_limits() -> Option<block_node::BlockLimits>` gives the logical
block, `io_min` and the memory alignment of the disk behind a block node (`None`
for any other file), and `block_node::limits_of(rdev)` the same for a device
number. `BLKBSZGET` reports a block size of up to a page that the size of the
device allows, or what `BLKBSZSET` set since the device was first opened.
`block_node::BlockClaims` is what makes the writes take turns, for a
filesystem that writes parts of blocks as well.
`efivarfs` is read-only (EROFS, mounted
`ro`) only under `narf.disks=root-ro`; every other policy mounts it
read-write, matching Linux (`efivarfs::efivars_writable`). pstore (§3.9) asks
the same function before it writes or erases a record.

### 3.0e Synchronous waits

`wait_sync(fut)` is the one bridge a synchronous filesystem entry point
uses to wait for an async future. On a user task it parks the task, and on a
stackful kernel task it yields that task's continuation. Where no task is
current it spins (`block_on_spin`). Inside a plain (non-stackful) kernel
task's poll the task cannot sleep. This is Linux's sleeping-in-atomic case:
the wait is counted (`sync_wait::waits_in_task_poll()`) and reported once
per call site, and it panics in kernel-test builds unless a test calls
`__test_expect_task_poll_wait(true)`. While it lasts, the CPU runs its other
kernel tasks between polls (`poll_one_round_nested`, one level deep), so a
lock handed to another task on the same CPU is still claimed.
`spins_with_user_task()` counts spins that happen with a user task current.
`wait_sync_can_complete()` reports whether `wait_sync` here can sleep to
completion (stackful task, or no task current) rather than wait where
waiting is not allowed (interrupt or trap handler, plain task poll, user
task without a stackful continuation); a synchronous caller that may not
start work it cannot finish — ext4's last-reference `mark_clean` in
`Drop` — asks first and does not start the future when it is false.

### 3.1 Path and node types

```rust
pub struct Path<'a>(&'a str);              // UTF-8; '/' separator; no '.' / '..' by default
pub struct NodeRef;                        // opaque, held via Cap
pub enum NodeKind { File, Dir, Symlink, Special }

pub type FileCap    = Cap<NodeRef, FileRights>;      // Read | Write | ReadWrite | Append
pub type DirCap     = Cap<NodeRef, DirRights>;       // Traverse | Create | Remove
pub type SymlinkCap = Cap<NodeRef, ReadLink>;
```

### 3.2 Path resolution

```rust
pub fn resolve(
    root: &DirCap,
    path: Path<'_>,
    flags: ResolveFlags,                   // FollowSymlinks | NoMount | CreateParents
    cap:   &Cap<Traverse, _>,
) -> impl Future<Output = Result<NodeRef, FsError>>;

pub struct Dentry { /* opaque VFS parent/name + positive/negative inode state */ }

pub fn resolve_dentry(
    root: Arc<Dentry>,
    path: &str,
) -> Result<TcbArc<dyn FileOps>, FsError>;

pub fn resolve_cached_dentry(
    root: Arc<Dentry>,
    path: &str,
) -> Option<Result<TcbArc<dyn FileOps>, FsError>>; // None => reference walk

pub fn resolve_async_dentry(
    root: Arc<Dentry>,
    path: &str,
) -> FsFuture<'_, TcbArc<dyn FileOps>>;
// Symlink expansion is bounded to one page and returns
// FsError::OutOfMemory when that scratch page cannot be reserved.

pub type OpenTarget = (TcbArc<dyn FileOps>, Option<TcbArc<dyn DirOps>>);

pub fn resolve_async_dentry_parent(
    root: Arc<Dentry>,
    path: &str,
) -> FsFuture<'_, OpenTarget>;
// resolve_async_dentry plus the directory the walk found the file in
// (Linux dget_parent of the opened dentry: through a symlink, the
// directory its target names; for a hard link, the one opened through).
pub fn resolve_async_parent(root: TcbArc<dyn DirOps>, path: &str) -> FsFuture<'_, OpenTarget>;

pub fn resolve_directory_dentry_async(
    root: Arc<Dentry>,
    path: &str,
) -> FsFuture<'_, Arc<Dentry>>;

// Which inode is at path, by the dentry cache alone; None if that lacks any of
// the way. Never waits.
pub fn cached_directory_inode(root: Arc<Dentry>, path: &str) -> Option<InodeKey>;
pub fn cached_file_inode(root: Arc<Dentry>, path: &str) -> Option<InodeKey>;

pub fn resolve_absolute_single_mount(
    abs: &str,
    f: impl FnOnce(&dyn FsInstance, &str, u64) -> R,
) -> Option<R>; // filesystem-relative path + covering mount id

pub fn resolve_absolute_single_mount_with_root(
    abs: &str,
    f: impl FnOnce(&dyn FsInstance, Arc<Dentry>, &str, u64) -> R,
) -> Option<R>; // canonical root + relative path + covering mount id

pub fn resolve_absolute_with_root(
    abs: &str,
    f: impl FnOnce(&dyn FsInstance, Arc<Dentry>, &str) -> R,
) -> Option<R>; // canonical mount root + filesystem-relative path

pub fn resolve_absolute_with_root_identity(
    abs: &str,
    f: impl FnOnce(&dyn FsInstance, Arc<Dentry>, &str, (u64, bool)) -> R,
) -> Option<R>; // canonical root + relative path + (mount id, is mount root)

pub fn with_mount_root(
    path: &str,
    f: impl FnOnce(&dyn FsInstance, Arc<Dentry>) -> R,
) -> Option<R>; // exact mount + canonical root

pub trait DirOps {
    fn dcache_identity(&self) -> (usize, u64, u64); // superblock, inode namespace, inode
    fn rcu_walkable(&self) -> bool;
    fn dcache_case_insensitive(&self) -> bool;
    fn inode_key(&self) -> InodeKey; // default: (0, dcache_identity().1, ino())

    // Name lookup. Ok(node) = positive; Err(NotFound) = the name is absent;
    // any other Err = the lookup failed (Linux `->lookup` returning ERR_PTR).
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError>;    // default: lookup().ok_or(NotFound)
    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError>; // default: lookup_dir().ok_or(NotFound)
    fn lookup_async(&self, name: &str) -> FsFuture<'_, TcbArc<dyn FileOps>>;     // default: try_lookup
    fn lookup_dir_async(&self, name: &str) -> FsFuture<'_, TcbArc<dyn DirOps>>;  // default: try_lookup_dir
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>>;                 // infallible convenience
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>>;              // infallible convenience

    // Linux `fscrypt_file_open`: the check opening `child`, a file the walk
    // found here, makes against this directory. The open path (openat
    // without O_PATH, exec, an ELF interpreter) runs it for an existing
    // file before O_TRUNC truncates; an error fails the open. None
    // (default, and any unencrypted directory) = no check.
    fn check_open_child<'a>(&'a self, child: &'a dyn FileOps) -> Option<FsFuture<'a, ()>>;
}

impl FsError {
    pub fn from_errno(errno: i32) -> FsError; // the inverse of the errno of an error
    pub fn is_walk_failure(self) -> bool; // Io | Interrupted | OutOfMemory
    // A walk failure, or an entry the filesystem refuses to use
    // or cannot make out (OperationNotPermitted | InvalidData | Corrupted |
    // BadChecksum): the syscall's answer, never ENOENT.
    pub fn stops_lookup(self) -> bool;
}
// FsError::from_errno(errno) is the error that the system call boundary turns back
// into `errno`; one that has no name here is FsError::Other(errno).
// FsError::Interrupted: a killable wait (narf_filesystem::killable) was
// abandoned because the caller was sent SIGKILL. Maps to EINTR.
// FsError::Restart: a signal or the freezer ended an interruptible wait
// before anything was done (-ERESTARTSYS), as in a /dev/hwrng read
// (narf_filesystem::killable::interruptible). The read(2) and write(2) families and
// ioctl(2) run the call again, or return EINTR after a handler
// without SA_RESTART. Maps to EINTR where a call cannot be run again.
// FsError::NoKey: an fscrypt key is absent (an encrypted file opened or a
// directory changed while locked, a key the keyring does not hold). ENOKEY.
// FsError::ConnectionReset: the peer reset the connection of a socket that is
// read or written. ECONNRESET.

pub fn begin_path_mutation(
    parent: &dyn DirOps,
    names: &[&str],
) -> PathMutationGuard; // empty names invalidates every child

impl Dentry {
    pub fn name(&self) -> Option<String>; // sequence-validated d_name
    pub fn parent(&self) -> Option<Option<Arc<Dentry>>>; // outer None = moved/unhashed
    pub fn d_path(from: &Dentry, root: &Dentry) -> Option<String>; // Linux d_path
}

pub fn begin_path_rename(
    parent: &dyn DirOps,
    old_name: &str,
    new_name: &str,
) -> PathMutationGuard; // guards both chains, unhashes only the destination

pub fn rename_dentry_same_dir(
    parent: &dyn DirOps,
    old_name: &str,
    new_name: &str,
) -> Option<Arc<Dentry>>; // in-place d_move; None when nothing was cached

pub async fn evict_inode_dentries(targets: &[usize]) -> usize;
// d_prune_aliases + shrink_dcache_parent for the inodes whose FileOps/DirOps
// data addresses are `targets`: unhashes cache-only dentries naming one and
// cache-only children of one; referenced paths remain live. Awaits one RCU
// grace period (only when any
// went) so retired bucket snapshots drop their references. fscrypt key
// removal (`FscryptInode::lock_files`) uses it.
```

- Resolution is **always scoped to `root`**. There is no path escape.
- Symlinks resolved up to a documented bound (default 40) to block
  cycles.
- Crossing a mount boundary requires the resolver's cap chain to
  include the `MountPoint` traverse right.
- Path strings are UTF-8; NARF does not emulate byte-pathname
  filesystems transparently (a compat FS in `drivers/fs/` may do so).
- `resolve_absolute_single_mount` returns `None` when `abs` is a synthetic
  ancestor of a deeper mount; otherwise its callback may walk the returned
  filesystem without rechecking the mount table between components.
- Every mount namespace publishes an immutable routing snapshot through QSBR.
  A mount attachment owns one canonical root dentry; a reader selects one
  coherent snapshot, upgrades its weak filesystem and root references, and
  leaves the read section before calling `DirOps` or a caller closure. Attach,
  overmount, move, and detach remain serialized by the namespace writer lock.
  `FsInstance::root` runs before that lock when attaching, and a detached
  filesystem, root, or replaced snapshot is never destroyed under the lock.
  Path walkers use `resolve_absolute_with_root`; metadata-only callers may use
  `resolve_absolute` without receiving the canonical root.
  `resolve_absolute_with_root_identity`, on both `VfsRegistry` and
  `MountNamespace`, obtains the filesystem, canonical root, relative suffix,
  mount ID, and mount-root flag from the same selected attachment. Callers
  retaining an opened inode retain this identity rather than querying the
  current topology again after a filesystem callback or I/O. A callback may
  overmount or detach the selected path; its references and identity still
  describe the original selection. The root flag is true exactly when the
  relative suffix is empty. This pairing follows Linux
  `b90c984d615e8ce2af96f5b1411a962d83fed2ad`,
  `include/linux/path.h::path` and `fs/namei.c::path_get`; NARF uses owned
  filesystem/dentry references and its own mount ID, without copying Linux C.
- `Dentry` is the VFS name object, not a synonym for `DirOps` or `FileOps`.
  It has stable parent/name identity while hashed, carries either positive
  inode-operation references or an explicit negative state, and has a
  per-dentry sequence. A mount owns its root dentry. Child dentries retain a
  referenced parent, while the global hash is the lookup index. Each bucket
  targets eight entries; cache pressure only reclaims entries with no owned
  references beyond the current and proposed hash snapshots. Referenced
  directories and their ancestors stay hashed, so unrelated lookups cannot
  make a live cwd appear deleted. Positive entries may exceed the target
  while pinned; later insertions reclaim unused excess entries. Negative
  probes skip publication when pinned entries fill the bucket. Inode-cache
  pruning also retains referenced dentries.
  Replacing or unlinking a name first unhashes its dentry and advances that
  sequence; a same-directory rename instead moves the dentry in place (see
  below). Old bucket snapshots and their objects are reclaimed only after a
  QSBR grace period.
- `Dentry::name()` and `Dentry::parent()` are sequence-validated reads of
  the cached name and parent (Linux `d_name` and the parent pointer):
  `None` means the dentry is unhashed or its sequence moved while the field
  was read, and the caller retries. `Dentry::d_path(from, root)` (an
  associated function, because `mod pathwalk` is private and only `Dentry`
  is re-exported, so a free function would be unreachable from userspace)
  renders the path of `from` relative to `root` by walking parent pointers
  and prepending names, validating each step's sequence and retrying from
  scratch on any change, so the result is never a torn mix of old and new
  names. It returns `None` when `from` is not under `root` or when `from`
  (or an ancestor below `root`) is unhashed. The root is matched by pointer
  before its sequence is read, so a detached (unhashed) root can still
  anchor a render — its name is never rendered.
- A same-directory rename moves the cached dentry in place (Linux
  `d_move` for the same-parent case) instead of unhashing it: the caller
  takes `begin_path_rename(parent, old_name, new_name)`, which guards both
  hash chains but unhashes only the destination (a rename-over victim is
  dead from the start; a refused rename leaves the source exactly as it
  was), and once the backing rename has succeeded calls
  `rename_dentry_same_dir(parent, old_name, new_name)`, which moves every
  cached alias of the old name to the new name — same `Arc`, same parent,
  only the name changes, so a pin to the renamed directory (and any child's
  parent chain through it) survives the rename and `d_path` renders the new
  name. The name lives behind an RCU cell so the change is an atomic
  pointer swap no reader can observe torn, and the sequence is bumped on
  both sides of the swap so a reader sampling across it retries. The move
  returns `None` when nothing was cached for the old name (a cold dcache);
  a negative dentry for the old name is left alone, since the name is still
  absent, or the name of a whiteout that no lookup has met. Cross-directory
  renames and `RENAME_EXCHANGE` keep the unhash +
  republish path: the moved dentry's parent pointer cannot be re-pointed
  at the `DirOps` layer, where the new parent dentry is not in hand. The
  in-memory filesystems (memfs, tmpfs, ramfs — one shared `MemDir`
  implementation) use the in-place move for plain same-directory renames;
  the disk-backed filesystems still unhash + republish and can adopt the
  same two calls when their rename paths are next touched.
- A backend's `rename_to` between two directories decides under a lock of its
  own that neither name is a directory that holds the other one's (Linux
  `lock_rename` under `s_vfs_rename_mutex`): the VFS compares the two paths
  with nothing held. `MemDir` keeps its parent for this, changed only under
  the superblock's `rename_lock`. Moving a directory below itself is
  `InvalidPath` (EINVAL), replacing one that holds the source `Busy`
  (ENOTEMPTY). A `MemDir` that was removed or replaced takes no more names
  (`NotFound`, Linux `S_DEAD`). Whoever holds the names of two directories took
  them from above to below: `rmdir` and a rename that replaces a directory lock
  the parent and then the child, and a rename between two directories, only
  with `rename_lock` held, the one above the other first, else by address, and
  the replaced one last (`MemDir::lock_rename`).
- Path resolution first attempts an RCU dentry walk. Hash buckets are immutable
  QSBR publications keyed by directory identity and component name. Each step
  samples the child sequence and then validates the parent sequence, forming
  the same interlocking validation chain as `__d_lookup_rcu`; the final child
  is converted to an owned dentry `Arc` under its bucket's writer lock after
  its sequence validates. Cache-pressure eviction rechecks reference counts
  under that lock, excluding a race with the first owned reference. Cloning
  an already owned reference needs no lock because the original pins it.
  Intermediate dentries stay borrowed from the pinned hash snapshots, so the
  fast walk performs no per-component reference-count stores.
  A miss, symlink, non-directory component, concurrent mutation, or `DirOps`
  implementation that returns `false` from `rcu_walkable` restarts through
  ordinary reference walk. No RCU guard spans `.await`, and no filesystem
  lookup callback runs inside the RCU fast path.
- `rcu_walkable` defaults to `false` and must itself be wait-free and free of
  filesystem callbacks when overridden. Immutable implementations may opt in.
  Mutable implementations may opt in only when every insertion, removal, link,
  and rename holds `PathMutationGuard` from before the first visible change
  through final publication. Guard construction unhashes every alias of each
  named dentry (or every child when `names` is empty); unrelated hash chains
  survive. The guard holds no lock and may cross `.await`; per-chain active
  writer counts and generations close the no-existing-dentry race and make
  overlapping readers retry. Its allocation-free bucket bitmap is sized from
  the full dentry-cache bucket count, including whole-directory invalidation;
  duplicate names count each affected chain once per guard. Independent guards
  on the same chain retain separate active-writer counts until each completes.
  Reference walk publishes merged file/directory
  positive dentries and negative dentries only when its pre/post chain token
  validates.
  Local initramfs, memfs, ext2, btrfs, FAT, MINIX, exFAT, UDF, SquashFS, and
  ISO 9660 participate. Remote, synthetic-dynamic, and externally revalidated
  filesystems retain reference walk until they provide an equivalent validity
  contract; this is the NARF equivalent of Linux returning `-ECHILD` from an
  RCU lookup that cannot safely complete locklessly.
- Lookup has Linux `->lookup`'s three outcomes. `Ok` is a positive entry;
  `Err(FsError::NotFound)` means the name is absent, and only that may become
  a negative dentry; any other error means the lookup could not answer — a
  device error (`Io`, EIO), an abandoned killable wait (`Interrupted`, EINTR,
  seen only by the killed caller), allocation failure (`OutOfMemory`,
  ENOMEM), corruption (`InvalidData`). Reference walk (sync and async)
  returns such an error to its caller and caches nothing for that name, so
  the next lookup asks the filesystem again (`lookup_slow` propagating the
  `ERR_PTR`). A directory whose lookup can fail must override `try_lookup` /
  `try_lookup_dir` (and its async forms); the `Option` forms collapse a
  failure into `None` and are not used by the walk. A directory with no
  synchronous answer (FAT, exFAT, MINIX, UDF, SquashFS, ISO 9660, 9p, FUSE)
  returns `Err(Unsupported)` from the `try_*` forms rather than a miss.
  Overlay lookups fail with any error of a layer that does not say the name is
  absent, instead of treating it as absence there (`ovl_lookup_single`). The
  syscall layer maps one on the path to its errno before any
  ENOENT/ENOTDIR classification, and `open` does not fall through to its
  directory or `O_CREAT` handling on one. That errno is the failing walk's
  own: the stat helpers (`stat_ino_path_dir_aware_ext` and its callers)
  return the lookup's error and hand it to `path_lookup_errno`, which
  re-walks the path only for a caller that has no error of its own — a
  second walk after an error that has cleared would find nothing wrong and
  report ENOENT.
- `dcache_identity` is the inode-alias key used by the dcache and must be
  wait-free. Its default object address is valid for filesystems that retain
  one `DirOps` object per inode. A participating backend that creates fresh
  wrappers on lookup returns a stable `(superblock identity, inode namespace,
  inode identity)` triple instead, so mutation through any wrapper unhashes
  every cached alias. The namespace is zero for ordinary filesystems and
  distinguishes inode-number domains such as btrfs subvolumes.
- `DirOps::inode_key` and `FileOps::inode_key` name the inode within its
  superblock, as the address of a `struct inode` does in Linux: every object
  for one inode returns the same `InodeKey { dev, space, ino }`, and two
  inodes of one superblock never share one while an object for each exists.
  `space` is a btrfs subvolume, or what tells a file from an earlier one with
  the same number (FAT, exFAT, minix, devpts, `/proc/<pid>`), and `dev` tells
  the layers of an overlay apart. An `ino` of 0 says that the filesystem
  cannot name its inodes. Landlock rules are kept by this key. Programs see it
  in file handles, so what the kernel alone knows an inode by, as the address of
  an object, is in a key as `InodeKey::stand_in` makes of it, a keyed hash that
  is another after each boot.
- `write_count::WriteCount` is one open for writing or one run of a regular file
  (`i_writecount`), by its `InodeKey` in a table that the `SuperActive`s with one `inode_identity` share. A file
  that is run is refused to a writer, and the other way round (`TextFileBusy`).
  `WriteCount::is_written` says whether an inode is open for writing.
- `watch` tells the one `Watcher` that `watch::watch` installs of what happens to mounts
  and filesystems as a whole: `mounts` of every mount that came to a mount namespace,
  left it or was moved in it (`MountChange`, collected under the mount table's lock if
  `wants_changes` says that somebody has a use for them, and told without it), `gone` of
  an `inode_identity` that no active superblock shows any more, while the inodes that
  are held are there still, and `error` of what a filesystem reports by
  `watch::tell_error` (`FilesystemError`). Until somebody watches nothing is collected.
- `MountView::superblock` and `MountView::filesystem` are the superblock and the
  filesystem object of the mount; `WeakMountView::is_gone` says that it is mounted nowhere
  and no open file is on it.
- `SuperActive::hold_inode` keeps an inode in use, and so its key from naming
  another, until the `InodeHold` is dropped. It does not keep the superblock
  active: the shutdown lets every held inode go before its final sync, as
  Linux's `security_sb_delete` does.
- `dcache_case_insensitive` declares that a directory's names are
  case-insensitive: names differing only in letter case denote one entry.
  It defaults to `false` (byte-exact dcache keys) and must be wait-free.
  A case-insensitive directory that is also `rcu_walkable` must return
  `true`, so the dcache folds ASCII case in its bucket hash and name
  comparisons; every case spelling of a name then shares one bucket and
  one dentry, and a mutation guard taken under any spelling unhashes
  every alias before the backing namespace changes.

### 3.3 File operations (async)

```rust
pub fn open(dir: &DirCap, name: &str, intent: OpenIntent, cap: …) -> impl Future<Output = FileCap>;
pub fn read (f: &FileCap, offset: u64, buf: &mut [u8])        -> impl Future<Output = usize>;
pub fn write(f: &FileCap, offset: u64, buf: &[u8])             -> impl Future<Output = usize>;
pub fn fsync(f: &FileCap)                                      -> impl Future<Output = ()>;
pub fn stat (n: &Cap<NodeRef, Stat>)                           -> impl Future<Output = NodeStat>;
pub fn truncate(f: &FileCap, len: u64)                         -> impl Future<Output = ()>;
pub trait DirOps {
    fn create_with_attrs(
        &self,
        name: &str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'_, TcbArc<dyn FileOps>>;
    fn create_socket_with_attrs(
        &self,
        name: &str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'_, TcbArc<dyn FileOps>>;
    fn mknod_with_attrs(
        &self,
        name: &str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'_, TcbArc<dyn FileOps>>;
    fn mkdir_with_attrs(&self, name: &str, attrs: NewDirAttrs) -> FsFuture<'_, TcbArc<dyn DirOps>>;
    fn symlink_with_owner(
        &self,
        name: &str,
        target: &str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'_, TcbArc<dyn FileOps>>;
}
pub struct ReadOptions { pub nonblocking: bool } // Default: false
pub trait FileOps {
    fn read_with_options<'a>(&'a self, offset: u64, buf: &'a mut [u8], options: ReadOptions) -> FsFuture<'a, usize>;
    fn sync_io(&self) -> bool;                                    // default false
    fn read_now(&self, buf: &mut [u8]) -> Result<usize, FsError>; // only when sync_io()
    fn write_now(&self, buf: &[u8]) -> Result<usize, FsError>;    // only when sync_io()
    fn arm_write_now(&self, id: u64, buf: &[u8], waker: &Waker) -> Option<Poll<u32>>; // default None
    fn ioctl_user(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> FsFuture<'_, u64>;
    fn has_flush(&self) -> bool;
    fn flush(&self, lock_owner: u64) -> FsFuture<'_, ()>;         // each close; default no-op
    fn anon_name(&self) -> Option<&'static str>; // anon_inodefs name, e.g. "[eventfd]"
    fn internal_name(&self) -> Option<String>;   // unlinked internal-mount name, e.g. "memfd:x"
    fn poll_readiness(&self) -> u32;
    fn poll_readiness_at(&self, offset: u64) -> u32;
    fn poll_edge_token(&self) -> (u64, u64);
    fn acknowledge_poll_readiness(&self, readiness: u32);
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError>;
    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError>;
    fn mmap_shared_backing(&self, offset: u64, len: usize, prot: u32) -> Result<MmapBacking, FsError>; // default mmap_backing
    fn validate_mmap(&self, offset: u64, len: usize, prot: u32, flags: u32) -> Result<u32, FsError>;
    fn mmap_max_prot(&self, offset: u64) -> u32;
    fn mmap_shared_max_prot(&self, offset: u64, prot: u32) -> u32; // default mmap_max_prot
    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>>;
    fn mmap_private_pfn(&self, offset: u64) -> Option<PrivatePfnMap>; // default None
    fn mmap_vm_flags(&self, offset: u64) -> MmapVmFlags; // default: none set
    fn chooses_mmap_address(&self) -> bool; // f_op->get_unmapped_area of its own; default no
    fn mmap_object(&self, offset: u64, len: usize) -> Option<Result<MmapObject, FsError>>; // default None
    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>); // default no-op
    fn mmap_is_ram(&self) -> bool;
    fn supports_mmap_fault(&self) -> bool;
    fn mmap_fault_policy(&self) -> MmapFaultPolicy; // default { around: 1, kill: true }
    fn prepare_shared_writable_mmap(&self) -> Option<FsFuture<'_, ()>>; // default None
    /// Linux `mapping_map_writable`: a writable shared mapping is counted
    /// while what this returns is held, or refused.
    fn mmap_map_writable(&self) -> Result<Option<Arc<dyn MmapLifetime>>, FsError>; // default Ok(None)
    fn prepare_shared_mmap(&self, offset: u64, len: usize) -> Option<FsFuture<'_, ()>>; // default None
    fn mmap_pinned_file(&self, own: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps>;
    fn mmap_backing_identity(&self) -> usize;
    fn mmap_fault_async(&self, offset: u64) -> FsFuture<'_, u64>;
    fn mmap_fault(&self, offset: u64) -> Result<u64, FsError>; // legacy immediate adapter
    fn mmap_cache_generation(&self) -> Option<u64>;
    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>>;
    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError>;
    fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>>;
    fn unsigned_offsets(&self) -> bool;
    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness))
        -> bool; // scoped accessor: cell lent inside entry scope only,
                 // results by value (readiness_mask/seq/id copy-outs)
    fn arm_readiness(&self, task_id: u64, interest: u32, waker: &Waker)
        -> Option<Poll<u32>>;
    fn arm_readiness_exclusive(&self, task_id: u64, interest: u32, waker: &Waker)
        -> Option<Poll<u32>>;
    fn arm_readiness_persistent(&self, id: u64, interest: u32, waker: &Waker)
        -> Option<u32>;
    fn arm_readiness_persistent_exclusive(&self, id: u64, interest: u32, waker: &Waker)
        -> Option<u32>;
    fn disarm_readiness(&self, task_id: u64) -> bool;
    fn poll_requires_rescan(&self) -> bool;
    fn drm_execbuf_fence(&self) -> Option<TcbArc<dyn DrmFence>>;
    fn drm_execbuf_context(&self, ring_idx: u32) -> Option<u64>;
    fn tty_fg_pgrp(&self) -> Option<u64>;
    fn tty_session(&self) -> Option<u64>;
    fn set_tty_fg_pgrp(&self, pgrp: u64) -> bool;
    fn tty_acquire_controlling(
        &self,
        arg: usize,
        readable: bool,
    ) -> Result<bool, FsError>;
}

pub trait DrmFence: Send + Sync {
    fn is_signalled(&self) -> bool;
    fn status(&self) -> i32;          // default: pending 0 / success 1
    fn wait(&self, timeout_ms: u64) -> bool;
    fn context(&self) -> Option<u64>;
    fn seqno(&self) -> u64;            // default 0
    fn driver_name(&self) -> &str;     // default "narf"
    fn timeline_name(&self) -> &str;   // default "narf"
    fn owner(&self) -> Option<u64>;   // default None (implicit-sync owner)
    fn timestamp_ns(&self) -> Option<u64>; // default None
}

pub enum InstallFdError { NoDescriptor /* EMFILE */, Report(FsError) }

// IoctlContext additions (defaults: None / Err / false):
fn fsuid(&self) -> Option<u32>;  // current_fsuid(): fscrypt v2 key claims
fn in_compat_syscall(&self) -> bool; // the arguments have the 32-bit layout
fn want_write(&self) -> Result<(), FsError>; // mnt_want_write_file: ReadOnly
                                 // where the descriptor's mount is (default: Ok)
fn euid(&self) -> Option<u32>;   // current_euid()
fn uid(&self) -> Option<u32>;    // current_uid(): whose limits apply
fn in_egroup(&self, gid: u32) -> bool; // in_egroup_p
fn make_kuid(&self, uid: u32) -> Option<u32>; // None: no mapping; also make_kgid
fn net_ns(&self) -> Option<Arc<dyn NetNs>>; // the calling task's, kept by the Arc
pub trait NetNs: Send + Sync + Debug {
    fn id(&self) -> u64;                 // 0: initial namespace
    fn capable(&self, cap: u32) -> bool; // ns_capable(net->user_ns, cap), now
}
fn inode_owner_or_capable(&self, uid: u32, gid: u32) -> bool;
fn install_file(&self, file: TcbArc<dyn FileOps>, cloexec: bool)
    -> Result<i32, FsError>; // O_RDONLY; full table is TooManyOpenFiles (EMFILE);
                             // from a declared ioctl the file's Arc header must
                             // be shared-allocated (ioctl_domain::shared_file),
                             // a domain-owned header is refused InvalidData
fn reserve_fd(&self, cloexec: bool)
    -> Result<Box<dyn ReservedFd>, FsError>; // get_unused_fd_flags; EMFILE first
fn install_file_flags(&self, file: TcbArc<dyn FileOps>, cloexec: bool,
    status_flags: u32) -> Result<i32, FsError>; // default: reserve + install
pub trait ReservedFd: Send + Debug {
    fn fd(&self) -> i32;
    fn install(self: Box<Self>, file: TcbArc<dyn FileOps>, status_flags: u32)
        -> Result<i32, FsError>; // fd_install; drop without = put_unused_fd
}
fn sync_file_fences(&self, fd: i32) -> Option<Vec<TcbArc<dyn DrmFence>>>;
fn install_sync_file(
    &self,
    fences: Vec<TcbArc<dyn DrmFence>>,
    report: &mut dyn FnMut(i32) -> Result<(), FsError>,
) -> Result<i32, InstallFdError>;
fn restart_after(&self, repoll_ns: u64) -> bool; // default false
fn pin_user_pages(&self, address: u64, pages: u64, writable: bool)
    -> Result<Vec<narf_memory::address_space::UserPagePin>, FsError>; // default Unsupported
fn remote_mm(&self) -> Option<Arc<dyn RemoteMm>>; // default None (Linux mmgrab)

/// A driver's hold on the caller's address space, usable from any context
/// while it has users (mmget_not_zero): pin_user_pages faults in and resolves
/// COW remotely, mmu_interval_notifier watches it, identity names it.
pub trait RemoteMm: Send + Sync + Debug {
    fn pin_user_pages(&self, address: u64, pages: u64, writable: bool)
        -> Result<Vec<narf_memory::address_space::UserPagePin>, FsError>;
    fn mmu_interval_notifier(&self, address: u64, length: u64,
        ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>)
        -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, FsError>;
    fn identity(&self) -> u64;
}

pub trait MmapLifetime: Any + Send + Sync {} // blanket impl; providers downcast

pub struct MmapObject { pub file: Arc<dyn FileOps>, pub memory_type: MemoryType,
                        pub vm_flags: MmapVmFlags }
pub struct MmapFaultPolicy { pub around: u64, pub kill: bool }

pub mod mmap_relocation {
    pub type RelocationHook = fn(&[u64], &[u64], fn(u64) -> usize,
                                 &mut dyn FnMut() -> Result<(), FsError>)
                                 -> Result<(), FsError>;
    pub fn install(hook: RelocationHook);                 // VM owner (userspace)
    pub fn replace(hook: Option<RelocationHook>) -> Option<RelocationHook>; // tests
    pub fn relocate(old: &[u64], new: &[u64], aliases: fn(u64) -> usize,
                    commit: &mut dyn FnMut() -> Result<(), FsError>) -> Result<(), FsError>;
    pub fn register_alias_hooks(retain: fn(u64) -> bool, release: fn(u64) -> bool)
        -> Result<(), FsError>;
    pub fn install_alias_hooks(retain: fn(u64) -> bool, release: fn(u64) -> bool);
    pub fn retain_alias(phys: u64) -> bool;   // false: not a device alias
    pub fn release_alias(phys: u64) -> bool;
    pub fn install_unmap(hook: fn(usize));                // VM owner (userspace)
    pub fn replace_unmap(hook: Option<fn(usize)>) -> Option<fn(usize)>; // tests
    pub fn unmap(identity: usize);            // FileOps::mmap_backing_identity
}

pub mod dma_buf {
    pub enum DmaResvUsage { Kernel, Write, Read, Bookkeep }
    pub fn dma_resv_usage_rw(write: bool) -> DmaResvUsage;
    pub struct DmaResv;        // add_fence(fence, usage), fences(usage), generation()
    pub struct DmaResvFence;   // new(TcbArc<dyn DrmFence>): immutable identity
    pub struct DmaResvSnapshot<'a>; // has_fences(usage), pending(usage), is_current()
    pub struct DmaResvRetired; // drop after releasing driver admission locks
    // DmaResv::snapshot() polls outside locks; add_prepared(snapshot, batch)
    // publishes without fence callbacks and returns retired references.
    pub struct DmaBufObject { pub resv: DmaResv, /* poll, name, dynamic importers */ }
    // attach_dynamic(Weak<dyn DmaBufAttachOps>), detach_dynamic(&Weak),
    // dynamic_importers(), invalidate_mappings() -> notified count
    // dma_buf_poll: poll_readiness() -> u32, arm_readiness(id, interest,
    // &Waker) -> Poll<u32>, arm_readiness_persistent(..) -> u32,
    // disarm_readiness(id); the fence callback's task runs on any CPU
    pub trait DmaBufAttachOps: Send + Sync { fn invalidate_mappings(&self); }
    pub enum DmaDataDirection { Bidirectional, ToDevice, FromDevice }
    // from_sync_flags(flags) -> Option<Self>, cpu_reads(), cpu_writes()
    pub trait DmaBufCpuAccess: Send + Sync {
        fn begin_cpu_access(&self, direction: DmaDataDirection) -> FsFuture<'_, ()>;
    }
    pub fn dma_buf_ioctl(obj: &DmaBufObject, cmd: u32, arg: u64,
                         ctx: &dyn IoctlContext) -> Result<u64, FsError>;
}

pub enum FileType {
    File,
    Dir,
    Symlink,
    Special, // Linux character device: S_IFCHR / DT_CHR
    Block,   // Linux block device: S_IFBLK / DT_BLK
    Socket,
    Fifo,
}
pub fn install_mmap_truncate_hook(hook: fn(&dyn FileOps, u64) -> Result<(), FsError>);
pub fn unmap_mapping_range(file: &dyn FileOps, new_len: u64) -> Result<(), FsError>;
```

`DirOps::create_with_attrs` publishes a new inode with the requested owner and
mode, both there before the name is (`inode_init_owner` before `d_instantiate`):
no other task sees the file with another owner or mode. Every filesystem that
keeps either for each file implements it; tmpfs / `MemFs` also charge the quota
of the owner, and a FUSE server gets the mode in `FUSE_CREATE` and gives the
owner itself. The default is for a filesystem that keeps neither: it creates
first, and if the owner or the mode is then refused, it removes the file and
reports the refusal.
`MemFs::with_seeds` makes its files with mode 0666, `MemFs::with_programs` with
0755: `execve` refuses a file without an x bit to everybody.

`DirOps::mknod_with_attrs(name, file_type, rdev, perms, uid, gid)` and
`DirOps::mkdir_with_attrs(name, NewDirAttrs)` do the same for device nodes,
FIFOs and directories. A `DirOps::mknod` without attributes makes a node of
root's with mode 0600, so the default, which sets the attributes afterwards,
opens it to no one too early; what is refused removes the node again. A tmpfs
directory, FIFO or device node counts against the inode quota of its owner, and
a chown moves the charge. FIFOs and device nodes there keep an access ACL
(`shmem_special_inode_operations`), and a FIFO keeps its special mode bits.
`DirOps::symlink_with_owner(name, target, uid, gid)` is `DirOps::symlink` with
the owner of the link, in the same way; a FUSE server gives the owner itself.

`DirOps::tmpfile(mode, uid, gid)` makes the inode of an `O_TMPFILE` in the same
way: with its mode and owner and charged to that owner's quota, or not at all.
tmpfs, Btrfs, ext2/ext3/ext4, MINIX, overlayfs (its upper layer) and FUSE have
it (`DirOps::supports_tmpfile`); elsewhere the open is EOPNOTSUPP.
`DirOps::link_node` gives the open file its first name, and an open file that
has one another.

`DirOps::create_socket_with_attrs` carries the resolved filesystem owner and
mode for a pathname Unix socket. `MemFs` / tmpfs initialise both ownership and
the inode quota charge before publishing the node; overlayfs forwards all
attributes to its upper directory. The default adapts legacy socket creators
by applying ownership to the returned inode and propagating metadata errors.
FUSE sends `FUSE_MKNOD` with the type and the mode and leaves the owner to the
server; a reply with no node id, that of the root, or a node of another type is
`EIO`. An error fails the `bind(2)` that asked for the node.

`FileOps::read_with_options` receives a `ReadOptions { nonblocking }` snapshot
for one invocation. The default delegates to `read`, preserving ordinary files.
Streams with different blocking thresholds may override it; forwarding wrappers
must pass the options unchanged. The syscall layer reads current shared
open-description status immediately before invoking the operation, including
after descriptor lookup and on subsequent calls. Neither numeric descriptors
nor the stream object cache this status. Current-TTY forwarding preserves it.

All operations submit through `abi/` rings when crossing the
kernel↔user boundary; kernel-internal callers invoke directly.
An open file that is healthy but temporarily has no readable data returns
`FsError::WouldBlock`; `Ok(0)` is reserved for a real end-of-file. The syscall
layer maps `WouldBlock` to `EAGAIN` for `O_NONBLOCK` or parks and re-executes a
blocking read. File operations do not expose a separate readiness predicate
for callers to re-classify a zero-byte result.
`FsError::TimedOut` (`ETIME`) and `FsError::Canceled` (`ECANCELED`) report
device work that was given up on: a GPU job that hung its ring, and one
abandoned behind such a job or submitted on a context that caused a hang.
`poll_readiness_at` defaults to `poll_readiness`; offset-sensitive device
descriptions such as `/dev/kmsg` override it so EOF is not reported readable.
`poll_readiness_for(offset, interest)` defaults to `poll_readiness_at`; a file
whose answer depends on what the caller asks for (`poll_requested_events`), such
as a video node, overrides it, and wrappers forward it.
`llseek(offset, whence) -> Option<Result<u64, i64>>` defaults to `None`
(generic byte-position `lseek`); a device whose position is not a byte offset
returns `Some` and fully answers `lseek(2)` after the `SEEK_MAX` check — today
only `/dev/kmsg` (`devkmsg_llseek`: SEEK_SET/END/DATA with offset 0, `ESPIPE`
for a non-zero offset, `EINVAL` otherwise). `/dev/kmsg` is record-based: one
record per `read`, a per-open sequence cursor (readiness keys off it, never off
the file offset), `EINVAL` for a too-small buffer, `EPIPE` after overrun, and
`<N>`-prefixed injection on `write`. Its poll answer is `devkmsg_poll`'s:
`POLL_IN | POLL_RDNORM` for a waiting record, plus `POLL_ERR | POLL_PRI`
once the reader's next record was overwritten. `POLL_RDNORM` (0x40) is the
uapi `POLLRDNORM` bit, passed through to `revents` like the others.
`llseek_pos(offset, whence, pos)` defaults to `None` and is consulted before
`llseek`: a file whose `file_operations.llseek` owns `f_pos` receives the
description's position and its `Some(Ok(v))` both becomes the new position
and lseek's return value — `/proc/<pid>/mem`'s `mem_lseek` (SEEK_SET,
wrapping SEEK_CUR, `EINVAL` otherwise). `unsigned_offsets()` (default
`false`) is Linux `FOP_UNSIGNED_OFFSET`: `rw_verify_area` then admits a
position at or past `LLONG_MAX` (`EOVERFLOW` only when the count would
wrap), as `/proc/<pid>/mem` addresses kernel-half virtual addresses.
`/proc/<pid>/task/<tid>/` serves `comm`, `mem`, `stat`, `stack`, `syscall`
and `wchan`; the last two describe that thread, from the `syscall` frame and
`wchan` name the thread-stat hook's `ThreadStat` carries. `wchan` has no
trailing newline, as Linux `proc_pid_wchan`. `stack` is owner-readable 0400
(`tid_base_stuff`, `proc_pid_stack`) and shares the process stack formatter:
it names an existing parked lock/site or running syscall/yield site, without
unwinding or interrupting execution.
`set_thread_sched_snapshot_hook(fn(visible_tid) -> Option<ProcSchedSnapshot>)`
resolves that thread through the reader's PID namespace; it never substitutes
the process leader. A thread that exited or no longer belongs to the named
process reads empty. It also serves the `fd` and
`fdinfo` directories (`tid_base_stuff`), which are the process's — a thread's
descriptor table is its process's — so `/proc/thread-self/fd/<n>` is the link
`/proc/self/fd/<n>` is.
The thread directory also exposes `ns/<flavour>` and its readlink text.
Following that magic link with stat or open uses the named thread's namespace,
including after that thread unshares UTS state; the leader's namespace is not
substituted. Thread IDs are translated through the reader's PID namespace and
must belong to the process named by the path.
`/proc/<pid>/mem` and `/proc/<pid>/task/<tid>/mem` are 0600 nodes whose
`open_instance_checked` calls the hook installed by
`procfs::install_proc_mem_hook(fn(pid) -> Result<Arc<dyn ProcMemAccess>, FsError>)`
(`proc_mem_open`: `ESRCH` without an mm, `EACCES` from `mm_access`); the
open file reads/writes through the bound `ProcMemAccess` (`read_at`/
`write_at`: `Ok(0)` once the mm is gone, `EIO` when no byte is accessible).
`poll_edge_token` defaults to `(0, 0)`; stateful readiness providers advance
one component whenever an edge-relevant source changes so `EPOLLET` cannot
lose a drain/refill transition between readiness scans.
`acknowledge_poll_readiness` defaults to a no-op and is called only after
`poll`/`ppoll` or an epoll instance accepts an event for delivery. It lets a
source retire a per-open-file change edge without allowing a passive
nested-epoll readiness query or poll-park recheck to consume an event owned by
its inner monitor.
`/proc/<pid>/mountinfo` follows Linux `mounts_poll`: an open descriptor is
readable (`POLLIN`) but never writable (`POLLOUT`), and a mount-namespace
generation change additionally reports `POLLPRI | POLLERR` until the accepting
epoll instance acknowledges that edge.
Every provider whose readiness can change implements `arm_readiness` (Linux
`->poll`'s `poll_wait`): either through a `Readiness` cell, or through a
`narf_lib::readiness::WaitQueue` whose arm registers and then computes the
provider's mask, with every producer waking the queue after it publishes.
`poll`/`select` register on every file and THEN scan (`do_poll` order), so a
wake between a first scan and the registration is never lost and no rescan
timer exists. `poll_requires_rescan` defaults to `false`; it is `true` only for
a provider whose readiness can change with no wake at all (a polled `ttyS1+`
UART, and the driver bridges not yet given a wait queue: CCID, CDC-ACM,
USB-serial, RFCOMM, FUSE `FUSE_POLL` files), and a blocking poll holding one
rescans that file every 10 ms. A file with no readiness cell and no rescan
declaration is constant (a regular file) or is woken by the generic I/O
waiter.
`arm_readiness_exclusive` is used only by a blocking I/O syscall. Its default
delegates to ordinary `arm_readiness`; providers backed by a Linux-style
exclusive wait queue override it so one consumable event wakes one syscall.
Poll and epoll continue to use non-exclusive `arm_readiness` and persistent
registration, respectively, and therefore all observe the event. An epoll
registration carrying `EPOLLEXCLUSIVE` uses
`arm_readiness_persistent_exclusive`: selection happens on the provider's
readiness queue, keyed by the persistent subscription id, and one matching
exclusive epoll registration is rotated per event. It is never arbitrated by a
process-local numeric fd.
`/proc/<pid>/status` renders through a fallible formatter and returns
`FsError::OutOfMemory` if its snapshot cannot grow under memory pressure;
diagnostic reads must not invoke the kernel allocation-failure handler.
`VmPin:` is `ProcTaskInfo::pinned_bytes`, Linux's `mm->pinned_vm`: the perf
ring-buffer pages charged to the task's address space past its user's
`kernel.perf_event_mlock_kb` allowance (`userspace/` §3.1).
After `Seccomp_filters:` it carries the rest of Linux's `task_seccomp`
(`fs/proc/array.c`): `Speculation_Store_Bypass:` and
`SpeculationIndirectBranch:`. `ProcTaskInfo::spec_store_bypass` and
`ProcTaskInfo::spec_indirect_branch` hold what Linux's
`arch_prctl_spec_ctrl_get(task, PR_SPEC_STORE_BYPASS)` and
`(task, PR_SPEC_INDIRECT_BRANCH)` return for the task, a `PR_SPEC_*` mask
or a negative errno, and `procfs/spec_status.rs` renders them with Linux's
text:

| value | `Speculation_Store_Bypass:` | `SpeculationIndirectBranch:` |
|---|---|---|
| `-EINVAL` | `unknown` | `unsupported` |
| `PR_SPEC_NOT_AFFECTED` | `not vulnerable` | `not affected` |
| `PR_SPEC_PRCTL \| PR_SPEC_FORCE_DISABLE` | `thread force mitigated` | `conditional force disabled` |
| `PR_SPEC_PRCTL \| PR_SPEC_DISABLE` | `thread mitigated` | `conditional disabled` |
| `PR_SPEC_PRCTL \| PR_SPEC_ENABLE` | `thread vulnerable` | `conditional enabled` |
| `PR_SPEC_ENABLE` | `vulnerable` | `always enabled` |
| `PR_SPEC_DISABLE` | `globally mitigated` | `always disabled` |
| anything else | `vulnerable` | `unknown` |

`PR_SPEC_PRCTL | PR_SPEC_DISABLE_NOEXEC` is "anything else", as on Linux.
The state is per thread: `ThreadStat` carries the same two fields, and
`/proc/<pid>/task/<tid>/status` and `/proc/<tid>/status` report the
thread's own.

`procfs::install_time_ns_hooks` connects time namespaces (container builds).
`/proc/<pid>/timens_offsets` (0644) shows and sets the offsets of the namespace
that the process's children get, and `/proc/<pid>/ns/` has `time` and
`time_for_children`. `/proc/uptime` and `btime` in `/proc/stat` are in the
reader's CLOCK_BOOTTIME.

`open_instance_checked` runs after open permission checks, accepts whether
write access was requested, and can reject the open. It defaults to calling
`open_instance`; `O_PATH` bypasses per-open setup. Procfs map nodes use it to
capture namespace and credential state without lookup/stat side effects.
`open_instance` defaults to `None`. Clone devices return a fresh open-file
object so lookup/stat and `O_PATH` remain side-effect free; the Linux open path
calls it only after access checks. `/dev/pts/ptmx` returns a fresh PTY master
and `/dev/fuse` returns a fresh FUSE daemon connection. The stable `/dev/fuse`
clone node is mode 0666 so unprivileged filesystem and desktop-portal daemons
can open it, matching Linux distribution tmpfiles/udev policy.

Named FIFO handles share durable data-readiness state and direction-specific
peer-presence cells. `FifoShared::unread_bytes()` snapshots the shared queue
length for `FIONREAD` on either end; the syscall layer performs the guarded
four-byte user copy and reports `EFAULT` on failure. `FifoHandle::arm_peer`/`disarm_peer` key waiters by task;
the handle snapshots the counterpart edge before publishing its own open count,
so a peer that opens and closes before the waiter runs still completes the
blocking `open`. A read-only handle opened before any writer suppresses
`POLLHUP` until its own writer-presence snapshot changes, matching Linux's
per-file `f_pipe`/`w_counter` rule. Data reads/writes arm the per-file readiness cell. Anonymous pipes and named
FIFOs use `pipe_buffer::PipeBufs` and `pipe_queue::Queue`: a bounded buffer-slot
ring with retained page references and a sleepable mutex. `Queue::try_lock_optimistic`
permits one optional spinner per pipe for at most 32 pauses, then one authoritative
mutex attempt only if the advisory busy hint clears. That attempt refuses queued
waiters; failure returns to normal sleepable acquisition. The reservation is
released on every return, before any sleep. No owner-running query is assumed,
so preempted or faulting owners cannot extend the fixed spin bound. Busy hints
never grant ownership, and guard release clears its hint before mutex release
so it cannot clear a successor's hint. Queue guards publish
atomic length/fullness/capacity snapshots before releasing the mutex. Pipe
payload copies never hold the readiness publication spinlock.
`FifoHandle::{read_to_user,vmsplice_to_user,write_from_user}` are async operations
whose guarded-copy callbacks run under the payload mutex and commit one page
buffer at a time. Reads discard a truncated packet tail; splice actors retain
it. Errors after a committed prefix return its length. Allocation failure is
`FsError::OutOfMemory` (`ENOMEM`), distinct from `NoSpace` (`ENOSPC`). The last
FIFO handle discards queued data and restores the default capacity before a
new opener can observe the inode. `FifoShared::queue` and `publish_transfer`
allow anonymous/named transfers to use one ordered transaction.

`PipeBufs` owns a bounded descriptor ring. Ordinary payload pages have inline
unique ownership, with no per-page heap allocation for reference metadata.
`copy_prefix_to(&mut self, ...)` and `move_prefix_to(&mut self, ...)` return
`Result<usize, u64>`: tee or a partial move promotes unique backing to a shared
reference only when needed. Promotion allocates before changing the source;
failure returns `ENOMEM` without losing its page, or an already copied prefix.
Whole-buffer moves transfer ownership without promotion. Up to two exclusively
owned drained pages are reusable, matching Linux's bounded `tmp_page` cache;
the final shared reference recovers unique ownership before reuse. Imported
buffers carry `UserPagePin` references and cannot acquire append rights.
`unsafe PipeBufs::write_with_raw` accepts an actor which initializes every
requested byte on success without reading uninitialized destination RAM or
retaining its pointer. Fresh full pages skip pre-zeroing and enter the ring
only after successful complete copy. Failed fresh-page copies are freed and
never cached; partial fresh pages and every reusable spare remain fully
initialized for the ordinary slice-based actors. Errors after earlier complete
buffers return that committed prefix. Packet and merge rules are unchanged.
`fill_from` implements the single-copy buffered-provider fallback into fresh
pipe pages. `with_front_raw` exposes a retained pointer only for a callback's
duration, avoiding Rust references over externally mutable imported pages.
`FifoHandle::packetized`/`set_packetized` reflect O_DIRECT on an open description.
`pipe_queue::Transfer` carries what one completed transfer changed, sampled
under the payload mutex, and `pipe_queue::publish` applies Linux `fs/pipe.c`
wake rules to a pipe's durable readiness cell: a write wakes readers only when
the ring was empty, a read wakes writers only when it freed a slot of a full
ring, and once poll/select/epoll registers (`poll_usage`, set only by those
arms, never by a blocking wait) every transfer notifies. A write that fills the
ring or a read that drains it publishes the level without waking anyone; any
other transfer by a caller that did not block makes no wake call and takes no
lock. A caller that blocked earlier in the syscall relays one exclusive waiter
on its own side while work remains (`wake_next_reader`/`wake_next_writer`).
Callers that may have re-executed after a park pass `slept = true`. The wake of
the blocked peer and a relay are synchronous ones (`WF_SYNC`,
`wake_up_interruptible_sync_poll`) for every size, issued through
`narf_scheduler::SyncWakes` once the locks of the pipe are released, so that the
scheduler can place the waiter. Like Linux's with `NEXT_BUDDY` off, none asks the
scheduler to preempt the waker. Poll and epoll observers are woken under those
locks (scheduler spec §3.1).
`FifoShared::publish_transfer` uses these rules for named FIFOs; open and final
close wake every affected blocker.

`FileOps::splice_read_page(offset, max)` returns a retained `SplicePage`, EOF
(`Ok(None)`), or an error. `Unsupported` selects buffered I/O directly into
nonmergeable pipe pages. Memfd and tmpfs retain their actual RAM pages under
the backing object's lock; overlay forwards the operation to its active file.
`IoctlContext: Sync` supplies guarded `read(address, bytes)`,
`write(address, bytes)`, `nonblocking()`, `file(fd)` and `process_id()` to
device-specific ioctl handlers. Descriptor lookup returns a retained open file
from the caller's table; process_id supplies its Linux thread-group ID.
`file_opened(fd) -> Result<(TcbArc<dyn FileOps>, bool), FsError>` is that lookup
with whether the description is open for writing (default `false`). A loop
device is read-only unless its node and its backing file both are, and
`BLKDISCARD`, `BLKSECDISCARD` and `BLKZEROOUT` need `writable()` (`BadFd`).
The work of a loop device allocates in a `NO_IO` scope (`loop_process_work`'s
`PF_MEMALLOC_NOIO`). The names that FUSE caches are not given up in a `NO_FS` one.
Any number of loop devices may stand on one another: a request goes on in a
task of its own where the stack of its submitter runs low, charged to the same
process, and is an I/O error when there is no memory for a stack or when it has
been handed on more often than there are loop devices. `LOOP_CHANGE_FD`
takes only a file that gives the device the same number of sectors.
`LOOP_SET_BLOCK_SIZE` takes any logical block of the block layer (512 to 65536,
0 for the default) while nothing has claimed the disk (`EBUSY`), and reads its
partitions again; `LO_FLAGS_DIRECT_IO` needs blocks no smaller than those of the
disk that backs the device.
Its default FileOps implementation delegates to the existing ioctl hook;
overlay forwards it to the active file of a special file, and refuses one on a
regular file that was in a lower layer when it was looked up, as
`ovl_file_operations` has no ioctl handler.
Drivers never dereference process addresses themselves.
Every file that overrides `ioctl`, `ioctl_user` or `ioctl_async`
declares `ioctl_domain()` explicitly: a driver domain, a forwarded
inner domain (proxies), or `FRAME` with the shared-core reason at
the declaration. The default is FRAME only for a file with no
ioctl handler (ENOTTY). Dispatch through `ioctl_user_scoped` /
`ioctl_async_scoped` (the syscall layer, the generic
filesystem-ioctl relay and forwarding wrappers) runs the handler's
prologue and every poll in that instance domain, while
`IoctlContext` user copies and caller services cross back to the
caller's domain (copies with the instance key unioned for the
kernel buffer). Cross-entry points that can touch allocations an
ioctl retained — read/write, poll/readiness, mmap
validate/backing/fault, flush/fsync, release — enter the same
instance domain at the implementation entry (`enter_instance` /
`scope_future`). On a stackful task, as every system call is, the
scope may span a sleep: the domain goes with the task. Elsewhere it
pins the CPU. A FRAME file's retained state is shared-heap and
FRAME-reachable from every scope. What the caller keeps leaves the
domain as shared memory: the file (`shared_file`), a mapping's frame
list and owner (`shared_mmap_backing`, `shared_lifetime`, and
`driver_lifetime` for the owner in `mmap_published`), and a returned
buffer (`shared_vec`, an error and no panic when there is no memory).
What the file keeps goes into one `InstanceOwned`, which is dropped in
the instance domain. A `Drop` body cannot do that: the fields of a file
are dropped after it, when its scope has ended. The census in
`docs/BUILTIN_DOMAIN_SCOPING.md` ends at zero undeclared. See
`filesystem/src/ioctl_domain.rs`.
`caller_file(fd: i32) -> Result<TcbArc<dyn FileOps>, FsError>` is the lookup for a
What a file of the block family (`DRIVER_1`: disks, loop, zram, nbd,
device-mapper, sg, NVMe, MTD) allocates in its instance scope is shared memory:
an ioctl there leaves behind a disk, a partition, a mapping table or a request,
which filesystems, swap, the block workers and sysfs use in domains of their
own. The rights are the instance's all the same, and key material takes itself
out (`narf_memory::OwnAllocScope`). Every other instance keeps its own memory.
`caller_file(fd: i32) -> Result<Arc<dyn FileOps>, FsError>` is the lookup for a
request that names a descriptor and arrives without an `IoctlContext`, such as
a netlink message: the calling process's table, `BadFd` for a descriptor that is
not open or is `O_PATH`. The syscall layer installs it
(`install_caller_file_hook`).

`FileOps::stream_socket() -> Option<&dyn StreamSocket>` is a connected TCP or
`AF_UNIX` stream socket as a kernel service uses one (Linux `sock_sendmsg` on a
`struct socket`; default `None`). `StreamSocket` has `recv_now(buf)`,
`send_now(buf, more)`, neither of which waits (`WouldBlock`; 0 bytes received
is the end of the stream), and `shutdown()`. `stream_socket::recv_exact` and
`send_all` wait on the file's readiness and move a whole message, whose bytes a
callback hands out piece by piece; a `stop` condition ends the wait
(`Canceled`), and a stream that ends in the middle is `BrokenPipe`.
`KeptSocket::new(file)` (`None` for no stream socket) is for a service that
goes on with the socket after the program that handed it over has closed its
descriptors or ended: the connection stays up until the `KeptSocket` is
dropped, which closes it if no descriptor is left. It must be dropped where no
lock is held. A socket implements `StreamSocket::{keep, let_go}` for it.

`killable::interruptible(future)` gives up (`None`) when the calling task has a
signal to take while it waits.

A device that overrides plain `FileOps::ioctl(cmd, arg)` gets `arg` as the
caller passed it and copies through `uaccess`:
`unsafe fn copy_in(uptr: usize, dst: &mut [u8]) -> Result<(), FsError>` and
`unsafe fn copy_out(uptr: usize, src: &[u8]) -> Result<(), FsError>`. The range
must end at or below `(1 << 47) - 4096` on x86_64 and `1 << 48` on aarch64. A
null pointer, a range outside that and a fault that cannot be resolved are all
`BadAddress` (EFAULT). Both need syscall context with the caller's address
space active and no spin lock held, because a fault may sleep. The tty, VT,
random and framebuffer nodes use them. In a `kernel-test` build a range wholly
inside the kernel half also passes, so that smokes can use a kernel buffer;
`uaccess::kernel_test_buffers::StrictUserCopies` turns that off on the calling
CPU.

`BadFileState` maps to EBADFD (77), `NoDeviceAddress`
to ENXIO (6), `StreamSuspended` to ESTRPIPE (86), and `StreamXrun` to EPIPE
(32) without generating SIGPIPE.

`mmap_backing` returns physical frames and an optional `Arc<dyn MmapLifetime>`
together. Providers with replaceable storage must acquire both under the same
lock. `MmapBacking { frames, lifetime, memory_type }`: a 0 in `frames` of a
`MAP_SHARED` mapping is a page the device has nothing for, where an access is
`SIGBUS`; `memory_type:
narf_memory::MemoryType` is the device's typed request for its user leaves
(Linux `pgprot_writecombine` / `pgprot_noncached` on `vm_page_prot`);
`WriteBack` keeps today's mapping. `sys_mmap` records it in the VMA and the
address space applies it per frame, refusing it on System RAM (`memory/` §4). `validate_mmap` runs before VMA mutation and returns effective protections
or a device error; only Unsupported from mmap_backing selects generic file
fallback. A `MAP_SHARED` `mmap` asks `mmap_shared_backing`, which adds the
mapping's `PROT_*` bits (as `validate_mmap` left them) for a provider whose
`f_op->mmap` reads `vm_flags`, as Linux `perf_mmap` does to make a ring
without `VM_WRITE` overwrite; the default calls `mmap_backing`. Before it asks,
it awaits `prepare_shared_mmap`: device memory whose clear or move is still
pending, which Linux waits for in the first fault. A failed wait fails the
`mmap` (`EAGAIN` for `TimedOut`); a backing refused as `Busy` while
`prepare_shared_mmap` has something to wait for again is waited for again, and
is asked for once more when it has nothing. LINUX-GAP: no signal ends the wait,
which a fatal one does in Linux's fault. `mmap_max_prot` defaults to RWX and constrains later mprotect calls,
including after fd close, fork and mapping splits: the syscall layer asks once,
at `mmap`, and records the write and exec limits in the mapping. For a
`MAP_SHARED` mapping it asks `mmap_shared_max_prot`, which adds the mapping's
`PROT_*` bits, for a file whose `f_op->mmap` clears `VM_MAYWRITE` by them (a
BPF map) or by its own state (a write-sealed memfd); the default calls
`mmap_max_prot`. Overlay forwards these hooks.
`mmap_private_pfn` returning `Some(PrivatePfnMap { dont_copy })` makes a
`MAP_PRIVATE` request that passed `validate_mmap` a read-only alias of the
`mmap_backing` frames and lifetime, as a driver's `remap_pfn_range` into a
VMA without `VM_MAYWRITE`/`VM_MAYEXEC` does (`VM_PFNMAP | VM_DONTEXPAND`,
plus `VM_DONTCOPY` when `dont_copy`). The provider must refuse write and
exec and exclude them from `mmap_max_prot`; the syscall layer returns ENODEV
otherwise. The default `None` keeps the generic private-file path.
`mmap_vm_flags` returns the `vm_flags` a driver `f_op->mmap` sets on a
`MAP_SHARED` mapping of `mmap_backing`, as `MmapVmFlags { dont_copy,
dont_dump, dont_expand, no_split, io, pfn_map, own_address }`: `VM_DONTCOPY` (a fork child
inherits neither the mapping nor its lifetime owner), `VM_DONTDUMP` (a core
dump leaves its contents out whatever `coredump_filter` says),
`VM_DONTEXPAND` (`mremap` growth is `EFAULT`, `MREMAP_DONTUNMAP` `EINVAL`), a
`vm_ops->may_split` that refuses every split (`EINVAL` from any `munmap`,
`mprotect`, `mremap`, `madvise`, `mbind`, `mseal`, `shmat(SHM_REMAP)` or
`MAP_FIXED` `mmap` that would cut it), and `VM_IO` / `VM_PFNMAP`, which
`remap_pfn_range` sets: `MmapVmFlags::refuses_gup` (either one) makes
`get_user_pages` refuse the mapping (`check_vma_flags`), so remote access
stops there, a shared futex on it is `EFAULT` and `MADV_POPULATE_*` is
`EINVAL`; `VM_PFNMAP` also makes `MADV_DONTNEED`, `MADV_FREE`, `MADV_COLD`
and `MADV_PAGEOUT` `EINVAL` and refuses `mremap` growth like
`VM_DONTEXPAND`; `VM_IO` leaves the contents out of a core dump. Linux
`perf_mmap` sets all six. `own_address` is `chooses_mmap_address` of the file:
`mremap` moves such a mapping alone. The syscall layer asks once, at `mmap`, and the
mapping keeps the answer across moves; `/proc/<pid>/smaps` shows the flags
(`dc de dd pf io`). The default sets nothing. Overlay forwards it. A private
PFN mapping is always `VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP` and
takes `VM_DONTCOPY` from `PrivatePfnMap::dont_copy`. `procfs::ProcVma`
carries a VMA's `MmapVmFlags` as `vm_flags` and the `madvise` flags the
syscall layer keeps for it as `advice` (`VM_SEQ_READ`, `VM_RAND_READ`,
`VM_HUGEPAGE`, `VM_NOHUGEPAGE`, bits 0 to 3), which smaps prints, with
`RegionPerms::{SEQ_READ, RAND_READ}` of the other mappings, among the
other `VmFlags` in the order of their Linux bits.
`mmap_object` is for a `MAP_SHARED` mapping whose driver sets a
`vm_ops->fault`: the pages of the object come with the faults and can be taken
back. The syscall layer asks it before `mmap_shared_backing`; an error is the
`mmap`'s, and `None` (the default) leaves the mapping to the frames that are
there now. The mapping holds `MmapObject::file`, in which the object lies at the
offsets of the mapped file. Its `mmap_fault_async` names a frame for each fault,
with one alias of it counted already, as `retain_alias` would, and its `stat`
size bounds the object. `memory_type` and `vm_flags` hold for the whole mapping;
`no_split` is not supported there. `mmap_fault_policy` says how many pages a
fault brings in (the aligned window around it, a power of two, of which each page
that can not be had is left out), and whether the kernel may kill a process for
the memory of one (`kill: false`: `OutOfMemory` waits for a reclaim cycle without
that authority and the fault is tried again; every other error is SIGBUS).
Overlay and idmapped files forward both.
`mmap_relocation::unmap(identity)` is `unmap_mapping_range` over the object whose
`mmap_backing_identity` is `identity`: the pages go from every process, and each
is given back with `release_alias` after the TLB flush. The mappings stay, and the
next access faults. A page that a fault has in hand, or that a fork copies, can
be mapped after the call has passed: a provider refuses new faults first, frees
nothing while its count of the aliases is not zero, and calls again. It is
called with no spinlock held; reclaim calls it in its `MemallocScope`, whose
reserve serves the list of address spaces.
`mmap_published` runs once per successful device mapping, after its PTEs and
owner are materialized and while that address space's shared-mapping
transaction is held; a provider may treat its lifetime token as revocable only
after this call. `mmap_relocation` bridges device owners to CPU alias
revocation: `relocate` calls the VM hook synchronously, which revokes every
CPU alias of `old`, runs `commit`, then rebinds to `new` on success or restores
`old` on error. Neither hook nor commit may await, and commit must not
allocate. `aliases(phys)` must count every retained metadata alias of a device
frame, including fork children not yet scheduler-visible; it runs with every
affected region table locked and may take only leaf locks. The alias registry
admits eight permanent providers with disjoint physical frames. Registration
before mapping publication is fallible: identical callback pairs are
idempotent, a changed release partner returns InvalidData, and capacity
exhaustion returns NoSpace. Providers cannot unregister or replace a pair and
must retain claimed frames through the final metadata alias. Dispatch copies
the fixed table under its short lock, then calls providers in permanent order
after dropping that lock. AMD and Intel providers coexist. `install_alias_hooks`
is the compatibility wrapper and panics on failed registration. The existing
synchronous, allocation-free, no-await relocation contract is unchanged.
`DmaResv::generation` counts fence additions without allocating or
sampling driver fences, so a caller that saw no unsignalled fence can later
prove none was added. `DmaResv::kernel_fence_epoch() -> u64` changes on
each batch that publishes KERNEL work to any reservation, including imports
and same-context replacement. A consumer can reuse an empty KERNEL-fence
scan while the epoch sampled before the scan and its buffer set stay current.

`FileOps::sync_io()` marks an object whose small reads and writes are plain
calls, as every Linux `file_operations` entry is (`eventfd_read`,
`eventfd_write`, fs/eventfd.c). `read(2)` and `write(2)` then call
`read_now` / `write_now` with a buffer on the handler's stack, at most
`SYNC_IO_MAX` (64) bytes, instead of staging the bytes in a `Vec` and
polling the boxed future `read` / `write` return. An object may opt in only
if a transfer never waits for I/O, never moves more than `SYNC_IO_MAX`
bytes however long the caller's buffer is, and has nothing the VFS applies
around file data: no position, no size limit, no inode flags, no change
notification. `WouldBlock` from either call means the caller has to wait,
and it then waits as it does for `read` / `write`. `read` and `write`
remain the entry for every other caller and must give the same result.
A caller that has to wait for `write_now` queues itself with
`arm_write_now(id, buf, waker)`: `Ready` means try again, `Pending` means
it is queued until `disarm_readiness(id)`. `None`, the default, means
waiting for `POLL_OUT` is equivalent. The eventfd overrides it, because a
counter below its limit is writable for poll while a large enough value
still does not fit (Linux `eventfd_write` sleeps on
`ULLONG_MAX - count > ucnt`, and every read wakes it).
The eventfd is the one implementor.

`FileOps::anon_name()` names an `anon_inodefs` file as Linux's
`anon_inode_getfile(name, ...)` does (`[eventfd]`, `[timerfd]`, `[eventpoll]`,
`inotify`, ...); it defaults to `None`. A pathless fd's `/proc/<pid>/fd/<n>`
link reads `anon_inode:<name>`, or `socket:[ino]` / `pipe:[ino]` for files on
the sockfs / pipefs pseudo superblocks, and never begins with `/`.

`FileOps::internal_name()` is the dentry name of a file created unlinked on
a kernel-internal mount: `memfd:<name>` for `memfd_create`, `secretmem` for
`memfd_secret`. It defaults to `None`. `/proc/<pid>/fd/<n>` and
`/proc/<pid>/maps` render it as Linux's `d_path` does,
`/<name> (deleted)`. That text is display-only: the fd-path helpers that
exec and open re-resolve still report no `/` path for such a file, so
fexecve of `/proc/self/fd/N` runs the fd's bytes.

`FileOps::mmap_is_ram()` defaults to false. A true implementation promises
that both mmap backing methods expose ordinary allocator frames retired via
`free_frame`, permitting independent page pins. Device/PFN providers must
retain the false default; the syscall layer records this distinction in
`RegionPerms::PINNABLE_RAM`.


`DevFs` identifies itself as `devtmpfs`. Character and block nodes remain
distinct through VFS stat and readdir translation, carry Linux `st_rdev`
values, and expose stable non-zero inode identities. The root and its runtime
directories also support pathname Unix sockets. A bound socket such as
sysklogd's `/dev/log` has a stable `S_IFSOCK` inode, creator ownership and
mutable permissions until unlink. The root accepts runtime
device-node, directory, and symlink creation plus rename/removal. Dynamic
device nodes preserve type, mode, uid/gid, rdev, and inode across lookups;
dynamic directories preserve mode and inode identity. An unclaimed dynamic
character or block dev_t remains stat-able and available to `O_PATH`, but an
ordinary open returns `ENXIO`; it never exposes fabricated EOF or
write-discard I/O. This covers
udev coldplug nodes, `/dev/{char,block}/MAJOR:MINOR`, and journald's
`/dev/log -> /run/systemd/journal/dev-log`. Absent optional hardware nodes are
not advertised by readdir. Static aliases include `/dev/fd -> /proc/self/fd` and
`/dev/{stdin,stdout,stderr}` to the corresponding proc-fd entries. They are
ordinary devtmpfs symlinks; their targets may cross from devtmpfs to procfs,
so the VFS-level resolver, rather than a filesystem-local walk, owns the
cross-mount transition.

devtmpfs's `/dev/ptmx` is `DevTmpfsPtmx`, a `c 5:2` node (0666, root-owned,
chown/chmod persist) beside an empty `/dev/pts` mountpoint. Every devpts mount
is an independent instance (Linux 4.7+): `DevPtsFs::from_options(options,
mounter_uid, mounter_gid, reserve)` parses `uid=`, `gid=` (mounter-namespace
ids via `install_pty_id_map_hook`), `mode=` (default 0600), `ptmxmode=`
(default 0000), `max=` (`<= NR_UNIX98_PTY_MAX`) and `newinstance`, anything
else `FsError::InvalidData`; `show_options` prints them as
`devpts_show_options` does and `reconfigure` resets then re-parses all but
`reserve` (`reserve` is set for a mount in the initial mount namespace).
Each instance (`PtsFsInfo`) owns its lowest-free index space below `max`, its
`ptmx` node (inode 2, mounter-owned, mode `ptmxmode`) and its anonymous
`st_dev`; a pts node is inode `index + 3` with `uid=`/`gid=`/`mode=` applied
at creation. `ptmx_open(fsi)` fails `FsError::NoSpace` past `max` or past
`kernel.pty.max` (less `kernel.pty.reserve` unless `reserve`); `pty_limit`,
`pty_reserve`, `pty_nr` and their setters back the `kernel.pty.*` sysctls.
Opening a `c 5:2` that is not an instance's own `ptmx` goes through
`ptmx_open_beside(node, pts_dir)`: the root of a devpts mounted at `pts` in
the node's directory, else `FsError::NoDevice` (`ENODEV`). A master reports
the identity of the node it was opened through. A pty is identified
system-wide by `tty_id()` / `as_pty_master_id()` (`pty_by_id`, `pty_index`),
since indices repeat across instances. Boot mounts one instance at
`/dev/pts` with systemd's `mode=620,gid=5` (`boot_devpts`).
A pty holds at most `PTY_INPUT_MAX` bytes of input for its slave (n_tty's
buffer plus Linux's 8192-byte flip-buffer limit), whether a slave is open or
not: `FileOps::write` on the master returns the count it had room for, then
`FsError::WouldBlock` until a slave reads (`POLL_OUT` returns with 256 bytes of
room). `FileOps::tty_write_lock` is `Some` for both ends of a pty and for a console
tty, and tells `write(2)`, `writev(2)`, `sendfile`, `splice` and `io_submit` to go
on, waiting for room, until all of the buffer is written, and to hold the tty's
lock (`PtyWriter`) for that long, during which `poll` does not report `POLL_OUT`.
`FileOps::tty_redirect` is the tty that a write to `/dev/console` goes to instead
(`TIOCCONS`), chosen once for a write. Wrappers forward both. A signal character, a
hangup and `TCOFLUSH` drop the slave's output but for the oldest 4095 bytes. While the slave's output is
stopped (VSTOP under IXON until VSTART, `TCOOFF` until `TCOON`), a write to the slave
is `FsError::WouldBlock`, it has no `POLL_OUT`, and echo waits; what the master has
not read yet stays readable. `TCOOFF` on the master does that to the master's writes.
`DirOps::entry_ino(name)` is the inode number readdir reports for an entry
(`d_ino`), equal to that entry's `st_ino`; it must not open the entry, and
the default `None` leaves the readdir handler's placeholder. A devpts root
answers it (`ptmx` 2, a live pty `index + 3`) because glibc `ttyname` falls
back to matching `/dev/pts` `d_ino` against `fstat` of the terminal.
`pts_index_under(dir, pty_id)` is the pty's index when `dir` is the root of
the instance it lives on (`devpts_mntget`'s superblock test), which is how
the syscall layer names a `TIOCGPTPEER` slave.
A hangup of the slave (the master's close, `TIOCVHANGUP` with `CAP_SYS_ADMIN`
on the slave, `pty_vhangup(id)` for `vhangup(2)`) ends every `PtySlave` opened
before it: reads return 0, writes and ioctls `EIO` (`TIOCSPGRP` `ENOTTY`), poll
reports everything, `tty_id()` is `None`. It drops the queued input, resets the
termios, takes the terminal from its session through the hook of
`install_pty_hangup_hook(fn(pty id, session, foreground group))`, and leaves a
slave that can be opened again unless the master is closed. The master reports
the hangup once the last of those files is closed. `TIOCVHANGUP` on the master
hangs up the master's own file only. `pty_release_session(id, session)` clears
the control record for a session that gives the terminal up and returns the
foreground group it had.
The Linux open path treats `/dev/tty` as the caller's controlling-terminal
multiplexer: it selects the recorded console or PTY slave, preserves the 5:0
path-node identity, and reports `ENXIO` for a detached session. `O_PATH`
continues to open only the side-effect-free path node.
`vt::install_process_hooks` supplies opaque installing-thread identities and
a privileged signal enqueue callback before userspace runs. The callback must
not wait or re-enter VT state. `VT_SETMODE(VT_PROCESS)` captures that thread;
activation sends its release signal and waits for `VT_RELDISP` acceptance
before publishing the active VT, notifying sysfs, and signalling acquisition.
A completed switch also notifies the installed VT-switch repaint hook
(`narf_console::notify_vt_switch`) with the new active VT, after the VT
state lock is released, so the framebuffer console paints that VT's own
character grid over the previous VT's text or scanout owner's pixels; with no
hook installed the notification is a no-op. Output of a VT in the background, or
in `KD_GRAPHICS`, changes the VT's grid only (`narf_console::write_vt_raw`), and
`KD_TEXT` paints the foreground VT again. A text VT that comes to the foreground
takes the framebuffer from a program that has it
(`narf_console::fb_release_from_user`).
Rejection leaves the old VT active. A dead controller reverts to VT_AUTO, and
its VT to `KD_TEXT` and the default keyboard mode. A VT_AUTO VT in `KD_GRAPHICS`
is not left: `VT_ACTIVATE` is 0 and changes nothing. An open file of a console
tty holds a `console_tty::OpenTty`, by which `VT_OPENQRY` finds the lowest VT
that nobody has open and `VT_GETSTATE` the VTs in use. `VT_DISALLOCATE`
(`vt::disallocate`) forgets a VT and its text, `EBUSY` for one that is open or in
the foreground. `/dev/vcs<n>`, `/dev/vcsa<n>` and `/dev/vcsu<n>` are the glyphs, the glyphs
with their attributes and the Unicode characters of
VT n's text (`narf_console::vt_text`), n = 0 or none the VT in the foreground;
the first two can be written. `poll` reports `POLLPRI` when that text changed since
the last read through the file, and `POLLHUP` once the VT is forgotten, when read,
write and lseek are `ENXIO`.
`TtyPort::hang_up` (`vhangup(2)`, `TIOCVHANGUP` and the exit of the session
leader) hangs up every file open on a console tty but those of `/dev/console`:
they answer as a hung-up pty slave does, and `FileOps::tty_hung_up` is true, by
which a `write(2)` of no bytes is `EIO` too. Unread input is dropped, a VT gets its
default termios, and the tty can be opened again. The close of the last file does
the same to the input and a VT's termios. Ending the session is the
syscall layer's part.
Each VT is a tty of its own (`console_tty::vt_port(n)`, id `tty_id_vt(n)`,
device 4:n): termios, window size, line discipline, foreground group, and
through its id the session. Queued key events go to the VT in the foreground
before a VT tty is read or polled, and before the foreground VT or its keyboard
mode changes. What a key does is in the key maps, function strings and accents
(`vt::set_kbent`, `set_func`, `set_accents`: `KDSKBENT`, `KDSKBSENT`,
`KDSKBDIACR[UC]`), which every VT shares and which are those of Linux's
`defkeymap.map` at boot: Shift, Ctrl, Alt and AltGr choose the map, and the entry
types a character in the VT's mode (`K_UNICODE`: UTF-8, `K_XLATE`: one byte), a
string or a cursor sequence, combines with the next character, or asks for one of
the switches below. In `K_RAW` and `K_MEDIUMRAW` a key types its code, pressed and
released, and in `K_OFF` nothing. Caps, Num and Scroll Lock, the locked modifiers
and what Alt does (`KDSKBMETA`, ESC before the character at boot) are each VT's own
(`KDGKBLED`, `KDSKBLED`), and the lamps of every keyboard show those of the VT in
the foreground, or what `KDSETLED` said (`vt::show_lamps`), all of them again after a
switch. A key that is held
types again and again, as fast as `KDKBDREP` says; `KDGETKEYCODE` and
`KDSETKEYCODE` (which takes `CAP_SYS_TTY_CONFIG`) are about the scancodes of the
keyboards. A `/dev/uinput` keyboard
types on the VT too, and one that a client has grabbed does not.
`console_tty::keyboard_work`,
which a kernel task runs when input arrives (`spawn_keyboard_task`), does what
must not wait for a reader: an INTR, QUIT or SUSP character (`c_cc`) on the VT in
the foreground or on `ttyS0` signals that tty's foreground group and nobody else,
a START or STOP character there (IXON) and Scroll Lock (`KDGKBLED` shows it) stop and
restart the tty's output, for which a write and `POLL_OUT` wait
(`TtyPort::output_stopped`, `TtyPort::flow_control`: `TCXONC`),
and a key that asks for a VT (Alt+Fn, Ctrl+Alt+Fn, Alt+Left and Alt+Right at boot)
switches to it if it was opened before (`set_console`), `Boot` (Ctrl+Alt+Del) calls
the hook of `install_ctrl_alt_del_hook`, and `KeyboardSignal` sends the signal of
`KDSIGACCEPT`. `console_tty::vt_event` is what the output of a VT asks for
(`narf_console::vt::VtEvent`): an answer is input of its tty, and the modes of its
keyboard, its lamps and a switch are as keys and ioctls set them. While `VT_LOCKSWITCH` holds, no key
and no `VT_ACTIVATE` switches. `/dev/tty0`, and
`/dev/console` when that is `tty0`, name the foreground VT when they are opened,
and the open file stays with that VT (`FileOps::open_instance`);
`console_tty::boot_console()` is the tty of init's fds 0, 1 and 2, VT 1 for
`tty0`. The VT and KD ioctls act on the VT of the open file; `KDSETMODE` sets
its mode (`vt::kd_mode`), and `EINVAL` is anything but the four `KD_*` values.
`VT_SETACTIVATE` sets the mode of a VT and switches to it, `VT_GETCONSIZECSRPOS` is
the size of the text and the cursor, and `TIOCLINUX` answers the subcodes that ask
for the state of the console, selects text on the VT in the foreground, pastes it, and
says where kernel messages go. A paste waits for room in the input of its tty
(`console_tty::wait_ioctl`), and a signal ends it with `EINTR`. The screen goes blank
`consoleblank=` seconds after the last key, or for a program, until a key or a program
shows the text again (`vt_blank::spawn_task`), or the VT comes back from graphics mode;
`VT_WAITEVENT` hears of both. `KDFONTOP`, `GIO_UNIMAP`, `PIO_UNIMAP` and `PIO_UNIMAPCLR` are
about the font of the VT and its Unicode map, and `GIO_CMAP`, `GIO_SCRNMAP`, `GIO_UNISCRNMAP`
and their `PIO_` counterparts about the colors and the screen map of all VTs
(`narf_console::vt::VtFontOps`); `ENOSYS` where that needs a framebuffer console and there is
none. `console_tty::COMPAT_VT_IOCTL` in the number of the three with a pointer in their
structure says that the structure is an i386 program's; the syscall layer sets it.
`VT_RESIZE` and `VT_RESIZEX` give the text of every allocated VT a size, `EINVAL` for one
that the screen has no room for (`vt::resize_all`); it is the VT's `winsize` then
(`console_tty::vt_size_changed`). `TIOCSWINSZ` on a VT does the same for that VT alone
(`console_tty::set_winsize`). `/sys/class/graphics/fbcon` (`sysfs::populate_fbcon`) says
whether the cursor of the text console blinks.
`VT_WAITEVENT` waits for a switch, a blank screen or a change of the size, whatever made it
(`vt::wait_event`, `console_tty::grid_changed`). Init's descriptors 0, 1 and 2 wait
as `/dev/console` does (`console_tty::wait_ioctl`).
`VT_WAITACTIVE` through `FileOps::ioctl_user` sleeps on a registered wake and
unregisters on cancellation, and a signal ends it with `EINTR`; the direct synchronous ioctl returns WouldBlock
until the target is active. `/dev/tty` forwards this async ioctl contract.
The console aliases (`/dev/console`, `/dev/tty`) forward the VT ioctls
(`VT_ACTIVATE`, `VT_DISALLOCATE`, `VT_LOCKSWITCH`, `VT_UNLOCKSWITCH`, `VT_GETMODE`,
`VT_GETSTATE`, `VT_OPENQRY`, `VT_RELDISP`,
`VT_SETMODE`, `VT_WAITACTIVE`) to the VT layer whichever port backs the
console: the switch is a logical VT-layer operation, so a serial-backed
console can switch VTs (#2137). The KD ioctls stay rejected on a
serial-backed console, and a UART's own tty (`/dev/ttyS<n>`) answers both
the VT and KD ioctls -ENOTTY.
Userspace writes to console ttys (`/dev/console`, serial and virtual terminals)
apply the selected tty's output processing and reach its output device without
creating kernel log records. A kernel-log reader may print records to a tty and
still drain its source; only explicit kernel logging or `/dev/kmsg` injection
adds records. Persistent kernel boot logs therefore exclude ordinary userspace
terminal output.
PTY master and slave endpoints share one locked control record containing raw
stable kernel session and foreground-process-group identities. The filesystem
never translates those identities into a PID namespace: the querying syscall
does so at delivery time. `tty_acquire_controlling` serializes the cross-crate
process/PTY transaction and publishes session plus foreground group together;
`tty_session`, `tty_fg_pgrp`, and `set_tty_fg_pgrp` expose the raw control
record to the Linux-compat syscall policy. A console tty implements
`tty_acquire_controlling` and `tty_fg_pgrp` over its port; which session holds
it lives with the syscall layer's tables, reached through the hooks of
`console_tty::install_ctty_hooks` (acquire with the ioctl's argument,
is-it-the-caller's, detach, session id). Other objects retain the default
`None`/`false` behavior. The VT ioctls that change something (`VT_ACTIVATE`,
`VT_WAITACTIVE`, `VT_SETACTIVATE`, `VT_SETMODE`, `VT_RELDISP`, `KDSETMODE`, `KDSKBMODE`,
`KDSKBLED`, `KDSETLED`, `KDSKBDIACR`, `KDSKBDIACRUC`, `KDSIGACCEPT`, `PIO_CMAP`, `PIO_SCRNMAP`,
`PIO_UNISCRNMAP`, `PIO_UNIMAP`, `PIO_UNIMAPCLR` and every `KDFONTOP` but the get)
need `console_tty::vt_perm`: the terminal is the caller's controlling one, or
`CAP_SYS_TTY_CONFIG`, else `EPERM`. `KDSIGACCEPT` needs `CAP_KILL` as well, and
`KDSKBENT` and `KDSKBSENT`, whose tables every VT shares, need
`CAP_SYS_TTY_CONFIG` itself. `KDSKBMETA` needs neither.

With `linux-compat`, `MqueueFs::new(ipc_namespace_id)` exposes the same live
queue objects used by `mq_open`/`mq_unlink`/send/receive/notify/getsetattr.
Queue names are scoped by IPC namespace; every mount captures the namespace
visible to its creator. The root is mode 01777 and queue nodes retain stable
inode, owner, creation mode, Linux's fixed 80-byte stat size, exact status-file
text, and poll readiness. An unlink removes only the name; open descriptions
retain the queue until their final reference drops. `O_NONBLOCK` and access
mode belong to each open description and therefore remain shared across
dup/fork but independent across separate `mq_open` calls. The public typed
surface is `MqueueFs`, `MqueueOpenOptions`, `MqueueAttr`,
`MqueueNotification`, and `MqueueError` plus the operations in
`filesystem::mqueuefs`.

### 3.3.1 cgroup-v2 cpuset placement

`cpuset.cpus.effective` is pushed into scheduler CPU affinity. The root's
effective CPUs are the live online set (`narf_scheduler::online_cpu_set`,
from AP bring-up), resolved when read, not the scheduler's hot-plug
counter; a child inherits the root's set at creation.
`cpuset.mems.effective` is the parent-effective/requested intersection,
worked out from the live ancestor chain; a request that is empty or has none
of the parent's nodes inherits the parent, and one that names a node the
machine does not have is refused. It is pushed into the scheduler's per-task
allowed-node table on attach and on a write at the task's level or above it.
Both masks reach the leader and the other threads of a process alike, by their
Linux ids (`install_process_task_resolver`). A new thread or process is placed
before its ids are published, so `cgroupfs::post_fork(tid)` gives it the
masks of its cgroup before it first runs (`cpuset_fork`). The `cpu` settings are
kept by id, and it has them from its placement on.
The legacy cgroup-v1 `cpuset.memory_migrate` file is not exposed on the
cgroup-v2 mount. Effective-memory-mask changes affect subsequent placement;
they do not implicitly migrate already-resident pages.

### 3.3.1.1 cgroup-v2 cpu weight/bandwidth/idle/uclamp

`cpu.weight` is hierarchical: a member's effective weight is the
normalised product `100 * Π (w_level / 100)` down its ancestor chain
(clamped 1..=10000), resolved at the leaf on attach and republished
subtree-wide on any level's write, so neither the root's default nor a
later ancestor write overwrites the leaf. Sibling-sum group-entity
normalisation is not modelled. `cpu.max`/`cpu.max.burst` publish a
shared scheduler quota group per level; members take their time from the
groups of all levels above them, on however many CPUs they run,
and throttle on their way to user mode for the rest of the period when quota
(+burst carry) is
spent, with real `nr_periods`/`nr_throttled`/`throttled_usec` and
`nr_bursts`/`burst_usec` in `cpu.stat` and `cpu.stat.local`. Limits on a
write are those of `tg_set_cfs_bandwidth`. Every `cpu.stat` has Linux's
`core_sched.force_idle_usec`: the time that core scheduling kept SMT siblings
idle while the members ran, with the same best effort as `usage_usec`.
`cpu.idle` on any ancestor demotes
fair-class picks below non-idle fair peers.
`cpu.uclamp.min` and `cpu.uclamp.max` take a percentage of a CPU with two
decimals, or `max`, and start as `0.00` and `max`; a value above 100 or below 0
is `ERANGE`, and text `EINVAL` (`cpu_uclamp_write`). Each level is held below the
effective values of the one above it, and its minimum below its maximum
(`cpu_util_update_eff`), and members follow a write at once. Tasks in the root
have the limits of the system alone. Detach restores the default
config; a member's nice/RT priority is never rewritten by cpu policy.

### 3.3.2 cgroup-v2 compatibility surface

`CgroupFs` exposes one unified hierarchy. Core and controller attributes use
stable, non-zero inode identities, kernfs-style zero `st_size`, Linux file
modes, and identical synchronous/asynchronous directory snapshots. Root-only
and non-root-only controller files follow the Linux cftype placement rules.
The root owns state for every registered controller even before delegation, so
hierarchical accounting reaches the root while limit files remain absent there.
`cgroup.events` advances its `POLLPRI` generation and emits inotify
`IN_MODIFY` whenever its `populated` or `frozen` value changes, including changes
caused by descendants. Kernel-side content changes cross the filesystem/userspace
dependency boundary through `set_modify_notifier(ModifyNotifier)`; the
boot-installed notifier gets a `ModifiedFile` (the hierarchy's `inode_identity`,
the inode numbers of the directory and the file, and the file's name) once for all
mounts and queues the event for watches on that inode and on its directory.
The callback runs after the filesystem notifier lock is released. `pids.events` and
`pids.events.local` tell their watchers in both ways of a fork that `pids.max` refused
(`pids_event`); the first one from a cgroup is logged. So do `memory.events` and
`memory.swap.events` of a cgroup and of those above it, and its `memory.events.local`
(`__memcg_memory_event`), `hugetlb.*.events` and `.events.local` of a page that a limit
refused (`hugetlb_event`), and `cpuset.cpus.partition` when it is another than before
(`notify_partition_change`). An event of a memory cgroup happens where a page is charged,
under any lock, so a worker tells of it (`cgroupfs/memory_notify.rs`). The watchers of a file are told
at most 100 times per second: changes within 10 ms of the last time are told together
when these are over (`cgroup_file_notify`, `cgroupfs/notify.rs`).
`cgroup.stat` has, for each controller, in how many cgroups from this one down it is on
(`nr_subsys_*`), as `cgroup_stat_show` does. `nr_dying_descendants` and
`nr_dying_subsys_*` count the removed cgroups below, and the controllers turned off or
removed with a cgroup from this one down, that others keep from being gone
(`cgroupfs/dying.rs`): a process that is not reaped, a cgroup or the same controller
below, a cgroup namespace, and a socket. A socket keeps the cgroup of the task that made
it, or of its listener (`SockCgroup`, `cgroup_sk_alloc`), and the `memory` that it is
charged to. Pages do not, since Linux v7.4 hands
them to the parent (`memcg_reparent_objcgs`), nor does an open file. A controller's state
says so through `ControllerState::css`.
A cgroup's directory and files keep `trusted.*`, `security.*` and `user.*`
extended attributes in memory until the cgroup is removed, `user.*` ones within
the limits of `simple_xattr`.

`cgroup.subtree_control` validates a write atomically, applies repeated
controller operations in input order (the last operation wins), enforces the
no-internal-process rule, and refuses to withdraw a controller still delegated
by a child. A controller that is turned on takes over the tasks that the
children have (`ControllerState::on_enable`), and one that is turned off leaves
them to the levels above, whose limits hold on (`on_disable`). One change of the
hierarchy goes on at a time, as under Linux's `cgroup_mutex`: `mkdir`, `rmdir`,
and the writes to the `cgroup.*`, `cpu.*` and `cpuset.*` files. Forks and exits
do not wait for it, but for the lock described below, which is taken after it. Only
`clone_into` takes both.
Cgroup-namespace paths are relative to the namespace root and use `..` components
for visible sibling cgroups. The writable `cgroup.type`
transition rejects populated groups and domain-controller conflicts.
`fork_thread_inherit(parent_tid, parent_tgid, child_tid)` inherits a creating
thread's css-set override. `clone_into(dst, parent_tid, parent_tgid, child,
thread)` implements `CLONE_INTO_CGROUP` for the calling thread; with
`CLONE_THREAD` the destination must share the source's threaded domain or the
call fails with `EOPNOTSUPP`. It returns the child's `Fork` (below), or
`EAGAIN` when a controller of `dst` takes no more tasks. `attach_by_path` and `attach_thread_by_path` are
the kernel's own moves and ask no permission. `thread_exited(tid)`
removes per-thread membership and controller charges. `task_exited(pid)` does so for a
process, but the levels that had it in `pids.current` count it until
`task_released(pid)`, when it was reaped and its pid goes back (`pids_release`). It
leaves its cgroup before its parent can reap it or its pid goes back, and until it is
reaped `/proc/<pid>/cgroup` shows where it was, with ` (deleted)` once that cgroup is
removed (`proc_cgroup_show`).
`thread_becomes_leader(tid, pid)` puts a process where the thread is that runs
its new program (`de_thread`). Automatic threaded-subtree type propagation is not
yet provided.

`cgroup.freeze` tells each thread of the cgroups that it changes to sleep at its next
return to user mode, or to go on (`install_freeze_hook`). `frozen` of `cgroup.events` is
1 once all threads of a cgroup sleep and every cgroup below it is frozen
(`cgroupfs/freezer.rs`, `kernel/cgroup/freezer.c`): `enter_frozen(tid)` counts a thread
that is about to sleep in the freezer, in a stop, in a trap or for its vfork child, and
`leave_frozen(tid, always)` one that goes on. A thread whose cgroup is to be frozen counts
on until it is back asleep, unless it goes on `always`, to die or because its tracer let it
go. A main thread that exits before the others is not waited for (`leader_exited`,
`leader_replaced`), nor is it in `cgroup.threads`, though its process is in
`cgroup.procs`. `cgroup.stat.local` has how long the cgroup was to be frozen. Forks do not
wait for a write to `cgroup.freeze`: a new thread looks at its cgroup in `post_fork`.

A process is moved with all its threads (`cgroup_threadgroup_rwsem`,
`cgroupfs/threadgroup.rs`). A thread or process enters its first cgroup, leaves
its last one or takes the leader's place under the shared side of one lock; a
write to `cgroup.procs`, `cgroup.threads` or `cgroup.subtree_control` takes effect under
the side that is held alone. A thread that is
being made is either moved with its process or starts where the process went, and
each level of a controller hears once of a task that comes and once of one that
goes, whatever else happens to the hierarchy. The side held alone keeps out the forks,
execs and exits of every process, or, for a move once the mount option `favordynmods` was
given, those of the process that is moved. Its holder goes through the tasks a few at a
time and lets others run in between; a fork or an exec that it keeps out sleeps. An exit
never waits: the holder takes the task out of its cgroup before it lets go, and until then
nothing new gets the task's id. The lock is not taken in an interrupt, a page fault or a
signal's delivery. Permissions are asked before it is taken, and again if the task has
been moved since. `post_fork` binds a new task to the CPUs, the memory nodes and
the freezer of its cgroup under the same lock. `install_exiting_hook` tells which
processes and threads have exited and are not reaped: a write that names one
succeeds and moves nothing.

Moving a task needs write permission on the `cgroup.procs` of the common
ancestor of the two cgroups, else `EACCES` (`cgroup_procs_write_permission`).
A `cgroup.procs` or `cgroup.threads` write is judged by the credential and the
cgroup namespace that the file was opened with, whoever writes; `clone_into` by
those of the caller, who also needs write permission on `dst` itself. The
credentials are the userspace crate's: `install_current_cred_hook` gives
cgroupfs the current one as a `Credential`, which answers `may_write(uid, gid,
perms)` and `fsids()`, whom the files belong to that it makes. A kernel task
whose CPUs are the kernel's decision, one bound to a CPU
or a workqueue worker, is not moved: `EINVAL` (`cgroup_procs_write_start`,
`PF_NO_SETAFFINITY`). `rmdir` ends a cgroup for good, however long a mount or a
descriptor still shows it: a move into it and a `mkdir` in it are `ENODEV`. A
`mkdir` over `cgroup.max.depth` or `cgroup.max.descendants` of a cgroup above is
`EAGAIN` (`cgroup_check_hierarchy_limits`). A move that
fails leaves the task charged where it was. No controller refuses a move, as in
Linux: `pids.current` may pass `pids.max` that way. Moving a task that exits
meanwhile is `ESRCH`. So is, in every pid namespace, a number that no process
has; `0` is the writer itself, and what no pid can be is `EINVAL`. `cgroup.freeze`,
`cgroup.kill`, `cgroup.pressure` and the two `cgroup.max` files take a number as
`kstrtoint` reads it and are `ERANGE` for one they have no meaning for. A file of a
removed cgroup that is still open is `ENODEV`.

A `cgroup2` mount made in a cgroup namespace (`CgroupFs::for_mounter`) starts
at the namespace's root; `CgroupFs::new` is the whole hierarchy. Which cgroup
an open directory is comes from the directory itself (`cgroup_of_dir`), not
from its path. `cgroup.events` changes are published for every cgroup2 mount in
any mount namespace, by the mount's path and the path from the cgroup at its
root.

`cgroup2` mount options are the hierarchy's flags (`cgroupfs::root_flags`):
`nsdelegate`, `favordynmods` and `memory_recursiveprot` are accepted, anything
else is `EINVAL`. A mount or remount from the initial cgroup namespace sets
the flags to exactly what it names; one from another namespace changes
nothing. Every mount shows them (`,nsdelegate,…`). With `nsdelegate`, a file
opened inside a cgroup namespace gets `EPERM` for a write to any of its namespace
root's files but `cgroup.procs`, `cgroup.threads`, `cgroup.subtree_control`,
`memory.oom.group` and `memory.reclaim`, and `ENOENT` moving a process whose
source or destination cgroup is outside its namespace. With `memory_recursiveprot`, what
children do not claim of the `memory.min` and `memory.low` of the cgroup above them goes
to all of them. `favordynmods` is recorded and shown only (`cgroup_threadgroup_rwsem` is
one lock, as in Linux v6.17, and no move waits for a grace
period). `cgroup_favordynmods=` on the
kernel command line sets `favordynmods` for every mount. `/sys/kernel/cgroup/delegate` and
`features` list the delegatable files and the accepted options.

A new cgroup's directory and interface files belong to who made it
(`cgroup_kn_set_ugid`), the directory with the mode `mkdir` gave. A chown moves
only the inode it names: a cgroup is delegated with a chown of its directory and
of `cgroup.procs`, `cgroup.threads` and `cgroup.subtree_control`, and its limit
files stay with its maker. The files of a controller that is enabled later are
new ones, and belong to who enabled it (`css_populate_dir`). The files' inode
numbers go with the cgroup.

`can_fork(parent_pid, parent_tid) -> Option<Fork>` is Linux `cgroup_can_fork`:
fork and clone ask it, after the RLIMIT_NPROC and `kernel.threads-max` checks
and before creating anything, and fail with `EAGAIN` when it is `None`. It asks
`ControllerState::can_fork()` of every active controller on every level of the
creating thread's cgroup up to the root. The pids controller counts the child
there and then, and refuses when that exceeds `pids.max`; `fork_refused` counts
the `max` event in `pids.events.local` of that level and in `pids.events` of it
and those above. `Fork::join_process` and `Fork::join_thread` put the child into
its creator's cgroup without counting it again, wherever that is by then.
Dropping the `Fork` takes back what no child used (`cgroup_cancel_fork`).

A write to `cgroup.kill` also reaches the children that are being made:
`Fork::is_killed()`, asked once the child is in its cgroup, says whether one
was made there or above since the fork began, and the child then gets the
SIGKILL before it runs (`cgroup_post_fork`).

Pressure Stall Information is optional. The `cgroup-psi` feature exposes
`cgroup.pressure` plus `cpu.pressure`, `memory.pressure`, and `io.pressure`;
without it, no PSI cgroup ABI is present. The current PSI implementation
reports Linux-shaped zero counters and does not yet implement pressure-trigger
writes or poll notifications.

`memfs::new_shmem_file()` makes the file behind a `memfd_create`: an unnamed
tmpfs file on the kernel's own mount without a size limit (`shm_mnt`). Like
every tmpfs file it is sparse. Its length costs nothing; a page comes with the
first write, fault or `fallocate`, one page or a step of 16 per hold of the
file's lock, and is user memory: the allocation leaves the kernel its reserve,
waits for reclaim outside the lock, and is `ENOMEM` once there is none.
`fallocate` and hole punching take any range in such steps; a `fallocate` that
fails or is killed takes back what it added.

The memory controller charges user memory by itself: anonymous pages, page-cache
folios a task brings in, and
tmpfs/shmem pages, charged to the memory cgroup of the task that allocates
them. Kernel memory — the heap, driver and filesystem buffers —
is charged to no cgroup when it is allocated, as in Linux without
`__GFP_ACCOUNT`, so no kernel allocation can be
refused by a cgroup limit. What a task has the kernel make for it is charged by who
makes it (`narf_memory::kmem`): kernel stacks, page tables and the pages of a pipe in
whole pages, and objects by bytes with a `narf_memory::KernelCharge` in them (tasks,
address spaces and mappings, open files and descriptor tables, inodes and dentries,
credentials, namespaces, mounts and contexts of `fsopen`, pipes and their arrays of buffers, queued signals, POSIX
timers, inotify and fanotify marks, and their events for the cgroup of the watcher, semaphores,
message queues and their messages, shared memory segments, perf events, queued AF_UNIX
messages, BPF maps and programs, a running netlink dump, the UMEM of an XDP
socket, sockets, epoll watches, and what the network keeps). All that is `kernel` in
`memory.stat`, which tells it apart as `kernel_stack`, `pagetables`, `percpu`,
`vmalloc`, `slab_reclaimable` and `slab_unreclaimable`; `memory.numa_stat` has all of
these but `percpu` by node. What `/dev/kvm` makes for a task is charged to its cgroup
too: the pages that a vCPU runs with, of which the page tables of the guest are
`sec_pagetables`, the pages it shares with the VMM, the VM and vCPU themselves, and the lists of the pages of
a memory slot. Room
for the pages of a vCPU is made before the lock of the VM is taken; without it
`KVM_CREATE_VCPU` is `ENOMEM`. The tables of an IOMMU map memory for drivers and are charged
to nobody, as with the DMA API of Linux; `SecPageTables` of `/proc/meminfo` has both.
`slab_reclaimable` has the cached names and what a filesystem makes of an inode for
them (`FileOps::inode_is_charged` is true where the filesystem pays for the inode itself,
as tmpfs does, whose inodes are unreclaimable, and `ENOSPC` without room). Every name in the
cache is on a list by its superblock, its node, and the cgroup that is charged, or if that is
gone the nearest one above it, or the root without one (`pathwalk::name_lists`). Reclaim
asks each list for a part of its names (`super_cache_count` by `vm.vfs_cache_pressure`,
`super_cache_scan`), the oldest first: one that nobody uses goes, one that was looked up again
since the last look stays for one more, and one in use is taken off until a pass finds that
nobody uses it any more. They do not count as pages reclaimed (`flush_reclaim_state`). A `fork` whose kernel stack or page tables
find no room below `memory.max` is `ENOMEM`; a page fault past it gets no page table,
waits for room and is tried again. Every memory cgroup has a
`MemcgId` (Linux `mem_cgroup_id`, 1..=65535); the allocator records it on each
charged frame, and the frame's
final free uncharges that cgroup and its ancestors, never whichever task is
running at the time. `memory.current` therefore equals the user memory and the
charged objects that a cgroup's tasks allocated and still hold, in whole pages, and up to
64 pages for each CPU that charges memory of the kernel for it (`MEMCG_CHARGE_BATCH`),
which it gives back at a limit. A cgroup removed (rmdir, or `memory`
disabled in its parent's `subtree_control`) while pages are charged to it goes
offline but keeps its id and counters until `memory.current` and
`memory.swap.current` reach 0, so
late uncharges reach it and its ancestors exactly as the charges did; the id
is then released. (Linux reparents the dying cgroup's objcg; ancestor counters
come out the same.)

The memory-controller charge hook is nonblocking in every allocation
context: its caller may hold an IRQ-safe lock that reclaim or the OOM killer
needs. Hierarchical counters use atomic reservation with rollback, so concurrent
charges cannot individually pass a stale max check and overrun the limit.

Breaching `memory.max` bumps the `max` event and refuses the charge. For a user
page, the task then reclaims from the cgroup that refused it and those below it
(`narf_memory::memcg`) and retries (`ReservePressure`). If that frees nothing or
others take it, kswapd does so while the task waits. When several rounds in a row free nothing, a memory-cgroup
OOM (Linux `mem_cgroup_out_of_memory`) runs in the OOM reaper: it kills one
process of the cgroup's subtree chosen by the OOM policy, or, if none is
eligible, the task whose charge was refused, and bumps `oom`/`oom_kill`. A
copy-on-write break of a page the task already owns is force-charged past
`memory.max` (Linux `__GFP_NOFAIL`). A page-cache page that is refused has the
cgroup drop clean page cache of its own and is charged again. If that fails, and
for tmpfs pages, a system call fails with `ENOMEM` and a page fault waits as
above. While a
killed process is still exiting, for up to two seconds, no other one is killed in
its cgroups.

Crossing `memory.high` commits the charge, bumps `high` and requests reclaim from
the cgroup; the faulting task waits for one cycle of it. Writing `memory.max` or
`memory.high` below the usage reclaims before the write returns, all that is over at once,
until 16 rounds freed nothing (17 for `memory.high`). `memory.max` then kills, one process
after the other. Through a description with `O_NONBLOCK` (`WriteOptions::nonblocking`)
either is only set. `memory.reclaim` takes a size and an
optional `swappiness=` (0 to 200, or `max` for anonymous memory alone). It asks for a quarter
of the rest in each round (`user_proactive_reclaim`), and is
`EAGAIN` when less could be reclaimed, once 17 rounds freed nothing
(`FsError::TryAgain`, which never waits). A signal or the freezer ends it, and the write is made
again after that (`FsError::Restart`). The pages that reclaim looked at and took
count in `memory.stat` of the cgroup they were charged to and of its ancestors, by
who reclaimed: `pgscan_*` and `pgsteal_*` with `kswapd`, `direct` for a task that
needed memory or lowered a limit, and `proactive` for `memory.reclaim`. Shared memory
that never goes to swap is `unevictable` there, and so are locked pages.

Reclaim takes the oldest pages from the lists of the cgroup and of those below it
(`narf_memory::vmscan`): anonymous ones and those of shared memory go to swap, clean ones
of files are dropped, after they were unmapped where a program has them. Dirty ones stay
and are written back meanwhile. A cgroup gets its lists when it is made
(`lru::memcg_online`), and its pages go to those of its parent when it is removed.
`memory.min` keeps as much of a cgroup, and `memory.low` as long as others have pages to
give (`MemcgOps::protection`). A cgroup has as much of its setting as those above it have
for it: if siblings use more protection than the one above them has, each gets a part by
what it uses (`effective_protection` of `mm/page_counter.c`). LINUX-GAP:
there is no throttling beyond that one cycle, and none for
file I/O by system calls. A refused BPF charge has global reclaim run instead.

A swapped page counts in `memory.swap.current` of the cgroup its frame was
charged to, and of the ancestors, until its slot is freed. `memory.swap.max`
keeps what does not fit in memory and counts it as `max` and `fail` in
`memory.swap.events`; going over `memory.swap.high` counts as `high`. A removed
cgroup keeps its id until its swapped pages are gone too. No swap area is put
behind zswap, so its rows are 0. Limits take a `K`, `M`, `G` or `T` suffix.

`/proc/numastat` exposes live per-node allocation events supplied by
`memory/`: hit, miss, foreign, interleave-hit, local, and other counters.
`/proc/<pid>/numa_maps` reports each registered base-page or hardware
huge-page region's effective policy, resident base-page equivalents grouped
by SRAT node, and actual translation-leaf size.
`/sys/devices/system/node/nodeN/{meminfo,numastat,vmstat}` exposes stable
managed totals, live free/used pages, what the pages are used for, and the
corresponding node-local event counters. Each node directory exposes Linux-compatible `cpuM` symlinks,
with reciprocal `cpuM/nodeN` links under `/sys/devices/system/cpu`; consumers
such as `perf stat --per-node` use the symlink type and name to construct the
CPU-to-node aggregation map. If firmware supplies no CPU-affinity table and
exactly one node exists, all online CPUs belong to node 0; multi-node systems
never infer missing proximity.
`/sys/kernel/mm/mempolicy/weighted_interleave/nodeN` exposes writable
decimal weights in Linux's inclusive range 1..=255. Changes affect new
`MPOL_WEIGHTED_INTERLEAVE` allocations and never migrate existing pages.
The sibling `auto` attribute accepts Linux boolean strings; enabling it
recomputes weights from parsed HMAT bandwidth and fails if no usable
bandwidth coordinates exist. Writing `nodeN` selects manual mode.
`/sys/kernel/notes` is a binary sysfs attribute containing the exact
linker-retained GNU build-ID note for the running NARF kernel. Linux perf
uses this note to identify kernel samples in persisted `perf.data`.
`/proc/buddyinfo` reports live per-order free-block counts, and `/proc/pagetypeinfo` those of
each migratetype and how many page blocks are of each type; both have a line for each zone
that has memory, and none for one without. `/proc/meminfo` ends as on x86 with `DirectMap4k`,
`DirectMap2M` and `DirectMap1G`: the memory that the direct map has in pages of that size, read
from its tables (aarch64 has no such lines). There is no `HardwareCorrupted`, as without
`CONFIG_MEMORY_FAILURE`.
`/proc/zoneinfo` has the zones `DMA32`, `Normal` and `Movable` (which has no memory)
of each node as `zoneinfo_show_print` of Linux v7.4 writes them: the counters of the node
with its first zone that has memory, free, spanned, present and managed pages, the node's
shares of the watermarks, the counters of the zone, its NUMA events, and the cache of each
CPU with its bounds. `/proc/vmstat` has the names and the order of `vmstat_text`
(`filesystem/src/procfs/vmstat.rs` names the configuration), then `nr_unstable` and two
counters of narf; `nodeN/vmstat` has the part up to `enum node_stat_item`.
What programs, files and mlock(2) have counts by zone too, and so do the pages with what
swap and zram disks have compressed (`nr_zspages`). A block counts once in the NUMA
events, and with all its pages in `pgalloc_*` and `pgfree`. `pgscan_*`, `pgsteal_*` and
`nr_vmscan_write` are counted by node.
`show_mem::show_mem(out, nodes, lowmem)` writes the same numbers in the lines of Linux's
`__show_mem`, for the kernel log when memory has run out, and `show_mem::show_stack(out)`
the call chain of the caller by name. `show_mem::show_slab_if_large(out)` adds what the
kernel heap holds, by the size of its objects, if more of it is unreclaimable than programs
and files have (`dump_unreclaimable_slab`). None allocates. `show_mem::note_present()` is
called at boot, while the size of the zones can still be found out.
The counters of `enum node_stat_item` are kept for each node: file pages (shared
memory among them), dirty, written and mapped ones, anonymous memory, shared
memory, reclaimable and unreclaimable slab, kernel stacks (`nr_kernel_stack` in
KiB), page tables, those of guests and of the IOMMU, and hugetlb pages.
`nr_mlock` is counted when a file asks for it, at most once a second: each page that
some mapping has locked, once. They are `nr_unevictable`, and so is shared memory that never
goes to swap (`noswap`, ramfs, `SHM_LOCK`, `memfd_secret`, buffers of drivers); the rest of
the anonymous and shared
memory and of the page cache is active or inactive: active is what was used again after
its first use, by a hit in the page cache (hits in a row on one folio are one) or by the
accessed bit of an anonymous page in two passes of reclaim one after the other, until
reclaim meets it while inactive ones are few (`inactive_is_low`), or in a pass for a
memory cgroup. `memory.stat` and `memory.numa_stat` have the active and inactive ones of
a cgroup and those below it (`MemcgOps::count_active`), and `file_mapped`, `file_dirty`,
`file_writeback` and `swapcached` (`MemcgOps::count_file_use`). `anon` is without the pages
that only the swap cache has. Its locked pages are `unevictable`
there and on neither other list; they are counted when the file is read, if any page was
locked in the last second. `hugetlb` is in `memory.numa_stat`
alone, since there is no `memory_hugetlb_accounting`. `pgactivate`, `pgdeactivate` and
`pgrefill` count that (`memory/src/active.rs`). A page that comes back soon after reclaim
took it is active at once: `workingset_refault_*`, `workingset_activate_*` and
`workingset_restore_*` (`memory/src/workingset.rs`). A page of a file that a write makes
is none that came back (`FileMapping::get_or_fill_to_write`, `PageFills::for_write`,
`filemap_add_folio`). `workingset_nodes` and
`workingset_nodereclaim` are 0: there are no tree nodes for such pages. `memory.stat`
counts all these events for a cgroup and those below it, with `pswpin` and `pswpout`, and
`pglazyfree` and `pglazyfreed` for pages given up with `MADV_FREE`, in
the order of `memory_stats[]` and `memcg_vm_event_stat[]`, and `memory.numa_stat` those
that `enum node_stat_item` has (`MemcgOps::count_event`). `pgfault` and `pgmajfault` count
for the cgroup that the process is in, and those above it (`MemcgOps::count_task_event`,
`count_memcg_event_mm`).
`/proc/zoneinfo`, `nodeN/vmstat` and `nodeN/meminfo` have them of the node,
`/proc/vmstat` and `/proc/meminfo` of all (`filesystem/src/node_stat.rs`).
Reclaimable slab is what the caches in the kernel heap could give back.
`MemAvailable` is `si_mem_available`: free pages, and page cache and reclaimable
slab but for a part of them, above what the kernel keeps. `nr_inactive_*`, `nr_active_*`, `nr_unevictable` and `nr_isolated_*` count the lists of
`narf_memory::lru`, on a node, in a zone or for a cgroup, and `pgactivate`, `pgdeactivate`,
`pgrefill`, `pgrotated`, `pgrotate_anon`, `pgrotate_file`, `pgscan_*` and `pgsteal_*` what
happens there. A write of a size, and `swappiness=`
as in `memory.reclaim`, to `nodeN/reclaim` reclaims that much there
(`filesystem/src/proactive_reclaim.rs`), with the same errors, and `EBUSY` while another task
reclaims there.
`/proc/vmstat` has the events of reclaim (`narf_memory::vmstat::VmEvent`) by Linux's
names: `allocstall_*`, `pgskip_*`, `pgscan_*`, `pgsteal_*`, `zone_reclaim_*`, `slabs_scanned`,
`pageoutrun`, `drop_pagecache`, `drop_slab` and `oom_kill`, and what pages went through:
`pgpgin`, `pgpgout`, `pswpin`, `pswpout`, `nrswpin`, `nrswpout`, `swap_ra`, `pgmigrate_*`,
`compact_stall`, `compact_fail`, `compact_success` and `balloon_*`. `vm.drop_caches` tells the
pages of files (1) from the kernel's caches (2). Further: `nr_vmscan_immediate_reclaim`,
dirty pages of files that reclaim met; `nr_throttled_written`, those written while it waited
for that; `swap_ra_hit`, pages read ahead from swap that
a fault then finds in the swap cache; `nr_swapcached`, all that are in it, which
`nr_file_pages` counts too and `Cached` does not; `ksm_swpin_copy`, `cow_ksm` and
`pgreuse`; `pglazyfree` and `pglazyfreed`; `compact_migrate_scanned`,
`compact_free_scanned` and `compact_isolated`; `unevictable_pgs_*` for pages of locked
mappings, and for those of shared memory that never goes to swap;
`kswapd_low_wmark_hit_quickly` and `kswapd_high_wmark_hit_quickly`, sleeps of kswapd that
were none; `direct_map_level2_splits` and `direct_map_level3_splits`, pages of the direct
map on x86_64 that got tables in their place (none is put together again); and by node
`nr_foll_pin_acquired` and `nr_foll_pin_released`, pins of pages of programs. `thp_*` are
0: there are no transparent huge pages.

### 3.3.3 Probed-UART ttys (`/dev/ttyS<N>`, N >= 1)

The serial registry (`drivers/serial/src/registry.rs`) is consumed by
the tty layer: every probed UART beyond the console UART gets one
`/dev/ttyS<N>` node reusing the existing `TtyPort` termios, line
discipline and foreground-group machinery (`filesystem/src/console_tty.rs`).

- **Numbering.** `ttyS0` is always the console-UART singleton and is
  never duplicated: the registry entry at the console UART's I/O base
  (COM1 `0x3F8` on x86_64) is skipped. Remaining entries number
  `ttyS(1+k)` in registry order, so with COM1 registered first,
  COM2→`ttyS1`, COM3→`ttyS2`, COM4→`ttyS3`, then PCI and Intel LPSS
  ports in probe order. At most 64 extra ports are published
  (`ttyS1`..`ttyS64`); further entries are ignored.
- **Ids and nodes.** `ttyS<n>` has tty id `TTY_ID_SERIAL0 - n` (a
  descending block below `ttyS0`, disjoint from `/dev/pts` indices)
  and device number char 4:64+n, as on Linux. `is_console_tty_id`
  covers the whole block, so a `ttyS1` fd takes the console path for
  `/dev/tty` opens, PTY job-control filtering and console-reader
  accounting exactly like `ttyS0`. Devfs resolves `ttyS<n>` on open
  (same pattern as the `ttyN` fallback); a name with no such port is
  ENOENT, never an alias of another port. Nodes resolve on open but
  are not enumerated in readdir.
- **Backend.** A probed-UART tty's backend is a polled 8250 handle
  rebuilt from its registry entry (real base — I/O or MMIO — plus
  register stride and clock), not the console UART's IRQ-fed byte
  ring: writes poll THRE per byte, reads poll DR, readability peeks
  at LSR without consuming. The `ttyS0` path is byte-identical and
  untouched. The VT/KD ioctl guard applies to a probed-UART tty's own
  node as it does to `ttyS0`'s (they answer -ENOTTY); it does not apply
  to the console aliases (`/dev/console`, `/dev/tty`), which forward the
  VT ioctls to the VT layer even when the console is backed by the UART.
- **Console split (explicit).** Probed-UART ttys are data ttys, not
  registered consoles: `console=` still accepts only `ttyS0` (plus
  the VTs), `/dev/console` never selects a `ttyS1+` port, and
  `/sys/class/tty/console/active` never lists one. Selecting a
  `ttyS1+` port as the kernel console is a follow-up.
- **Documented limitations.** (1) The port table is built lazily from
  a registry snapshot and then frozen; later PCI hotplug does not
  appear. (2) Blocking reads on a polled port have no IRQ wake: a
  parked reader is served only while a read is actively polling.
  (3) The legacy probe never reports absence on x86_64, so a phantom
  COM port gets a tty whose reads return a perpetual `0xFF` stream
  (an absent UART reads LSR as `0xFF`); no `0xFF` filter is added,
  since `0xFF` is a valid data byte. (4) On aarch64 the 8250
  accessors are stubs and PL011 registers nothing, so the table is
  empty there in practice.

### 3.3.4 Raw HID (`/dev/hidraw<N>`, `filesystem/src/hidraw.rs`)

Linux `drivers/hid/hidraw.c` for every device in
`narf_input::hid_device`. `populate_hidraw_class` (a builtin sysfs
provider, so `mount_sysfs` installs it) registers the `hidraw` devfs
provider and the registry's change hook; devices registered earlier are
replayed.

- **Numbers.** Char major 243 (`HIDRAW_MAJOR`; Linux allocates it
  dynamically, and 243 is what the target laptops get), listed in
  `/proc/devices` as `243 hidraw`. Minors are the lowest free of
  `HIDRAW_MAX_DEVICES` = 64; a device past that keeps its sysfs HID
  device but has no hidraw node. A minor stays reserved after unplug
  until its last open closes (`drop_ref`), so it is never reused under
  an open fd. `st_rdev` = `linux_makedev(243, N)`; `st_ino` =
  `char_device_inode(rdev)`.
- **Node.** Devfs resolves exactly `hidraw<N>` while the device exists;
  lookup returns a prototype on the per-device node, `open(2)` mints a
  per-open `HidrawList` (`open_instance_checked`, `-ENODEV` once the
  device is gone). Owner, mode (devtmpfs default `root:root 0600`) and
  the `system.posix_acl_access` xattr (udev `uaccess` for FIDO tokens;
  missing = ENODATA, other names EOPNOTSUPP) live on the node, so they
  persist across opens and die with the device.
- **read.** One report per call, cut to `count`, consumed whole; zero-
  length reports are skipped. Each open buffers at most
  `HIDRAW_BUFFER_SIZE - 1` = 63 reports and drops newer ones when full.
  Empty: `EIO` once the device is gone, else would-block (`EAGAIN` for
  O_NONBLOCK; a blocking read parks on the open's `Readiness`).
  Revoked: `ENODEV`.
- **write / HIDIOCS{FEATURE,INPUT,OUTPUT}.** `hidraw_send_report`:
  `ENODEV` (gone / revoked), `EINVAL` for `count > HID_MAX_BUFFER_SIZE`
  or `< 2`, then (ioctls) `EFAULT`; an output report tries
  `HidTransport::output_report` and falls back to
  `raw_request(buf[0], Output, SET)` only on `Unsupported` (`-ENOSYS`);
  feature/input reports are SET_REPORT. Transport errors map as
  `NoDevice`→ENODEV, `Stall`→EPIPE (`FsError::Stalled`, no SIGPIPE),
  `Timeout`→ETIMEDOUT, `Unsupported`→ENOSYS, `InvalidArgs`→EINVAL,
  `Io`→EIO.
- **ioctl.** `hidraw_ioctl`'s order: `ENODEV` (gone / revoked), `EINVAL`
  for a type other than `'H'`, `ENOTTY` for nr 0 or > `0x0D`, the
  fixed-size commands (`HIDIOCGRDESCSIZE`; `HIDIOCGRDESC`, `EINVAL` for
  `len > 4095`, copying `min(rsize, len)`; `HIDIOCGRAWINFO` with
  16-bit-truncated vendor/product; `HIDIOCREVOKE`, `EINVAL` for a
  non-NULL argument), then by direction: read/write →
  `HIDIOC[SG]{FEATURE,INPUT,OUTPUT}(len)`, read →
  `HIDIOCGRAW{NAME,PHYS,UNIQ}(len)` (`min(len, strlen + 1)` bytes of
  the field cut to `hid_device`'s 127/63/63 bytes), anything else
  `EINVAL`. `HIDIOCG*` reads the report number from the user, calls
  `raw_request(.., GET)` with a `count`-byte buffer and copies
  `min(ret, count)` back.
- **poll.** `POLLOUT|POLLWRNORM` always; `POLLIN|POLLRDNORM` while
  reports are queued (every report is a wake, so edge-triggered epoll
  sees each); `POLLERR|POLLHUP` once the device is gone or the fd
  revoked.
- **sysfs.** `<parent>/BBBB:VVVV:PPPP.NNNN/` with `uevent` (`HID_ID`,
  `HID_NAME`, `HID_PHYS`, `HID_UNIQ`, `MODALIAS=hid:b..g..v..p..` with
  the group from `narf_input::hid_scan`), `modalias`, `country`,
  `report_descriptor` (bin), `subsystem` → `bus/hid`, and
  `/sys/bus/hid/devices/<name>`; under it `hidraw/hidraw<N>/` with
  `dev`, `uevent` (`MAJOR`/`MINOR`/`DEVNAME`), `subsystem` →
  `class/hidraw`, `device` → the HID device; `/sys/class/hidraw/hidraw<N>`
  and `/sys/dev/char/243:<N>` link to it. `<parent>` is
  `HidInfo::sysfs_parent` (a path below `/sys`, get-or-created) or,
  when empty, the platform device `/sys/devices/platform/narf-hid`
  (with `subsystem` → `bus/platform` and a `/sys/bus/platform/devices`
  entry for udev's `path_id`). Hot-plug emits `add` for the HID device
  then for `hidraw<N>`, and `remove` in the reverse order.
- **Documented gaps.** A signal pending on entry to a read of an empty,
  unplugged device gives `EIO` (Linux: `ERESTARTSYS` first); a report
  whose copy-out faults is consumed; `write(2)` copies its buffer before
  the size checks (`EFAULT` beats `EINVAL` for an unreadable 1-byte
  write); an unknown `_IOW('H', nr > 0x0D)` with a bad pointer is
  `EFAULT` (the syscall relay copies it first); `HIDIOCREVOKE` wakes the
  fd's waiters; no `SIGIO`, no `hid_hw_power` on first open, no
  `DRIVER=`.

### 3.3.5 SCSI generic (`/dev/sg<N>`, `SG_IO`; `filesystem/src/{scsi_generic,scsi_ioctl}.rs`)

Linux `drivers/scsi/{sg.c,scsi_ioctl.c}` for every logical unit in
`narf_block::scsi_device`: ATA disks and ATAPI drives (`drivers/storage/ahci`
and `ata_piix`, through a translation like libata's), PVSCSI, USB storage and
virtio-scsi.

- **Node.** Char major 21, listed in `/proc/devices` as `21 sg`; the lowest
  free minor, which stays taken until a removed device's last open file is
  closed. `root:root 0600`. `/sys/class/scsi_generic/sg<N>` and
  `/sys/dev/char/21:<N>` lead to `<scsi device>/scsi_generic/sg<N>`, and the
  SCSI device has a `generic` link to it. Uevents `add` and `remove`.
- **open.** `FileOps::open_with` gives the device the flags. `O_EXCL`
  with `O_RDONLY` is `EPERM`; a file that others keep from opening is `EBUSY`
  with `O_NONBLOCK`, else the caller waits and tries again.
- **read, write.** They go through `FileOps::user_io`, since a request
  points to other memory of the caller's. Both the `sg_io_hdr` and the older
  `sg_header` interface. At most 16 requests in a file (`EDOM`), 1 before it
  uses `sg_io_hdr` or `SG_SET_COMMAND_Q`. A command runs in a task of its own,
  one at a time for each device; its data are copied in the `write` and in the
  `read`. Both need the credential that opened the file (`EPERM`), so that a
  descriptor cannot be used on the memory of a program with more privilege.
- **SG_IO on a block device.** The same command, answered at once, on a
  disk that is a SCSI logical unit, with the other ioctls of `scsi_ioctl()`.
  On a partition they need `CAP_SYS_RAWIO` (else `ENOTTY`).
- **Who may send what.** `scsi_cmd_allowed`'s list, unless the caller has
  `CAP_SYS_RAWIO` or, on `/dev/sg*`, has the file open for reading and
  writing. On top of that a disk that `narf.disks` protects takes no command
  that might change it, whoever asks: `EROFS`.
- **Gaps.** No interrupted `SG_IO` and so no orphans, no `mmap(2)`, no
  `SIGPOLL`, a bad data pointer is `EFAULT` in the `write` also where Linux
  finds it in the `read`, no `/proc/scsi/sg`, no `readv`/`writev`, no `HDIO_*` ioctls, no
  32-bit structures. The module heads have the whole list.

### 3.4 Directory operations

```rust
pub fn readdir(d: &DirCap) -> impl Stream<Item = DirEntry>;
pub fn create_file(d: &DirCap, name: &str, cap: …) -> impl Future<Output = FileCap>;
pub fn mkdir(d: &DirCap, name: &str, cap: …)       -> impl Future<Output = DirCap>;
pub fn unlink(d: &DirCap, name: &str, cap: …)      -> impl Future<Output = ()>;
pub fn rename(src: &DirCap, src_name: &str, dst: &DirCap, dst_name: &str, cap: …) -> impl Future<Output = ()>;

pub struct FsQuotaInherit {
    pub flags: u64,
    pub parents: Vec<u64>,
    pub limit: [u64; 5],
}

/// What the root directory of a new subvolume is born with.
pub struct NewDirAttrs {
    pub perms: u16,
    pub uid: u32,
    pub gid: u32,
}

pub trait DirOps {
    fn dir_owners(&self) -> (u32, u32);
    fn set_dir_owners(&self, uid: u32, gid: u32);
    async fn set_dir_owners_async(&self, uid: u32, gid: u32) -> Result<(), FsError>;
    async fn set_dir_mode_async(&self, perms: u16) -> Result<(), FsError>;
    async fn snapshot_async(
        &self,
        source: TcbArc<dyn DirOps>,
        name: &str,
        readonly: bool,
    ) -> Result<(), FsError>;
    async fn snapshot_with_quota_async(
        &self,
        source: TcbArc<dyn DirOps>,
        name: &str,
        readonly: bool,
        quota: FsQuotaInherit,
    ) -> Result<(), FsError>;
}
```

Directory-owner accessors default to root ownership and a no-op setter for
read-only/synthetic filesystems. Writable in-memory filesystems preserve the
values through mount-root `uid=`/`gid=`, mkdir inheritance, path stat,
directory-fd stat, and access checks. Disk-backed filesystems override the
asynchronous setters so `mkdir`, `chmod`, and ownership changes are persisted
before the syscall completes; the default async implementations retain the
synchronous setter behaviour for in-memory and synthetic filesystems. Mode
setters carry Linux's low 12 `S_IALLUGO` bits (`07777`). A writable overlay
copies up a lower-only directory before applying asynchronous mode or owner
updates; a persistence or copy-up failure is returned to the syscall layer.

Directory enumeration is async-first with a synchronous fallback:
`DirOps::enumerate_async` defaults to the synchronous `enumerate()`
(which defaults to walking `iter()`), so synthetic directories that
only implement the sync side (procfs, debugfs, efivarfs, mqueuefs)
enumerate through every readdir surface. Disk-backed filesystems
override the async side — their sync `enumerate` is a stub that
returns empty, so a caller that drove only the sync side would see
nothing. Both readdir surfaces (`getdents64` and the NARF-native
`listdir`) apply the fallback for an async `Unsupported`, so they
agree entry for entry.

#### 3.4.1 Directory positions (`getdents64`, `telldir`, `seekdir`)

```rust
pub const DIR_POS_DOT: u64 = 0;
pub const DIR_POS_DOTDOT: u64 = 1;
pub const DIR_POS_FIRST: u64 = 2;
pub const DIR_POS_MAX: u64 = i64::MAX as u64;

pub struct ReaddirEntry { pub name: String, pub file_type: FileType, pub next: u64 }

pub trait DirOps {
    // `->iterate_shared` from directory position `pos` (>= DIR_POS_FIRST):
    // up to `max` entries, each with the position that resumes after it.
    // Fewer than `max` entries may mean that damage follows: the call at the
    // position after them returns the error.
    fn readdir_async(&self, pos: u64, max: usize) -> FsFuture<'_, Vec<ReaddirEntry>>;
    // The same for an open directory whose per-open state is `stream`
    // (`file->private_data`); default: `readdir_async`.
    fn readdir_stream_async<'a>(&'a self, stream: &'a DirStream, pos: u64, max: usize)
        -> FsFuture<'a, Vec<ReaddirEntry>>;
}
pub async fn readdir_by_ordinal<D: DirOps + ?Sized>(dir: &D, pos: u64, max: usize)
    -> Result<Vec<ReaddirEntry>, FsError>;

// Per-open directory state, one per open file description.
#[derive(Clone, Default)]
pub struct DirStream { /* Arc<lock<Option<Arc<dyn Any + Send + Sync>>>> */ }
impl DirStream {
    pub fn new() -> Self;
    pub fn get<T: Any + Send + Sync>(&self) -> Option<Arc<T>>;
    pub fn set<T: Any + Send + Sync>(&self, state: Option<Arc<T>>);
}

// kernfs (sysfs, cgroupfs, resctrl) positions.
pub const KERNFS_DIR_POS_END: u64 = i32::MAX as u64;
pub fn kernfs_name_hash(name: &str) -> u64;
pub fn readdir_by_name_hash(entries: Vec<(String, FileType)>, pos: u64, max: usize)
    -> Vec<ReaddirEntry>;
```

A directory description's file position is Linux's `dir_context::pos`: a
cookie of the filesystem's own. `getdents64` emits `.` and `..` at
`DIR_POS_DOT` and `DIR_POS_DOTDOT` (`dir_emit_dots`), calls
`readdir_stream_async` with the description's `DirStream` at the position
(at least `DIR_POS_FIRST`), reports every
record's `next` as its `d_off`, and stores the `next` of the last record it
copied. A `.` or `..` a filesystem lists itself (ext2, FAT and MINIX
subdirectories hold them on disk) is passed over. The position is read,
used and stored under the description's position lock (`fdget_pos`).
`lseek(SEEK_SET)` to any `d_off` (`seekdir` to a `telldir` value) resumes
right after the entry that reported it.

Positions are stable across changes to the directory: unlinking a name
never moves another name's position, so a reader that unlinks what each
call returns (`rm -r`, `find -delete`) sees every remaining name once.

| Filesystem | Position | Linux |
| --- | --- | --- |
| btrfs | `DIR_INDEX` key offset; `next` = index + 1; `INT_MAX` (`LLONG_MAX` past it) after the last; a new name's index comes from a per-directory count that only grows while mounted, so a removed index is not reissued | `btrfs_real_readdir`, `btrfs_set_inode_index` |
| tmpfs / ramfs (MemFs) | per-name offset in `3..S32_MAX`, given at link time cyclically, newest first; `S32_MAX` is the end; a rename to a new name takes a new offset, over a name that name's, an exchange keeps both | `simple_offset`, `offset_readdir` |
| ext2 / ext3 / ext4 | byte offset of the record; a stale offset resumes at the next record boundary of its block | `ext2_readdir`, `ext4_readdir` (linear) |
| ext4 HTREE directories | `hash2pos` of the name's hash, `(major >> 1) << 32 \| minor`, in hash order; `EXT4_HTREE_EOF_32BIT << 32` after the last | `ext4_dx_readdir` |
| FAT | byte offset of the entry's first slot; `next` is the slot after its short entry; position 2 is byte 0; an unaligned position is `NotFound` (ENOENT) | `fat_readdir` |
| MINIX | slot offset, rounded up to a slot | `minix_readdir` |
| JFFS2 | the entry's dirent version + 2, in version order; a directory's versions only grow, so a removed name's position is not reissued | `jffs2_readdir` (ordinal over the dirent list) |
| UBIFS | the name's key hash shifted left 8 bits plus its rank among names with that hash, in hash order; the filesystem is read-only, so positions are stable | `ubifs_readdir` (hash order; Linux resumes by hash and cookie) |
| procfs root | fixed entries from 2, `self`/`thread-self` at 256/257, process `n` at `258 + n` | `proc_root_readdir`, `proc_pid_readdir` |
| procfs `<pid>/fd`, `<pid>/fdinfo` | fd `n` at `n + 2`; a read resumes at the lowest open fd at or above the position | `proc_readfd_common` |
| procfs `<pid>/task` | the group leader at 2, thread `t` at `t + 3` | `proc_task_readdir` (ordinal, resumed by the tid in `private_data`) |
| sysfs, cgroupfs, resctrl (kernfs) | `kernfs_name_hash` of the name; entries in (hash, name) order; `INT_MAX` after the last | `kernfs_fop_readdir` |
| overlayfs | ordinal in the merged listing the open took at its first read or last rewind to `DIR_POS_FIRST`, kept in its `DirStream`; names removed later are still listed, names added later are not, until a rewind | `ovl_iterate` (`ovl_dir_cache`) |
| devpts | inode number: `ptmx` at 2, pty `n` at `n + 3` | `dcache_readdir` (cursor dentry) |
| FUSE | the server's offset + 2: the position less 2 is sent as `fuse_read_in::offset`, an entry's `next` is its `fuse_dirent::off` + 2; one FUSE_OPENDIR handle per open, kept in its `DirStream` and released (FUSE_RELEASEDIR) when the description goes | `fuse_readdir` (uncached) |
| procfs per-pid fixed tables, registry directories, others | ordinal from `DIR_POS_FIRST` (`readdir_by_ordinal`, the default) | `proc_pident_readdir`, `proc_readdir_de` (both ordinal); `dcache_readdir` cursor |

Positions at or above `DIR_POS_MAX - 2^16` belong to the VFS: after the
filesystem's last entry `getdents64` lists the child mounts the filesystem
does not itself list there (a mount over a listed name only gives that
entry the mount's type). A filesystem's own positions stay below that range.
The NARF-native `listdir` keeps an ordinal cursor (`enumerate_async`).

Known differences: ext4 HTREE names whose 63-bit positions are equal are
returned again by a read resumed between them (Linux keeps the rest of the
chain in the open file), and a one-block unindexed directory on a
`dir_index` volume is read linearly, as NARF never indexes it later
(`make_indexed_dir`); btrfs does not snapshot the directory's last index at open
(`btrfs_opendir`'s `last_index`), so a name renamed within a directory
during a listing can be listed again under its new index; kernfs
directories do not keep the node a read stopped at (`file->private_data`),
so a read resumed inside a group of names with one 31-bit hash starts that
group again (names repeat, none are skipped); the FUSE handle is opened at
the first read, not at `open(2)`; a FUSE cookie within 2^16 + 2 of
`LLONG_MAX` falls in the VFS's mount range; 9p (9P2000, whose only
transport is the in-kernel loopback) still reads a fresh fid and lists by
ordinal, where `v9fs_dir_readdir` reads the open's fid at byte offsets; and
directories still on the ordinal default whose entry set changes (debugfs,
securityfs, mqueuefs, exFAT, UDF) shift positions when an entry before the
reader's is removed. The NARF-native `listdir` keeps its ordinal cursor.

### 3.5 Mount

```rust
pub fn mount(on: &DirCap, fs: Cap<FsInstance, Attach>, opts: MountOpts) -> Cap<MountPoint, _>;
pub fn unmount(mp: Cap<MountPoint, Own>) -> impl Future<Output = ()>;

pub trait FsInstance {
    fn fs_type(&self) -> &str; // default: self.name()
    fn magic(&self) -> u64; // default: super_magic::for_fs_type(self.fs_type())
    fn statfs_fsid(&self) -> Option<u64>; // default None: the encoded st_dev
    fn root_parent_ino(&self) -> FsFuture<'_, u64>; // default NotFound: own parent
    fn root_parent(&self) -> FsFuture<'_, TcbArc<dyn DirOps>>; // the directory above it
    fn statfs(&self) -> impl Future<Output = Result<FsStat, FsError>>;
    fn reconfigure(&self, options: &str) -> Result<(), FsError>;
}

impl VfsRegistry /* and MountNamespace */ {
    pub fn mount_arc_on_top(&self, a: &Cap<MountPoint, Grant>, path: &str,
        fs: TcbArc<dyn FsInstance>, flags: u64, devname: Option<&str>)
        -> Result<Cap<MountPoint, Write>, FsError>;
    pub fn bind_mount_on_top(&self, a: &Cap<MountPoint, Grant>, source: &str,
        target: &str) -> Result<Cap<MountPoint, Write>, FsError>;
}

/// What a mount-table lookup hands out: the attachment's identity and the
/// two dentries the pinned walk needs, as plain data. `Mount` itself is
/// not `Clone` — it owns the unmount capability and mutable atomics — and
/// a lookup must not mint a second `Mount` claiming the same id with a
/// fresh handle, so lookups return this instead of a `Mount`.
pub struct MountLink {
    pub id: u64, // this attachment's mount id
    pub root: Arc<Dentry>, // canonical root dentry (vfsmount::mnt_root)
    pub mountpoint: Option<Arc<Dentry>>, // mnt_mountpoint, if recorded at attach
    pub parent: Option<u64>, // covering mount's id at attach time (mnt_parent->mnt_id)
    pub active: Arc<SuperActive>, // this attachment's superblock pin (s_active)
    pub path: String, // the attachment's host path (Mount.path, for rendering)
    pub flags: u64, // mount flags snapshot (Mount::flags, for MNT_NOSYMFOLLOW)
    pub root_is_file: bool, // file-rooted mount: a crossing classifies as a leaf
}

impl MountNamespace {
    // The attachment grafted at `dentry` (follow-down, Linux __lookup_mnt).
    pub fn mount_at_dentry(&self, dentry: &Dentry) -> Option<MountLink>;
    // The attachment with mount id `id` (parent-chain walk, Linux follow_up).
    pub fn mount_by_id(&self, id: u64) -> Option<MountLink>;
}

// `dir` and every directory above it, up to the root of the mount tree.
pub fn ancestors_async<'a>(dir: Arc<Dentry>, mount: MountLink, mounts: &'a dyn PinnedMountLookup)
    -> FsFuture<'a, Vec<(Arc<Dentry>, MountLink)>>;
```

`ancestors_async` is the upward walk of Landlock's
`is_access_to_paths_allowed`: it steps from the root of a mount to the parent
of its mountpoint, leaves the hidden mountpoint out, and reports `NotFound`
when a directory on the way was renamed or removed, on which the caller walks
its path again.

`Mount` records `mountpoint` (the dentry the attachment is grafted at)
and `parent` (the covering mount's id) at attach time, in `attach_arc` /
`attach_bind`. Each component below the covering mount's root is resolved
against the covering filesystem: an existing directory or file is the
mountpoint, and a name that does not exist there — a *fresh* mountpoint,
the shape a mount made without first creating its target takes — gets a
synthesised placeholder dentry, with the parent's negative entry for the
name invalidated under the attach guard so a lookup that observed absence
before the attach cannot publish a negative over it afterwards. Absent
ancestors of a deep mountpoint get placeholders of their own. A
file-rooted mount's placeholder is a file dentry, recorded but never
published, so the bound file is not exposed to namespaces without the
mount. The placeholder is marked (`Dentry::is_mountpoint_placeholder`):
the dcache is global while mount tables are per-namespace, so walkers
without a mount table treat it as absent (the fast path retries, a
covering-filesystem miss reports `NotFound` and cannot publish a
negative over it, creating the real name replaces it), and only the
owning namespace's table crosses it. `parent` is the covering mount
whenever one exists, even when a component could not be resolved;
`None` / `None` only when no covering mount exists yet (the initial
root, boot assembly mounting `/dev` before `/`). Snapshot copies
preserve the mountpoint dentry and remap `parent` to the covering
mount's copy in the new namespace; pivot copies do the same for the
moved tree, grafting its root at `put_old`. Moving a mount re-grafts
its root at the target (synthesising a placeholder there when the
target is fresh) and invalidates a placeholder left at the source;
unmounting the last mount at a name invalidates its placeholder, so
the name is absent again rather than a fake empty directory.
`mount_at_dentry` matches by pointer identity on the mountpoint dentry
and the topmost attachment wins when several mounts stack at one
mountpoint.

The pinned walk (`resolve_pinned_async`, Refs #3177) is the dentry
resolver userspace's `resolve_from_pin` drives: it walks components
from a start dentry (`PinnedStart { dentry, mount }`) bounded by a
pinned root dentry, with the parent chain seeded by walking parent
pointers from the start dentry up to that root. `..` pops the chain
and is a no-op at the pinned root; at a mount root it follows up to
the mountpoint dentry (`MountLink.mountpoint`) and re-seeds the chain
from the covering mount (`mount_by_id(parent)`), and past a detached
mount root it is a no-op. It is one too at the root of the mount
namespace and at a root that was it (`mnt_flags::PIVOTED`: made by
`pivot_root`, or of the first process), wherever the pinned root is and
whichever way the walk came. After a `..` the walk goes on to what is
mounted on the directory it led to, as `step_into` does, and under
`RESOLVE_NO_XDEV` neither may leave the mount. Reaching a mountpoint dentry switches to
that mount's root (`mount_to_follow_down`). The attachment is identified by
both the covering mount and the mountpoint dentry. After a pivot, a copy
of the covered tmpfs reached under `put_old` therefore still exposes its
original contents even when the new root is stacked on the same dentry
in the original tree. Symlinks are followed inline
(40-hop cap, absolute targets restart at the pinned root); a
`MNT_NOSYMFOLLOW` mount (`MountLink.flags`) or `RESOLVE_NO_SYMLINKS`
stops the walk with `SymlinkLoop`, and `RESOLVE_NO_XDEV` stops it
with `CrossDevice` on leaving the measured mount
(`PinnedScope.xdev_mount`, defaulting to the start mount). Under
`PinnedScope.beneath` (`RESOLVE_BENEATH`) a `..` at the pinned root
and an absolute symlink stop the walk with `CrossDevice` (`follow_dotdot`
`in_root`, `nd_jump_root`). The pinned root is the directory, not one
dentry of it: on a filesystem outside the dcache, or after an eviction, a
walk reaches it through another, and two dentries of one mount with the
same inode or the same path are the same directory. The links to open files,
`/proc/[pid]/fd/N` and `/proc/[pid]/exe`, stop the walk with
`PinnedTarget::MagicLink` instead of being spelled, and a final `exe` link with
`PinnedTarget::ExeLink` when `PinnedScope.stop_at_exe` asks for it. A
followed `/proc/<pid>` link of either kind, `root` and `cwd` included, stops
the walk with `SymlinkLoop` under `PinnedScope.no_magiclinks` and with
`CrossDevice` under `PinnedScope.no_jumps` (`nd_jump_link`). A symlink that is
mounted on the last component is a `Leaf` that no walk follows.
A caller that owes `may_lookup` passes a `PinnedSearch`: the walk records
every directory it looks a component up in, and the caller checks them after
it, before it uses the result. `PinnedSearch::start_at` says that the next
components only spell the way to an object the caller holds (`HeldInode`: a
`dirfd`, the target of a proc-fd link); that way is dropped from the record
when the walk does arrive at that inode, and kept otherwise. The walk calls
it itself for `/proc/[pid]/{root,cwd}`, with the inode that
`PinnedSearch::new`'s callback names.
Partial progress is reported (`PinnedWalk { dir, mount, remaining,
error, target }`), so a path that does not exist yet still renders
from the longest resolved prefix. `PinnedMountLookup` is the trait
`MountNamespace` and `VfsRegistry` both implement for the walk's
lookups. Dentry identity is not the only crossing: before honouring a
negative dentry and before publishing one, and whenever a resolved
component did not cross by identity (an alias or evicted mountpoint,
a placeholder, a moved mount), the walk consults the mount table by
child path (`mount_at_child`), with attachment-order visibility — a
mount covered by a later overmount of an ancestor is never crossed
into from the overmount, and a walk inside a covered mount still
reaches the mounts grafted in it. A negative dentry therefore never
shadows a mount, whether it predates the attach or another
namespace's walk published it. An absent ancestor of a mount is
descended (and, as a final component, stands) as a placeholder
directory on the covering mount. Crossing into a file-rooted mount
classifies as a leaf, not a directory. Follow-up derives the
covering mount by path when no parent is recorded in the table
(boot-order orphans) and rebuilds the chain of dentries down to the
mountpoint when none was recorded or the recorded one was dropped. It
waits for the covering filesystem's asynchronous lookups there: a disk
filesystem answers no other, so attaching on one may record no
mountpoint, and each `..` from its root asks the filesystem again.
Known limits: renaming an ancestor of a mountpoint does not update
mount paths (the string funnel and the consult then disagree about
where the mount is, as they did for real mountpoints), and a placeholder shared by several namespaces
invalidated by one namespace's unmount is re-crossed by the others
through the consult rather than by identity.

`FsInstance::magic` is Linux's `sb->s_magic`, which `statfs` reports as
`f_type`. `super_magic::sb_noexec(magic)` is whether Linux marks that
superblock `SB_I_NOEXEC` (procfs, sysfs, cgroup v1 and v2, mqueue), which
`path_noexec` treats as a `noexec` mount. The `super_magic` module holds Linux's values and `for_fs_type`,
the default, which maps a type name `name()` reports to its magic (NARF's
`fat12`/`fat16`/`fat32` are `MSDOS_SUPER_MAGIC`; an unknown name is one of
NARF's in-memory trees, `TMPFS_MAGIC`). A bind and a file bind answer
`magic` and `statfs` for their source filesystem; FUSE is
`FUSE_SUPER_MAGIC` whatever subtype names it; minix reports its on-disk
magic; an overlay that owns its lower stands in for it. FAT implements
`statfs` as `fat_statfs` does: cluster-sized blocks, the data clusters, the
free ones counted in the FAT (cached until an entry changes), and
`FAT_LFN_LEN * NLS_MAX_CHARSET_SIZE` names. exFAT, iso9660, minix, jffs2
and ubifs implement `statfs` as `exfat_statfs`, `isofs_statfs`,
`minix_statfs`, `jffs2_statfs` and `ubifs_statfs` do (ubifs from the master
node's totals, without the journal since the last commit);
ext2, UDF and 9p still answer with the trait default.
`FsInstance::fs_type` is the Linux type the mount listings print, where
`name` is the instance's own label (FAT is `vfat`, FUSE `fuse.<subtype>`, a
labelled MemFs `tmpfs`). `FileSystemType::listed` is false for the aliases
mount(2) accepts beside a Linux type; `/proc/filesystems` leaves them out.
`root_parent_ino` is `parent_ino(mnt_root)`: a bind of a subdirectory
reports the directory above it in the source filesystem. `root_parent` is that
directory, also for a mount of a single file.
A request on a disconnected FUSE connection is `NotConnected`
(ENOTCONN), and a daemon's error reply maps to the FsError of that errno.

The registry table is in attachment order, and a path walk reaches the
LATEST attachment at the path or at one of its ancestors: a later mount
over a directory covers every mount made below that directory before it,
as a Linux walk entering the topmost mount at each component does. An
attach a task asks for (`mount(2)`, binds, propagated copies, pivot_root's
old root) goes on top (`mount_arc_on_top`, `bind_mount_on_top`, appended).
The kernel's own assembly of the initial tree (`mount`, `mount_arc*`,
`bind_mount`) goes beneath the mounts already made below its mountpoint —
the initramfs at `/` after `/dev`, `/proc` and `/sys`, the installed root at
`/mnt` after its ESP at `/mnt/boot` — the result a Linux initramfs reaches by
moving those mounts onto the new root. Mounts that are now attached on the new
one get it as their recorded parent, and no recorded mountpoint, so that a walk
finds them by path from it. A mountinfo parent is the mount
attached at or above the mountpoint just before it.

`propagation` is mount propagation (`fs/pnode.c`) over every mount table: the
registry's and each live namespace's. `MountPropagation` is a mount's state:
shared (a member of a peer group), slave (it receives from a master group),
both, private, or unbindable; a clone of it is what `clone_mnt` gives a copy.
`change_propagation_at(path, type, recursive)` is `do_change_type`, `false`
where nothing is mounted. `share_group(from, to)` is `do_set_group`.

What attaches, moves, detaches or copies mounts, or changes their propagation,
holds one lock for all mount tables (`propagation::topology`, Linux
`namespace_sem`) and then that of a table, and mountinfo that of its table. Both
sleep, so their callers may not hold a spinlock: a namespace can have
`fs.mount-max` mounts, 100000 by default, and the work lists are as long.
Everything else (path resolution, a walk's mount crossings, `flags_at`, `list`)
reads the routing snapshot, which each of those changes publishes once, and
waits for nobody.

- Attaching a tree on a shared mount makes each of its mounts shared and puts
  a copy at the same place in every mount that receives from that one: a peer
  in peers, a slave in slaves, a slave with a group of its own in shared
  slaves. A mount already at that place in a receiver stays on top of the
  copy. A receiver whose root does not contain the mountpoint gets none.
  `NoSpace` where a table would hold more than `fs.mount-max` mounts
  (`count_mounts`), `InvalidData` for a tree holding an unbindable mount.
- `unmount` and `unmount_tree` (`MNT_DETACH`: with every mount below) take the
  copies too, except one that something else is mounted on;
  `propagated_unmounts` lists the ones a plain unmount would take.
- `clone_mount_tree` (`__do_loopback`) is `InvalidData` for an unbindable
  source and leaves unbindable mounts below it out, as `copied_mounts` picks
  them; `CloneFor` says what the copy is for. `mount_tree_on_top` attaches the
  result as one tree.
- `move_mount` is `InvalidData` for a mount whose parent is shared, and for a
  tree holding an unbindable mount onto a shared one. `pivot_is_refused`
  says whether `pivot_root` must refuse for the same reason, or for a new root
  that is locked.
- A namespace snapshot for another user namespace holds slaves of the shared
  mounts it copies (`CL_SHARED_TO_SLAVE`); one for the same user namespace
  holds peers.
- What a namespace of another user namespace gets, by a snapshot or by
  propagation, is locked (`lock_mnt_tree`). `mnt_flags::LOCK_*` keep the
  restrictions and the access time policy a mount has, and `mnt_flags::LOCKED`
  every mount but the root of what it got on the mount it is on. Binds, clones
  and further snapshots keep both, except that the root of a bind or clone is
  not `LOCKED`. A root that `pivot_root` installed is on what the old one was
  on, so as on Linux it is `LOCKED` in a nested user namespace. The first mount
  of a table is on nothing here, but `LOCKED` as on Linux, where it is on the
  rootfs.
  - `change_flags_at(path, recursive, change)` gives mounts new `MNT_*` flags.
    It is `OperationNotPermitted`, with nothing changed, where that would
    change a locked one (`mnt_flags::may_change`).
  - A `LOCKED` mount cannot be unmounted or moved (`InvalidData`), and goes by
    propagation only with the one it is on.
  - `clone_mount_tree` that is not recursive is `InvalidData` where a mount at
    or below the source is `LOCKED` to it (`has_locked_children`), and a
    recursive one `OperationNotPermitted` where one is unbindable besides.
  - `attach_old_root` copies what is on the old root, not what it covers. It
    moves the lock of the old root to the new one, and marks
    every entry that is not in the new root `mnt_flags::LEFT_BEHIND`: it is no
    mount of the namespace any more, nor of a snapshot of it. The mark is not
    shown to user space, and a bind or clone does not have it. LINUX-GAP: there,
    mounts outside the old root stay in the namespace. `leave_outside(root)`
    marks what is outside the root of the first process, as it is on no mount
    table on Linux.
  - `namespace_root()` is the path of the root of the mount namespace, and
    `namespace_root_mount()` the topmost mount there, which is what Linux finds
    from `mnt_ns->root` by following down. It is `/`; `leave_outside` puts it at
    the root of the first process, `attach_old_root` at the new root if the old
    one was there, and a copy of the namespace has it in the same place.
    `root_above(path)` is the deepest root, of now or before, that `path` begins
    in: no `..` in a path that is worked out by name leads out of it.
  - `already_visible(fs_type, flags)` is `mnt_already_visible`, for a new mount
    of proc or sysfs. It skips what is `LEFT_BEHIND`. LINUX-GAP: the always
    empty directories, which may be covered, are known by their path.

A `MountInfoRow` ends with the mount's `PropagationInfo`, whose `Display` is
mountinfo's `shared:N master:N propagate_from:N unbindable` fields.
LINUX-GAP: a copy that would go on a mount whose root is the root of its
namespace or of a task there (`install_task_root_hook`) is not made: on Linux it
hides nothing from that task, here it would hide every path. A task whose root
is a directory below the mountpoint does lose sight of it. Nor is a copy made on
a mount's root in a namespace that no task has entered yet, as the one it is
made for may have its root there. Whatever is mounted where a copy was made is
unmounted with the original, but what is mounted where a copy was left out
stays. A mountpoint is matched by its path inside the filesystem when it is
attached, so renaming the root directory of a bind mount leaves that bind
receiving under the old name.

`idmap` is ID-mapped mounts (`fs/mnt_idmapping.c`). `IdMap` pairs runs of a
filesystem's ids with a mount's, and `IdmappedFs::mapped(fs, map)` is the
filesystem as such a mount shows it: owners, ACL entries and the root id of
`security.capability` are translated both ways in everything reached from its
root. `IdmappedFs::unmapped` takes a mapping off, and `FsInstance::idmapped`
returns the filesystem below it and the map. A bind or clone keeps the mapping.

- An id without a counterpart shows as `INVALID_ID`; `has_unmapped_id` tells.
  Such an inode is never writable (`posix_access_ok`), and changing its mode or
  times is `Overflow`, as is giving any inode an owner without a counterpart.
  `DirOps::can_own(uid, gid)` says beforehand whether a new entry can have
  these owners.
- `FileOps::unmapped` returns the node below the mount's view of it, for a
  directory that stores a node it is handed (`link_node`).
- Making one takes CAP_SYS_ADMIN over the superblock's owner
  (`FsInstance::user_ns`, §3.5.2).
- A method added to `FileOps`, `DirOps`, `FsInstance` or `IoctlContext` has to be
  forwarded in `idmap.rs`.

LINUX-GAP: an ACL entry for an id without a counterpart is left out, where
Linux shows it with id -1.

Persistent-format drivers may expose a typed assembly entry point in addition
to the generic mount registry. Btrfs provides
`BtrfsVolume::mount_devices(Vec<Arc<B>>, DomainId)` and the corresponding
`mount_devices_opts` / `mount_subvol_devices` variants. The first member selects
the FSID; other supplied or registry-discovered devices are matched by FSID and
on-disk devid. A complete generation-consistent set may be writable. A missing
or stale member set is read-only and succeeds only when the selected profile can
reconstruct every block needed by mount and later I/O.

The typed btrfs administration surface is:

```rust
pub struct BalanceProfiles {
    pub data: Option<ChunkProfile>,
    pub metadata: Option<ChunkProfile>,
    pub system: Option<ChunkProfile>,
}

impl<B: BlockDevice> BtrfsVolume<B> {
    pub async fn add_device(&self, device: Arc<B>) -> Result<u64, FsError>;
    pub async fn remove_device(&self, devid: u64) -> Result<(), FsError>;
    pub async fn replace_device(&self, devid: u64, target: Arc<B>) -> Result<(), FsError>;
    pub async fn balance_profiles(&self, targets: BalanceProfiles)
        -> Result<BalanceStats, FsError>;
}
```

Add commits the member's `DEV_ITEM` and superblocks; new chunks are allocated by
the normal profile-aware growth path. Replace copies allocated device extents
while retaining devid, UUID, and stripe offsets. Remove performs a synchronous
balance evacuation before deleting the member. Profile conversion operates on
complete DATA/METADATA/SYSTEM allocation classes, preserves every chunk's
logical address, and commits replacement `CHUNK_ITEM`s, physical device extents,
block-group flags, the system chunk array, and member superblocks atomically.
Insufficient members return `Busy`; insufficient crash-safe destination space
returns `NoSpace`. Linux lifecycle/balance ioctls and their filter/progress/
pause/cancel ABI are not part of this typed interface yet.

A mount is just another capability; removing it closes access via
that path. Existing open caps on nodes across the mount continue to
work (refcount-style) until they too are released.

#### 3.5.1 Linux tmpfs and ramfs

`TmpFs` is a distinct Linux-compatible in-memory filesystem instance, rather
than an alias for unlimited `MemFs`. `TmpFsOptions` parses `size=`,
`nr_blocks=`, `nr_inodes=`, `mode=`, `uid=`, `gid=`, `noswap`, `inode32`,
`inode64`, `huge=never`, and `mpol=`: every policy that Linux `mpol_parse_str`
takes, over nodes with memory. A new file starts with the mount's policy for all
its pages, as if `mbind` had set it; a remount changes it for later files, and
`mpol=default` there changes nothing (`shmem_reconfigure`). Default block and inode limits are half of
managed RAM pages; a zero limit means unlimited. Files are sparse page-indexed
objects: truncate growth creates holes, allocated pages drive `stat.blocks`
and `statfs`, and the mount enforces block/inode limits with
`FsError::NoSpace`. `reconfigure` permits supported live limit changes but
rejects a limit below current use. The pages of a file go to swap when memory is short,
unless the mount has `noswap`. That needs `CAP_SYS_ADMIN` in the initial user namespace
(`EINVAL`), and a remount can repeat it but not add it. A read, a write, a fault, a splice,
a truncate or a hole that takes a part of a page, and a `fallocate` bring a page back,
the truncate before the new end shows;
while a page is in swap it has its block, is data for `SEEK_DATA`, and counts as evicted for
`cachestat`. A page that `fallocate` made and nobody wrote to is a hole for `SEEK_HOLE`; a
`fallocate` under way keeps its pages in memory, and gives up with `ENOMEM` if reclaim asks
for more of them than it has made. `smaps` shows what of the mapped file is in swap as
`Swap`, not in `SwapPss`.

`RamFs` shares the in-memory inode and sparse-data semantics but is always
unlimited, unswappable, and non-resizable. It accepts `mode=` and, matching
Linux ramfs's historical parser, ignores unknown mount parameters. Its
filesystem name and magic remain distinct from tmpfs (`ramfs`, 0x858458f6;
tmpfs, 0x01021994).

Both filesystems support regular files, directories, symlinks, FIFOs,
character/block special nodes, sockets, hard links and cross-directory atomic
rename within one instance, `O_TMPFILE`, sparse `SEEK_DATA`/`SEEK_HOLE`, hole
punch/zero-range/preallocation, and regular-file `user.*`, `trusted.*`, and
`security.*` xattrs. Inodes and allocated pages remain charged until the last
directory entry/open reference drops.

In-memory directories participate in the VFS RCU dentry cache. Their
authoritative entry maps remain writer-locked, while every name-set mutation is
announced by `PathMutationGuard`; therefore a warmed read takes neither that
map lock nor a mount-table lock. Cache buckets are bounded, dentries hold their
parent name objects and inode-operation references, overlapping mutations are
rejected, named mutations invalidate only affected aliases, and retained child
references obey the same open-after-unlink lifetime rule as ordinary node
handles.

Linux-compat mount namespaces hold a private snapshot of the mount table.
Mount, bind-mount, and unmount operations after `CLONE_NEWNS` mutate that
snapshot only. Private tables permit mount stacking; path resolution and
unmount select the most recently attached mount at an equal path.
`mount_identity_at(path)` returns the covering mount ID and whether `path`
is its root from one routing snapshot, in either a registry or namespace.
Open descriptions can retain that identity without querying a later mount
that covers the same spelling.

`mount_reference_at(path) -> Option<(u64, bool, Arc<SuperActive>)>` is
`mount_identity_at` plus an active reference on the covering mount's
superblock (§3.5.2), which an open file description holds.

Every attachment receives a nonzero mount ID, and `mount_id_at` reports the
newest visible mount so Linux `name_to_handle_at(2)` can expose mount identity.
Open file descriptions retain the mount ID visible at open time, including for
`name_to_handle_at(AT_EMPTY_PATH)`, even when a later mount covers that path.
`list_mountinfo` preserves attachment order and reports the covered or nearest
ancestor mount ID as each entry's parent for `/proc/<pid>/mountinfo`.
The procfs view hides mounts outside the queried task's root and projects that
root to `/`, so a chrooted task never sees backing prefixes such as `/mnt`.
CPU sysfs exposes the online logical CPU list and, for each CPU, its
package-relative core ID, physical package ID and sibling masks in Linux
hexadecimal and CPU-list formats. `thread_siblings` aliases `core_cpus`;
`core_siblings` aliases `package_cpus`. Both include online members only.
A CPU that can be taken offline has a writable `online` (scheduler §3.5), and a
CPU that cannot, such as the boot CPU, has none.
On x86 with extended CPUID topology and a complete MADT logical CPU map,
socket, die and SMT membership follow the hardware APIC address layout.
`die_id` is the system-wide APIC die ID. `die_cpus` and `die_cpus_list`
include online CPUs on that die, taking hardware node IDs into account on
multi-node AMD packages. Other
targets retain the single-package, one-logical-CPU-per-core fallback.

`offline` lists possible CPUs currently offline. `enabled` lists the CPUs
admitted for bring-up, including parked CPUs. `kernel_max` is the highest
logical CPU index the build supports. `isolated` and `housekeeping` are
empty while no system-wide isolation or housekeeping mask is configured.
On x86, `modalias` is `print_cpu_modalias`: it starts with
`cpu:type:x86,venVVVVfamFFFFmodMMMM:feature:`, using Linux's
`X86_VENDOR_*` number and the boot CPU's family and model. Then comes
`,XXXX` for each `X86_FEATURE_*` number (word * 32 + CPUID bit), in
ascending order. The features are the detected ones (the `/proc/cpuinfo`
flags) common to every sampled CPU. Linux's synthetic and scattered words
and unnamed CPUID bits are absent. NARF emits no CPU uevents, so it adds no
`MODALIAS=` to any. Where hardware topology
is known, `smt/active` reports whether any core has multiple online threads.
`smt/control` reports `notimplemented` and returns ENODEV on writes.

On x86, each logical CPU with deterministic CPUID cache information has
`/sys/devices/system/cpu/cpuN/cache/indexM/` for each hardware cache leaf
in enumeration order. Read-only `level`, `type`, `id`, `size` (KiB with a
`K` suffix), `coherency_line_size`, `physical_line_partition`,
`ways_of_associativity` and `number_of_sets` describe that CPU's cache.
`shared_cpu_map` and `shared_cpu_list` report the online logical CPUs that
share it, using the same hexadecimal and CPU-list formats as CPU topology.
A CPU's cache directory retains the discovered geometry while that CPU is
physically offline. Its sharing masks are empty until it comes back online.
The x86 topology files `cluster_id`, `cluster_cpus` and `cluster_cpus_list`
use the L2 APIC base on processors with a Linux L2 topology ID. On processors
without one, including AMD, they report the x86-64 unknown ID (65535) and
the online SMT sibling set.

On x86, `/sys/devices/system/cpu/vulnerabilities/` publishes the Linux
read-only vulnerability attributes. For `spectre_v2` and
`spec_store_bypass`, each read samples the online CPU mask and the controls
verified by the most recent per-CPU policy transition. A common verified
AutoIBRS configuration reports the mechanism, STIBP and IBPB policy.
Where the CPUs are known to run without a kernel mitigation (`mitigations=`
or `speculation_control` deselected it, they have no such control, or only
Intel's legacy IBRS, which NARF does not write on kernel entry), `spectre_v2`
reads Linux's `Vulnerable; IBPB: disabled; STIBP: disabled` (or
`STIBP: always-on` while STIBP is set), and `Not affected` on a CPU without
the flaw; a deselected STIBP reads `STIBP: disabled` rather than `unverified`.
`spec_store_bypass` carries Linux's `ssb_strings[]` for the system's
Speculative Store Bypass mode (`arch/specification/cpu-security.md`):
`Not affected` on a CPU without the flaw, `Vulnerable` when nothing mitigates
it, `Mitigation: Speculative Store Bypass disabled` when SSBD is verified in
every online CPU's baseline, and
`Mitigation: Speculative Store Bypass disabled via prctl` (the default) or
`... via prctl and seccomp` when every online CPU's task switch is verified
and armed. Other outcomes
describe the known state or report unknown, including mixed or unverified
online CPUs. The remaining attributes follow the per-CPU telemetry
snapshots. As soon as one online CPU has the flaw, by Linux's own rules, the
attribute carries Linux's string for what is done about it, which is
`Vulnerable` unless the hardware or its microcode helps without the kernel
(`arch/specification/cpu-security.md`, "CPU flaws"); where CPUs differ the
least mitigated one answers. They report `Not affected` only when
the snapshots establish hardware immunity across every
online CPU. These checks use the x86 architecture, applicable vendor
classifications and enumerated hardware immunity bits. The pinned worker
samples IA32_ARCH_CAPABILITIES on CPUs advertising it. Missing evidence,
unassessed vulnerabilities (`old_microcode`) and models on neither of
Linux's lists report `Unknown`, where Linux takes an unlisted model to be
unaffected.

On aarch64, each online CPU records its MIDR, ID registers, CLIDR and
firmware SMCCC workaround answers from a pinned task at the boot populate
(`narf_arch::aarch64::cpu_facts`). `vulnerabilities/` has all 19 Linux files.
`meltdown`, `spectre_v2` (with the BHB suffix) and `spec_store_bypass` rate
the worst online CPU with Linux arm64's `proton-pack.c` / `cpufeature.c` safe
lists and ID fields. Only mitigations NARF applies count: verified SSBS for
Spectre-v4 and hardware ECBHB for BHB. There is no KPTI, no branch-predictor
hardening and no firmware workaround call. `spectre_v1` reads `Unknown`
because uaccess does no pointer masking, and the x86-only issues read
`Not affected`. `cpu<N>/cache/index<M>/` follows Linux 7.4 arm64: leaves
from the CPU's CLIDR plus DT-only unified levels; geometry, `id` and sharing
from the DT `next-level-cache` chain; and the `use_arch_info` fallback
(no geometry, L1 private, other levels shared by all online CPUs) when that
description is missing or incomplete. `cpu<N>/cpu_capacity`, on both
architectures, is the capacity that the scheduler uses
(`narf_scheduler::cpu_capacity`), 1024 for the best CPU and for equal ones. On
arm64 it is `capacity-dmips-mhz` from the CPUs `cpu-map` references, scaled to
1024 after each value is multiplied by the highest frequency of its CPU, or with
ACPI the highest performance in the CPUs' `_CPC`, scaled alike.
`cpu<N>/regs/identification/{midr_el1,revidr_el1,aidr_el1}` are the
registers the CPU recorded, by the first of which perf finds its event tables;
`regs/` is there while the CPU is online, and `smidr_el1` is absent. The global
`cpufreq/` exists without a driver too, and is empty then; `power/` §3.2 has the
files of the policies.

On x86, `/sys/devices/system/cpu/speculation_control` reports `protected`,
`disabled`, `unsupported`, `failed`, `unconfigured`, or `mixed` from the online
logical CPUs. A host `CAP_SYS_ADMIN` writer can write `protected` to reapply
and verify the baseline across an already protected, fully online CPU set, or
to restore it after a `disabled` write. Writing `disabled` lowers the
baseline: it is the operator asserting the machine is single-tenant — every
workload that can run on these CPUs belongs to one trust domain (for example
a local gaming setup) that permits the weaker policy — accepting the loss of
the cross-workload isolation the protected baseline provides, and restoring
`protected` before running mutually untrusted workloads. The assertion is
recorded in the live per-CPU state, which the file reads back. A failed
transition rolls back the CPUs already touched. Concurrent writes and
unavailable CPUs can return `EBUSY`. Changes on authorized isolated workloads
can be coordinated by the kernel interrupt subsystem. Toggling is unlimited:
re-applying the policy a CPU already runs is a no-op success, and every write
is a fresh transition with rollback on failure — there is no latch, counter,
or one-way step in the store path or the transport. The same control exists
per topology domain as a mask naming the CPUs the write moves:
`cpu<N>/speculation_control` (one logical CPU), `core<N>/` (the SMT siblings
of one physical core), `llc<N>/` (the CPUs sharing one last-level cache), and
`node<N>/` (the CPUs of one NUMA node), each with a `cpus` membership list;
the system-wide file remains the all-domains operation, and reads `mixed`
while domains disagree. The level follows the mitigation's own topology:
Spectre v2 (IBRS/STIBP) and SSB in its `SPEC_CTRL`/`VIRT_SPEC_CTRL` form are
per-logical-CPU controls (`SPEC_CTRL` is a per-CPU MSR; the code states SSBD
there "is a per-logical-CPU bit, so the per-task switch needs no
SMT-sibling coordination"), while SSB in its `LS_CFG` form (AMD family 17h /
Hygon) is per-core (the bit belongs to the core: a write by one thread
changes it for both). IBPB and L1D_FLUSH are per-core barriers, not baseline
policy, and are not controlled by this file. No runtime mitigation operates
at LLC or NUMA level today; those files are coarser masks over per-CPU
controls, present so a future mitigation whose coverage is an LLC or a node
is controlled at that level. A write's effective mask is its domain expanded
to the union of the mitigations' domains: on a core-shared `LS_CFG` system
any mask rounds up to whole cores, so a `cpu<N>` write moves both SMT
siblings together and the per-CPU state — the single source of truth, there
is no per-domain state — never disagrees with the shared hardware bit; on
`SPEC_CTRL` systems a `cpu<N>` write moves exactly that CPU. The `node<N>`
files live under `cpu/`, not under `/sys/devices/system/node/node<N>/`,
because the node directories are populated by a callback that never sees
the CPU set. Groups are a populate-time snapshot, in first-CPU order; a CPU
whose identity is unknown collapses the machine to a single group covering
every online CPU. A per-domain write refuses with `EBUSY` when a member is
offline, so it never silently moves only part of a domain. Linux has no
per-domain control at all: its mitigation selection is a boot-time
system-wide choice, and the only runtime granularity is per-task `prctl`.

On x86 a pinned power task snapshots CPUID once on its owning CPU,
including identity, address widths, CLFLUSH size and Linux feature names.
The long-mode flag supplies the x86-64 operating mode to `lscpu`. AVX-family
flags require OSXSAVE and enabled XMM/YMM state. Unavailable address widths
and CLFLUSH sizes are omitted. The `bugs` line lists the CPU's speculation
flaws under Linux's names, mitigated or not; Linux's other errata are not
listed.

`/proc/cpuinfo` emits one record per online logical CPU, preserving sparse
CPU IDs. `install_cpu_frequency_hook(fn(u32) -> Option<u64>)` supplies cached
per-CPU busy frequency in kHz; procfs formats `cpu MHz` with three decimal
places. Unavailable/zero readings print `Unknown`, never an invented value.
The provider must not wait, access hardware or issue remote CPU calls while
serving proc reads. On x86 power supplies this hook from the APERF/MPERF
counts of each CPU's last scheduler tick.

The procfs task-info hook takes a `TaskInfoQuery`: liveness, inode ownership
and `comm` use `Identity` (pid/comm/effective uid/gid only, no mm, argv, fd or
signal snapshot); `statm` uses `Statm` (maintained mm counters and exec text
extent only). Process and thread `stat` use `Stat`, which gathers only the
rendered identity, parent/terminal, CPU, thread count and mm-counter fields;
it never clones argv or snapshots signal dispositions, capabilities or fds.
`cmdline` uses `Cmdline` (saved exec arguments only). `status` uses `Basic`,
whose memory fields use aggregate counters and whose VMA vector remains empty.
For own-stack tasks, procfs splits total scheduler runtime into monotonic
user/system counters instead of adding syscall time a second time. Readers
serialize a per-task previous split; no read-side lock enters accounting or
scheduler hot paths. The nanosecond pair sums to folded total runtime before
USER_HZ conversion, even when syscall accounting is published first. `maps`
requests only VMA metadata (`Maps`); `smaps`, `smaps_rollup`, and `numa_maps`
request page residency/PSS/NUMA detail (`Vmas`). Maps never walks backing
pages or reads COW refcounts. `statm` uses the aggregate virtual/resident,
resident file/shmem, and data+stack counters, plus the exec-time main ELF
code extent. Its shared field counts resident external RAM, not the virtual
length of MAP_SHARED mappings or private COW sharers. NARF's current private
file fault path allocates anonymous copies, which remain anonymous RSS.
Every `/proc/<pid>/maps` and `smaps` header follows Linux's token grammar
`start-end perms offset dev inode [pathname]`. Exec-published loader image
VMAs retain their original file offset, `st_dev`/`st_ino`, and resolved
pathname, so consumers such as Crashpad can group every segment of an ELF
image and reconstruct its image base from the offset-zero segment. A VMA
created by `mmap(2)` of a file renders the file offset of the VMA's own first
byte (`vm_pgoff << PAGE_SHIFT`, advanced across splits), the backing
`st_dev` as `MAJOR:MINOR` and `st_ino`, and the fd's open path as the reader's
root sees it; a newline in a pathname is escaped as `\012` (`seq_path`).
Unknown backing identity remains `00:00 0`, and the inode is always followed by
whitespace even for an anonymous mapping; Crashpad parses that field with a
space delimiter.
This per-task mountinfo projection is wired for every Linux-compat build,
independently of optional container namespaces: service managers use
`CLONE_NEWNS` for sandboxing and must observe private stacked file binds before
they remount them read-only.
`/proc/mounts` and `/proc/<pid>/mounts` render `show_vfsmnt` rows from the
same per-task view (the namespace hook's nine tab-separated fields — id,
parent, path, fstype, mount options, `show_options`, super flags, source,
root; rows may stop after the fstype or the super flags — else
`list_mountinfo`): options are `rw`/`ro` (mount or superblock read-only), then
the superblock options, then the mount options, then `show_options`. The
device field (and mountinfo's source field, and statmount's `sb_source`) is
`Mount::source()`: `FsInstance::show_devname()` when the filesystem has one
(btrfs prints its device, `btrfs_show_devname`), else the mount's
`mnt_devname` — the source string `mount(2)` (`"none"` for a NULL source) or
`fsconfig("source")` gave it, the device the kernel mounted the root or ESP
from, copied to binds, `open_tree` clones and namespace copies — else, for a
mount the kernel made without one, the fstype. Mountinfo's fourth field (and
statmount's `mnt_root`) is `FsInstance::show_root()`, the mount root's path
inside its filesystem: `/`, a btrfs subvolume's path from the top level
(`/@`), or a bind's source directory. `list_mountinfo` rows are
`(id, parent, path, fstype, mount options, show_options, super flags, source,
root)`. `VfsRegistry::mount_arc_with_source` /
`MountNamespace::mount_arc_with_source` attach with a `mnt_devname`
(`mount_arc_with_flags` attaches with none), and `mount_devname_at` reads the
covering mount's. Device and fstype are octal-escaped with `mangle()`'s set
(`" \t\n\\#"`) and mount points and roots with `seq_path_root`'s
(`" \t\n\\"`), in both those files and `mountinfo`. The mountinfo hook is global state; `MountinfoHookGuard::install`
installs one for a scope and restores the previous hook on drop.
An already-open `/proc/<pid>/mountinfo` file reports a `POLLPRI` edge after an
attach, detach, or move in that task's visible mount namespace; unrelated
namespace mutations do not advance its generation. This lets libmount rescan
the same view synchronously after a mount helper exits. Each successful table
mutation also fires the boot-installed readiness wake hook after releasing the
mount-table lock, so a blocked poll/epoll monitor is scheduled before a
concurrent mount-helper `SIGCHLD` can be processed.
Recursive bind mounts rebase every visible descendant mount beneath the new
target, preserving nested API mounts such as cgroup2 beneath a bound `/sys`.
A recursive bind whose normalized source and target are identical stacks the
root only; its descendants are already attached at the required paths.
Nested `unshare(CLONE_NEWNS)` and `clone(CLONE_NEWNS)` copy the caller's
current private table rather than rebuilding from the global registry.
Binding an existing file mount root, including a repeated self-bind, retains
the source file and its backing inode instead of exposing a directory.
This identity rule follows Linux `b90c984d615e8ce2af96f5b1411a962d83fed2ad`,
`fs/namespace.c::clone_mnt` / `__do_loopback`; NARF retains its own
capability-gated mount registry and filesystem adapters.
`clone_filesystem_subtree(source: &TcbArc<dyn FsInstance>, rel: &str) ->
Result<TcbArc<dyn FsInstance>, FsError>` retains a file or directory inside an
already-owned filesystem attachment without publishing a mount. Its caller
resolves symlinks and mount crossings; it uses the existing clone adapters.
`clone_tree_at` retains either a file or a directory subtree as a detached
filesystem root for Linux `open_tree(2)` / `open_tree_attr(2)` and later
`move_mount(2)`. `open_tree_attr(2)` validates the extensible Linux
`mount_attr` record and its trailing extension bytes before publishing the
descriptor; an attribute failure leaves no visible or retained detached tree.
An `OPEN_TREE_CLONE` detached object retains the visible descendant
mounts beneath that root; attaching it rebases those mount paths beneath
the new target.
Classic `MS_MOVE` moves the topmost source mount, with every mount attached
below it, to the target without changing their filesystem objects
(`do_move_mount`); the moved tree is the newest attachment there, on top of
what the target had.

#### 3.5.2 Superblock lifetime and unmount sync

```rust
pub struct SuperActive; // one per superblock, shared through Arc
impl SuperActive {
    pub fn filesystem(&self) -> Option<&TcbArc<dyn FsInstance>>; // None once shut down
    pub fn sb_noexec(&self) -> bool; // SB_I_NOEXEC: super_magic::sb_noexec(fs.magic())
}
pub async fn sync_filesystem(fs: &TcbArc<dyn FsInstance>) -> Result<(), FsError>;
pub async fn flush_deactivations();
```

`SuperActive` is Linux's `super_block::s_active`: one per superblock
(`FsInstance::backing_identity`), its `Arc` count the active references.
Every `Mount` holds one — a bind, a namespace's copy and `pivot_root`'s
reattachment share the source's — and so does every open file description
opened by path through a mount (`file->f_path.mnt`), taken with
`mount_reference_at` when the open records its name. The `struct path`
references a task keeps are references too (userspace spec): its root and
cwd (`fs->root`, `fs->pwd`), every file mapping made by `mmap(2)`
(`vma->vm_file`, shared by the mapping's splits, moves and fork copies) and
its executable (`mm->exe_file`).

When the last reference goes the superblock is shut down: first the
filesystem's own part of `kill_sb` (`FsInstance::kill_sb`, default nothing;
FUSE's last superblock on a connection sends DESTROY and aborts the
connection there, as `fuse_kill_sb_anon` does in `fuse_sb_destroy` before
`kill_anon_super`, so the sync below cannot wait on a daemon), then
`sync_filesystem`
(`syncfs` through the root; nothing for a superblock whose `sb_flags` say
read-only, as Linux returns early for `sb_rdonly`), then
`BackingDevInfo::unregister_and_wait` on `FsInstance::bdi()` if the filesystem has a
writeback context (`bdi_unregister`: the flusher stops, a running pass is
waited out, and inodes a failed sync left dirty are let go, §3.7a), then the release of the mount's module
pins (`put_filesystem` after `kill_sb`). Errors are ignored,
as `generic_shutdown_super` ignores them.

- `VfsRegistry::unmount` and `MountNamespace::unmount` remove the mount under
  the table lock, release it, and when theirs was the last reference run the
  shutdown before returning — `umount(2)`'s `cleanup_mnt` task work. An
  unmount that leaves another mount of the superblock syncs nothing.
- Any other last reference — the final close of a file on a lazily detached
  (`MNT_DETACH`) mount, the last task leaving it as root or cwd, the
  `munmap` of its last mapping, the exit or exec of the last program run
  from it, a private namespace torn down with its last task — is
  dropped by a destructor, which queues the shutdown for a kernel worker task
  (`delayed_mntput`). `flush_deactivations` runs the queued ones on the
  caller and waits for any the worker is running.
- A remount (`mount(MS_REMOUNT)`, `fsconfig(FSCONFIG_CMD_RECONFIGURE)`) runs
  `sync_filesystem` before the filesystem's reconfigure, as every Linux disk
  filesystem's `->reconfigure` does.
- `FsInstance::user_ns()` is the user namespace the superblock belongs to
  (`sb->s_user_ns`), `None` for the initial one. The mount system calls tell
  `super_owner::record(fs, owner)` when they have made a filesystem, and it does
  not change: a second `record`, or one for a filesystem that is mounted
  already, has no effect. It goes by `FsInstance::backing_identity`, so binds,
  clones, ID-mapped views and namespace copies answer the same. The record holds
  the namespace until the filesystem is gone; whoever may have dropped the last
  reference to one calls `super_owner::release_unused`.

Every file mapping is one: those `mmap(2)` makes, the private copies
`MAP_POPULATE` and `MAP_LOCKED` read at once (which keep their file-owner
row, as Linux keeps `vm_file`), and the segments of the ELF interpreter the
exec loader maps; the program's own segments are covered by `mm->exe_file`.
A task's root and cwd are kept as paths, so after `MNT_DETACH` the
reference keeps the superblock active but a walk from them no longer
reaches the detached mount (§10).

### 3.6 Filesystem driver interface

```rust
pub trait Filesystem: Send + Sync {
    fn fs_kind(&self) -> FsKind;
    async fn resolve_step(&self, parent: NodeId, name: &str) -> Result<NodeId, FsError>;
    async fn read (&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize, FsError>;
    async fn write(&self, node: NodeId, offset: u64, buf: &[u8])     -> Result<usize, FsError>;
    /* … */
}

pub trait DirOps: Send + Sync {
    fn entry_ino(&self, name: &str) -> Option<u64>;
    fn dir_owners(&self) -> (u32, u32);
    fn set_dir_owners(&self, uid: u32, gid: u32);
    async fn set_dir_owners_async(&self, uid: u32, gid: u32) -> Result<(), FsError>;
    async fn set_dir_mode_async(&self, perms: u16) -> Result<(), FsError>;
    async fn fsync(&self, data_only: bool) -> Result<(), FsError>;
    async fn syncfs(&self) -> Result<(), FsError>;
    async fn ioctl_async(&self, cmd: u32, arg: u64, input: &[u8], out_size: usize)
        -> Result<FsIoctlReply, FsError>;
    async fn ioctl_new_dir_async(&self, cmd: u32, arg: u64, input: &[u8], attrs: NewDirAttrs)
        -> Result<FsIoctlReply, FsError>;
    async fn snapshot_async(
        &self,
        source: TcbArc<dyn DirOps>,
        name: &str,
        readonly: bool,
    ) -> Result<(), FsError>;
    async fn snapshot_with_quota_async(
        &self,
        source: TcbArc<dyn DirOps>,
        name: &str,
        readonly: bool,
        quota: FsQuotaInherit,
    ) -> Result<(), FsError>;
    /* … */
}

pub trait FsInstance: Send + Sync {
    fn root(&self) -> TcbArc<dyn DirOps>;
    fn name(&self) -> &str;
    fn backing_identity(&self) -> usize;
    fn inode_identity(&self) -> usize;         // default: backing_identity()
    async fn statfs(&self) -> Result<FsStat, FsError>;
    fn reconfigure(&self, options: &str) -> Result<(), FsError>;
    fn show_options(&self) -> String;          // default: ""
    fn show_devname(&self) -> Option<String>;  // default: None (mnt_devname)
    fn show_root(&self) -> String;             // default: "/"
    fn kill_sb(&self);                         // default: nothing (§3.5.2)
}
```

`show_devname` and `show_root` are read under the mount-table lock while
`/proc/<pid>/mountinfo` is rendered, so they answer from state the filesystem
recorded at mount (no I/O, no sleeping lock).

Filesystems run in their own PKS/MTE domain (Stage 4) and communicate
with `filesystem/` core via Narf-Ring.

Every future returned through `FileOps`, `DirOps`, or `FsInstance` obeys the
standard wake contract: before returning `Poll::Pending`, it registers the
current task waker with the event or resource that can make progress. Reply,
I/O completion, disconnect, cancellation, and resource release publish their
state before waking the waiter. Registration and readiness inspection are
ordered under one lock or an equivalent register-then-recheck protocol, so a
wake racing with the transition to sleep cannot be lost. Futures do not
self-wake merely to obtain another poll; synchronous Linux-compat callers park
their stackful task and resume only when this wake contract fires.

For a shared device mapping, `mmap_frames` supplies borrowed physical pages
and `mmap_lifetime` may supply a narrower per-object owner. The compatibility
VMA registry clones that owner across fork and VMA splits and drops it after
the last unmap. Multiplexed devices must return the specific backing owner;
retaining only the open file is insufficient when an object handle can close
while the file remains live.

For a generic shared file mapping, `mmap_cache_generation` may identify the
file as generic (mutually exclusive with `mmap_frames`/`mmap_fault`) and opt it
into bounded retention of clean fallback pages after their final unmap. The
generation changes after every byte or length mutation; an idle page is reused
only while its recorded generation matches. The cache keeps only a weak file
reference and never discards a dirty page. For files returning `None` the weak
reference is also the retention guard — the page is reclaimed once no mapping
and no live file object remains, because the default
`mmap_backing_identity` is a per-object address another file may recycle. A
file returning a generation vouches for the stronger discipline: a stable
per-file `mmap_backing_identity` (a volume-anchored token shared by every open
of the file) plus a generation that names one file instance at one mutation
epoch and is never reissued to a different file. For those files
(identity, generation) is the guard: retained pages survive the publishing
open and may be reused or written back through any later open of the same
file while the generation matches.

`supports_mmap_fault` is the side-effect-free capability check for direct
demand backing. It is deliberately separate from `mmap_fault_async`: a
refusal at an offset beyond the current EOF must not make `mmap(2)` select the
generic copy fallback for the whole VMA. `mmap_fault_async` is driven with the
faulting stackful task's executor waker; an I/O-backed implementation awaits
its canonical cache fill, and the common fault bridge parks until that waker
fires rather than spin-polling. The default adapter wraps the legacy immediate
`mmap_fault` hook for RAM/device providers. A filesystem shrinking such a
direct-mapped file calls `unmap_mapping_range` before retiring its cache
folios; userspace installs the VMA-owning hook during common boot, while
standalone filesystem tests with no userspace mappings safely observe a no-op.
`mmap_backing_identity` identifies the live object owning those pages;
forwarding wrappers preserve the underlying value so a truncate issued by the
backing filesystem still finds and revokes VMAs owned by the wrapper.

Publication pins the mapping's file: the syscall layer calls
`mmap_pinned_file` once at `mmap` (and the ELF loader once per demand-loaded
image) and registers the result as the VMA owner, so every fault, shared-page
cache lookup and writeback for that VMA names the pinned object, whose
`mmap_backing_identity` is the mapping's stable identity. A wrapper whose
forwarding target changes over time — overlayfs at copy-up — returns the file
current at publication; the switch affects only mappings created afterwards.
Linux pins the real file in the VMA the same way (`ovl_mmap`).
Before it pins the file of a `MAP_SHARED` mapping of a descriptor open for
writing, which stores may reach now or after an `mprotect`, the syscall layer
awaits `prepare_shared_writable_mmap`: overlayfs copies a lower file up there,
and the `mmap` fails when that does. Linux makes this copy at `open(2)`
(`ovl_open`).

Ordinary unlocked generic shared mappings are demand-backed: VMA publication
records absent page slots and first access resolves the canonical cache page.
`MAP_LOCKED` and blocking `MAP_POPULATE` retain eager materialization; combining
`MAP_POPULATE` with `MAP_NONBLOCK` suppresses the prefault as on Linux.

`backing_identity` identifies the backing filesystem object rather than a
mount attachment. Bind-mount adapters preserve their source value so a VFS
consumer can recognise aliases of the same `(filesystem, inode)` pair.
`inode_identity` says what `InodeKey`s are unique in. It is the same as
`backing_identity`, except where every mount is an object of its own over the same
inodes: the views of a btrfs, and devtmpfs, sysfs, proc, cgroup2, debugfs,
securityfs and mqueue. Advisory locks and `write_count` go by it.

### 3.7 Page cache (optional per fs)

- Default behaviour: read-modify-write path goes through a unified
  page cache sized by `memory/` policy.
- The cache's native resident unit is `CacheFolio`: a physically
  contiguous, naturally aligned run of `2^order` base pages. `PageKey`
  remains a base-page index `(fs_id, inode, page_off)`; inode 0 is the
  filesystem's block-device mapping (Linux's `bdev` inode). A lookup returns
  a retained `FolioRef`; its `FolioSlice` views keep the allocation alive
  without copying or holding the cache lock.
- **The fill protocol is the cache's, not the filesystem's.**
  `PageCache::get_or_fill(key, order, fill)` (Linux `filemap_read_folio`)
  does lookup → miss coalescing → fill → publish: the first miss installs a
  *fill ticket* for exactly the folio's page range under the cache lock,
  concurrent misses on any covered page park on it, the caller's async
  `fill` runs unlocked, and the folio replaces the ticket only if the ticket
  is still the one it installed. A failed or dropped fill removes its ticket
  and wakes its waiters. `Filled::published()` is `false` when the caller's
  own fill was invalidated mid-read: the bytes are a valid read for that
  caller but were never cached and must not be handed out as the shared
  copy. `OutOfMemory` (no folio frame) lets the caller degrade to a bounded
  uncached read.
- **Invalidation is per key.** `PageCache::invalidate_range(fs, inode,
  first, end)` (Linux `invalidate_mapping_pages`) drops the clean resident
  folios overlapping the range *and* removes the overlapping fill tickets,
  so a fill refuses to publish exactly when its own pages were written while
  it read them; writes elsewhere never void it. There is no volume-global
  generation. Dirty folios are kept.
- `BlockMapping` is the typed facade for a filesystem's bdev mapping
  (metadata keyed by device page). Its folios are never modified in place —
  a device write invalidates the pages it covers — which is what makes
  zero-copy `&[u8]` views of them sound. Raw insertion
  (`__insert_folio_for_test`) is test-only; production publication goes
  through `get_or_fill`.
- `FileMapping` is one inode's page cache (Linux `struct address_space`):
  the single set of folios through which `read(2)`, `write(2)` and every
  `MAP_SHARED` mapping of the inode see its bytes; a filesystem keeps one per
  in-memory inode. Its folios are updated in place, so it never hands out
  `&[u8]`: `FileFolio::read`/`write`/`zero` copy. `get_or_fill` is the same
  protocol as above (the filesystem's `->read_folio` is the `fill`);
  `mark_dirty` and `writeback_iter` drive writeback (§3.7a; `take_dirty` is
  the older hand-everything-over form, for a mapping without a writeback
  host); `remove_from(page)` is
  `truncate_inode_pages` (`PageCache::remove_range`: removes dirty folios and
  voids fills too — the bytes cease to exist), and `remove_range(first, end)`
  is `truncate_inode_pages_range`, the same for a hole punched mid-file.
  `drop_clean_range(first, end)` drops only the clean folios nobody else
  holds (reclaim's rule) — `RWF_DONTCACHE`'s dropbehind, which must leave a
  dirty or mapped page alone. `FileOps::supports_dontcache` is Linux's
  `FOP_DONTCACHE` (default `false`: the flag is -EOPNOTSUPP), and
  `FileOps::drop_behind(offset, len)` runs after such a transfer. `FileFolio::mmap_frame`
  returns the physical cache page and acquires one external alias reference;
  failed PTE publication or later unmap releases it through the shared-frame
  hook. `FileMapping::mmap_frame(&folio, anchor)` is the same for a mapping
  with a writeback host and also records which file page the frame is, so a
  store through the mapping dirties it (§3.7a). One strong folio hold spans
  all aliases, so a borrowed user PTE can never outlive or race reclaim of
  its cache frame.
- A resident folio is clean, dirty, under writeback, or both of the last
  two (redirtied while its write is in flight). The dirty and writeback
  folios are indexed per cache (Linux's `PAGECACHE_TAG_DIRTY`, `_TOWRITE`
  and `_WRITEBACK` xarray marks), so writeback and the waits on it never
  scan clean folios. A cache attached to a `BackingDevInfo`
  (`PageCache::attach_bdi`) accounts `NR_FILE_PAGES`, `NR_FILE_DIRTY`,
  `NR_WRITEBACK`, `NR_DIRTIED` and `NR_WRITTEN` and the bdi's `WB_*`
  counters as folios change state.
- Reclaim evicts only clean folios, not under writeback, whose sole
  reference is the cache's own.
  A folio someone holds is in use *as the cache's copy* (a writer updating
  it, a reader copying out, a user mapping) — evicting it would let the next
  lookup refill a second, divergent copy (Linux reclaim likewise fails to
  freeze such a folio's refcount). One that user mappings hold is unmapped first,
  if it is as old as others that go.
- Lock order / reclaim: the cache lock is an `IrqSafeSpinLock` never held
  across `.await` or while waking; allocation under it relies on
  `narf_memory::reclaim::GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK == false`, which the
  page cache `const`-asserts and memory's
  `smoke_heap_reclaims_nothing_under_a_spinlock` pins. The
  entry points of reclaim (`FILE_OWNER`) and of `drop_caches` (`shrink`,
  `reclaimable`) only `try_lock` the cache,
  so reclaim can never deadlock against it. Eviction unlinks a folio under
  the cache lock but drops it outside — an evicted folio is solely
  cache-owned, so its drop returns frames to the buddy — one eviction per
  lock hold. Whoever looks for a cache takes one `Arc` at a time and releases
  `PAGE_CACHE_REGISTRY` before calling into it, so neither the
  eviction drops nor the snapshot's own last-`Arc` drop nest under the
  registry. The mapped-folio physical registry does not nest with either
  and drops its last strong hold after unlocking.
- What reclaim frees and shrinker counts are expressed in base
  pages, not folio heads. Age and dirty/writeback state are per
  folio; reclaim never splits a folio and never evicts a dirty folio, a
  folio under writeback or a fill ticket; `invalidate_range` keeps both
  kinds too. `PageCache::take_dirty(fs, inode, first, end)` hands dirty
  folios to writeback and clears their dirty bit (a failed writeback
  re-marks with `mark_dirty`).
- Order-zero allocation is the guaranteed fast path. Higher-order allocation
  is opportunistic: callers must fall back to a smaller folio or a bounded
  uncached read when contiguous memory is unavailable. Cache metadata locks
  never span backing-store I/O or `.await`.
- Opt-out: `MountOpts { direct: true }` bypasses the cache for that
  mount — useful for virtiofs-backed host passthrough where the host
  already caches.
- Cache eviction: a cache has no limit and no order of its own. Its folios are on
  the lists of `narf_memory::lru` with all other pages, and a hit is a use there
  (`narf_memory::active`). Each folio has a name on the lists: the place of its
  cache in the registry, which `register_for_reclaim` gives it, the filesystem,
  the inode and the page. Reclaim asks the cache by that name how the folio is, has
  it unmapped (`install_unmap_hook`), and has it dropped, which leaves behind when it
  went.

### 3.7a Writeback (buffered writes)

`filesystem/src/writeback.rs` and `writeback/dirty_throttle.rs` are Linux's
`fs/fs-writeback.c`, the `bdi_writeback` half of `mm/backing-dev.c`, the
`filemap_fdatawrite*` family of `mm/filemap.c`, and `mm/page-writeback.c`.
A filesystem that opts in does no device I/O in `write(2)`: it copies into
the inode's `FileMapping`, marks the folio dirty and returns. The bytes
reach the device from the superblock's flusher, from an integrity sync
(`fsync`, `sync`, `syncfs`, unmount, remount read-only), or because a
throttled writer kicked the flusher.

**Opting in.** A filesystem that does not opt in keeps today's behaviour:
nothing below runs for it.

1. At mount, per superblock: `let bdi = BackingDevInfo::register(name)` and
   `page_cache.attach_bdi(&bdi)` on the superblock's own `Arc<PageCache>`
   (once, before any folio is dirtied; it answers `false` if the cache was
   already attached). Return the bdi from `FsInstance::bdi()`.
2. Per in-memory inode: `let wb = WbInode::new(&bdi, page_cache, fs_id, ino,
   weak_node)` where `weak_node: Weak<dyn InodeWritebackOps>` is the node
   itself, and build the inode's mapping with `FileMapping::with_host(wb)`
   instead of `FileMapping::new`.
3. Implement `InodeWritebackOps` on the node (`writepages`, and
   `write_inode` if inode metadata is deferred).
4. In `write`: copy into the folio, `mapping.mark_dirty(page)`, update the
   in-memory inode, and after dropping every filesystem lock
   `balance_dirty_pages_ratelimited(&wb).await` once per write run (ext2
   throttles between 256-page runs, not per folio).
5. `FileOps::fsync_range` = `filemap_write_and_wait_range(&wb, start, end)`
   then the filesystem's own metadata sync; `FileOps::sync_file_range` =
   `writeback::sync_file_range(&wb, start, end, flags)`; `syncfs` and
   `FsInstance::sync_filesystem` = `writeback_inodes_sb(&bdi, WbReason::Sync)`,
   `sync_inodes_sb(&bdi)`, then the filesystem's `sync_fs`, reporting
   `bdi.check_errors()`.
6. The node's drop calls `wb.evict()`; the last unlink calls
   `wb.clear_nlink()`, and the first name of a file made without one
   `wb.restore_nlink()`; the superblock's teardown awaits
   `bdi.unregister_and_wait()` (the VFS does so after the final
   `sync_filesystem` of a deactivated superblock, §3.5.2), so unmount does
   not return while a flusher pass is still writing. The sync
   `bdi.unregister()` is only for a caller that cannot wait (a `Drop`).
7. `mmap_fault` hands out `mapping.mmap_frame(&folio, self.mmap_backing_identity())`
   and does **not** mark the page dirty: the first store through the mapping
   does (write-notify below).

```rust
// writeback.rs
pub enum WbSyncMode { None /* WB_SYNC_NONE */, All /* WB_SYNC_ALL */ }
pub enum WbReason { Background, Vmscan, Sync, Periodic, FsFreeSpace, ForkerThread }

/// `struct writeback_control`. Offsets are bytes; `range_end` is inclusive.
pub struct WritebackControl {
    pub nr_to_write: i64,
    pub pages_skipped: i64,
    pub range_start: u64,
    pub range_end: u64,
    pub sync_mode: WbSyncMode,
    pub for_kupdate: bool,
    pub for_background: bool,
    pub tagged_writepages: bool,
    pub range_cyclic: bool,
    pub for_sync: bool,
}
impl WritebackControl {
    pub fn sync_range(start: u64, end: u64) -> Self;   // WB_SYNC_ALL, nr_to_write = MAX
    pub fn flush_range(start: u64, end: u64) -> Self;  // WB_SYNC_NONE
}

/// `->writepages` and `->write_inode`, implemented by the filesystem's node.
pub trait InodeWritebackOps: Send + Sync {
    fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()>;
    fn write_inode<'a>(&'a self, wbc: &'a WritebackControl) -> FsFuture<'a, ()>; // default Ok
    fn note_mapped_store(&self); // default no-op: page_mkwrite times
    fn refuses_mapped_stores(&self) -> bool; // default false; an active swap file
}

pub const I_DIRTY_SYNC: u32;      // inode changed; fdatasync need not write it
pub const I_DIRTY_DATASYNC: u32;  // inode changed; fdatasync must write it
pub const I_DIRTY_PAGES: u32;     // the mapping has dirty folios
pub const I_DIRTY_INODE: u32 = I_DIRTY_SYNC | I_DIRTY_DATASYNC;
pub const I_DIRTY: u32 = I_DIRTY_INODE | I_DIRTY_PAGES;

/// The writeback fields of `struct inode` and its `struct address_space`.
impl WbInode {
    pub fn new(bdi: &TcbArc<BackingDevInfo>, cache: Arc<PageCache>, fs_id: u32,
               ino: u64, ops: Weak<dyn InodeWritebackOps>) -> Arc<Self>;
    pub fn mark_dirty(self: &Arc<Self>, flags: u32);  // __mark_inode_dirty
    pub fn clear_nlink(&self);                        // i_nlink reached 0
    pub fn restore_nlink(&self);                      // and left it again
    pub fn evict(&self);                              // from the node's drop
    pub fn set_error(&self, error: FsError);          // mapping_set_error
    pub fn check_errors(&self) -> Result<(), FsError>;// filemap_check_errors
    pub fn mapping_tagged_dirty(&self) -> bool;
    pub fn mapping_tagged_writeback(&self) -> bool;
    pub fn bdi(&self) -> &TcbArc<BackingDevInfo>;
    pub fn ino(&self) -> u64;
    pub fn state(&self) -> u32;                       // i_state
}

/// `struct backing_dev_info` + its one `struct bdi_writeback`.
impl BackingDevInfo {
    pub fn register(name: &str) -> TcbArc<Self>;
    pub fn unregister(self: &TcbArc<Self>);
    pub async fn unregister_and_wait(self: &TcbArc<Self>);
    pub fn start_writeback(&self, reason: WbReason);  // wb_start_writeback
    pub fn start_background_writeback(&self);         // wb_start_background_writeback
    pub fn has_dirty_io(&self) -> bool;
    pub fn writeback_in_progress(&self) -> bool;
    pub fn check_errors(&self) -> Result<(), FsError>; // sb->s_wb_err, for syncfs
}

pub fn wakeup_flusher_threads(reason: WbReason);
pub async fn writeback_inodes_sb(wb: &TcbArc<BackingDevInfo>, reason: WbReason);
pub async fn sync_inodes_sb(wb: &TcbArc<BackingDevInfo>);
pub async fn write_inode_now(inode: &Arc<WbInode>, sync: bool) -> Result<(), FsError>;
pub async fn sync_inode_metadata(inode: &Arc<WbInode>, wait: bool) -> Result<(), FsError>;
pub async fn filemap_fdatawrite_wbc(inode: &Arc<WbInode>, wbc: &mut WritebackControl) -> Result<(), FsError>;
pub async fn filemap_fdatawrite_range(inode: &Arc<WbInode>, start: u64, end: u64) -> Result<(), FsError>;
pub async fn filemap_flush_range(inode: &Arc<WbInode>, start: u64, end: u64) -> Result<(), FsError>;
pub async fn filemap_fdatawait_range(inode: &Arc<WbInode>, start: u64, end: u64) -> Result<(), FsError>;
pub async fn filemap_write_and_wait_range(inode: &Arc<WbInode>, start: u64, end: u64) -> Result<(), FsError>;
pub async fn sync_file_range(inode: &Arc<WbInode>, start: u64, end: u64, flags: u32) -> Result<(), FsError>;
pub const SYNC_FILE_RANGE_WAIT_BEFORE: u32 = 1;
pub const SYNC_FILE_RANGE_WRITE: u32 = 2;
pub const SYNC_FILE_RANGE_WAIT_AFTER: u32 = 4;

// writeback/dirty_throttle.rs
pub async fn balance_dirty_pages_ratelimited(inode: &Arc<WbInode>);
pub fn global_dirty_limits() -> (u64 /* background */, u64 /* dirty */); // pages

// page_cache.rs
impl PageCache {
    pub fn attach_bdi(self: &Arc<Self>, bdi: &TcbArc<BackingDevInfo>) -> bool;
    pub fn bdi(&self) -> Option<&TcbArc<BackingDevInfo>>;
}
impl FileMapping {
    pub fn with_host(host: Arc<WbInode>) -> Self;
    pub fn host(&self) -> Option<&Arc<WbInode>>;
    pub fn mark_dirty(&self, page: u64) -> bool;      // folio_mark_dirty + I_DIRTY_PAGES
    pub fn mmap_frame(&self, folio: &FileFolio, anchor: usize) -> u64;
    pub fn writeback_iter(&self) -> WritebackIter<'_>;
    pub async fn wait_writeback_range(&self, first_page: u64, end_page: u64); // folio_wait_writeback
}
impl WritebackIter<'_> {
    /// Linux `writeback_iter`: the next dirty folio, with its dirty flag
    /// cleared, its user mappings write-protected and writeback set.
    pub async fn next(&mut self, wbc: &mut WritebackControl,
                      error: &mut Result<(), FsError>) -> Option<WritebackFolio>;
}
impl WritebackFolio {
    pub fn page(&self) -> u64;               // first file page
    pub fn pages(&self) -> usize;
    pub fn folio(&self, index: usize) -> FileFolio;
    pub fn mapped(&self) -> bool;            // was ever handed to a user mapping
    pub fn end(self, result: Result<(), FsError>);     // folio_end_writeback (+ mapping_set_error)
    pub fn redirty(self, wbc: &mut WritebackControl);  // folio_redirty_for_writepage
}
pub fn install_mkclean_hook(hook: fn(anchor: usize, offset: u64, phys: u64));
pub fn mapped_folio_write_enabled(phys: u64) -> Option<bool>;
pub fn mapped_folio_write_fault(phys: u64) -> bool;

// lib.rs
trait FileOps {
    fn fsync_range<'a>(&'a self, start: u64, end: u64, data_only: bool) -> FsFuture<'a, ()>; // default: fsync(data_only)
    fn sync_file_range<'a>(&'a self, start: u64, end: u64, flags: u32) -> FsFuture<'a, ()>;  // default: Ok
}
trait FsInstance {
    fn bdi(&self) -> Option<TcbArc<writeback::BackingDevInfo>>; // default: None
}
```

**`->writepages`.** The canonical body, which applies the range,
`nr_to_write`, sync-mode, `tagged_writepages` and `range_cyclic` rules of
Linux `writeback_iter` for the filesystem:

```rust
fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
    Box::pin(async move {
        let mut iter = self.mapping.writeback_iter();
        let mut error = Ok(());
        while let Some(folio) = iter.next(wbc, &mut error).await {
            error = self.write_folio(&folio).await;   // device I/O
            folio.end(error);
        }
        error
    })
}
```

- A folio returned by `next` is no longer dirty and is under writeback until
  `end` or `redirty`; a `WritebackFolio` dropped without either is
  redirtied. `end(Err(e))` records `e` on the mapping (reported once by the
  next integrity sync, out-of-space first) and leaves the folio clean, as
  Linux does for a failed write; `redirty` is for "cannot write this now"
  and counts in `wbc.pages_skipped`.
- Under `WbSyncMode::All` (and `tagged_writepages`) the pass tags the folios
  dirty at its start and writes exactly those; it waits for a folio already
  under writeback, remembers the first error and continues. Under
  `WbSyncMode::None` it skips folios under writeback and stops at the first
  error or when `nr_to_write` is used up.
- An `OutOfMemory` from `->writepages` in an integrity pass is retried at
  most `MAX_OOM_RETRIES` times (50, one `HZ/50` sleep each) and then
  recorded on the mapping and returned: each retry re-tags the folios
  dirty at the time, so an unbounded retry could keep picking up dirties
  that arrived after the sync started and never return.
- `writepages` is called with no writeback spinlock held and may run
  concurrently with `write(2)` and a mapping fault on the same inode.
  There are no stable pages: a `write(2)` may modify a folio that is
  under writeback (it is then dirty again). A filesystem that checksums or
  compresses must snapshot the bytes it submits (`FileFolio::read`) or wait
  with `FileMapping::wait_writeback_range`. It must NOT run concurrently
  with truncate, punch, collapse or insert over a folio under writeback:
  freeing or reusing the blocks under such a folio while the device reads
  them is the filesystem's exclusion to enforce. ext2 resolves a folio's
  blocks under its volume `inode_update_lock`, then writes the data with
  no volume lock held (Linux `->writepages` holds neither `i_rwsem` nor
  a filesystem lock across data I/O); the exclusion is the folio's
  writeback state itself — freeing paths write-and-wait the range first,
  and truncate waits for writeback in its range and re-checks under the
  lock writeback takes to start a folio. Only an allocating folio
  (a mapped hole) is written whole under the lock, as metadata. See the
  exclusion bullet below.
- Passes on one device are serialised: the flusher's pass,
  `writeback_inodes_sb` and `sync_inodes_sb` never interleave
  (`BackingDevInfo::pass_lock`, an async mutex held across a whole
  `wb_writeback` pass — Linux runs one `wb_writeback_work` at a time on
  the `wb` work list). A redirty during a flusher pass therefore cannot
  stamp an inode past a concurrent sync's cutoff and hide data dirtied
  before that sync from it. Single-inode writeback
  (`filemap_fdatawrite*`, `write_inode_now`) runs outside any pass and is
  NOT mediated against passes by `I_SYNC` alone: `I_SYNC` makes a pass
  wait for the in-flight writeback, but it does not stop the
  single-inode path's exit from re-stamping the inode past a concurrent
  sync's cutoff. See "Direct writeback and the sync cutoff" below.

**Direct writeback and the sync cutoff.** The cutoff lives in
`wb_writeback`'s `dirtied_before`, captured once at pass start for sync
passes (refreshed per round only for kupdate/background passes);
`move_expired_inodes` admits only `dirtied_when <= dirtied_before` from
`b_dirty`, and `b_more_io` bypasses the cutoff by design (its inodes were
already selected for I/O). Direct writeback runs outside the pass lock,
so its two exit paths — normal still-dirty completion of
`writeback_single_inode`, and `SyncGuard::drop` when the future is
dropped half-way — move the inode to `b_more_io` (`requeue_io`) instead
of redirtying it to `b_dirty`, and do NOT re-stamp `dirtied_when`. A
naive preserve-the-stamp redirty into `b_dirty` would break
`move_expired_inodes`' early break: the lists are keyed by a rising
`seq` and ordered by `dirtied_when` only through the insertion /
re-stamp policy, so a re-stamped inode ahead of an older one would
stop the scan. The caller observes the drop through `sync_complete`,
which wakes `WaitForSync` waiters; the pass's next queue round drains
`b_more_io` into `b_io` with no cutoff filter, so a sync in flight when
the drop happened still writes the pre-cutoff data before it returns.
Accepted: a `b_more_io` inode bypasses the kupdate cutoff — one
possibly-early write of data that was already selected for I/O.
Pass-internal redirties keep re-stamping (the pass lock covers them).
- A path that removes folios whose blocks it then frees (truncate, hole
  punch, collapse) must exclude or wait for writeback of them first:
  `remove_range` drops a folio under writeback from the cache, and its
  in-flight write still completes.

**`page_mkwrite`.** A store through a writable shared mapping changes the
file's data without `write(2)`: the write-notify fault dirties the folio
and the inode (`mapped_folio_write_fault`) and then runs
`InodeWritebackOps::note_mapped_store`, which updates mtime and ctime —
Linux `file_update_time` — in the filesystem's cached inode and marks it
`I_DIRTY_SYNC`, so the next `->write_inode` persists them. A `write(2)`
updates the times the same way, in the write itself (`file_modified`).
The hook runs with an address-space lock held: spinlocks only, never
wait, never allocate.

**Dirty inodes.** `FileMapping::mark_dirty` tags the folio dirty and, when
that folio was clean, calls `WbInode::mark_dirty(I_DIRTY_PAGES)`; a
filesystem that defers inode writes calls `mark_dirty(I_DIRTY_SYNC |
I_DIRTY_DATASYNC)` itself. ext2 does exactly that on a non-journaled
volume: a `write(2)` that allocates marks the inode `I_DIRTY_DATASYNC`
and lets writeback persist it, so allocation no longer forces synchronous
metadata I/O; on a journaled volume the journal write stays synchronous,
and times-only changes and failed writes still persist at once (a failed
write's partial allocation must be owned on disk, not rolled back).
A clean inode joins the head of its bdi's `b_dirty` stamped with
`jiffies` (`dirtied_when`), and the first one arms the flusher. An inode
on a writeback list holds a strong reference to its node, so dirty data
outlives the last `close`; an unlinked inode (`clear_nlink`) is not held,
and its pages are discarded at the last drop (Linux
`generic_drop_inode` + `truncate_inode_pages_final`).

**Flusher.** Each bdi has one delayed work item on the unbound `writeback`
workqueue (`bdi_wq()`); Linux `wb_workfn` → `wb_do_writeback`. It runs
  - every `dirty_writeback_centisecs`, writing inodes whose `dirtied_when` is
    older than `dirty_expire_centisecs` (`wb_check_old_data_flush`,
    `for_kupdate`);
  - while global dirty memory is over the background threshold
    (`wb_check_background_flush`, `for_background`) — kicked by a writer in
    `balance_dirty_pages`;
  - on demand: `wakeup_flusher_threads` (`sync(2)`, and memory reclaim that
    fell short of its target, through
    `narf_memory::reclaim::set_flusher_wake_hook`) and
    `BackingDevInfo::start_writeback`.

`queue_io` moves expired inodes from `b_dirty` to `b_io`;
`writeback_sb_inodes` writes each in slices of `writeback_chunk_size` and
requeues it by Linux's `requeue_inode` rules (`b_more_io` when the slice ran
out, `redirty_tail` when it made no progress, back to `b_dirty` when only
the inode is dirty). `writeback_inodes_sb` and `sync_inodes_sb` run the same
pass in the calling task and return when it is done; `sync_inodes_sb` then
waits for every folio under writeback on the superblock.

**Throttling.** `balance_dirty_pages_ratelimited` charges the calling task
for the folios it dirtied and, past its ratelimit, runs Linux
`balance_dirty_pages`: below the freerun ceiling `(background + dirty) / 2`
it returns at once; above it the task sleeps for
`pages_dirtied / task_ratelimit` (bounded by `wb_min_pause`/`wb_max_pause`,
200 ms at most), where `task_ratelimit` follows the bdi's measured write
bandwidth and Linux's position-ratio control curve. The sleep is killable.
Thresholds are computed from dirtyable memory (free frames above the high
watermark plus file pages) and the live knobs:

| `/proc/sys/vm/` | Default | Effect |
|---|---|---|
| `dirty_background_ratio` | 10 | background threshold, % of dirtyable memory; writing it zeroes `dirty_background_bytes` |
| `dirty_background_bytes` | 0 | the same in bytes; writing a non-zero value zeroes the ratio; 0 is EINVAL |
| `dirty_ratio` | 20 | throttle threshold, %; writing it zeroes `dirty_bytes` |
| `dirty_bytes` | 0 | the same in bytes; less than two pages is EINVAL |
| `dirty_writeback_centisecs` | 500 | flusher period; 0 disables the periodic pass; a write wakes every flusher |
| `dirty_expire_centisecs` | 3000 | age at which the periodic pass writes an inode |

`/proc/vmstat` reports `nr_file_pages`, `nr_dirty`, `nr_writeback`,
`nr_dirtied`, `nr_written`, `nr_dirty_threshold` and
`nr_dirty_background_threshold`; `/proc/meminfo` reports `Dirty:` and
`Writeback:`.

**Mapped pages (`page_mkwrite` / `folio_mkclean`).** A folio of a hosted
mapping handed to a `MAP_SHARED` mapping (`FileMapping::mmap_frame(&folio,
anchor)`, `anchor` = `FileOps::mmap_backing_identity()`) is installed
writable only while it is dirty. The layer that owns user page tables
routes `narf_memory`'s shared-page write hooks to
`mapped_folio_write_enabled(phys)` (`Some(dirty)` for a tracked frame) and
`mapped_folio_write_fault(phys)` (the first store: dirties the folio and the
inode, then the PTE becomes writable), and installs
`install_mkclean_hook`, which `WritebackIter::next` calls after clearing a
mapped folio's dirty flag and before the filesystem reads its bytes: the
hook re-installs the page's PTEs read-only in every address space mapping
`(anchor, offset)`. A store after that faults and dirties the folio again,
so no store is lost and a page written once is written back once.

**Lock order.** `BackingDevInfo::list_lock` → `WbInode::i_lock` → the page
cache lock; `BackingDevInfo::work_lock` (queueing the flusher against
`unregister`, Linux `wb->work_lock`) is taken alone.
`BackingDevInfo::pass_lock` (an async `Mutex`, one writeback pass at a
time per device) is taken alone and may be held across `.await`, never
with any other writeback lock held. All the spinlocks are
`IrqSafeSpinLock`s, never held across `.await` or a filesystem callback. Nothing on the write path is shared between
superblocks: the bdi registry is taken only by `sync(2)`, reclaim's flusher
wake and (un)mount. The mapped-folio registry lock is taken alone.

**LINUX-GAPs.** One `bdi_writeback` per superblock (no cgroup writeback, no
memcg dirty domains); no lazytime (`I_DIRTY_TIME`), `laptop_mode`,
`strictlimit` or per-bdi `min_ratio`/`max_ratio`; writeback errors are
`AS_EIO`/`AS_ENOSPC` flags, not an `errseq_t` per open file; integrity
passes run in the caller instead of being queued to the flusher; a cyclic
`WritebackIter` walk runs to the end of the file and never wraps within a
pass; a store
through a mapping is not throttled in the fault and does not update mtime;
the per-task throttle state is a 256-slot table keyed by task id, not by
hash: each slot is owner-tagged (`TaskThrottle::owner`, task id + 1, 0 =
free) and claimed by CAS, so unrelated tasks never share throttle state —
a full table falls back to one shared overflow slot rather than
mis-throttling a live task. The per-CPU ratelimit state (`current` and
`prev` jiffies) is still shared, as in Linux.

### 3.8 Linux FUSE compatibility

`FuseConnection` implements the Linux FUSE 7.36 message transport used
by `/dev/fuse` and `virtiofs`. Each open of `/dev/fuse` owns one
connection; reads return exactly one complete request and writes match
replies by the non-zero `unique` identifier. Both are `MessageOps` of the
device, so every read and write call passes a message whole. As in
`fuse_dev_do_read`, a buffer below `FUSE_MIN_READ_BUFFER` (8192 bytes) or without room for a write of `max_write` bytes is `EINVAL`. A
request that is still longer than the buffer ends with `EIO`, or with `E2BIG`
for `SETXATTR`, and the read takes the next one; one that cannot be copied into
the buffer ends with `EIO`. One read takes at most 4096 queued forgets. As in
`fuse_dev_do_write` the header of an answer decides before the rest is copied:
`ENOENT` if no such request waits, and, by the `out_args` of the request, `EINVAL`
for an answer of the wrong length and `EIO` to the caller. LINUX-GAP: `splice(2)`
from `/dev/fuse` is `EINVAL`, and `splice(2)` into it does not keep a long answer in one piece.

`FUSE_DEV_IOC_CLONE` replaces a fresh `/dev/fuse` endpoint with another
daemon endpoint on the source fd's connection. Cloned endpoints share
request and reply queues, and closing one endpoint leaves the connection
live until the final daemon endpoint closes.

When `FUSE_PASSTHROUGH` is negotiated, `FUSE_DEV_IOC_BACKING_OPEN` and
`FUSE_DEV_IOC_BACKING_CLOSE` manage connection-scoped backing-file IDs.
An `OPEN` or `CREATE` reply carrying `FOPEN_PASSTHROUGH` and a live
`backing_id` routes file reads and writes directly to that backing file, unless
it has `FOPEN_DIRECT_IO` too;
metadata and lifecycle operations remain on the FUSE connection. As in
`fs/fuse/iomode.c` every file open on an inode with a backing has that one, and
none is open that uses the page cache: an open that the server answers
otherwise is `EIO`. Unknown
IDs, non-zero backing-map flags/padding, and passthrough without successful
capability negotiation are rejected.

Both ioctls need `CAP_SYS_ADMIN` in the initial user namespace. A backing is
an open regular file (`O_PATH` is `EBADF`, a directory `EISDIR`), and
`FuseConnection::register_backing` keeps the access mode of its descriptor: a
read or write that the descriptor would not allow is `EACCES` through every
FUSE file on that backing. Linux opens the backing again with the server's
credential instead.

`FileOps::fs_stack_depth` and `DirOps::fs_stack_depth` are Linux's
`s_stack_depth`: 0 for a filesystem that stores its files itself, the
negotiated `max_stack_depth` for a FUSE connection with passthrough, and one
more than its deepest layer for an overlay. Passthrough is negotiated only
with a `max_stack_depth` from 1 to 2 (`FILESYSTEM_MAX_STACK_DEPTH`), fixed by
the connection's first INIT, and not together with `FUSE_WRITEBACK_CACHE`; a backing on a filesystem stacked that deep
or deeper is `ELOOP`, so a file never backs itself.

Dropping an initialized `FuseFs` sends exactly one forced `FUSE_DESTROY`
request with an empty body, retires registered passthrough backings, and
does not retain an unobserved reply slot. Failed INIT and already-disconnected
connections do not send DESTROY. The shutdown of the last superblock ends the
connection without waiting for the server; only what the last use of a file left to
be written, or on its way, is brought to it first, with the release of that file, or
lost with the server.

Every `/dev/fuse` or direct `FuseFs` connection is represented at
`/sys/fs/fuse/connections/<id>`. Its `waiting` attribute reports queued plus
in-flight requests, and writing `abort` disconnects the daemon and completes
parked callers with `ENOTCONN`; with `FUSE_ABORT_ERROR` the daemon then reads
`ECONNABORTED` (`FsError::ConnectionAborted`) instead of `ENODEV`. Writable
`max_background` and
`congestion_threshold` attributes use Linux's defaults of 12 and 9, accept
16-bit unsigned limits, and reflect non-zero daemon values negotiated in
FUSE_INIT 7.13 or newer. The directory is removed when the connection object
is finally reclaimed.

Reply-bearing operations submitted from non-awaitable teardown paths are
tracked as background work. At most `max_background` such operations are
visible to the daemon at once; completions promote deferred operations in FIFO
order. `congestion_threshold` defines the connection's observable congestion
state, and `waiting` includes deferred background work. A background request may
name what follows its end, which gets the answer, the server's error, or
`ENOTCONN` when the connection ends.

A mount's requests wait for the end of its `FUSE_INIT`, unless their caller is
killed (`fuse_get_req`); after one that failed they are `ECONNREFUSED`.

With `FUSE_HAS_RESEND`, `FUSE_NOTIFY_RESEND` puts every request that the server
has read and not answered at the head of the queue again, the oldest first
(`fuse_resend`). The ID of such a request has `FUSE_UNIQUE_RESEND` (bit 63), and
only an answer with that ID counts from then on.

`FUSE_SUPPORTED_INIT_FLAGS` is what `FUSE_INIT` offers, including
`FUSE_HAS_IOCTL_DIR` and `FUSE_POSIX_ACL` (the latter forces
`default_permissions`, as in Linux). LINUX-GAP: it leaves out
`FUSE_EXPORT_SUPPORT`, `FUSE_NO_EXPORT_SUPPORT`, the three `FUSE_SPLICE_*`,
`FUSE_ALLOW_IDMAP`, `FUSE_OVER_IO_URING` (no io_uring) and those for DAX
(no virtiofs DAX window). Without `default_permissions` the server decides
at `FUSE_OPEN`/`FUSE_ACCESS`; the mode is not checked first. With
`FUSE_ASYNC_DIO` the pieces of a long direct read or write are submitted
together. `RWF_DSYNC`/`RWF_SYNC` appear as `O_DSYNC`/`O_SYNC` in
`fuse_write_in.flags`. Closing a mapping writes its dirty pages and waits
(`fuse_vma_close`); `INVAL_INODE` launders dirty pages before dropping them.

NARF advertises Linux's `FUSE_NO_OPEN_SUPPORT` and
`FUSE_NO_OPENDIR_SUPPORT` negotiation bits. An `ENOSYS` response to the first
`OPEN` or `OPENDIR` is cached for the connection; subsequent file and
directory operations use the implicit handle zero and omit the matching
`RELEASE` or `RELEASEDIR` request.

When `FUSE_REQUEST_TIMEOUT` is negotiated with a non-zero timeout, the value is
clamped to Linux's 15-second minimum and every subsequent request is
deadline-bound using the monotonic timer wheel. Those in the background are
looked at every 15 seconds, as Linux does with all of them. An
expired queued or in-flight request aborts the entire connection, retires all
queued transport work, and completes parked callers with a connection error,
matching Linux's connection-level timeout behavior.

- An empty blocking read parks in the syscall layer; a non-blocking
  read reports `EAGAIN`.
- A daemon buffer smaller than the next complete request reports
  `EINVAL` without consuming or truncating that request.
- A signal for the caller of any request, not only a lock, tells the daemon:
  `FUSE_INTERRUPT` names the request, its own ID is the request's with the low
  bit set (request IDs are even), it goes before every queued request, and it
  is sent once the daemon has the request. The caller keeps waiting
  until the daemon answers, usually with `EINTR`. The daemon need not answer
  the interrupt; `EAGAIN` queues it again and `ENOSYS` stops interrupts on the
  connection. A fatal signal takes back a request that the daemon has not read
  (`EINTR`), except `INIT`, `FLUSH`, `RELEASE`, `RELEASEDIR` and `DESTROY`; one
  that it has read is waited for (Linux `request_wait_answer`). The first wait
  is interruptible, so the hung-task detector does not report it.
- Dropping an unsent VFS future removes its queued request and reply
  slot. Dropping a request already delivered to the daemon queues
  `FUSE_INTERRUPT` unless a signal already did; late replies are ignored.
- Directory traffic uses `OPENDIR`, `READDIR`, and `RELEASEDIR`, which
  are distinct from regular-file `OPEN` and `RELEASE`.
- `open(2)` sends `FUSE_OPEN` after the checks of the mode and before `O_TRUNC`
  cuts the file off (`FileOps::open_file`). Every open has a handle of its own,
  with its `FOPEN_*` flags, and a `FUSE_RELEASE` with the flags that it has at its
  end. The request has the flags of the open less `O_CREAT`, `O_EXCL` and
  `O_NOCTTY`, and `O_TRUNC` only with `FUSE_ATOMIC_O_TRUNC`; then no `FUSE_SETATTR`
  for the size follows. An `execve(2)` adds `__FMODE_EXEC` (0x20). The kernel's own
  use of a file that nobody opened (the layers of an overlay) opens it when it is
  first read or written. Who keeps the inode of an open file, like a watch or an
  event that nobody has read, does not keep the server's file open
  (`FileOps::unopened`, `DirOps::unopened`, used by `HeldInode::of_file`).
- `DirOps::create_served` makes files and nodes with the mode that the caller
  gave: `FUSE_CREATE` with the flags of the open, `FUSE_TMPFILE`, `FUSE_MKNOD`. The
  umask is off the mode unless the server negotiated `FUSE_DONT_MASK`, and beside
  it in any case, as for `FUSE_MKDIR`. No `FUSE_SETATTR` follows. A server that
  answers `FUSE_CREATE` with `ENOSYS` gets `FUSE_MKNOD` from then on.
- `FUSE_CREATE`, `FUSE_TMPFILE`, `FUSE_MKNOD`, `FUSE_MKDIR` and `FUSE_SYMLINK` end
  with the extensions that `total_extlen` counts (`get_create_ext`): with
  `FUSE_SECURITY_CTX` a list of security contexts, always empty since no security
  module here labels files, and with `FUSE_CREATE_SUPP_GROUP` the group of the
  directory if that is one of the caller's supplementary groups
  (`FuseCallerProvider::in_group`).
- `FUSE_NOTIFY_INVAL_ENTRY` with `FUSE_EXPIRE_ONLY` has the name asked for again and
  keeps what it was until then.
- `FOPEN_NONSEEKABLE` and `FOPEN_STREAM` make lseek(2), pread(2) and the like
  `ESPIPE` (`FileOps::positioned`, and `DirOps::positioned` for lseek(2) on a
  directory); a stream has no position at all.
- `FUSE_SETATTR` names the open file that a change comes through (`FATTR_FH`), for
  a new size the owner of the caller's record locks, and times of this moment as
  such. With `FUSE_HANDLE_KILLPRIV_V2` it, `FUSE_OPEN` and `FUSE_WRITE` say when the
  set-user-ID and set-group-ID bits are to go; with that or `FUSE_HANDLE_KILLPRIV`
  the VFS does not change the mode for it (`FileOps::kills_suidgid`).
- The bridge supports lookup, getattr/setattr, create, mknod, mkdir,
  unlink, rmdir, same- and cross-directory rename/link, symlink, open, read,
  write, flush, fsync/fdatasync, extended attributes, access checks,
  readlink, statfs, readdir, release,
  forget, and initialization.
- Anonymous files use `FUSE_TMPFILE`; `linkat(AT_EMPTY_PATH)` materialises
  them with `FUSE_LINK` on the same connection. Cross-filesystem
  materialisation reports `EXDEV`.

`FsInstance::statfs` is the asynchronous filesystem-capacity interface.
Its `FsStat` result is translated to Linux `struct statfs`; FUSE mounts
source those values from `FUSE_STATFS`, while other filesystems retain
the conservative synthetic default.

`FileOps::flush` runs on descriptor close when `FileOps::has_flush` reports
an implementation hook, and `FileOps::fsync` backs Linux
`fsync(2)`/`fdatasync(2)`. `FileOps::fsync_range(start, end, data_only)` is
`vfs_fsync_range` over the inclusive byte range — what `O_SYNC`/`O_DSYNC`
and `RWF_SYNC`/`RWF_DSYNC` writes call for the bytes they wrote
(`generic_write_sync`) — and defaults to `fsync(data_only)`;
`FileOps::sync_file_range(start, end, flags)` backs `sync_file_range(2)`
and defaults to success (nothing is cached to write). FUSE files translate these to `FUSE_FLUSH` and
`FUSE_FSYNC`; non-FUSE implementations default to success and skip the
no-op future when they have no volatile backing state. Directory descriptors
forward the same operation through `DirOps`; FUSE opens a directory
handle, issues `FUSE_FSYNCDIR` with the data-only flag when requested,
and releases the handle.
`FileOps::syncfs` and `DirOps::syncfs` back Linux `syncfs(fd)`, which
validates the descriptor and flushes its backing filesystem. FUSE sends
`FUSE_SYNCFS` to the mount's root node with the Linux zeroed request body.
If the daemon replies `ENOSYS`, that call succeeds and the connection
suppresses subsequent `FUSE_SYNCFS` requests, matching Linux.

`DirOps::rename_to` and `DirOps::link_to` express atomic operations
between two directories of one filesystem. FUSE translates the target
directory inode into `fuse_rename_in.newdir` / the `FUSE_LINK` request
node and uses `FUSE_RENAME2` when Linux `RENAME_*` flags are present.
`DirOps::rename_whiteout` is `rename_to` with `RENAME_WHITEOUT`: the old name
becomes the character device 0/0 with mode 0, owned by the user and group that
the caller passes, in the same step as the move. memfs, devtmpfs, ext3/ext4 and
btrfs make it; FUSE asks its server for it (`FUSE_RENAME2`). An overlay refuses the
flag, as Linux does, and so does every filesystem that keeps the default.
`RENAME_EXCHANGE` is a flag of `rename_to`, which `DirOps::supports_exchange`
announces: memfs, devtmpfs, ext3/ext4, btrfs, exfat, minix, FUSE, and an overlay
whose upper has it.

devtmpfs renames as `shmem_rename2` does, within a directory and between two, the
nodes of programs and of the kernel. `DirOps::devtmpfs_dir` gives a rename the
other directory. One spinlock comes before the locks of two directories, so their
order does not matter, and a directory knows its parent, so none goes below
itself. What the drivers have at the two names is asked before the locks.
Operations spanning distinct connections or mounts report `EXDEV`.

`FileOps` and `DirOps` expose set/get/list/remove extended-attribute
operations. FUSE uses the Linux two-request size-probe convention for GETXATTR and
LISTXATTR, for files and directories, and preserves XATTR_CREATE/XATTR_REPLACE
flags. On a filesystem that answers `Unsupported`, as 9P does, setting one is
`EOPNOTSUPP`. LINUX-GAP: sysfs and devtmpfs answer that and still take
`trusted.*` and `security.*`, which the syscall layer keeps by path. It also
leaves `trusted.*` out of a list for a caller without CAP_SYS_ADMIN, on every
filesystem.
`simple_xattr` holds what Linux allows one inode where nothing else limits it:
`MAX_USER_XATTRS` (128) `user.*` attributes with `MAX_USER_XATTR_BYTES` (128 KiB)
of values, one more being `NoSpace` (`simple_xattr_set_limited`). They apply to
cgroupfs and to memfds. LINUX-GAP: Linux charges those of a memfd to the memory
cgroup instead, which counts no kernel memory here. A
mounted tmpfs charges attributes to its `nr_inodes=`.

`FileOps::access` carries Linux R_OK/W_OK/X_OK bits to filesystems that
perform daemon-side authorization. FUSE translates it to `FUSE_ACCESS`;
the syscall layer falls back to the inode owner/mode check only when the
filesystem reports that native access checks are unsupported.

`FileOps::get_lock` and `FileOps::set_lock` carry inclusive byte ranges,
lock owner IDs, type, and blocking intent. FUSE maps these to GETLK,
SETLK, and SETLKW with the daemon file handle; local filesystems retain
the kernel advisory-lock table fallback.

`FileOps::fallocate`, `seek`, and `copy_file_range_to` expose native
range operations. `FileOps::fallocate_modes` names the `FALLOC_FL_*` flags that
`fallocate` knows: the syscall layer answers any other with `EOPNOTSUPP` before
it changes anything of the file. FUSE maps these to FALLOCATE, LSEEK (for SEEK_DATA /
SEEK_HOLE), and COPY_FILE_RANGE when both files share one connection;
the syscall layer retains truncate/zero, generic seek, and buffered-copy
fallbacks for filesystems that return `Unsupported`.

`FileOps::ioctl_async` and `DirOps::ioctl_async` carry Linux
`_IOC`-described input and output buffers. Open-directory wrappers forward
the latter so filesystem-specific directory ioctls retain their inode context.
FUSE maps file ioctls to restricted `FUSE_IOCTL`,
copies no more than the encoded `_IOC_SIZE`, rejects oversized replies,
and rejects `FUSE_IOCTL_RETRY`; daemon-selected retry iovecs are reserved
for the separately privileged CUSE unrestricted-ioctl contract.

`DirOps::ioctl_new_dir_async` is `ioctl_async` for a request that makes a
directory (`BTRFS_IOC_SUBVOL_CREATE`, `_V2`). The syscall layer passes the owner
and the mode, and the filesystem stores them with the directory itself; an
ID-mapped mount translates the owner first (`EOVERFLOW` for one that it does not
map). The default ignores them and calls `ioctl_async`.

`DirOps::snapshot_async` receives a source directory already resolved from the
calling process's fd table. This keeps process-local descriptor lookup in the
syscall layer while allowing a filesystem to validate same-instance ancestry
and commit a native snapshot below the destination directory. The default is
`Unsupported`. `snapshot_with_quota_async` carries the same resolved source plus
filesystem-native hierarchical quota parents and the Linux-compatible five-word
limit record. Drivers without native quota inheritance return `Unsupported`
without creating the snapshot.

`FsError::QuotaExceeded` is the storage-independent hard-quota failure and maps
to Linux `EDQUOT`. It remains distinct from `FsError::NoSpace`/`ENOSPC`, so a
caller can distinguish policy exhaustion from exhausted backing storage.
`FsError::FileTooLarge` is a size past what the filesystem can represent
(`s_maxbytes`: `inode_newsize_ok`, `ext4_insert_range`) and maps to Linux
`EFBIG`, distinct from a malformed range (`InvalidData`/`EINVAL`).
`FsError::MessageTooLong` is a message that a device cannot pass on in one piece
and maps to Linux `EMSGSIZE`.
`FsError::ArgumentListTooLong` is a well-formed caller-supplied list or record
longer than the interface accepts and maps to Linux `E2BIG` (7 on every
architecture, `include/uapi/asm-generic/errno-base.h`) — for example an Xe
user-extension chain past `MAX_USER_EXTENSIONS`
(`xe_bo.c::gem_create_user_extensions`,
`xe_exec_queue.c::__exec_queue_user_extensions`). It stays distinct from
`InvalidData`/`EINVAL`, a malformed request. Every `FsError` → errno
translator in the syscall layer (the direct and relayed ioctl paths, open/
create, copy, unlink/rmdir/rename, xattr, metadata, mount, quota) and the
ALSA PCM translator pass it through as `E2BIG`; a FUSE daemon's `-E2BIG`
reply maps to it.
`FsError::OperationNotPermitted` represents an operation prohibited by object
state and maps to Linux `EPERM`; it remains distinct from access-mode or
credential denial (`PermissionDenied`/`EACCES`) and a read-only filesystem
(`ReadOnly`/`EROFS`). Memfd seal violations use this variant.
Device ioctl implementations may also return `BadAddress` (`EFAULT`),
`OutOfMemory` (`ENOMEM`), `NotImplemented` (`ENOSYS`), `AlreadyExists`
(`EEXIST`), and `ArgumentListTooLong` (`E2BIG`). These remain distinct from `InvalidData` (`EINVAL`) and
`Unsupported`, whose direct-ioctl meaning is an unknown command (`ENOTTY`), so
Linux UAPI error precedence survives the `FileOps` boundary.

`FileOps::drm_prime_export_file(handle)` and
`FileOps::drm_prime_import_file(dma_buf)` are the type-erased VFS handoff for
per-open DRM GEM namespaces. The syscall layer owns descriptor allocation;
the DRM file owns handle lookup/import and may recover its driver-specific
dma-buf through `FileOps::as_any`. An export of a handle the open does not hold
is `NotFound` (`ENOENT`), as is one from a file without an implementation.

`FileOps::drm_execbuf_fence()` hands the descriptor-owning syscall layer the
exact driver-owned completion object from the calling task's successful DRM
EXECBUFFER. `DrmFence` supplies readiness, bounded wait, and an optional
ordered-context key; `drm_execbuf_context(ring_idx)` supplies the matching key
for a new submission so a same-ring input fence can rely on queue ordering
without a synchronous wait. Drivers that do not produce device fences return
`None` and retain the pre-signalled compatibility behavior. `DrmFence` also
carries Linux `dma_fence` identity for `SYNC_IOC_FILE_INFO` and merging:
`seqno` (ordering within `context`), `driver_name`/`timeline_name`, and the
signal `timestamp_ns` when the driver records one.

`DrmFence::status()` is zero while pending, one after success, or a negative
errno after terminal failure. Its default preserves existing fence behavior;
native asynchronous KMS fences override it. Terminal errors are signalled
for poll/wait purposes and remain errors in per-leaf SYNC_IOC_FILE_INFO.
Poll and count-only FILE_INFO use the aggregate fence status: pending until
every leaf terminates, then the first negative status or success. Detailed
FILE_INFO follows Linux's ordered leaf iteration: the first nonpositive leaf
status wins, so an error preceding a pending leaf is visible before aggregate
readiness; a preceding pending leaf keeps detailed status zero. A completed
failed display transaction never becomes a successful fence by elapsed time.

`DrmFence::is_submit_ready()` defaults to `is_signalled()`, so foreign
sync_file leaves require completion for i915 EXEC_FENCE_SUBMIT. Native Intel
fences may report the earlier scheduling-enable acknowledgement or a terminal
result, including reset before submission. This optional milestone does not
change poll, bounded wait, reservation/CPU-access ordering or reclamation.
syncobj imports/exports preserve the original native leaf and its milestone.

`IoctlContext::read_u64_acquire` / `write_u64_release` provide aligned atomic
user-fence access with fault containment. Their default is `Unsupported`;
implementations must not replace them with potentially torn byte copies.
The syscall boundary validates the user range and calls the architecture's
guarded qword primitive while the caller's address space is active.

`IoctlContext::pin_user_pages` gives drivers GUP-style snapshot pins of the
caller's resident pages without exposing its address space. The syscall
boundary checks each page's range and region permissions (unreadable or
unmapped `BadAddress`, a write pin of a read-only mapping
`OperationNotPermitted`). It faults lazy pages through a guarded read and pins
through `AddressSpace::pin_user_page`, or `pin_user_page_for_write`, which
pins the page only while the caller may write it. Both give the caller a copy
of its own of a page that fork or KSM shares, and refuse device/PFN mappings. Failure releases every pin. Pins never move
on a later remap or COW split.

`dma_buf` is the generic dma-buf core, mirroring Linux `drivers/dma-buf/`.
`dma_buf::dma_buf_inode() -> InodeId` numbers a new dma-buf file, and
`dma_buf::is_dma_buf_file(&dyn FileOps) -> bool` recognises one by it: every
exporter's `FileOps::inode_attrs` returns such an inode.
`FileOps::dma_buf_vmap() -> Option<FsFuture<Arc<dyn DmaBufVmap>>>` is
`dma_buf_ops.vmap`: `DmaBufVmap::write(offset, data)` stores into the buffer,
wherever its exporter keeps it, until the mapping is dropped. The default,
`None`, is for an exporter whose buffer is the RAM that `mmap_backing` returns.
The importer is another driver, in another domain. An exporter with an instance
domain passes the future through `ioctl_domain::scope_vmap(domain, future)`: the
mapping it gives out has a shared header, and each `write` and the drop enter
the exporter's domain. Data in the importer's own memory is copied through a
shared buffer of at most 16 KiB on the way.

An exporter owns one `DmaBufObject` per underlying buffer, shared by every fd
and handle naming that buffer, and forwards `FileOps::ioctl_user` to
`dma_buf_ioctl`, which implements `DMA_BUF_IOCTL_SYNC` (START waits,
interruptibly, on the fences of `dma_resv_usage_rw(write)`; END is a no-op
for NARF's coherent exporters), `DMA_BUF_SET_NAME_A/_B` (`strndup_user` with
`DMA_BUF_NAME_LEN`), `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` and
`DMA_BUF_IOCTL_IMPORT_SYNC_FILE` with Linux's flag checks and errno order;
anything else is `ENOTTY`. `DmaResv` follows `dma_resv_add_fence`
(same-context replacement, signalled-fence reuse) and `dma_resv_get_fences`
(unsignalled fences with usage ≤ the query). Immutable fence context/sequence
metadata is captured before reservation locking. `snapshot()` retains one
addition generation and polls every captured fence after dropping that lock.
A driver may then check `has_fences(usage)` outside its admission lock and
`is_current()` under it before CPU access or implicit GPU admission. All
reservation writers on that exporter must share the same admission lock.
`add_prepared(snapshot, batch)` publishes pre-captured identities without
foreign callbacks. A stale snapshot can prune only its already-terminal
entries; it never discards later work. It returns `DmaResvRetired`, whose final
references must be dropped after the admission lock. Retain snapshots and
prepared inputs until that lock is dropped too. Empty batches change nothing.
This also avoids foreign destructor callbacks while either lock is held.
`DmaBufObject::poll_readiness` is Linux `dma_buf_poll`: `POLL_IN` once no
fence of `dma_resv_usage_rw(false)` is pending, `POLL_OUT` once none of
`dma_resv_usage_rw(true)` is. For each event that is not ready it adds one
callback (`dma_buf_poll_add_cb`, at most one in flight per event) on the
first pending fence; the callback wakes the buffer's wait queue when the
fence signals, through the fence's completion hint or, for a fence without
one, a 1 ms recheck. Exporter files forward `FileOps::poll_readiness`,
`arm_readiness`, `arm_readiness_persistent` and `disarm_readiness` to it.
A dynamic importer (Linux `dma_buf_dynamic_attach` with `importer_ops`)
registers its `DmaBufAttachOps` weakly with `attach_dynamic` and leaves with
`detach_dynamic`; the exporter calls `invalidate_mappings` before it moves
the backing store (`dma_buf_invalidate_mappings`), and each importer drops
its mappings and maps again before further DMA. Callbacks run after the
attachment list lock is released and must not block. Static importers
register nothing and keep the exporter's pin-on-map.
An exporter that prepares its buffer for CPU access (Linux
`dma_buf_ops.begin_cpu_access`) implements `DmaBufCpuAccess`; its file's
`DMA_BUF_IOCTL_SYNC` START awaits it with the `DmaDataDirection` the SYNC
flags give (`READ` is `FromDevice`, `WRITE` `ToDevice`, both
`Bidirectional`), with no dma-buf lock held, and fails with its error. It
may do GPU work, and a second call on a prepared buffer must be cheap, as a
parked SYNC re-executes. The Intel exporter migrates a VRAM export to system
memory for CPU reads (`xe_dma_buf_begin_cpu_access`) after its fence wait.
Exporters without the hook use `dma_buf_ioctl` unchanged.

sync_file fds belong to the syscall layer: `IoctlContext::sync_file_fences` is `sync_file_get_fence` +
`dma_fence_unwrap` (`None` for a bad fd or a non-sync_file), and
`install_sync_file` reserves an `O_CLOEXEC` descriptor (`NoDescriptor` =
`EMFILE`), builds `dma_resv_get_singleton`'s result (stub, the fence, or a
`dma_fence_array`), lets `report` copy the number out, and installs only on
success. `restart_after(repoll_ns)` is `-ERESTARTSYS`: for a user task it
arranges a park and re-execution of the ioctl (the driver then returns
`WouldBlock` with no side effect), so a signal over the wait restarts it
under `SA_RESTART` and completes it with `EINTR` otherwise; it returns
`false` only without an executor (kernel tests), which wait synchronously.

FUSE file handles register `POLL` once with a stable kernel handle and
cache the daemon's `revents`. `FUSE_NOTIFY_POLL` invalidates that
registration so the next readiness query re-polls the daemon. Poll
requests never leave ordinary reply slots behind.

`FUSE_INIT` is queued before mount(2) returns (`FuseFs::send_init`, Linux
`fuse_send_init`), so it is the first request the daemon reads, and its header
names no caller; a task on any CPU waits for the answer
(`FuseFs::process_init_reply`).
`FUSE_INIT` uses the Linux 7.45 64-byte extended request/reply layout. The
client advertises only implemented protocol features, accepts compatible
short legacy replies by zero-extending them, intersects daemon flags with
that set, and records the negotiated minor version and write limit on the
connection. Major versions other than 7 and protocol minors before 7.5
are rejected. A failed, malformed, disconnected, or timed-out INIT aborts
the mount instead of publishing a partially initialized filesystem.
Protocol 7.45 peers use `FUSE_COPY_FILE_RANGE_64` so successful copies
can report byte counts beyond `u32`; older peers retain the original
reply shape.
`FileOps::statx_async` preserves the daemon's `FUSE_STATX` mask, birth
time, attributes, ownership, device numbers, and nanosecond timestamps;
malformed timestamps are rejected.
`FileOps::bmap` forwards logical-block translation through `FUSE_BMAP`.
`setup_mapping` and `remove_mappings` implement virtiofs DAX window
management through `FUSE_SETUPMAPPING` and batched `FUSE_REMOVEMAPPING`;
requests must be 4 KiB aligned, use only READ/WRITE flags, and respect
Linux's one-page removal-entry limit.
FUSE writes are split into requests no larger than the negotiated
`max_write`; each request advances the file offset, an oversized daemon
reply is rejected as invalid data, and a short reply ends the write with
the accumulated byte count.
When `FUSE_MAX_PAGES` is negotiated, reads and writes are also bounded by
the daemon's `max_pages` in 4 KiB pages. Large reads advance their offset
across requests, stop on a short reply, and reject replies larger than
the requested chunk.

Every request header is stamped with the calling task's translated
filesystem uid/gid and visible process id through a boot-installed
request-context provider. Kernel-only callers retain the zero-valued
fallback when no userspace provider is installed.

A node that an open file, a directory in use or the root refers to has one
inode per connection (`FuseInode`, Linux's `struct fuse_inode`), which goes
with the last of them. The inode has the file's size, as the daemon said it
last or a write extended it, and a page cache (`FileMapping`, charged and
reclaimed like any other). A daemon's notification about any other node is
`ENOENT`.

- `STORE` puts data into the page cache and extends the file (`fuse_notify_store`).
  A page that is not there gets there only whole, or from its start to the end of
  the file. The answer to a `READ` of the page that is with the daemon then is void.
- A read goes through the page cache, unless the open has `FOPEN_DIRECT_IO` or
  `O_DIRECT`; those send the lock owner with `FUSE_READ`. What is missing is asked for
  in whole pages, up to `max_pages` and the mount's `max_read` at once. With
  `FUSE_AUTO_INVAL_DATA` a read first has the attributes brought up to date if they do
  not hold any more, and otherwise only one past the end. An answer that ends early
  ends the file there (`fuse_short_read`), unless the size is newer than the request.
- `FileOps::read_ahead_pages` (`max_readahead` of the `FUSE_INIT`, at most 128 KiB) and
  `FileOps::read_ahead` let the syscall layer keep the read-ahead state of the open
  file and say before a read what to get beside it. With `FUSE_ASYNC_READ` those
  requests go on in the background, at most `max_background` of them, and from
  `congestion_threshold` on only those that the read itself needs. A page that one of
  them did not bring is asked for again by whoever reads it, and gives the error then.
  `PageFills` has the pages of a request in the page cache as being filled, so that
  another reader waits and an invalidation makes the answer void.
- `RETRIEVE` answers with a one-way `FUSE_NOTIFY_REPLY` that carries what the page
  cache has from the offset on, within the file, `max_write` and `max_pages`. It is
  `ENOMEM` while the data of one request by Linux's default (32 pages) waits to be
  read, and `ENODEV` once the connection has ended.
- A write goes to the daemon before write(2) returns, up to `max_write` and `max_pages`
  at once, or page by page without `FUSE_BIG_WRITES` (`fuse_perform_write`). The page
  cache then has the pages that were written whole and those that it had before; a
  reader of any page of the write waits for its end. What the daemon did not take goes
  from the page cache. `FOPEN_DIRECT_IO` and `O_DIRECT` writes bypass it, name the owner
  of the caller's record locks, and leave nothing of their range there.
- `mmap(2)` shows the pages of the page cache. A store through a shared mapping makes
  its page dirty, and the flusher, fsync(2), close(2) and whatever goes around the page
  cache bring such pages to the daemon: `FUSE_WRITE` with `FUSE_WRITE_CACHE`, as many
  successive pages as a request takes and no further than the file goes, in the
  background and without a caller's ids (`fuse_writepages`). Where there
  is no memory for such a request the pages go in smaller ones, and stay dirty if there is
  none for one page. The flusher leaves a
  congested daemon alone, and sync(2) and syncfs(2) start the writes and do not wait for
  the daemon. An error is for the next fsync(2) or close(2) (`FileOps::flush`, which goes
  on after the first `ENOSYS` to `FUSE_FLUSH` while something is owed). `FUSE_FSYNC` comes
  after the data; its first `ENOSYS` is success from then on. A page that is dirty or on
  its way outlasts an invalidation; a new size waits for those on their way.
  `FileMapping::invalidate_range` and `truncate_range` take pages from user mappings too
  (`page_cache::install_unmap_hook`). A page outside the cache is not put into a mapping
  (`FileMapping::mmap_cached_frame`) and takes no store through one: the fault unmaps it
  (`page_cache::unmap_left_pages`), and the access is made again on the one the file has then.
- With `FUSE_WRITEBACK_CACHE` a write(2) ends in the page cache, but for one that takes
  the set-user-ID bit off with `FUSE_HANDLE_KILLPRIV_V2`; a page that is written in part
  is read first unless it is past the end. The size, `mtime` and `ctime` of a regular file
  are the kernel's then, by the daemon's `time_gran`, and no answer changes them but that
  to a new size. The daemon gets the times with a `FUSE_SETATTR` of their own, and has
  all data and times before a mode, an owner or times change and before it cuts the file
  off itself. An answer that ends early is a hole. A mount's dirty pages are at most 1% of
  the dirty threshold, or one request; a writer waits there until the daemon took some or
  a fatal signal comes.
- With `FOPEN_DIRECT_IO` a shared mapping is `ENODEV`, or with
  `FUSE_DIRECT_IO_ALLOW_MMAP` through the page cache, which the open file then uses. A
  passthrough file is mapped as its backing, and nothing else maps an inode that has one.
- What changes a file does so alone (`inode_lock`). Only `FOPEN_DIRECT_IO` writes go on
  side by side, with `FOPEN_PARALLEL_DIRECT_WRITES`, inside the file, without
  `O_APPEND`, and while no open file uses the page cache; one that will waits for them.
- An operation that the daemon need not have (extended attributes, fallocate, lseek,
  copy_file_range) is not sent again after its first `ENOSYS`.
- Pages go with `INVAL_INODE` over their range, with a copy or a punched hole that
  touches them, whenever the daemon reports another size, and with
  an open whose reply lacks `FOPEN_KEEP_CACHE`. With `FUSE_AUTO_INVAL_DATA` another
  `mtime` drops them too; with `FUSE_EXPLICIT_INVAL_DATA` another size drops only the
  page with the end and those after it. An open with `FOPEN_DIRECT_IO` or a passthrough
  backing does not use them.
- An attribute reply that was asked for before a later change of the size does not
  count (`fuse_inode::attr_version`); the reply to a `SETATTR` always does.
- Attributes hold for the time that came with them (`attr_valid`), for all that refers
  to the inode, less what is known to have changed: a write makes size and times out of
  date, a name made or removed those of the directory. `FileOps::refresh_attrs` and
  `DirOps::refresh_attrs` send a `GETATTR` before stat(2) shows attributes that do not
  hold (`fuse_update_get_attr`), with statx(2)'s `AT_STATX_FORCE_SYNC` always and with
  `AT_STATX_DONT_SYNC` never; the VFS does the same before it checks a mode under
  `default_permissions`. Impossible attributes, or those of another type of node, are
  `EIO` and make the inode unusable (`fuse_make_bad`).
- A name holds for its `entry_valid`, and one that is not there for that of an answer
  with node 0. Names are kept without a per-connection cap and shed by a
  shrinker under memory pressure, least recently used first. One that no longer holds is asked for again, and its node stays what it was if
  the server says so. An answer that was on its way when a name was invalidated, made or
  removed is used, but not kept.
- A node id that comes back with another generation or type gets a new inode, and a
  daemon sees the `FORGET` of a node, with the number of answers that named it, only once
  the inode is gone. A `LOOKUP` answered with node 0 is `ENOENT`.
- `INVAL_INODE` also puts the attributes out of date.
- `INVAL_ENTRY` and `DELETE` check the message and the parent (`ENOTDIR` if it is no
  directory), and drop the name; the answer is `ENOENT` for one that is not kept, and for
  a `DELETE` whose node has not that name. `PRUNE` drops the names of its nodes, and with
  `INC_EPOCH` no name holds that was known before.

A read or write of a `/dev/fuse` on which nothing was mounted yet is `EPERM`, and a
read is `ENODEV` once the connection has ended; `poll` reports `POLLERR` for both.
`max_pages` is at most 256 (`fuse_max_pages_limit`).

`open(2)` of a directory sends `OPENDIR` (`DirOps::open_dir`), and an open that cannot
have a handle of its own opens one for each use. When the daemon negotiates
`DO_READDIRPLUS`, directory enumeration uses `READDIRPLUS`, with `READDIRPLUS_AUTO` only
at the start and after names in the directory were looked up. The names and attributes
that come with it are kept as those of a `LOOKUP` are, and an entry that is not valid is
answered with a `FORGET`. Without the capability it is `READDIR`. A name with a `/` or
too long is `EIO`.

With `FOPEN_CACHE_DIR` a listing that was read to its end is served from the page cache
of the directory, until its `mtime` is another, a name in it is made or removed here, its
pages go, or an open comes without `FOPEN_KEEP_CACHE` (`fuse_readdir_cached`). With
`FUSE_CACHE_SYMLINKS` the target of a symlink is kept there too. A daemon without
`FUSE_PARALLEL_DIROPS` gets one `LOOKUP` or `READDIR` of a directory at a time.

Pending inode lookup releases are coalesced into Linux `BATCH_FORGET`
messages when the daemon reads its queue. Coalescing respects the daemon
buffer size, preserves each `(nodeid, nlookup)` pair, and never creates a
reply slot because forget operations are one-way.

Wire structures in `filesystem::fuse` are `#[repr(C)]` shapes matching
Linux UAPI field order and width. Malformed or short replies fail with
`FsError::InvalidData`; a disconnected daemon fails pending requests
without leaving callers parked indefinitely.
FUSE reply slots retain the awaiting task's waker. Daemon reply and connection
disconnect atomically publish a terminal reply, take that waker, and wake it;
request cancellation removes the slot and its registration.

### 3.9 Linux synthetic filesystem projections

On x86 CPUs advertising L3 CAT, `/sys/fs/resctrl` is the mount point for
`mount -t resctrl resctrl /sys/fs/resctrl`. The filesystem magic is
`0x7655821`. The root and its control groups expose `schemata` and `tasks`.
The root also exposes `info/L3/{cbm_mask,min_cbm_bits,num_closids,shareable_bits,sparse_masks}`.
The Linux ABI control operations and recovery behavior are specified in
`userspace/specification/spec.md` §3.

With `linux-compat`, sysfs exposes only interfaces backed by a NARF authority.
The built-in thermal and hwmon providers create class directories only.
Real sensor/thermal drivers own their device nodes and live attributes;
provider refresh never creates a fallback acpitz temperature or overwrites a
driver reading. Without a discovered sensor, no temperature device is exposed.
Sound cards and PCM/control endpoints are projected by the sound-card registry
under `/sys/devices`, with class and character-device discovery symlinks,
writable uevents, and physical PCI parent links where applicable. Registry
teardown removes these links and the canonical card subtree; `Kobject::remove_symlink`
supports discovery-link removal alongside `remove_child`.
Each whole disk has a canonical kobject under the device it hangs off, which
its driver names before registering it (`sysfs::block_host`): an NVMe
namespace under its controller, `<pci>/nvme/nvme<C>/<disk>`
(`publish_nvme_controller`; the controller is also `/sys/class/nvme/nvme<C>`
with `dev`, `model`, `serial`, `firmware_rev`, `cntlid`, `transport`,
`address` and a live `state`); a virtio-blk disk under its virtio device,
`<pci>/virtio<N>/block/<disk>` (`device`, `vendor`, `features`, `status`,
`modalias`, bus `virtio`); a SATA disk under libata's SCSI shape,
`<pci>/ata<P>/host<H>/target<H>:0:0/<H>:0:0:0/block/<disk>` (the SCSI device
carries `vendor`, `model`, `rev` and `type` from `ata_scsiop_inq_std`;
`/sys/class/ata_port/ata<P>/port_no` and `/sys/class/scsi_host/host<H>/proc_name`
serve udev `path_id` and lsblk `TRAN`). Such a disk's `device` link names
that parent. Disks no driver places (device-mapper, decrypted views, test and
USB disks) keep `/sys/devices/virtual/block/<disk>`. Every link is the
relative path kernfs writes (`kernfs_get_target_path`).
Numbered partitions with a registered parent appear beneath that disk.
`/sys/block` links to disks, and `/sys/class/block` links to disks and partitions. Each view provides a Linux `stat` file with the same 17
counters as `/proc/diskstats`, including 512-byte sectors and milliseconds
spent doing I/O. Device numbers match devfs, numbered partitions expose
`partition`, and whole disks report flush completions. Block `add` uevents and `/sys/dev/block/<major>:<minor>`
links name the canonical device kobject, so systemd-udevd can construct an
`sd_device`, apply filesystem-identification rules, and satisfy fstab UUID
mount dependencies. Partition events with a discovered filesystem UUID carry
both the existing `DEVLINKS=/dev/disk/by-uuid/<uuid>` path and the matching
`SYSTEMD_ALIAS`; systemd device units are driven by the udev database rather
than by probing whether the devfs symlink resolves.
Every whole disk's `queue/` carries the `blk-sysfs.c` limits computed live from
the device's logical block size, `BlockTopology`, write-cache capabilities and
submission-queue limits (`hw_sector_size`, `physical_block_size`,
`minimum_io_size`, `optimal_io_size`, `max_hw_sectors_kb`, `max_segments`,
`max_segment_size`, `discard_granularity`, `discard_max_hw_bytes`,
`write_zeroes_max_bytes`, `fua`, `zoned`, `dax`, `chunk_sectors`) and the
writable knobs `max_sectors_kb`, `discard_max_bytes`, `read_ahead_kb`,
`nr_requests`, `write_cache`, `rotational`, `add_random`, `iostats`,
`stable_writes`, `nomerges`, `rq_affinity` and `io_poll`, validated as Linux
validates them. They read and write the disk's `narf_block::QueueKnobs`
(block §3.8), shared with its partitions, and take effect there: request
and discard splitting, write-through, tag depth, merging, iostats,
add_random and rotational (which btrfs turns into `ssd`). `scheduler`
(`elv_iosched_show`: `none [mq-deadline] `) chooses between mq-deadline and
none (block §3.3), any other name is `EINVAL`; a disk without a queue shows
`none` and ignores a store. While it is mq-deadline, `iosched/` holds
`read_expire`, `write_expire`, `writes_starved`, `front_merges`,
`async_depth`, `fifo_batch` and `prio_aging_expire`. `read_ahead_kb`
sizes the on-demand read-ahead of files on the disk: a description's
`file_ra_state` (`userspace/src/fd/readahead.rs`, `page_cache_sync_ra` /
`page_cache_async_ra`) takes `ra_pages` from it on first use, and
`posix_fadvise` NORMAL / RANDOM / SEQUENTIAL / WILLNEED and `readahead(2)`
act on that state as `generic_fadvise` does. A filesystem that reads ahead itself
has its own limit (`FileOps::read_ahead_pages`, §3.8). `rq_affinity` picks the
completion CPU (`block/` §3). `stable_writes` and `io_poll` are reported
only. A disk whose device has an inline encryption profile (block §3.9) also
gets `queue/crypto/` (`blk-crypto-sysfs.c`): `max_dun_bits`, `num_keyslots`,
`raw_keys` / `hw_wrapped_keys` for the supported key types, and
`modes/<mode name>` with the data unit size bitmask of each supported mode.
Disks also expose `inflight`, `alignment_offset`,
`discard_alignment`, `capability`, `range`, `ext_range`, `hidden`, `diskseq`
(the registry `DiskId`), `events`, `events_async` and `events_poll_msecs`;
partitions expose `start`, `inflight` and their own `alignment_offset` /
`discard_alignment`, and have no `queue/` or `removable` (Linux `part_attrs`;
the queue kobject is the gendisk's).
The owner-readable `/proc/<pid>/task/<tid>/io` exposes the selected thread's
seven Linux I/O counters. The numeric nonleader alias and `thread-self/io`
use the same thread accounting. The owner-readable `/proc/<pid>/io` sums
live and released threads plus reaped children. Both views require ptrace
read access with filesystem credentials and bind to the task instance.
The task layer supplies `procfs::ProcessIo`. Read and
write syscall counts include completed errors. `read_bytes` counts the block
reads that the process submits, and `write_bytes` the pages that it dirties,
whoever writes them back (`stats::account_write`: the page cache, btrfs, and
the filesystems and block device nodes that write through). FUSE writes and 9p
transfers count too. Cached reads and memory files do not. Kernel-originated
background I/O appears in disk totals, and `cancelled_write_bytes` counts the
dirty page-cache bytes the process caused to never reach disk by truncating
or evicting them before writeback, per folio at page granularity. Truncate
and punch callers normally write back first, so it fires only for pages
dirtied after the writeback or dropped at inode eviction without a sync.

Network devices have canonical kobjects below `/sys/devices`: a PCI-backed
interface lives at `/sys/devices/pci<segment>:<bus>/<BDF>/net/<dev>`, with
matching PCI identity, driver, and `/sys/bus/pci/devices` links, while only a
parentless interface such as `lo` lives below `/sys/devices/virtual/net`.
Every PCIe function in the authoritative `bus` registry has that canonical
PCI parent regardless of whether a network, graphics, or storage driver binds
it. Its `/sys/bus/pci/devices/<BDF>` discovery link resolves to the same
kobject, and its read-only `config` binary attribute reads the live 4 KiB ECAM
window at the caller's offset. The projection never invents a config header or
a PCI location: a missing ECAM mapping yields no bytes rather than fabricated
values.
Each PCI parent also carries the files `pciutils` reads for `lspci -k` and
`lspci -v`: `modalias` (the `pci:v…d…sv…sd…bc…sc…i…` string, the same
value the `uevent` attribute's `MODALIAS=` key carries), `irq` (the
first MSI vector while MSI is enabled, else the interrupt-line byte as a
decimal number), and `resource` (`0x%016llx` `start end flags` lines in
Linux `resource_show` format: six BAR slots, the expansion ROM and six SR-IOV
VF BAR slots, 13 lines, plus four bridge windows, 17 lines, on a function
with a subordinate bus; BAR flags as `decode_bar` builds them). VF BAR lines
print as unassigned (NARF sizes VF BARs only when a driver enables SR-IOV).
Bridge windows are read once from the base / limit registers as
`pci_read_bridge_io` / `_mmio` / `_mmio_pref` read them, without Linux's
write test for an optional window, and a disabled window or one at bus
address 0 prints as zeros. BARs are sized once, at the first populate of a
function no driver owns, with the bus crate's sizing ritual and only the
BARs the header type has (two on a bridge, one on CardBus); a function
first published while bound shows the sizing its driver did. The ROM line
is the bus crate's enumeration-time record. An unimplemented,
unprogrammed, or unsizable BAR prints as all zeros, as Linux prints an
unassigned BAR, and an unmapped config window yields all zeros without
ever entering the sizing ritual. A driver binding is published
generically, for every driver — not only the net bridge — as
`/sys/bus/pci/drivers/<driver>/` with one symlink per bound device
plus the device's `driver` symlink (the link `lspci -k` reads as
"Kernel driver in use"). Early population runs before `Stage::Device`
probing binds anything, so the binding projection is re-published from
a `Stage::Late` initcall (`sysfs-pci-driver-bindings`) and again at the
end of every `populate_pci_devices` run; both are idempotent. No
`numa_node` file is published: no per-device NUMA mapping exists.
A wakeup-capable function gets Linux's `pm_wakeup_attr_group` in its
`power/` directory (`pm_wakeup_attr_group(kobj, device, capable)`):
`wakeup` (read-write, `bus/` §3.16) and `wakeup_count`,
`wakeup_active_count`, `wakeup_abort_count` (which, as in Linux, shows
`wakeup_count`), `wakeup_expire_count`, `wakeup_active`,
`wakeup_total_time_ms`, `wakeup_max_time_ms`, `wakeup_last_time_ms`, each an
empty line without a wakeup source. `populate_pci_devices` installs the bus
hook that merges or removes the group when the capability changes later
(`kobject_remove_attr` removes a text attribute).
Crates above this one extend each function's node through
`install_pci_function_hook(fn(&Arc<Kobject>, BusDevice))`: every populate
runs the hooks per function, and a hook installed later runs once for every
function already published. `power/` installs the runtime-PM group this way
(power §3.5: `runtime_status`, `control`, `autosuspend_delay_ms`, …).
The rest of Linux's per-function files come from `sysfs/pci_dev.rs`, each
formatted from `bus/` §3.20 state and visible under Linux's rule:
`revision`, `local_cpus` / `local_cpulist` (the online mask, as for a
device without a NUMA node), `boot_vga` (VGA class), the four link files
(PCI Express), `secondary_bus_number` / `subordinate_bus_number` /
`reset_subordinate` (bridges; the last 0200, `CAP_SYS_ADMIN` then
`kstrtoul` base 0, nonzero runs `pci_bus_reset::reset_bridge`),
`msi_irqs/<irq>` (`msi` / `msix`, present while vectors exist, kept current
by an `irq_desc` hook), `label` / `acpi_index` (ACPI `_DSM` device name)
or `label` / `index` (SMBIOS type 41), the `iommu_group` link, `enable`,
`reset` / `reset_method` (when a method exists), `remove` (0220), `rescan`,
`driver_override`, `rom` and `resource<N>` / `resource<N>_wc` (0600 binary
files) and the `aer_dev_*` / `aer_rootport_total_*` counters. Write-only
files refuse reads. `pub mod sysfs::bin_ops` gives a binary attribute
fallible `read`, `write` and a per-mapping `mmap` window
(`sysfs_kf_bin_{read,write,mmap}` clamping: reads end at the size, writes at
or past it are `-EFBIG`, a mapping must fit the window's pages). A memory
BAR maps uncached or, for `_wc`, write-combined, and is refused (`-EINVAL`)
while a driver is bound, as `CONFIG_IO_STRICT_DEVMEM` refuses busy regions;
its `read` / `write` are `-EIO`; an I/O BAR is 1-, 2- or 4-byte port access
on x86 (`-ENXIO` without port I/O). `sysfs/pci_bus.rs` publishes
`/sys/bus/pci/{rescan,drivers_probe,drivers_autoprobe}` (the last is
`drivers_autoprobe_show` / `_store`: `%d\n`, 0644, a first byte of '0'
turns it off), `/sys/bus/pci/slots/<name>/`,
`/sys/bus/pci/drivers/<drv>/{bind,unbind,new_id,remove_id}` for every
registered driver and `/sys/kernel/iommu_groups/<n>/{devices/,type,
reserved_regions}` (the directory is empty while no IOMMU translates), and
follows the bus crate's events: a rescanned function alone is populated
and announced (`add`), a removed one announced (`remove`) and unpublished
with its links, and bind / unbind update the `driver` links and announce
`bind` (with `DRIVER=`) / `unbind` (without `DRIVER=` or `MODALIAS=`,
`zap_modalias_env`) — `uevent::UeventAction::{Bind, Unbind}`, Linux
`KOBJ_BIND` / `KOBJ_UNBIND`, which a `uevent` write also names, as it does `Online`
and `Offline` (`KOBJ_ONLINE`, `KOBJ_OFFLINE`, sent when a CPU comes and goes). Bind,
unbind, driver-set and MSI-vector changes arrive from driver paths
(possibly under a driver's spinlock), so they are queued and applied in
order by a `system_wq` work, by every PCI sysfs write once its bus
operation returns, and before an add or remove; add and remove come from
rescan / remove outside any probe and are applied inline, so a re-added
function is populated before a driver can bind it. The ACPI owner
(`power/`) installs `sysfs::pci_dev::firmware_attrs` as a PCI function hook
once ACPI companions resolve, which republishes the companion-dependent
files. `sysfs::acpi_bus::publish_acpi_devices(Vec<AcpiSysfsDevice>)` takes
the ACPI device objects the namespace scan recorded (parents first) and
publishes `/sys/devices/LNXSYSTM:00/…` and `/sys/bus/acpi/{devices,drivers}`
with `device_sysfs.c`'s files and visibility (`path`, `hid`, `cid`,
`modalias`, `description`, `adr`, `uid`, `sun`, `hrv`, `status`, `eject`,
`power_state`, `uevent`) and the `power_resources_<D0..D3hot,wakeup>`
groups; a provider republishes it. Values are the recorded ones
(LINUX-GAP: `status` does not re-run `_STA`; `real_power_state` is absent).
`acpi_bind_one(dev, handle)` / `acpi_unbind_one(dev)` add / drop
`firmware_node` and `physical_node[N]` (`glue.c`), `-EEXIST` for a second
companion; `acpi_companion(dev)` is `ACPI_COMPANION(dev)`, the object
`dev` is bound to; `acpi_primary_physical_node(handle)` is
`acpi_bus_get_primary_device`; `set_acpi_power_state_hook` supplies
`power_state`; `acpi_device_modalias(handle)` is the recorded `acpi:`
modalias a companion lends its physical device;
`acpi_platform_device(handle, driver)` is `acpi_create_platform_device`
(named like the ACPI device, under its ACPI parent's primary physical node
or `/sys/devices/platform`, `modalias`, `uevent` with `DRIVER=`, bound to
the companion; none beside another physical node). A removed PCI function
is unbound. `sysfs::class_glue::class_device_with_parent(parent, class,
name)` places a class device as `device_add` does
(`<parent>/<class>/<name>` with `device` / `subsystem` links and the
`/sys/class/<class>/<name>` link); `class_device_virtual(class, name)` is
the parentless case (`/sys/devices/virtual/<class>/<name>`, no `device`
link); both return `None` when the class already has another device of
that name (`-EEXIST`). `sysfs_create_link(kobj, target, name)` stores a
relative link.
`/sys/module/<name>/` is the module kset (kernel/params.c), shared by
built-in parameters and loadable modules:

```rust
pub fn add_builtin_param(module: &str, param: &'static str, mode: u16, show);
pub fn add_builtin_param_rw(module: &str, param: &'static str, mode: u16, show, store);
pub fn add_core_param_rw(param: &'static str, mode: u16, show, store); // module `kernel`
pub fn module_kobject(name: &str) -> Arc<Kobject>;   // + write-only (0200) `uevent`
pub fn find_module_kobject(name: &str) -> Option<Arc<Kobject>>;
pub fn remove_module_kobject(name: &str) -> bool;    // false for a built-in
pub fn is_builtin_module(name: &str) -> bool;
pub fn param_set_int(buf) -> Result<i32, FsError>;   // kstrtoint(.., 0)
pub fn param_set_bool(buf) -> Result<bool, FsError>; // kstrtobool, empty = true
pub fn param_set_ulong(buf) -> Result<u64, FsError>; // kstrtoul(.., 0)
pub fn param_bool_text(v: bool) -> String;           // "Y\n" / "N\n"
```

A built-in module's kobject carries only `uevent` and `parameters/` (no
`initstate`, `refcnt`, `holders`), which is how kmod tells it from a loaded
one; parameters keep their Linux modes. The first `add_builtin_param_rw`
of a parameter applies its `module.param=value` from the kernel command
line through the store, as `parse_args` does at boot
(`cmdline_param_values`: arguments before `--`, `-` = `_`, quotes dropped,
every match in order; a refusal prints "Booting kernel: `v' invalid for
parameter `m.p'"). Published today: `usbcore`
(`autosuspend`, `authorized_default`, `quirks`), `pcie_aspm` (`policy`) and
`snd_hda_intel` (`power_save`, `power_save_controller`), and `kernel` (`panic`,
`panic_print`, `panic_console_replay`: Linux's `core_param`s, which have no
module name on the command line) with `printk.console_no_auto_verbose`, both
over what the panic path reads (`console/` §3.2).
`/sys/kernel/` carries `kernel/ksysfs.c`'s `address_bits` and
`cpu_byteorder`, and `fscaps` once userspace installs it
(`install_fscaps_hook(fn() -> bool)`, the exec path's `file_caps_enabled`).
`rcu_expedited` and `rcu_normal` (0644, `"%d\n"`, `kstrtoint(.., 0)` or
`EINVAL`) are rcu §3.3's grace-period mode; `/sys/module/rcupdate/parameters/`
mirrors them and `rcu_normal_after_boot` read-only.
`/sys/module/rcutree/parameters/` shows and sets the parameters of rcu §3.7
with the types, limits and modes of `kernel/rcu/tree.c`.
`/sys/kernel/irq/<n>/` (`kernel/irq/irqdesc.c` `irq_attrs`: `per_cpu_count`,
`chip_name`, `hwirq`, `type`, `wakeup`, `name`, `actions`) exists for each
vector that has `/proc/irq/<n>/` and is added and removed with it, from
interrupts §3's `irq_desc::describe`. `/proc/interrupts` prints the same
chip, hwirq, flow and actions after each line's counts (`irq_seq_show`).
Intel's thermal interrupt has no such line there, but is counted in `TRM`
(`arch_show_interrupts`).
`/sys/devices/system/clocksource/clocksource0/` carries `current_clocksource`
(0644; a store is `sysfs_get_uname`, `EINVAL` when empty or ≥ 32 bytes, then
records the override), `available_clocksource` (names each followed by a
space, then `\n`) and `unbind_clocksource` (0200; `ENODEV` / `EBUSY`), over
time §3.3's `narf_time::clocksource`. No `clockevents` subsystem is projected.
`profiling`, `kexec_loaded`, `kexec_crash_loaded`, `vmcoreinfo` and
`uevent_helper` are absent, as on a Linux built without `CONFIG_PROFILING`,
`CONFIG_KEXEC_CORE`, `CONFIG_VMCORE_INFO` and `CONFIG_UEVENT_HELPER`.
`/sys/class/net/<dev>` is a discovery symlink. They are populated from the network stack's interface list after the
NIC drivers have probed and the cross-crate snapshot hook plus loopback device
are installed. That completed projection begins or extends the bounded udev
replay window and queues one canonical `add` uevent per interface before PID 1,
so a later systemd-udevd initializes every link before NetworkManager evaluates
it.
An event takes its variables from the lines of the device's `uevent` attribute.
`uevent::uevent_value(text)` makes a string that a device, its firmware or user
space supplied (an input or HID device's name, an ACPI ID) a value of one line.
Every network namespace has its own network devices in sysfs (`net_class.namespace`):
`NetIfaceInfo::net_ns` tags a device's directory and its link in `/sys/class/net`, and
a sysfs shows the untagged directories and those of the namespace of the task that
mounted it (`SysFs::new`, `install_mounter_net_ns`; `SysFs::of_net_ns` for a given
one). The functions of `Kobject` see it as the initial namespace does. A device that
moves is removed from the old namespace and added to the new one, with the queues'
settings as they were.
Each directory `queues/rx-<n>` and `queues/tx-<n>` has a uevent when it comes, before
that of a new device, and when it goes, the last one first and before that of the
device, with `SUBSYSTEM=queues` and no other variables (`net_queues`;
`net_rx_queue_update_kobjects`, `netdev_queue_update_kobjects`). A device that is renamed
or moved has none for its queues. Before the first reader such an event takes a number
and is not kept (`uevent::emit_if_read`), so the queues of a device cannot push the
events that wait for udevd out of the ring.
`carrier`, `mtu`, `netdev_group`, `ifalias`, `tx_queue_len`, `gro_flush_timeout`,
`napi_defer_hard_irqs`, `proto_down`, `threaded` and `flags` of a device are 0644:
what is written goes to the function that
`sysfs::net_attrs::install_store(fn(&str, &str, &[u8]) -> Result<(), i32>)` has set,
with the key of the device and the name of the file, and its errno is the writer's.
`carrier`, `speed`, `duplex`, `dormant` and `testing` are `EINVAL` while the device is
down, and `name_assign_type` while nobody knows who named it (`net-sysfs.c`). `speed` and
`duplex` come from the function that `net_attrs::install_link_settings` has set and are
`EINVAL` also for a device whose driver has no link settings.
`uevent::UeventReader::set_scope(UeventScope)` says which events a reader gets, by
the network namespace of its socket: `Initial` and `Namespace`, for one that the
initial user namespace owns, those of its network devices and of everything that has
no network namespace; `OwnDevices`, for the rest, those of its network devices. The
events of a namespace's devices are kept apart while a reader listens there, so many
of them push out none of another namespace. `UeventReader::listen_all(ear)` is for a
socket with `NETLINK_LISTEN_ALL_NSID`: the `UeventEar` says from which namespaces an
event is heard, and `drain_heard` gives it once for each with the id of the
namespace. What was unread before goes into its queue, up to 512 events; the reader is
told of a loss. `install_net_device_hook(fn(&str) -> Option<NetIfaceInfo>)` tells of one
device by its key, and `install_net_iflink_hook(fn(&str) -> Option<u32>)` of the
number that `iflink` shows. `install_net_link_sync_hook(fn(&str))` has the network stack
tell of the carrier that a read of `carrier` is about to show, if it has not yet. `bonding_masters` is an attribute that every namespace has for
itself: its functions get the namespace of the sysfs that the file is in.
What a program writes to a `uevent` file is an action, and after it a UUID, and after
that `KEY=value` pairs of letters and digits, as `kobject_synth_uevent` has it: the
event gets `SYNTH_UUID` (0 without one) and `SYNTH_ARG_KEY`, and anything else is
`EINVAL` and sends nothing. The log then has `synth uevent: <devpath>: ` and what was
wrong, and for the file of a device also `<driver, bus or class> <name>: uevent: failed
to send synthetic uevent: -22`, each at most ten times in five seconds. `uevent::send(net_ns, message, others, creds) -> bool` gives
the listeners of a namespace the uevent of a program, with the next `SEQNUM` behind it;
`UeventEnv::sent` has its bytes and the ids of the sender. It is refused if it takes
more than 2048 bytes with the `others` of its datagram.
Each device carries Linux's net-sysfs attributes —
`ifindex` (the rtnetlink ifindex udev keys its database on), `iflink` (the lower
device's number in its own network namespace, else the device's own; read live),
`type` (`NetIfaceInfo::arphrd`), `addr_len`, `dev_id`, `address` and `broadcast` (as
long as `addr_len` says), `operstate` (`unknown` for `lo`), `mtu`, `flags` (`dev->flags`,
never the volatile `IFF_RUNNING`; `IFF_PROMISC`/`IFF_ALLMULTI` while the
snapshot's `NetIfaceInfo::flags` report a non-zero
`dev->promiscuity`/`dev->allmulti`), a writable `uevent` with `INTERFACE` and
`IFINDEX` — and the `subsystem` link; `mtu`, `operstate` and `flags` read live
state. The remaining standard `net_class_attrs` identity/state files and the
complete `statistics/` group read the central interface registry's live
metadata and counters; no compatibility-only speed, duplex, carrier, or
zero-filled statistics snapshot is synthesized.
`sysfs::install_net_dev_attrs(NetDevAttrHooks { tun_attr })` gives a tun or tap device
`tun_flags`, `owner` and `group`. Once the network stack's
`sysfs::install_net_rx_queue_hooks(NetRxQueueHooks { count, show, store,
added })` is installed (which re-publishes every device), each device also
has `queues/rx-<n>/rps_cpus` and `rps_flow_cnt` for `n < count(dev)` (Linux
`rx_queue_default_groups`), read and written through the hooks; a store's
errno maps to `EPERM`, `ENOMEM`, `ENODEV`, `ERANGE`, `EOVERFLOW` or
`EINVAL`. Each re-publication (`sync_net_iface`) follows the count as
`net_rx_queue_update_kobjects` does: `rx-<n>` directories past it are
removed, new ones created with `added(dev, n)` run for each
(`rx_queue_add_kobject` → `rx_queue_default_mask`); other `queues/`
entries are not touched. Ethernet
interfaces have no `dev_t` and therefore no per-interface devfs node (Linux
also controls them through sockets, ioctl, and rtnetlink). `/dev/net/tun`
(`devfs_misc::DevTun`, mode 0666) makes a file per open, which keeps the
opener's network namespace (`IoctlContext::net_ns`). The device core is reached
through `install_tun_hooks(TunHooks { set_iff, detach, name, flags, features,
set_tx_filter, attach_filter, detach_filter, get_filter, set_ebpf, read,
write_layout, write, max_write, set_persist, set_owner_group, poll, set_queue,
set_carrier, set_offload, get_vnet, set_vnet, set_link, set_debug, get_sndbuf,
set_sndbuf, get_hwaddr, set_hwaddr, net_ns })`
(`narf_userspace::tun_dev::hooks`): `set_iff(name, flags, &TunIffCaller {
net_ns_id, net_admin, init_net_admin, euid, in_egroup, ifindex, fasync })
-> (id, name)` decides
who may create or attach (net spec, "TUN/TAP devices"), and the file uses the
device by that id until its last close calls `detach(id)`. A file without a
device answers EBADFD, a second `TUNSETIFF` EEXIST unless the first device was
deleted; `TUNSETOWNER` and
`TUNSETGROUP` take ids of the caller's user namespace (`make_kuid`, EINVAL
without a mapping). Each read and write is one packet (`message_ops`), EMSGSIZE
past `max_write`; the caller's memory is copied outside the drivers' domain, in
which the hooks run. The bytes of a long virtio header that mean nothing are not
copied in, and are zero on the way out. `SIOCGSKNS` and `TUNGETDEVNETNS` install a
descriptor of the network namespace of the file and of its device
(`IoctlContext::{net_ns_by_id, install_net_ns}`) for a caller with CAP_NET_ADMIN
over it. `poll` is `POLLERR` without a device, and `POLLOUT` while the device is up
and half of the file's send buffer is free. `O_ASYNC` works before `TUNSETIFF` too,
and makes the caller's process the owner of a file that has none
(`FileOps::fasync_sets_owner`, `__f_setown`). `fdinfo` has the device's name.
The bounded boot udev replay begins at the first completed late device
projection and never advances past already-queued ADD events when another
projection completes. This lets independently registered DRM and block
devices share one coldplug window without replaying incomplete early-boot
kobjects or dropping the graphical master before systemd-udevd starts.
The perf discovery projection is
`/sys/bus/event_source/devices/{<core PMUs>,software,narf_trace}`
(`populate_perf_event_sources`) and a directory for each PMU in the registry
(`narf_lib::perf_pmu`), which appears when the PMU registers
(`publish_perf_pmu`): `type`, `perf_event_mux_interval_ms`, the `format`,
`events` and `caps` attributes it registered with, and `cpumask` for a PMU that
several CPUs share, read anew each time. Every PMU has
`perf_event_mux_interval_ms`; a write takes what `kstrtoint` does and answers
EINVAL below 1. No core PMU has a `cpumask` file: perf's `pmu_is_uncore` treats
any PMU with one as uncore and forces system-wide counting on it.

On x86_64 the core PMUs are generated by `sysfs::perf_x86` from the boot
CPU's identification (`X86PmuIdent`: vendor, family/model, CPUID 0xA,
RTM, PERF_CAPABILITIES, CPUID 0x23) and the core-PMU topology
(`narf_arch::x86_64::pmu_hybrid::Topology`), following Linux
`init_hw_perf_events` and `intel_pmu_init`:

- Intel without architectural perfmon (or with fewer than 7 enumerated
  events): no core PMU.
- Intel, non-hybrid topology: one `cpu` (`type` 4); no `cpus` file.
- Intel, hybrid topology: `cpu_core` (`type` 4) and `cpu_atom` (`type`
  `PERF_TYPE_CPU_ATOM`), each with `cpus`, its CPU list as
  `cpumap_print_to_pagebuf(true)` prints it, computed at read time.
- `format/`: `intel_arch_formats_attr` (`event`, `umask`, `edge`, `pc`,
  `inv`, `cmask`) when AnyThread is deprecated or perfmon is v1,
  otherwise `intel_arch3_formats_attr` (adds `any`); `umask` widened, and
  `eq`, `metrics_clear`, `acr_mask` added, per the `evtsel_ext` and `acr`
  visibility rules; on a hybrid part the model's `hybrid_extra_attr`
  formats (`offcore_rsp`, `ldlat`, `frontend`, `snoop_rsp`, and `in_tx` /
  `in_tx_cp` with RTM) filtered by PMU.
- `events/`: the generic aliases from `intel_perfmon_event_map` after
  Linux's quirks, printed by `x86_event_sysfs_show` and hidden when 0; on
  a hybrid part the model's topdown, mem and TSX aliases, printed by
  `events_hybrid_sysfs_show` (no newline, and a non-last encoding
  NUL-padded as Linux's `snprintf` return value leaves it).
- `caps/`: `pmu_name` from the `intel_pmu_init` model switch (or its
  `generic_arch_v*` fallback) and `max_precise` (0: NARF has no PEBS).
  A non-hybrid Ice Lake, Sapphire Rapids or Granite Rapids with
  `PERF_CAP_METRICS` has `slots` and its `topdown-*` events (`group_events_td`).
  Other non-hybrid model-specific `format/` and `events/` extras, `caps/branches`
  and the PMU-root `freeze_on_smi` control are not published.
- Non-Intel: `cpu` (`type` 4) as `amd_pmu_init` has it: `amd_format_attr`
  (`event` in `config:0-7,32-35`), the aliases of the family's
  `amd_event_map` with the 12-bit event number, `caps/max_precise` (0), and
  `caps/branches`, the depth of the branch records, where the CPU has version 2
  of them.
- Every core PMU above, hybrid or not, Intel or not, has the PMU-root
  `rdpmc` control of `x86_pmu_attr_group`, mode 0600.

The device set is decided when the projection is populated, after SMP
bring-up has recorded each CPU's core type; populating again replaces it.
On aarch64 each PMU of `narf_arch::aarch64::pmu::pmus` has a directory under
its own name (`armv8_pmuv3`, `armv8_cortex_a53`, `armv8_pmuv3_0`, ...; there is
no `cpu`) with its `type`, `perf_event_mux_interval_ms`, `cpus` (the CPUs it
counts on), `format/{event,long,
rdpmc,threshold,threshold_compare,threshold_count}`, `events/*` for the entries
of `armv8_pmuv3_event_attrs` whose PMCEID bit is set, and `caps/{slots,
bus_slots,bus_width,threshold_max}` from `PMMIR_EL1`. `caps/branches` is absent,
as on Linux without a branch record buffer in use.
`narf_trace` publishes Linux tracepoint type 2 and a 64-bit `id` config
field for authoritative typed-event or dynamic-probe IDs.

Procfs advertises the Linux filesystem type `proc`. Its magic links
(`/proc/self`, `/proc/thread-self`, and per-task `exe`, `cwd`, `root`, `fd`,
and namespace links) report symlink mode with `st_size == 0`, matching Linux;
callers must use `readlink(2)` rather than infer a target length from stat
metadata. The real `PidExtFile` exposes its existing `FileOps::as_any` downcast
so the syscall layer can validate an executable magic inode before using the
retained executable file; a pathname's spelling does not confer magic-link
behavior. This follows `fs/proc/base.c::proc_exe_link/proc_pid_get_link` in
Linux reference HEAD `b90c984d615e8ce2af96f5b1411a962d83fed2ad`.
 A magic link's target is rendered in the READER's root
frame, as Linux `d_path()` does (`fs/d_path.c`, reached from
`proc_pid_readlink`): `/proc/<pid>/root` reads back as `/` whenever the target
task's root is the reader's own — the case for every process inside one
chroot or container — as the remainder when the target is below the reader's
root, and as the global path when it is unreachable from it (`d_path` leaves
the global path in the buffer; only `getcwd` prepends `(unreachable)`). The
stored root prefix is host-view, so returning it verbatim would name a path
that does not exist inside the reader's tree, and the link would fail to open
rather than merely read oddly.
In a container-enabled build, following a per-task namespace magic link
through `open(2)` produces an nsfs-like descriptor that retains the
namespace object for `setns(2)`; `O_PATH|O_NOFOLLOW` instead opens the symlink
node itself. The proc fd provider returns one `ProcFdSnapshot` containing the
link target plus live offset, status flags, mount ID, and inode identity, so
`fd/` and `fdinfo/` project the same open file description. The snapshot also
carries the open file itself (`ProcFdSnapshot::file`), and `fdinfo/<fd>` ends
with whatever that file's `FileOps::show_fdinfo` writes — Linux's
`file_operations::show_fdinfo`, which DRM device files use for the
`drm-*` usage keys. The default writes nothing. A file with an instance domain
uses `ioctl_domain::scope_fdinfo(domain, out, show)`: `show` writes its lines in
that domain, and the reader's text grows in shared memory.
`procfs::current_process_id()` and `procfs::process_comm(pid)` expose the
caller's process id and a process's name to drivers through the same hooks
procfs reads them with.
Process directories and their `fd`, `fdinfo`, `task`, `ns`, `attr`, and `net`
subdirectories report the task's live UID/GID through the same identity hook
as per-task files. Path metadata and open-directory metadata agree, including
after a credential change. Static procfs directories retain root ownership.
This ownership lets process inspectors such as `lsof` identify socket owners.
For user namespaces, `/proc/<pid>/uid_map` and `gid_map` expose parent-to-child
id ranges, while `setgroups` reads `allow` or `deny` and accepts the one-way
`deny` transition before `gid_map` is installed. Their inode owners use the
target task's kernel-global effective UID/GID, including before child maps
exist. The procfs/userspace hooks identify files with
`NsIdMapFile::{UidMap,GidMap,Setgroups}` and supply inode owners and a fallible
per-open `FileOps` factory. Open descriptors retain the target namespace and
opener credentials across namespace changes and target exit. Writes reject
nonzero offsets; map reads translate the second column into the opener's
namespace (the target's parent for self-reads).
`/proc/filesystems` uses the `nodev NAME` form for synthetic filesystems.
`/proc/uptime` reports aggregate idle time across CPUs, and per-task status
memory fields are derived from VMA extents and resident page counts. Procfs
values that have no authoritative NARF provider remain absent rather than
fabricated measurements.
`/proc/net/unix` lists live AF_UNIX sockets in the caller's network namespace.
The `net/unix` entries under process and thread directories select the named
task's namespace. An open file retains that selection across namespace changes.
Reads from offset zero refresh the table, and subsequent chunks use the same
snapshot. Rows include the socket type, state, accept flag, sockfs inode, and
optional local address. Queued stream connections have inode zero until
accepted. Abstract names render NUL bytes as `@` and retain other bytes.
The address column is masked and the reference count reports native socket
ownership, excluding the temporary reference used for enumeration.
`procfs::net::register_private_table` registers such a table with mode
0600 (`/proc/net/vlan/config`).
`procfs::net::register_named_table` registers the file of one device
(`/proc/net/bonding/<bond>`) with the device's network namespace
(`ProcFile::net_ns_id`); readers in another one neither list nor find it.
`/proc/net/nf_conntrack` has the lines of `ct_seq_show`: a state for TCP alone,
type, code and identifier for ICMP and ICMPv6 in place of ports, `[UNREPLIED]` and
`[ASSURED]`. It is 0440 and belongs to root of the user namespace that
the network namespace was made in, or to the host's root when that one had no
ids at the time (`nf_conntrack_standalone_init_proc`).
`/proc/sys/net/netfilter/nf_conntrack_count` is the number of flows tracked in
the reader's network namespace (`procfs::net::install_conntrack_count`);
`nf_conntrack_max` (at least 1; in the initial namespace also as
`net.nf_conntrack_max`) and `nf_conntrack_buckets`, which takes and shows a
number but has no hash table to size, are the host's: another namespace only
reads them. The other keys beside them (`nf_conntrack_checksum`,
`nf_conntrack_tcp_loose`, `_tcp_be_liberal`, `_tcp_ignore_invalid_rst`,
`_tcp_max_retrans`, the timeouts) have a value of their own in each network
namespace (`narf_lib::sysctl::conntrack::of`), with Linux's defaults in a new
one. Their files (`narf_userspace::conntrack_sysctl`) belong to the namespace's
root (`net_ctl_set_ownership`), and `CAP_NET_ADMIN` over it is as good
(`net_ctl_permissions`). There is nothing for features that connection tracking
does not have.
All network tables registered with `procfs::net::register_table` appear under
`/proc/net`, `/proc/<pid>/net` and the corresponding thread directories.
`ProcFile::net_view` binds the open file to the calling thread (`None`) or
the named outer PID/TID (`Some(id)`). Userspace supplies the namespace
reference. Each open keeps it through namespace changes and target exit.
Renderers receive the selected network table ID, including zero for the
initial namespace. Reads at offset zero refresh the table. Short reads
at subsequent offsets continue the same snapshot.
A `net.*` sysctl with a value for each network namespace is bound the same way
when a lookup finds it.
`ProcFile::write_at` tells a file at which offset it is written.
The raw IPv4 and IPv6 tables enumerate raw IP sockets with their creator UID,
inode and IP protocol in the local port column. The multicast tables show
interface indices, group addresses and device membership counts for the
selected namespace, including implicit all-hosts and all-nodes groups. `igmp6` lists
those of each device from the newest on, the solicited-node groups of the addresses and
those of all routers among them, with their `MAF_*` flags and the time until the next
report; `mcfilter6` has the sources that sockets want or exclude there, and `anycast6`
the anycast addresses with their users (`install_ipv6_groups`). `igmp` and `mcfilter`
are the like for IPv4, with the version of IGMP that each device speaks
(`install_ipv4_groups`). `/proc/sys/net/ipv4/igmp_link_local_mcast_reports`,
`igmp_max_memberships`, `igmp_max_msf` and `igmp_qrv` belong to the namespace.

`/proc/net/tcp` rows follow Linux `get_tcp4_sock` column order through the
congestion-window and slow-start-threshold tail, and `/proc/net/tcp6` rows are the
same with IPv6 addresses. The row of a half-open connection of a listener and of
one without a socket in TIME-WAIT or FIN-WAIT-2 (`TcpRow`) ends after the reference count (`get_openreq4`,
`get_timewait4_sock`), and `sockstat` counts neither as a socket in use. Timer,
probe, RTO, delayed-ACK, and congestion values come from the TCP snapshot hook. The
uid and inode
columns of `/proc/net/{tcp,tcp6,udp,udp6}` are the owning socket's `sk_uid`
(creator fsuid) and sockfs inode — the inode `/proc/<pid>/fd/<n>` names as
`socket:[ino]`; a TCB that outlives its socket, and kernel-internal endpoints,
report zero. `/proc/net/udp` lists user AF_INET datagram sockets alongside the
kernel's own UDP endpoints.
`tcp` and `tcp6` also include local ring-backed TCP listeners and connected
endpoints in the selected namespace. Stack-backed listeners appear only once;
unconnected or merely-bound streams are omitted. Ring receive queues report
buffered bytes (pending connections for listeners), with no synthetic packet
retransmission or timer values. An end whose own side alone is shut down is in
FIN_WAIT2 and one with a peer that shut down in CLOSE_WAIT; past both it is gone.
One that waits for accept(2) has the inode 0 and the uid of its listener, and then
those of who accepts it. Closing the socket removes its inode from the
table. IPv6 socket table headers use Linux's `remote_address` label, including
`tcp6`, `udp6`, and `raw6`, so lsof accepts their inode-bearing rows.
`/proc/net/sockstat` and `sockstat6` expose Linux's line and field names and
derive protocol in-use, TIME-WAIT, and allocation counts from the same
namespace-scoped socket snapshots as the protocol tables. The `mem` fields are the
pages of a protocol in all namespaces, and `orphan` its closed connections
(`narf_net::sk_mem`, `narf_net::tcp::mem`).
The `Tcp` line of `/proc/net/snmp` has the counters of the namespace
(`narf_lib::sysctl::tcp_mib`, `narf_net::tcp::snmp`).
`/proc/net/netstat` emits positionally paired `TcpExt`, `IpExt`, and
`MPTcpExt` header/value rows; `TcpExt` has every Linux column, 0 where NARF
does not count. It consumes the namespace-scoped SNMP snapshot and leaves unavailable
extended statistics at zero. `/proc/net/snmp6` and `/proc/net/dev_snmp6/<dev>` use
Linux's one-counter-per-line format; `procfs::net::install_snmp6(fn(ns,
Option<device>) -> String)` installs what they show. A program sees in `dev_snmp6` the
devices of its network namespace, by their names there. `/proc/net/ip6_flowlabel` lists
the flow labels that programs hold in the namespace.
The supported surface and known partial projections are tracked in
`filesystem/PROCFS_LINUX_COMPAT_AUDIT.md`.

securityfs (`filesystem/src/securityfs.rs`) is one tree that every
`mount -t securityfs` shows (Linux `get_tree_single`). Its files are
registered by the subsystems that own them:
`securityfs::create_file(dir: Option<&'static str>, name: &'static str,
SecurityFsFile { mode, read: BinAttrRead, present: Option<fn() -> bool> })`
(Linux `securityfs_create_file`; root files or one directory level;
re-registering a path replaces it and keeps its inode; a bad name is
`InvalidData`, a file/directory name clash `AlreadyExists`) and
`securityfs::remove_file(dir, name)`. A file whose `present` is false is
absent, as is a directory with no present file. Files are root-owned, stat
as 0 bytes, read via the provider at any offset, and fail writes with
`EINVAL`. `lsm` (0444) comes from userspace's LSM table and reads
`capability,landlock` with no trailing newline — the modules
`lsm_list_modules(2)` reports. `tpm0/binary_bios_measurements` (0440) comes
from the TPM sysfs bridge, serves the class-device node's bytes, and exists
only while the measurement log is non-empty. There is no `ima/`: NARF keeps no
IMA runtime measurement list.

`/sys/kernel/mm/hugepages/hugepages-<kB>kB/` (and the per-node
`nodeN/hugepages/`) project `narf_memory::hugetlb`'s pools (`sysfs::hugetlb`,
`mm/hugetlb_sysfs.c`): `nr_hugepages`, `nr_hugepages_mempolicy` and
`nr_overcommit_hugepages` (0644, `"%lu\n"`, writes resize the pool),
`free_hugepages`, `resv_hugepages`, `surplus_hugepages` (0444); a size that
demotes (1 GiB) adds `demote_size` (`"2048kB\n"`) and write-only `demote`.
`/proc/sys/vm/nr_hugepages{,_mempolicy}` and `nr_overcommit_hugepages` act on
the 2 MiB hstate, and `/proc/meminfo` carries `HugePages_*`, `Hugepagesize`
and `Hugetlb` in `hugetlb_report_meminfo`'s layout.

`/sys/kernel/mm/swap/vma_ra_enabled` (`sysfs::mm_swap`) and `vm.page-cluster` say what is
read ahead from swap, and how much (`narf_memory::swap_cache`).

`/sys/kernel/mm/ksm/` (`sysfs::ksm`, `mm/ksm.c` `ksm_attrs`) projects
`narf_memory::ksm`: the counters (`pages_shared`, `pages_sharing`,
`pages_unshared`, `pages_volatile`, `pages_scanned`, `pages_skipped`,
`full_scans`, `ksm_zero_pages`, `stable_node_chains`, `stable_node_dups`,
`general_profit`) and the tunables, validated as Linux does (`run` 0..=2,
`max_page_sharing` >= 2 and `merge_across_nodes` refused with `EBUSY` while
pages are shared, `advisor_mode` owning `pages_to_scan`). Writing 1 to `run`
starts ksmd, a kernel task of nice value 5 that scans `pages_to_scan` pages per
`sleep_millisecs`, a change of which it notices at once; 2 unshares every KSM
page. A number that does not fit is `ERANGE` for `max_page_sharing` and
`merge_across_nodes`, and `EINVAL` for the others. `/proc/<pid>/ksm_stat` and
`ksm_merging_pages` (0400, tgid directories only) report the task's mm.

On x86 with MCA, `/sys/devices/system/machinecheck/machinecheck<N>/` (one
per online CPU, linked from `/sys/bus/machinecheck/devices/`) projects
`narf_arch::x86_64::mce_core` (`sysfs::machinecheck`, `mce_device_create`):
`check_interval` and `monarch_timeout` (`"%d\n"`), `dont_log_ce`,
`print_all`, `ignore_ce`, `cmci_disabled` (`"%d\n"` bools) and `bank<N>`
(`"%llx\n"`, `-EINVAL` past the bank count, `-ENODEV` for a bank whose control
reads back 0), all 0644; writes restart polling. `trigger` is absent, as
without `CONFIG_X86_MCELOG_LEGACY`.

`/sys/devices/system/edac/mc/` (`sysfs::edac`, `edac_mc_sysfs.c`) projects
`narf_memory::edac`, following controllers as they come and go: `mc<N>/` with
`mc_name`, `size_mb`, `seconds_since_reset`, `ce_count`, `ue_count`,
`ce_noinfo_count`, `ue_noinfo_count` (`"%u\n"`), `max_location` and 0200
`reset_counters`, and per populated DIMM `dimm<N>/` (`rank<N>/` when
cs-based) with `dimm_label` (0644), `dimm_location`, `size`, `dimm_mem_type`,
`dimm_dev_type`, `dimm_edac_mode`, `dimm_ce_count`, `dimm_ue_count`. `edac/mc/`
exists empty when no controller has ECC. The legacy `csrow<N>/` tree and
`sdram_scrub_rate` are not projected.

Efivarfs exposes firmware variables as
`VariableName-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. Each regular file has
mode 0644 and its byte stream begins with the little-endian four-byte EFI
attribute word followed by the variable data. Complete-file writes preserve
append and authenticated-write attribute bits and are serialized with the
firmware backend. Directory enumeration, create, unlink, `uid=`/`gid=`,
`QueryVariableInfo`-backed `statfs`, stable inode identities, GUID
case-insensitive lookup, and Linux's default-immutable protection for unknown
variables are supported. `FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS` expose and change
`FS_IMMUTABLE_FL` through `inode_flags`/`set_inode_flags`, so the VFS asks for
the owner and `CAP_LINUX_IMMUTABLE`; any other flag is `EOPNOTSUPP`. As a read
calls the firmware, each user but root gets 100 reads a second, by the real uid
of whoever opened the file, and waits for more (`efivarfs_file_read`).

An efivarfs mount is rejected when EFI Runtime Services and their persistent
memory mappings were not installed by the boot path. NARF never substitutes a
volatile in-memory store for firmware persistence. The audited behavior and
the boot/runtime-service dependency are tracked in
`filesystem/EFIVARFS_LINUX_COMPAT_AUDIT.md`.

pstore (`filesystem/src/pstore.rs`, Linux `fs/pstore` with
`drivers/firmware/efi/efi-pstore.c`) keeps the end of the log over a restart.
Its `kmsg_dump` dumper (`console/` §3.2) writes the newest `kmsg_bytes` of the
log into EFI variables under `LINUX_EFI_CRASH_GUID`, each with the attributes
`NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS`, at most `record_size`
bytes and the name `dump-type0-<part>-<count>-<time>-<C|D>`. The data is the
line `<Reason>#<count> Part<part>` and then whole log records. Part 1 is the
newest. The text of a record is up to 100/60 of `record_size` long and is
written as a raw deflate stream (`C`). When that does not fit, the first
`record_size` bytes are written plain (`D`), as Linux does. `kmsg_bytes` counts
the bytes written. The compressor's state (about 320 KiB) and its text buffer
are allocated at registration. Each stream ends in a full flush and an empty
last block, which leaves the state ready for the next one, since resetting it
may take 64 KiB of stack. The dump allocates nothing, only tries its buffer's lock, uses the
non-blocking EFI calls, and goes on after a failed write. It writes nothing

- under `narf.disks=root-ro`;
- when `QueryVariableInfo` fails, or would find less than 5 KiB free
  afterwards (`EFI_MIN_RESERVE`). Firmware without the call gets variables of
  at most 64 KiB (`check_var_size`);
- without EFI Runtime Services, or once a firmware fault turned them off.

`mount -t pstore` shows one superblock (`get_tree_single`): a root directory
of mode 0750 with a 0444 file `<type>-efi_pstore-<id>` per record, where `id`
is `(time * 100 + part) * 1000 + count` and the times are the record's.
Records are read at the first mount, NARF's and Linux's alike, also under the
two older name forms. Compressed (`-C`) log records are inflated; one that
cannot be keeps its bytes and gets the suffix `.enc.z`. `unlink` erases the
variable. Under `root-ro` the mount is read-only. `kmsg_bytes=` is a mount and
remount option. A mount without a backend is empty.

Parameters: `pstore.backend=` (only `efi_pstore` exists), `pstore.kmsg_bytes=`
(10240), `pstore.compress=` (`deflate`; `none` writes plain records, any other
value is `deflate` too), `efi_pstore.record_size=` (1024, also the minimum),
`efi_pstore.pstore_disable=`, all 0444 in `/sys/module/<module>/parameters`,
`printk.always_kmsg_dump=` (0644) and `pstore.update_ms=` (0600, -1).
LINUX-GAP: `update_ms` is kept and shown only. Linux looks that often for the
record of an oops that the system survived, and here an oops always panics.
There is no console, ftrace or pmsg record, and no ERST or ramoops backend.

### 3.10 Overlay filesystem compatibility

`OverlayFs::new(name, upper, lowers)` constructs a writable Linux-style
overlay, with `lowers[0]` the highest-priority lower layer.
`OverlayFs::new_read_only(name, lowers)` constructs the lower-only read-only
form; every mutation through it returns `FsError::ReadOnly`. Lookups and
directory enumeration apply top-down object-type masking, merge directories,
consume whiteouts from every layer, and stop below an opaque directory.

Writable overlays lazily copy missing upper parent directories before the
first descendant mutation. Regular-file copy-up is chunked and preserves
data, owner, mode, mtime (unless the upper layer cannot store one), and
supported xattrs. Copy-up never retargets an existing mapping: a VMA faults
from the layer that was active when it was published (`mmap_pinned_file`,
§3.6), matching Linux's pinned real file. While anybody holds a file from before its
copy-up, every lookup of the copy, by any of its names, gives that same file with
the same `inode_key` (Linux finds the `ovl_inode` in the inode hash), so watches,
locks and `write_count` go by one inode. Each name of a hard-linked lower file is an
inode of its own there, as its copy-up breaks the link (`ovl_hash_bylower`). Lower-file rename and hard link copy
the source up first; unlink/rmdir/rename retain a whiteout whenever a lower
object would otherwise reappear. A directory created or moved to where a lower
one was deleted is marked opaque, so it starts without the lower one's
contents.

**The mounter's credentials** (`overlay_access.rs`). The VFS checks the caller
against the overlay's inode. What the overlay then does in a layer is checked
against the credentials it was mounted with (Linux `ofs->creator_cred`), which
`OverlayFs::mounted_by` takes as an `OverlayMounter`; `None` checks nothing and
is for the kernel's own mounts and for a mounter that none of these checks would
refuse. With a mounter:

- a lookup in a layer needs search permission on that layer's directory, and a
  listing read permission on every one (EACCES);
- making, renaming or removing a name needs write and search permission on the
  upper directory (EACCES), and in a sticky one what is replaced or removed, or
  the directory, has to be the mounter's (EPERM);
- a copy-up needs a mapping of the lower object's owners in the mounter's user
  namespace (EOVERFLOW) and the right to give them away, read permission on
  the file, and the host's CAP_MKNOD for a device (EPERM);
- a copy has the lower file's xattrs as if the mounter had read and set them:
  a `security.capability` that is anyone else's becomes that of the mounter's
  root, one that is malformed is left out, as is `trusted.*`, and any other
  `security.*` refuses the copy (EPERM) unless the mounter has the host's
  CAP_SYS_ADMIN;
- `DirOps::can_own` says whether both ids have a mapping there.

A merged directory shows the xattrs of the uppermost directory it is made of,
and a change to them is made in the upper layer as the mounter, after copying
the directory up. LINUX-GAP: its POSIX ACLs are neither shown nor taken.

The overlay's own xattrs (`trusted.overlay.*`, or `user.overlay.*` with
`userxattr`) are never copied. A name that turns up in the upper layer without
the overlay having made it, where a held handle still shows the lower one, is
used only if it is the mounter's to change and, a file, neither immutable nor
append-only. It keeps its owners and mode.
LINUX-GAP: opening a file asks for the caller alone, and opaque marks and
redirects are read without asking.

**Directory redirects** (`overlay_redirect.rs`) follow Linux's
`redirect_dir=` modes. With `on`, renaming a lower or merged directory copies
up the directory alone and stores where its lower part is in the upper
directory's `trusted.overlay.redirect` xattr: the old name for a rename inside
one directory, or a `/`-rooted path from the layer roots for one across
directories. `RENAME_EXCHANGE` does the same for both sides. In every other
mode, or when the redirect cannot be stored (a path over 256 bytes, an upper
filesystem without xattrs), the rename returns `FsError::CrossDevice` (EXDEV)
and the caller copies the tree. Lookup follows redirects in every layer except
under `nofollow`, where a directory that needs one fails with `EPERM`; an
invalid redirect fails with `EINVAL`. `follow` is the default and `off` means
`follow`, as Linux builds by default. `OverlayRequest::resolve` settles
`redirect_dir`, `metacopy` and `userxattr` against each other as
`ovl_fs_params_verify` does, and refuses conflicts with `EINVAL`.

All lookups of one directory share its upper-layer state (`UpperDir`) while
any of them is held, so a directory handle opened before a rename follows the
directory, and later copy-ups below it land under the new name. All lookups of
one lower file share an `OverlayFile` the same way, so a handle from before a
rename, an exchange or an unlink sees and makes the one copy: a copy-up after
its name is gone is a file without a name. Everything that makes, renames or
removes a name is serialised across the mount, and a lookup that overlaps a
rename, a removal or the end of a copy-up is done again.

`DirOps::supports_exchange` says whether a filesystem's `rename_to` takes
`RENAME_EXCHANGE` (default `false`; memfs, exFAT, MINIX and FUSE say `true`, an
overlay what its upper says). An overlay on an upper that does not returns
`Unsupported` (EINVAL) for an exchange before it copies anything up.

LINUX-GAP: an upper filesystem without xattrs is found out by the first rename
that needs one, not at mount: lookup keeps following the lower layers'
redirects there, where Linux falls back to `redirect_dir=nofollow`. A directory
copied up keeps its owner and mode; its xattrs and times are not copied.

**Metadata-only upper files** (`metacopy=on`). Such a file shows its upper
part's owners, mode, times and xattrs with the data, size and blocks of the
lower file of the same name. Whatever changes it, a shared mapping that may
write, a rename and a link included, first copies the data to the upper part
and then removes the `trusted.overlay.metacopy` mark, so the lower file never
changes. LINUX-GAP: NARF neither follows nor writes a redirect on a file. One
that has a redirect, or whose lower part is metadata alone too, refuses the
copy with `OperationNotSupported`, and a rename or link with `CrossDevice`.
Without a lower file of its name the lookup is an I/O error, as in Linux. A
file that is metadata alone in a lower layer only refuses a copy-up too.
Changing the metadata copies the data as well, where Linux leaves it.

NARF backing filesystems encode a whiteout as a hidden zero-length
`.wh.<name>` file and opacity as `.wh..wh..opq`; these are internal storage
details and never appear through `DirOps`. The mount handler consumes Linux's
`mount(2)` data string (`lowerdir=`, `upperdir=`, `workdir=`), retains the old
source-string ABI only as a fallback, supports escaped colons in legacy
`lowerdir=`, requires upper/work together, and supports a lower-only
read-only mount. The audited compatibility matrix and explicit remaining
gaps live in `filesystem/OVERLAYFS_LINUX_COMPAT_AUDIT.md`.

### 3.11 SquashFS compatibility

The `narf-drivers-fs-squashfs` crate provides a read-only, block-backed
SquashFS 4.0 `FsInstance`. It registers the existing
`narf_block::fs_detect::FsType::SquashFs` for root auto-mount and the
`squashfs` token for classic Linux mount dispatch. Compact and extended
inodes, directories, symlinks, sparse data blocks, packed fragments, ID
metadata, xattrs, stable inode identities, statx and statfs are decoded with
strict `s_bytes_used` and decompression bounds. Every fallible mutation hook
returns `FsError::ReadOnly`.

### 3.12 EFI System Partition bootstrap mount

Under `narf.disks=boot-only` (`narf_block::disk_policy`) `try_mount_root*`,
`try_mount_efi_system_partition` and `root_mount::automount_devices()` (the
`/mnt` ext walk) consider only the identified boot medium; when that leaves
nothing they return `RootMountError::BootOnly`. An explicit `root=` naming
another disk is refused the same way. Under `narf.disks=root-ro|root-rw` they
consider only the `root=UUID=` candidate, then the designated root
(`disk_policy::designate_root`, called before the filesystem is built) and
vfat partitions on its disk. FAT reports the block guard's read-only state:
the verified root-disk ESP is writable under `root-rw`; other FAT volumes
and all ESPs under `root-ro` stay read-only (block §3.5).

With `narf.esp_rw=PARTUUID=<uuid>` under `boot-only` or `root-ro`,
`try_mount_efi_system_partition` considers only the ESP with that GPT unique
GUID, calls `disk_policy::designate_esp` for it before building the FAT volume
(a refusal is `RootMountError::Designate`), and mounts it read-write at `/boot`
and `/mnt/boot`; no other ESP is mounted, and with no match it returns
`RootMountError::SelectorNoMatch`.

`root_mount::try_mount_efi_system_partition()` attaches one FAT filesystem at
both NARF's `/boot` and `/mnt/boot`, which is visible as `/boot` to the installed
CachyOS PID 1 rooted at `/mnt`. It does so only when the registered GPT
partition metadata has the UEFI EFI System Partition type GUID; it does not
encode a block device name, partition label, or filesystem UUID. The nested
attachment may precede the `/mnt` root attachment during boot, so mountinfo
derives parentage from the finished tree rather than requiring parent-first
registration. The boot initcall runs before PID 1 so systemd observes the
existing fstab target through its mount table. After late block sysfs
population, boot marks a bounded replay window and queues canonical
disk and partition ADD events under `/devices/virtual/block/`. udevd replays only that finished
projection, not arbitrary earlier bring-up events; this lets it create the ESP
UUID device unit even if its userspace trigger helper is unavailable during
early setup.

Zlib and legacy LZ4 images are supported. LZMA, LZO, XZ and Zstandard images
are rejected at mount with `FsError::Unsupported` until bounded no_std
decoders are available. The complete compatibility matrix and fixture
coverage are recorded in
`drivers/fs/squashfs/SQUASHFS_LINUX_COMPAT_AUDIT.md`.

### 3.12a Network sysctls

`procfs::sys_net` serves `/proc/sys/net`. Those that the socket layer registers for itself
(`rps_default_mask`, `somaxconn`, `optmem_max`, `txrehash`, `txq_reselection_ms`,
`tstamp_allow_data` and `bypass_prot_mem` of `net/core`, `net/unix/max_dgram_qlen`,
`net/ipv4/ping_group_range`,
`net/ipv4/tcp_*` but `tcp_mem` and `tcp_max_orphans`,
`ip_default_ttl`, `ip_no_pmtu_disc` and `route/{min_pmtu,mtu_expires,min_adv_mss}` of `net/ipv4`,
`net/ipv6/bindv6only`, `net/vsock/child_ns_mode`) are its reader's network
namespace's. `net/ipv4/conf`, `net/ipv4/neigh`, `net/ipv4/ip_forward`, `net/ipv4/{igmp,icmp}_*`,
`net/ipv4/fwmark_reflect`, `net/ipv4/route/flush` and `net/ipv6` are those of the
namespace whose task opens a file, and its root may write them: `conf`
(`narf_lib::sysctl::{ipv4_conf, ipv6}`) with `all`, `default` and `lo`, which a new
namespace starts with as `net/core/devconf_inherit_init_net` says, `ipv4/neigh` and
`ipv6/neigh` (`narf_lib::sysctl::{neigh4, neigh6}`), whose `default`, with `gc_*`, starts
with that of the initial one unless `net/core/neigh_inherit_init_net` is 0, and the values
of the namespace (`narf_lib::sysctl::ipv6_net`), of which those of `ipv6/route` are for
namespaces of the host's users. The others hold for the machine, where Linux has them
once for each network namespace, and only the initial namespace writes them. Any other
write is `EPERM`, and one to a
device that is gone is `ENOENT`; reads are not restricted. `conf` has the
directories of the devices of the reader's namespace, `all`, `default` and `lo`
only: `install_device_names(DeviceNames { net, key, shown })` tells the namespace of a
device, its key from its name, and its name from its key. A
device's file in `/proc/net/bonding`, `/proc/net/vlan` and `/proc/net/dev_snmp6` is in that of its
namespace only (`ProcFile::net_ns_id`).
The numbers of `net/ipv4/conf` and `net/ipv6` are read as `proc_get_long` reads them, in
base 16 or 8 too, up to white space; a time in seconds has to fit an int in jiffies (HZ
1000).

All that is below `/proc/sys/net` belongs to root of the user namespace that owns the
reader's network namespace, and `CAP_NET_ADMIN` over that one gives the owner's mode
bits (`net_owner::caller_administers`). For every other caller, and for all other
sysctls, the owner's bits of the mode are those of the host's root and the group's
those of its group, by the effective ids (`test_perm`,
`procfs::sys::install_callers_bits`); no `CAP_DAC_OVERRIDE` counts.
`FileOps::permission` answers open(2) and access(2) so in place of the mode
(`EACCES`), and each read and write asks again of whoever calls (`EPERM`, `ENOENT`
once the namespace has ended). A key stays with the network namespace
that it was opened in, whether it is that one's or holds for the machine, and a device's
is `ENOENT` once the device is in another. `chmod` and `chown` of a sysctl are `EPERM`.

### 3.13 Pid sysctls

`procfs::sys_kernel` owns `kernel.pid_max` and serves `kernel.ns_last_pid`
for the pid allocator in narf-userspace:

```rust
pub const PID_MAX_MIN: u32;       // RESERVED_PIDS + 1 = 301
pub const PID_MAX_LIMIT: u32;     // 4 Mi
pub fn pid_max() -> u32;          // the allocator's live, exclusive bound
pub fn set_pid_max(n: u32) -> Result<(), FsError>;   // [PID_MAX_MIN, PID_MAX_LIMIT]
pub fn install_ns_last_pid_hooks(read: fn() -> i64, write: fn(&str) -> Result<(), FsError>);
pub fn parse_dointvec_minmax(v: &str, min: i64, max: i64) -> Result<i64, FsError>;
```

`pid_max` writes are `proc_dointvec_minmax` over `[301, 4194304]`.
`ns_last_pid` is registered 0666 in every build; the installed hooks resolve
the caller's pid namespace and perform the capability check. Before the hooks
are installed it reads `0` and refuses writes.

`kernel.panic` and `kernel.panic_on_oops` (0644, `proc_dointvec`) are
`narf_console::panic_timeout` and `panic_on_oops`, which the panic path reads
(`console/` §3.2). `kernel.panic_print` is the mask of what a panic prints
besides, `kernel.panic_sys_info` the same mask as Linux's names, and
`kernel.kernel_sys_info` the mask that counts while that one is 0.

`kernel.sched_energy_aware` (0644) turns energy aware scheduling off and on
(`narf_scheduler::energy`, `sched_energy_aware_handler`). On a machine that cannot
do it, because its CPUs are equal, it has SMT, or a governor is not `schedutil`,
the file is empty and a write is `EOPNOTSUPP`. A write needs `CAP_SYS_ADMIN`
(`EPERM`) and is 0 or 1.

The files of the lockup detectors (`kernel.watchdog`, `nmi_watchdog`,
`soft_watchdog`, `watchdog_thresh`, `softlockup_panic`, `hardlockup_panic`)
exist only in a kernel built with the detectors (`observability/` §3.5), as in
Linux without `CONFIG_LOCKUP_DETECTOR`.

`kernel.sched_util_clamp_min`, `_max` and `_min_rt_default` (0644) are the
scheduler's utilisation clamps of the system (`scheduler/` §3.2): 0 to 1024,
1024 at boot, `EINVAL` for anything else and for a minimum above the maximum.

### 3.14 Kernel symbols: `/proc/kallsyms` and `kernel.kptr_restrict`

`/proc/kallsyms` (0444) renders the image's symbol table
(`narf_observability::kallsyms`, built by `cargo narf build kallsyms`) in Linux's
`kernel/kallsyms.c::s_show` format, one `%px %c %s\n` line per symbol in
ascending address order: 16 zero-padded lowercase hex digits, the `nm(1)`
type letter, and the `nm -C` name (Rust names demangled without the hash,
at most `KSYM_NAME_LEN - 1` = 511 bytes). Text and data symbols are listed
(`CONFIG_KALLSYMS_ALL`), including `_text`, `_stext`, `_etext`, `_sdata`,
`_edata` and `_end`; addresses are runtime (KASLR-slid) addresses. There are
no module symbols yet and no `\t[module]` suffix; `/proc/modules` lists
loaded modules in Linux's format with the same address gate.
An image linked without the patch step has an empty `/proc/kallsyms`.

```rust
// procfs::kallsyms
pub const CAP_SYSLOG: u32;                                   // 34
pub fn kallsyms_show_value(cap_syslog: impl FnOnce() -> bool) -> bool;
pub fn register_all();

// procfs::keys: /proc/keys, /proc/key-users and kernel.keys.*. The key service
// is in narf-userspace and installs the tables, each bound to its opener.
pub trait KeyTables: Sync {
    fn keys(&self) -> Arc<dyn ProcFile>;
    fn key_users(&self) -> Arc<dyn ProcFile>;
    fn charge(&self, uid: u32, bytes: usize) -> bool; // one more key; false: over quota
    fn uncharge(&self, uid: u32, bytes: usize);
}
pub fn install_key_tables(tables: &'static dyn KeyTables);
pub struct HeldKey;                            // a key held outside the service, in quota
impl HeldKey { pub fn new(uid: u32, bytes: usize) -> Result<Self, FsError>; } // QuotaExceeded
pub fn quota_of(uid: u32) -> (usize, usize);  // live [root_]maxkeys, [root_]maxbytes
pub fn gc_delay() -> u32;                      // live kernel.keys.gc_delay; boots 300
pub fn persistent_expiry() -> u32;             // boots 259200

// procfs::sys_kernel
pub fn kptr_restrict() -> u32;           // live kernel.kptr_restrict, 0..=2; boots 0
pub const PERF_EVENT_PARANOID_DEFAULT: i32; // 2
pub fn perf_event_paranoid() -> i32;     // live kernel.perf_event_paranoid; boots 2
pub fn set_perf_event_paranoid(n: i32) -> Result<(), FsError>; // -1..=3, else InvalidData
pub const PERF_EVENT_MLOCK_KB_DEFAULT: i32;                     // 512 + PAGE_SIZE / 1024 = 516
pub fn perf_event_mlock_kb() -> i32;     // live kernel.perf_event_mlock_kb
pub fn set_perf_event_mlock_kb(kb: i32);
pub fn perf_event_max_stack() -> i32;    // live kernel.perf_event_max_stack; boots 127
pub fn perf_event_max_contexts_per_stack() -> i32; // boots 8
pub struct PerfCallchainUser;            // an event that samples call chains
impl PerfCallchainUser {
    pub fn new(max_stack: i32) -> Option<Self>; // None (EOVERFLOW) above the limit
    pub fn max_contexts(&self) -> i32;
}
```

`kernel.perf_event_max_stack` (0 to 655360) and
`kernel.perf_event_max_contexts_per_stack` (0 to 1000) are Linux's
`callchain_sysctl_table`: 0644 `proc_dointvec_minmax` ints. A value out of range
is `EINVAL`; one in range is `EBUSY` while any `PerfCallchainUser` lives.

`kernel.perf_user_access` (aarch64 with a PMU; 0644, 0 or 1, else `EINVAL`;
boots 0) lets user space read the counters of events that ask for it
(`userspace/` §3.1, `armv8_pmu_sysctl_table`).

`kernel.perf_event_mlock_kb` is Linux's `sysctl_perf_event_mlock`: a 0644
`proc_dointvec` int that boots at 516 KiB (512 KiB of data plus the metadata
page). Any int is accepted, a negative one included (Linux shifts and widens
it to an unsigned long, an effectively unlimited allowance); text that is not
an int is `EINVAL`. Perf charges each user up to that many KiB of ring buffer
per online CPU before charging the mapping address space (`userspace/` §3.1).

`kernel.perf_event_max_sample_rate` and `kernel.perf_cpu_time_max_percent` are
0644 `proc_dointvec_minmax` ints over `narf_lib::perf_limits::LIMITS`, which boot
at 100000 and 25. The rate is at least 1 and refuses a write (`EINVAL`) while the
percentage is 0 or 100, which switch the time throttle off with Linux's warning;
the percentage is 0 to 100, and a write of either recomputes the allowed length
of a sample. Both can be given on the command line as `sysctl.kernel.*`.

`kallsyms_show_value` is `kernel/ksyms_common.c`'s: `kptr_restrict` 0 shows
values when `perf_event_paranoid <= 1`, else falls through to 1; 1 shows them
to an opener holding `CAP_SYSLOG` in the initial user namespace
(`caller_capable`); 2 shows them to nobody. The answer is computed ONCE, in
`ProcFile::open` (the opener's context, Linux's `file->f_cred`), and fixed
for the descriptor: dropping privilege after open does not hide values, and
gaining it does not reveal them. A reader denied values sees every address as
`0000000000000000` — never a subset — while names and types are unchanged.
Reads stream through a per-open cursor (seq_file semantics: sequential reads
continue, any other offset re-renders from the start).

`kernel.kptr_restrict` is a 0644 sysctl, `proc_dointvec_minmax_sysadmin`
over `[0, 2]`: a write needs `CAP_SYS_ADMIN` (`EPERM` otherwise, whatever the
file mode allowed) and anything else is `EINVAL`. It boots at **0** and
`kernel.perf_event_paranoid` at **2**, Linux's compiled-in values: an ordinary
user profiles its own tasks in user mode and reads zeros from
`/proc/kallsyms`; kernel samples need `CAP_PERFMON`, addresses `CAP_SYSLOG`.
`sysctl.kernel.perf_event_paranoid=1` on the kernel command line
(`do_sysctl_args`; `apply_boot_args` reads this name and the two above) or a write of 1
lets every user profile the kernel for its own tasks and, at
`kptr_restrict` 0, read the addresses that takes.
`kernel.dmesg_restrict` is a read-only 1, the value of a Linux built with
`CONFIG_SECURITY_DMESG_RESTRICT`: `syslog(2)` needs `CAP_SYSLOG`.

`ProcFile` gains a per-open hook, the analogue of `proc_ops::proc_open`:

```rust
fn open(&self, ino: u64, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
    Ok(None)   // default: the shared read()-per-call adapter
}
```

The registry adapter's `open_instance_checked` calls it after the DAC check,
in the opener's context. A file whose content depends on who opened it, or
that streams a large body, returns its own `FileOps`, which then serves every
read and write on that descriptor.

A registry entry can also be a symlink, Linux's `proc_symlink`:

```rust
fn is_symlink(&self) -> bool { false }        // ProcFile default
pub struct ProcSymlink(pub &'static str);     // fixed target, 0777
```

An entry whose `is_symlink()` is true lists as `DT_LNK`, stats as `S_IFLNK`
with `st_size` the target's length, and `read()` is the target that path
walks follow and `readlink(2)` returns. `/proc/device-tree` is one
(`/sys/firmware/devicetree/base`, registered when a Devicetree is present).

### 3.15 CPU statistics (`/proc/stat`, `/proc/softirqs`, task stat times)

`/proc/stat` follows `fs/proc/stat.c::show_stat`. The aggregate and per-CPU
lines carry `user nice system idle iowait irq softirq steal guest guest_nice`
in USER_HZ (100) ticks from `narf_scheduler::cpu_times` (`scheduler/` §3.4.1);
the aggregate sums nanoseconds before converting, so it may exceed the sum of
the per-CPU lines by less than one tick per CPU. `ctxt` is
`nr_context_switches()`, `procs_blocked` is `narf_lib::kstat::nr_iowait_total`
and `softirq` is the total followed by the ten per-vector totals.
`/proc/softirqs` (`fs/proc/softirqs.c`) prints the per-CPU execution counts of
each vector (`narf_lib::kstat`, mapping in `lib/` §3.10) for every online CPU.
`/proc/uptime`'s idle sums the CPUs' idle time, iowait excluded.
`ProcTaskInfo::{utime,stime,cutime,cstime}_ticks` are stat fields 14-17:
the thread group's times and its reaped children's for `/proc/<pid>/stat`; a
`/proc/<pid>/task/<tid>/stat` row substitutes the thread's own utime/stime
from `ThreadStat` and keeps the group's cutime/cstime (`do_task_stat`).

`/proc/schedstat` follows `kernel/sched/stats.c::show_schedstat` at version
17: `version 17`, `timestamp <jiffies>`, then per online CPU a
`cpuN yld_count 0 sched_count sched_goidle ttwu_count ttwu_local rq_cpu_time
run_delay pcount` line and its `domainN <name> <%*pb span>` lines carrying
3×11 load-balance, 9 active/exec/fork-balance and the `ttwu_wake_remote
ttwu_move_affine ttwu_move_balance` counters, from `narf_scheduler::schedstat`
(`scheduler/` §3.4.0; the load-balance columns are zero).
`/proc/<pid>/schedstat` (`proc_pid_schedstat`) prints `run_time wait_time
timeslices`, `wait_time` being the task's `run_delay`. `/proc/narf/ipi` prints
one row per online CPU: reschedule IPIs received, sent, and avoided (target
already notified, target polling in idle, kick already in flight), whether it
is polling in idle now, and TLB-shootdown IPIs received, requests published
(kernel and tagged), peers targeted and IPIs sent.

`/proc/narf/tasks` adds the existing scheduler accounting to hidden-task
diagnostics: `utime_ns`, `stime_ns`, completed outer `polls` and stackful
`dispatches` on each group/task, plus each task's home `cpu` and `runnable`
flag. At most 40 group and 64 task rows are emitted, ordered by accumulated
CPU time. These are best-effort queued/parked snapshots, not a global
stop-the-world view; running or wake-inbox tasks can be absent. Reads add no
hot-path instrumentation, and the fields are cumulative counters, not rates.

### 3.16 Interrupt descriptors (`/proc/irq`)

`procfs::irq::init` is `kernel/irq/proc.c::init_irq_proc`: it registers
`/proc/irq/default_smp_affinity` (`irq_default_affinity`; a write without an
online CPU is `EINVAL`) and installs `register_irq_proc` /
`unregister_irq_proc` into `narf_interrupts::affinity::set_irq_proc_hooks`, so
every allocated vector (NARF's interrupt number, as in `/proc/interrupts`) has
`/proc/irq/<n>/{smp_affinity, smp_affinity_list, affinity_hint, node,
effective_affinity, effective_affinity_list, spurious}` until it is freed.
Masks print `nr_cpu_ids` wide (`%*pb` 32-bit hex chunks, `%*pbl` ranges) and
parse 64 bits wide (`procfs::irq::bitmap_parse` / `bitmap_parselist`, Linux
`bitmap_parse` / `bitmap_parselist` with their EINVAL / ERANGE / EOVERFLOW
cases; EOVERFLOW surfaces as `FsError::InvalidData`). A write of
`smp_affinity{,_list}` is `write_irq_affinity`: `EPERM` unless
`irq_can_set_affinity_usr` (the files are then 0444; a managed vector is
never settable), `EINVAL` for a mask with no online CPU, otherwise
`irq_set_affinity` (stored for startup on an MSI vector not started yet).
`node` is `irq_desc_get_node`, `-1` for `NUMA_NO_NODE`. A handler's own
`/proc/irq/<n>/<name>/` directory is not created.

`sysfs::firmware_attributes` is the firmware-attributes class
(`drivers/firmware/firmware_attributes_class.c`): `device_create(name)` makes
`/sys/devices/virtual/firmware-attributes/<name>` with its `subsystem` link,
writable `uevent`, `attributes/` and `authentication/` directories and the
`/sys/class/firmware-attributes/<name>` link, and sends `KOBJ_ADD`
(`EEXIST` for a duplicate name); `device_unregister` sends `KOBJ_REMOVE` and
removes both. `add_attr(kobj, name, mode, show, store)` declares one file with
its Linux mode and fallible callbacks: no `show` reads `EIO`, no `store` is
read-only. `notify_change` sends `KOBJ_CHANGE`. The BIOS drivers are specified
in `drivers/platform/specification/firmware-attributes.md`.
`FsError::OperationNotSupported` is `EOPNOTSUPP` on every path.

### 3.17 Files about one task (`/proc/<pid>/`, `/proc/<pid>/task/<tid>/`)

Both directories are made from one table (`procfs::pid_ext`), which says for each
file whether Linux has it for a process (`tgid_base_stuff`), for a thread
(`tid_base_stuff`) or for both. A file of a thread's directory describes the
thread; what the threads of a process share is the same in both.

```rust
// procfs::task_ops: what the files ask the process layer. `task` is an outer
// number, the pid of a process or the tid of any thread.
pub trait ProcTaskOps: Sync {
    fn exists(&self, task: u64) -> bool;
    fn may_access(&self, task: u64) -> bool;     // PTRACE_MODE_READ_FSCREDS
    fn sys_admin(&self) -> bool;
    fn mm(&self, task: u64, check: bool) -> Result<MmUser, FsError>; // mm_access
    fn children(&self, task: u64) -> Vec<u64>;
    fn audit(&self, task: u64) -> Result<(u32, u32), FsError>;
    fn may_set_loginuid(&self, task: u64) -> Result<(), FsError>;
    fn set_loginuid(&self, task: u64, uid: u32) -> Result<(), FsError>;
    fn set_oom_adj_legacy(&self, task: u64, value: i16) -> Result<(), FsError>;
    fn resctrl_groups(&self, task: u64) -> Result<String, FsError>;
    fn arch_status(&self, task: u64) -> String;
}
pub fn install_proc_task_ops(ops: Option<&'static dyn ProcTaskOps>)
    -> Option<&'static dyn ProcTaskOps>;
```

Who may look is Linux's: `maps`, `smaps`, `smaps_rollup`, `numa_maps`,
`pagemap`, `environ` and `auxv` need `mm_access` at `open(2)` (`EACCES`), and the
file stays with that mm: after an exec it is empty. A task without an mm, such as
a kernel thread or a zombie, has empty `maps`, `smaps` and `numa_maps`, and the
others do not open (`ESRCH`). `syscall`, `stack` and
`personality` ask at the read (`EPERM`), after they looked at the task, so that
nothing of a program that an exec started in between gets out. `stat` and `wchan` leave out addresses
for who may not trace the task. `pagemap` shows frame numbers, and `stack`
anything at all, to `CAP_SYS_ADMIN` only. Without an installed `ProcTaskOps`
there are no tasks (`ESRCH`).

`pagemap`, `clear_refs` and `smaps` are `memory/`'s `page_views`, `clear_refs` and
`mem_size_stats` (`procfs::task_mmu`). `smaps` has a `ProtectionKey:` line where the
CPU has protection keys. `sched` has the load averages of the scheduler's `pelt` and what
NUMA balancing counted (`numa_faults`). `FileOps::is_shmem()` says that a file's
pages are shared memory, for `RssShmem`.

### 3.18 fscrypt (`filesystem/src/fscrypt/`)

Linux-compatible per-file encryption (`Documentation/filesystems/fscrypt.rst`),
byte-compatible with Linux on disk and at the ioctl ABI so a tree Linux
encrypted unlocks here and the other way round.

```rust
pub mod policy;  // Policy::{V1, V2}, Context (28 / 40 bytes on disk), FsParams,
                 // mode_info(num) -> ModeInfo { cipher, key_size, iv_size, .. },
                 // Policy::supported(&FsParams) (fscrypt_supported_policy)
pub mod kdf;     // Hkdf (HKDF-SHA512 over the crypto API's hmac(sha512)),
                 // v1_derive (AES-128-ECB KDF), siphash24
pub mod keyring; // Keyring (per superblock): add / add_hw_wrapped / begin_remove /
                 // finish_remove(mk) / status / verify_added / clear; v2 user
                 // claims by fsuid; MasterKey::active_inodes() (mk_active_refs
                 // less presence); set_inline_crypt(Option<InlineCryptDev>) /
                 // inline_crypt() (SB_INLINECRYPT + the device's CryptoProfile);
                 // PreparedKey::{Tfm, Inline(InlineKey)} (blk-crypto key,
                 // evicted from the device on drop)
pub mod inode;   // InodeKey::setup(keyring, ctx, ino, kind, fs, uuid, dirhash)
                 //   -> Setup::{Unlocked(Arc<InodeKey>), Locked};
                 // crypt_block (async, per data unit), crypt_data_unit_sync
                 // (one short unit: UBIFS data nodes), encrypt_name /
                 // decrypt_name, iv(index); is_inline(), inline_crypt(lblk)
                 //   -> Option<BioCryptContext> (key + fscrypt_generate_dun)
pub mod fname;   // encrypted_len, nokey_name / decode_nokey_name (base64url of
                 // {le32 hash[2]; bytes[149]; sha256[32]}), symlink_disk
// DirOps::ioctl_user(cmd, arg, ctx) -> FsFuture<u64>: guarded user access for
// directory fds (default Unsupported, which falls back to ioctl_async).
pub mod ioctl;   // FS_IOC_{SET,GET}_ENCRYPTION_POLICY(_EX), _PWSALT, _NONCE,
                 // {ADD,REMOVE}_ENCRYPTION_KEY(_ALL_USERS), _KEY_STATUS over
                 // trait FscryptInode; ioctl(inode, cmd, arg, cx) -> Option<Result>;
                 // FscryptInode::lock_files(&mk) -> FsFuture<()>
                 // (try_to_lock_encrypted_files: sync, evict dentries, evict
                 // unused inodes; busy ones are counted by mk's active refs)
pub enum DummyPolicy { V1, V2 } // test_dummy_encryption
```

Ciphers are allocated from the crypto API by Linux name (`xts(aes)`,
`cts(cbc(aes))`, `hctr2(aes)`, `essiv(cbc(aes),sha256)`,
`adiantum(xchacha12,aes)`); a mode whose algorithm is not registered cannot be
unlocked (`EOPNOTSUPP`). Errors without an `FsError` variant (`ENOTDIR`,
`ENOTEMPTY` from SET_POLICY) are returned as a raw negative errno in the
ioctl's `Ok` value. Every unlocked inode's `InodeKey` holds an active reference
on its master key. Every claim on a v2 key is a key in the claiming user's
quota (`procfs::keys::HeldKey`, `EDQUOT` when it is full; shared with the
user's `add_key` keys and counted in `/proc/key-users`) until the claim goes.
Lookups cost the logarithm of the number of keys.
Key removal wipes the secret; the filesystem's `lock_files`
then writes back, drops the dentries pinning the key's inodes and evicts every
one nothing else uses (its key and plaintext page cache go). Inodes still in
use keep their keys: the removal reports `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY`,
the key stays `INCOMPLETELY_REMOVED` (no new inode unlocks with it, any user
may retry, a re-add makes it present again) and leaves the keyring when the
last such `InodeKey` drops.

On a filesystem mounted `-o inlinecrypt` (`Keyring::set_inline_crypt`) a
regular file's contents key is a blk-crypto key (block §3.9) with
`fscrypt_get_dun_bytes`' DUN size and the inode's data unit size; the
filesystem submits each block with `inline_crypt(lblk)` and the device's
inline engine or the blk-crypto fallback en/decrypts it, writing the same
ciphertext as the software path. Per-mode keys are cached per implementation.
`FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED` (identifier key specs only, 16..=128 bytes)
asks the device to derive the 32-byte software secret
(`blk_crypto::derive_sw_secret`; `EOPNOTSUPP` without `-o inlinecrypt` or
wrapped-key support); HKDF is keyed with it and the identifier taken with
context 8. A wrapped key unlocks only IV_INO_LBLK_64 / _32 policies (`EINVAL`):
regular files use the wrapped key itself as their `HwWrapped` blk-crypto key
(`EINVAL` without `-o inlinecrypt`, `EOPNOTSUPP` without device support), and
names keys derived from the software secret. Without `-o inlinecrypt` contents
are encrypted through the crypto API, where Linux 7.3 uses
blk-crypto-fallback; the bytes are the same. LINUX-GAP: no `key_id` from
process keyrings, no legacy `fscrypt:` session-keyring keys.

ext4 (`drivers/fs/ext2`) mounts `INCOMPAT_ENCRYPT`: `EXT4_ENCRYPT_FL` inodes
with their context in xattr index 9 name `c`, per-block contents encryption
in the page cache's read and write paths, ciphertext directory entries
(linear and htree, hashed over the ciphertext), encrypted symlinks,
`test_dummy_encryption[=v1|v2]`, `inlinecrypt` (contents through
`Ext2Volume::read_crypt_block` / `write_crypt_block`, one block per
blk-crypto request), and the password salt at superblock offset
0x258. Without the key a directory lists and resolves no-key names, removal by
no-key name works, and create / link / rename / open of a regular file are
`ENOKEY`; linking or renaming an inode into a directory of another policy is
`EXDEV`. An encrypted directory may hold only inodes of its own policy
(`fscrypt_has_permitted_context`, comparing the two contexts, so no key is
needed): looking up a directory or symlink that is not is `EPERM`
(`ext4_lookup`), and so is opening such a regular file through it
(`DirOps::check_open_child`, `fscrypt_file_open`; the file's own missing key
is `ENOKEY` first). LINUX-GAP: no casefolded encrypted directories, no
inline-data encrypted inodes. UBIFS (read-only) serves encrypted images the
same way for reading: contents per data node through
`InodeKey::crypt_data_unit_sync`, ciphertext-hashed names with long no-key
names resolved by hash and cookie, encrypted symlinks, the hidden `c`
context attribute, the same lookup and open checks, and the fscrypt ioctls
(`SET_ENCRYPTION_POLICY` is `EROFS`, `GET_ENCRYPTION_PWSALT` `ENOTTY`).

### 3.19 Swap files and `/proc/swaps` (`filesystem/src/swapfile.rs`)

```rust
pub fn activate(path: String, file: TcbArc<dyn FileOps>, mount: Option<Arc<SuperActive>>,
    options: SwapOnOptions, in_use: impl FnOnce() -> bool) -> Result<(), SwapOnError>;
pub fn start_deactivation(file: &dyn FileOps) -> Option<u8>;    // swapoff: the swap type
pub fn finish_deactivation(swap_type: u8) -> Result<(), RemoveSwapError>;
pub fn any_active() -> bool;
pub fn is_active(file: &dyn FileOps) -> bool;      // IS_SWAPFILE
pub fn claimed_with(name: &str) -> Vec<&'static str>; // itself, its disk, its partitions
pub fn device_is_active(name: &str) -> bool;       // one of those is an area
pub fn device_holds_area(name: &str) -> bool;      // or holds a swap file
pub fn any_file_on(dev: u64, which: impl Fn(&str) -> bool) -> bool;
pub fn any_in(fs: &TcbArc<dyn FsInstance>) -> bool;
pub fn totals() -> (u64, u64);                     // si_swapinfo, in pages
// FileOps
fn swap_device(&self) -> Option<TcbArc<dyn BlockDeviceSync>>;
fn pin_blocks(&self) -> FsFuture<'_, ()>;
fn unpin_blocks(&self);
```

Swap I/O goes to the blocks of the area's device and bypasses the filesystem,
as on Linux. `activate` syncs the file, reads the `mkswap` header, asks
`FileOps::bmap` for the block of every page up to the header's `last_page`, and
keeps the runs. A hole, a page that is not contiguous and page-aligned on the
device, bad pages in a file's header, an encrypted file, and a filesystem
without `bmap` and `swap_device` are `EINVAL`. ext2, ext3 and ext4 provide them;
Btrfs, FAT and tmpfs do not. All that is done once to find out what is no swap
area, and again with the file pinned. A block node is used whole. A loop device, and
whatever lies on one, is `EINVAL` too, unlike on Linux: its I/O goes through a
filesystem that may be waiting for the memory a page-out is to free.

While an area is active its file's blocks belong to the swap code. The system
call layer therefore refuses, with Linux's errnos, to write, shrink, `fallocate`
or map it shared and writable (`ETXTBSY`), and to unlink or rename it (`EPERM`).
Below that check the filesystem and the block node refuse the same changes with
`FsError::Busy`: ext2 tests the pin under the inode-update lock, so a write that
passed the check just before the swapon cannot move a block the area has mapped,
and a store through a mapping made before it is a `SIGBUS`. The file may still
grow. A read-only remount of its filesystem is `EBUSY`; one of a single mount
(`MS_BIND`) is not, unlike on Linux, and does not keep `swapoff` from working.
A device that is an area, or holds a swap file, cannot be opened with `O_EXCL`
(`EBUSY`; nor can its disk or its partitions). A device that is an area cannot be
mounted, nor can its disk or its partitions, and a mounted one cannot be
activated. The mount of a swap file is busy,
and a lazy unmount leaves its superblock alive until `swapoff`. Two names of one
inode, or two nodes of one device, are one area.

`/proc/swaps` prints `swap_show`'s lines. Only areas `swapon(2)` activated are
listed; `/proc/meminfo` and `sysinfo(2)` count every area that has a size, and of
one that a `swapoff` is emptying only the pages still in it. An open file polls
`POLLERR | POLLPRI` once after each swapon or swapoff (`swaps_poll`).

### 3.20 zram disks (`filesystem/src/devfs_zram.rs`, `sysfs/zram.rs`)

```rust
pub fn init(devices: u32);                  // zram.num_devices=, default 1
pub fn add() -> Result<u32, FsError>;       // hot_add
pub fn remove(number: u32) -> Result<(), FsError>;   // hot_remove
```

`/dev/zram<N>` (major 251) is a disk of 4 KiB blocks whose pages are kept
compressed in RAM (`narf_memory::zram`). It is in the block registry from the
start, with size 0 until `disksize` is written. `/sys/block/zram<N>/` has the
driver's attributes with its formats and errors: `disksize`, `initstate`,
`reset`, `comp_algorithm`, `max_comp_streams`, `mem_limit`, `mem_used_max`,
`compact`, `idle`, `io_stat`, `mm_stat` and `debug_stat`.
`/sys/class/zram-control/` has `hot_add` and `hot_remove`. `reset` and
`hot_remove` are `EBUSY` while the node is open or the device is mounted, an
active swap area or mapped by device-mapper. Something that only walks the block
registry also holds a device for a moment, so they wait up to 200 ms before they
say so.

`devfs_block::device_number` (crate-private) gives the device number that `/dev`,
sysfs, `/proc/partitions`, `/proc/diskstats`, device-mapper and the io controller
show for a disk. `/proc/partitions` leaves out a disk of size 0.

A discard frees the pages it covers, and swap frees each page as soon as it no
longer needs it. The write policy for disks (`narf.disks=`) does not apply.

LZ4 is the only `comp_algorithm`; any other is `EINVAL`, as for one that a Linux
kernel was built without. There is no writeback (`CONFIG_ZRAM_WRITEBACK`), no
recompression (`CONFIG_ZRAM_MULTI_COMP`) and no `block_state`. The pool has the size
classes of zsmalloc, with zspages of up to eight pages, so an object can go over the
end of a page. `compact` moves the objects of nearly empty zspages into others and frees
the pages (`zs_compact`), as reclaim does when memory is short; `mm_stat` has the
pages that this freed in its seventh field.

`sysfs::kobject_add_read_effect_attr` (crate-private) is for an attribute that
does something when it is read, like `hot_add`: its callback runs once for a
read from the start, and not for a `stat`.

## 4. Invariants & safety properties

- **No ambient root.** A task that holds no `Cap<FileNode, _>` can
  access no files, period.
- **No path escape.** Resolving `a/../../b` never escapes `root`;
  the resolver treats `..` as node-local navigation only.
- **Symlink bound** prevents cycles.
- **Cross-FS operations** (e.g. rename across mounts) are not
  transparent — they return an error that forces the caller to
  copy + unlink explicitly.
- **Cap invariants** — a `FileCap` with `Read` cannot be used for
  writes; rename requires both source and destination to be held
  with sufficient rights.
- A filesystem driver crashing in its domain fails open operations
  with `FsError::FsDomainFault` but does not take down `filesystem/`
  core.
- **File / directory operations follow the `abi/` §3.1 cancellation
  protocol.** A `read` / `write` Future that is dropped mid-I/O
  requests cancellation; the filesystem driver either aborts the
  in-flight `block/` request (preferred for read; `block/` honours
  this) or, for a write already committed to log/journal, returns
  `CancelRequested` and the caller must await the actual commit.
  Partial writes report bytes-durable in the `Cancelled` completion
  so callers can seek past them without re-reading. The FS core
  never releases a `FileCap`'s backing inode ref until all in-flight
  submissions against it have drained terminal completions.
- **A superblock is synced when its last active reference goes**
  (§3.5.2): the last unmount syncs it before returning, a lazily detached
  one when its last open file closes, never one marked read-only.
- **Directory positions are the filesystem's cookies** (§3.4.1). A
  directory's file position is the `next` of the last entry returned,
  never an entry count; unlinking a name moves no other name's position.

## 5. Architecture notes

Arch-neutral at the spec level. Two arch-touches:

- Page-cache backing uses `memory/`'s huge-page support where
  beneficial.
- Direct I/O paths respect the host bus's alignment constraints
  (surfaced by `block/`).

## 6. Dependencies

- **Consumes:** `block/` (storage), `capabilities/`, `memory/` (cache
  + working mem), `ipc/` (driver transport), `crypto/` (integrity,
  Stage 4+), `time/` (mtime/ctime/atime), `tracing/` (per-op timing),
  `scheduler/`, `rcu/` (QSBR for immutable mount-routing snapshots and the
  non-sleeping dentry fast path). A walk that may await leaves QSBR first and
  continues through owned references; sleepable RCU is not held across
  filesystem I/O. `observability/` (the image's kernel symbol table, for
  `/proc/kallsyms`).
- **Provides to:** `userspace/` (the file-shaped ABI), `process/` (log
  storage for audit trails), future daemons (package manager,
  session manager, etc.).

## 7. Stage assignment

| Stage | Lands                                                               |
| ----- | ------------------------------------------------------------------- |
| 3     | VFS core (trait, resolution, open/read/write/stat), initramfs in-memory FS, virtiofs glue skeleton. |
| 4     | virtiofs and persistent compatibility drivers (including ext2 and btrfs), unified page cache, rename/link, native snapshot interface, `crypto/` integrity option. |
| post-1.0 | NARF-native filesystem and quota policy, ACL-like caps, and broader on-disk-format coverage. |

## 8. Resolved decisions

### 8.1 Persistent FS first target (resolved)

**Decision:** **NARF-native FS, "narffs"**, designed alongside
the kernel. ext4 port and littlefs adoption were both
considered; both are technically reasonable but neither
matches NARF's invariants:

- ext4 has too much POSIX legacy that doesn't fit the cap
  model (UID/GID, perms bits semantics).
- littlefs is great for embedded but lacks features needed
  for general-purpose use (xattrs, large file support,
  per-file encryption without bolt-ons).

narffs is a copy-on-write FS with:
- Per-file encryption built in (consumes
  `Cap<Key<Aes256Gcm>, Use>` from `crypto/`).
- xattrs as a first-class feature (no separate inode
  walk).
- Atomic rename via copy-on-write (every write is
  on a fresh extent until commit).
- B-tree-of-B-trees layout (Linux btrfs-shaped) for good
  scaling.

**Implementation status:** narffs remains the native-format target, not the
first persistent driver that landed. Compatibility drivers now implement ext2,
FAT-family formats, and read-write btrfs behind the same VFS
traits. Btrfs supplies the currently implemented native snapshot backend;
its compatibility driver also maintains already-enabled full qgroup trees,
enforces referenced/exclusive hard limits, supports V2 qgroup inheritance, and
implements full-qgroup enable/disable/rescan/create/assign/limit ioctls. It also
implements Linux simple quotas: post-enable extents have permanent owners,
usage updates incrementally with referenced equal to exclusive, shared-root
snapshots begin uncharged, and hierarchy inheritance and hard limits work in
simple mode. Simple-quota rescans are invalid and disabling preserves the
on-disk incompat bit and owner refs. Btrfs also assembles member devices by
FSID/devid; reads, writes, and grows SINGLE/DUP/RAID0/1/1C3/1C4/10/5/6 chunks;
and performs read-only degraded parity recovery. Its typed administration
surface adds/removes/replaces members, evacuates allocated devices, and
synchronously converts DATA/METADATA/SYSTEM profiles with
logical-address-preserving relocation. Linux lifecycle/balance ioctl dispatch
and asynchronous filtered balance controls remain future work, as does narffs.

### 8.2 POSIX semantics scope (resolved)

**Decision:** **NARF-native cap-strict semantics by default;
POSIX compat shim in `userspace/` for `relibc`**.

Native API:
- File access via `Cap<FileNode, Read | Write | Append>`.
- No UID/GID — caps replace ambient identity.
- No `seek` global state; reads/writes carry explicit
  offset.
- No symlink-following ambiguity; either `O_NOFOLLOW`-equivalent
  or explicit `read_link` then re-resolve.

POSIX compat in relibc emulates seek state, errno mapping,
default symlink-follow. Programs that link `relibc` see
POSIX-ish semantics; native programs see the cap-strict
form.

### 8.3 Case sensitivity (resolved)

**Decision:** **mandatory case-sensitive at the FS core**.
Compatibility filesystems (FAT, NTFS, HFS+) implement
case-folding internally but expose case-sensitive comparison
at the FS-trait boundary. Two files differing only in case
are distinct files at the cap layer.

### 8.4 xattrs (resolved)

**Decision:** **xattrs are first-class**, used for:
- Integrity tags (per-file content hash, signature).
- Encryption metadata (key id, IV).
- Per-file caps (audit info, compression hints).
- `tracing/` correlation metadata.

The `Cap<FileNode, _>` rights include
`ReadXattr | WriteXattr` so xattrs can be access-controlled
distinct from data. Reserved namespaces:

- `narf.*` — NARF-internal, restricted.
- `user.*` — application data, freely writable with
  `Write` rights.
- `security.*` — capability system, restricted.
- `trusted.*` — equivalent to Linux; restricted to
  privileged caps.

### 8.5 Directory atomicity (resolved)

**Decision:** **`filesystem/` core enforces atomic-rename
contract**; FS drivers must provide it. Specifically:

- `rename(old, new)` is atomic across crashes — either
  succeeds entirely or leaves the FS as-if-unchanged.
- Same for `link`, `unlink`, `mkdir`, `rmdir`.

narffs achieves this via CoW + atomic root-pointer flip.
ext4-port achieves it via journal. FAT achieves it via —
well, FAT can't fully; the FAT driver explicitly declares
`atomic_dir_ops = false` and the VFS rejects rename calls
that would cross-device on a non-atomic FS.

### 8.6 Encryption layer (resolved)

**Decision:** **per-file in `filesystem/`** (see `block/spec`
§8.4). Full-device encryption is a degenerate case of
per-file with one key applied uniformly.

### 8.7 System-caps tooling FS (resolved)

**Decision:** **a thin read-only `capfs` mount at
`/sys/narf/`** exposing the cap registry for tooling
discovery.

`/sys/narf/caps/<name>` returns the `CapKind` integer + the
list of holders (process IDs). Read-only; intended for
tooling like `narf-capdump` to enumerate the system without
querying `observability/` directly.

Mounted by default at boot; can be unmounted by privileged
process if not needed (production hardening).

## 9. ABI versioning

`filesystem/` exports through SDK at `@v0`:

- `Cap<FileNode, _>`, `Cap<DirNode, _>`, `Cap<MountPoint, _>`,
  `Cap<FsInstance, _>` (driver-side).
- `FileSystemOp` enum and result types.
- xattr namespace allowlist (frozen at v1.0; new namespaces
  are minor bumps).

`FILESYSTEM_ABI_MAJOR = 1`, `FILESYSTEM_ABI_MINOR = 0`.

## 10. Open questions

(All v0.1 questions are resolved in §8.)

### 10.1 A task's root and cwd as `struct path`

A task's root and cwd are kept as path strings (`ROOT_DIR_TABLE`,
`CWD_TABLE`, keyed by fs_struct), each with a reference on the
superblock of the mount it was taken on (§3.5.2). Linux keeps them as
`struct path`, a mount and a dentry, and resolution starts from those
objects, not from a string looked up again in the mount table. The
differences that follow:

- After `umount2(MNT_DETACH)` the reference keeps the superblock active,
  but a walk from a root or cwd on the detached mount resolves its path in
  the live table and no longer reaches the detached tree, where Linux
  keeps walking it.
- A root or cwd whose path is later covered by another mount, or moved
  with `MS_MOVE`, follows the path, not the mount and directory it was
  taken on.
- A cwd outside the task's root cannot be expressed: Linux's `chroot(2)`
  without a `chdir` leaves one, and `pivot_root` leaves a task's cwd at the
  old root where it is when the new root falls outside that task's root,
  where Linux moves it.

Closing them means resolving from a (mount, directory) pair held by the
fs_struct, which changes the path walk's starting point for every
syscall that takes a relative path or `AT_FDCWD`. That redesign is
deferred.
