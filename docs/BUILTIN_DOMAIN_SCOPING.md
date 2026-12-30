# Built-in Domain Scoping — Census (#4011 S4)

Module callbacks run inside their module's domain (call gate), BPF
programs inside the BPF domain, and dm-crypt key handling inside
KEYS. The net family, wireless watchdog, LED engine, CAN
protocol timer, block kblockd works, audio/input service tasks
(including the Berlin/SMBus stackful pumps), the hwrng feeder,
GPU IRQ bottom halves / fence routers / idle+TDR/power tasks,
declared hard-IRQ handlers and the driver-ioctl seam below are
scoped. What still runs unscoped in FRAME, with every domain
reachable: ACPI AML evaluation (ACPI/platform has no assigned
domain key, and evaluation allocates namespace/result objects
that escape to callers in every domain — the position is
recorded in `aml/src/interpreter.rs`), GPU client/presenter
tasks, shutdown-reaching thermal tasks and the remaining
stackful input pumps (Goodix ACPI, i2c-hid). Trap entry
installs scoped rights (FRAME + TCB + the interrupted keys, not
all-allow) and a hard-IRQ handler then runs in its declared
domain scope; undeclared handlers run in FRAME (see
Remainder).
This file is the census that decides, per subsystem, whether its
dispatch path can tolerate entering a driver domain, and records
the audit behind each assignment. It is the S4 remainder tracker:
a subsystem moves from "unscoped" to a domain only with its row
filled in.

## The mechanism

`narf_scheduler::domain_scope::BuiltinDomainScope` is the shared
synchronous scope (logical domain + hardware rights + preemption
pin, aarch64 TCO handled). Workqueue work declares its domain at
construction — `WorkStruct::new_in_domain` /
`DelayedWork::new_in_domain` — and the pool enters it around sync
work and around each poll of async work (never across an await).
Undeclared work defaults to FRAME, which is a no-op scope, so
adoption is per-subsystem and opt-in. Spawned service tasks and
IRQ bottom halves declare through `DomainTask` (per-poll scope
entry, never across an await) via `spawn_in_domain` /
`spawn_with_spec_in_domain` / `spawn_irq_thread_in_domain`;
stackful tasks declare via `spawn_stackful_in_domain`, whose
scope spans synchronous sleeps on the task's own stack (rights
are task context `kernel_switch` carries); hard-IRQ handlers
declare at install (`IrqAction`, `install_handler_named_domain`)
and dispatch enters the scope per handler; driver ioctls declare per instance
(`ioctl_domain`, census row below), through
`filesystem::ioctl_domain::enter_instance`, which on a stackful
task may span a sleep as `NestedDomainScope` may; devfreq profiles
carry a domain.

A scope also decides whose memory is allocated. It sets the open
shared-allocation windows (`with_shared_alloc`, registry and
`SharedMutex` guards) of the code around it aside, also when that
code is in the same domain, and puts them back when it ends. A
future that enters a scope per poll keeps the windows of the guards
it holds between polls (`CarriedWindows`). Interrupt bodies, page
faults on user memory that a copy in a scope touches, and the pumps,
timers and tasks that a waiter in a scope runs, all start as FRAME
with no window (`arch::NeutralRouting`,
`domain_scope::KernelWorkScope`).

Entering domain D leaves FRAME + D reachable and denies the other
fourteen (PKS), or runs on D's PCID clone with foreign private
slots and the BPF windows unmapped. FRAME staying open is what
makes built-in scoping possible at all today — built-in text,
stacks and the ordinary heap are FRAME — and also its limit: this
is cross-domain isolation, not frame confinement (#4011 S5).

## The audit a subsystem must pass

Before declaring a domain, its dispatch path must be shown to not:

1. touch another domain's tagged heap (`domain_heap` allocations,
   e.g. a module's `narf_kmalloc` buffers) or private PML4 slot
   (MMIO claimed into a module's slot);
2. touch the confined BPF windows (slots 273/275) or run BPF
   without nesting the BPF scope (tracepoint/XDP hooks nest it
   themselves; direct arena/text access does not);
3. sleep inside synchronous work while the scope pins preemption
   (async work is fine: the scope is per-poll; a declared
   stackful scope may span sleeps, but then its escaping
   allocations and cross-domain callbacks are the audit);
4. hand a pointer allocated inside the scope to code that will
   dereference it from another domain — ordinary heap allocations
   are FRAME and safe; `narf_kmalloc`-style domain-heap allocations
   are not, and built-in code does not use them.

## Census

| Subsystem dispatch | Domain | Status |
|---|---|---|
| Module init/exit + call-gate callbacks | module's | scoped (pre-existing) |
| BPF program runs | BPF (14) | scoped (pre-existing) |
| dm-crypt / LUKS key handling (`block::encrypted`) | KEYS (6) | scoped; migrated to the shared guard |
| LED trigger engine work (`drivers/leds`) | DRIVER_3 "input" (12) | **scoped in this change** — mailbox drain + trigger tick + `set_brightness` into FRAME device code or a module shim (nests its own scope); no foreign tagged heap, private slot or BPF window on the path |
| Net TX action / pool-grow / watchdog work (`net::txq`, `net::watchdog`) | DRIVER_0 "net" (9) | **scoped** (landed) — each work opens a shared-allocation window (`net::crossing`), as what it grows is the stack's; TX audit: `net_tx_action` is qdisc dequeue (FRAME-heap frames) → packet taps → driver `try_xmit_requeue`; no XDP/TC hook runs on this path (XDP is ingress, its TX/redirect egress uses `iface::send_on`, not this work), tap eBPF socket filters nest the BPF domain, classic BPF interprets over frame bytes, module netdev `try_xmit*` nests its module domain via `call_in_module_context`; pool-grow only prefills coherent DMA buffers in each pool's own domain; watchdog recovery is built-in NIC drivers resetting their own hardware (may wait, as LED I2C may) |
| ARP cache work (`net::arp_cache`) | DRIVER_0 "net" (9) | **scoped** with net TX — GC pass only retains/drops FRAME-heap cache entries and re-arms; no callbacks |
| Bridge / VXLAN table ageing (`net::l2_fdb`) | DRIVER_0 "net" (9) | **scoped** — the pass only drops FRAME-heap table entries and re-arms; no callbacks |
| Wireless watchdog work (`drivers/wireless/core`) | DRIVER_0 "net" (9) | **scoped** — step is the owning driver's dynamic-mechanism/radio state under its device mutex, FRAME-heap state + DRIVER_0-tagged coherent DMA; module wifi callbacks nest via call gate; no foreign tagged heap, private slot or BPF window; async per-poll scope |
| CAN protocol timer work (`net::can`, `CAN_TIMER_WORK`, `ISOTP_WORK`) | DRIVER_0 "net" (9) | **scoped** — 1 ms delayed work ticking BCM/J1939 socket timers, and the work that the ISO-TP high-resolution timer queues, which runs the same `can::tick`, over FRAME-heap socket state, allocating shared memory; no foreign tagged heap, private slot or BPF window declared on the path. Recorded here after the fact: it landed scoped without a census row, so its audit is this row, not a pre-landing one |
| Block / storage driver tasks + IRQ work | DRIVER_1 "block" (10) | **scoped in part** — kblockd run/rerun/poll works declare DRIVER_1 (audit in `block/src/dispatch.rs`), the NVMe IRQ handler declares DRIVER_1 at install, and block ioctls declare per instance (row below); probe/submit paths still run in caller context |
| Graphics / GPU work | DRIVER_2 "graphics" (11) | **scoped** for the DRM/GPU client pumps: intel KMS restore-on-master-release, VirtGpuResource host-unref (backing BO travels with the task, dropped only on host ack, leaked on failure) and the Phoenix client service are declared DRIVER_2; card/heap registration is the FRAME bind phase before the service spawns; BOs are created in syscall context on the shared heap and completions/fences cross by value/atomic. GPU module host callbacks nest via call gate; GPU IRQ bottom halves, fence routers, idle/TDR, power/DC, HPD and DP-AUX tasks also declare DRIVER_2, and so do the command-submission queues, the client and presenter tasks, clear and transfer drains, cursor and KMS commit workers, ring watchdogs, deferred frees and the display monitor (`drivers/gpu/src/domain.rs`). System and runtime PM callbacks name the domain and run there. The display bring-up task of the APUs stays FRAME: all of its state is behind a `SharedMutex`. Shutdown-reaching thermal tasks remain unscoped |
| Crypto accelerators (CCP etc.) | DRIVER_4 "crypto" (13) / KEYS (6) | **scoped in part** — hwrng feeder declares DRIVER_4; CSPRNG reseed and keyring GC work run in KEYS; CCP dispatch itself unscoped — audit owed; DMA coherent labels already name the owning domain (CCP `DRIVER_4`, audio/bluetooth `DRIVER_3`; #5556 and the #5590 follow-up), and the CCP module declares `target_domain: "crypto"` |
| Audio / bluetooth / input pumps | DRIVER_3 "input" (12) | **scoped** — Bluetooth pump declared DRIVER_3, and every access to a controller's core (pump, mgmt, sockets) goes through `CoreScope`: DRIVER_3 rights with a shared-allocation window, since all of them grow and read the same state; BNEP net delivery nesting DRIVER_0 around shared frames; Goodix GT9xx registration in a FRAME bind task pre-spawn, poll pump declared DRIVER_3; I2C-HID bind phase FRAME (bring-up + HID/evdev/sensor registration), report loop nested DRIVER_3, teardown FRAME; USB supervisors are FRAME bind-all tasks whose runtime phases nest DRIVER_3 (input/serial pumps, resume, LED sync, Bluetooth wake), DRIVER_0 (NIC wake) and FRAME (enumeration/bind polls). DMA labels name DRIVER_3 throughout the family: btintel-pcie coherent rings, HDA CORB/RIRB, ACP, native PCM/IRQ, ens137x and the ALSA PCM staging pages; the bluetooth (`btintel_pcie`, `btusb`) and audio (ACP, HDA, snd-dummy) modules declare `target_domain: "input"`, so kabi DMA allocations inherit DRIVER_3 from the caller domain instead of the former `net`/`scratch` labels; btusb allocates no DMA of its own and rides the USB host controller's; audio/input service tasks, HID/ISH/SFH/PlayStation pumps, the i8042 IRQ thread and the Berlin/SMBus stackful pumps also declare DRIVER_3 |
| ACPI / platform / power / AML | ACPI (7) | **scoped** — key 7 (formerly reserved OBSERVE; observability merges into TRACER) assigned to ACPI/platform. AML evaluation nests ACPI whoever called it; namespace/result/registry allocation is on the shared seam; region handlers nest their family (EC/IPMI/PCC ACPI, GPIO/SMBus/GenericSerialBus DRIVER_3); Notify handlers nest their registered domain (platform/power ACPI, input/hotkey DRIVER_3, module shim FRAME re-nesting the module domain); thermal monitor, SCI drain, EC resync, GPIO _AEI drain, AMD PMF, power monitor, SBS AC poll, PWM fan worker and MCE poll are declared ACPI; cooling callbacks nest their device domain (hwmon DRIVER_3, iwlwifi DRIVER_0, ACPI fans/devfreq ACPI) and critical shutdown nests a FRAME crossing |
| Driver ioctl dispatch (`FileOps::ioctl_user_scoped`, `ioctl_async_scoped`) | per instance | **scoped, census complete: zero undeclared** — handler prologue, each poll and future drop in the declared instance domain (also `ioctl_async_scoped` fixed-image transport), user copies/caller services cross back through `ScopedIoctlContext` (copy/install rights union caller+instance+stack; PCID copy restores the caller root; `install_sync_file` report and `restart_on` hint re-enter the instance, hint poll/drop wrapped); cross-entry enforcement at every non-FRAME file's other entry points — see "Ioctl instance-domain census" below |
| Host/bus controllers: USB host, Thunderbolt NHI, SDIO host, MEI | HOST (4) | **scoped** — key 4 (formerly reserved IPC; no production use, Narf-Ring control is a shared seam, CAPS/MEMORY_MGR/SCHED stay reserved, TRACER keeps observability) assigned to host/bus controllers, whose transport DMA carries every client family's payload so no client domain can own it. Labels: xHCI rings/contexts/scratchpads/streams and legacy EHCI/OHCI/UHCI arena + transfer buffers, NHI control/data rings, SDHCI ADMA table + bounce buffer, MEI shared buffers — all HOST; client payload staging keeps the client label (ASIX/tbnet net staging DRIVER_0). CPU: NHI connection-manager task declared HOST (programs router/tunnel config through the control ring only; downstream PCIe/USB/DP devices bind in their own families); USB supervisors stay FRAME bind-all with runtime phases nesting the client family (row above); SDIO transfers are synchronous in the caller's context with payload copied at the host seam, MEI accessors copy at the seam; no SDIO/MEI pump exists. IRQ: xHCI, legacy-USB, NHI ring and MEI handlers declare HOST (context-free USB ISRs chain once per vector via `install_handler_named_domain_once`); SDIO installs no handler. Modules: `usb4-nhi` declares `target_domain: "host"` (registered name); USB host/SDIO/MEI are built-in only |
| Virtio devices (per type) | owning family | **scoped** — virtio is a transport, not a family: net/vsock DRIVER_0, blk/fs/9p/pmem/scsi DRIVER_1, gpu/video DRIVER_2, input/snd/console/gpio/i2c DRIVER_3, crypto/rng DRIVER_4, balloon/mem/iommu MEMORY_MGR (memory hotplug / DMA mapping); generic virtqueue test buffers HOST. Pumps declared: virtio-net RX (pinned) / TX / config DRIVER_0, virtio-input and virtio-gpio DRIVER_3, virtio-mem config and virtio-iommu events MEMORY_MGR. IRQ declared: blk/blk-mq DRIVER_1, gpu DRIVER_2, crypto DRIVER_4; the other types poll (NO_VECTOR) or wait on the dispatch fire count. Module: `virtio_blk` already declares `target_domain: "block"`; the rest are built-in only |
| IRQ handlers generally | per-device declared | **declared** — every driver handler declares its family's domain, through `narf_interrupts::IrqAction` (which every request call takes: `SharedLine`, `Intx`, `of_irq`, the BCM2835 controllers, `GicSpi`; `oneshot::Line` takes the domain of its `notify`) or `install_handler_named_domain`, and runs scoped to FRAME + TCB + that domain on PKS (host families HOST, net/wireless DRIVER_0, block DRIVER_1, gpu DRIVER_2, audio/input/GPIO/I2C/SPI/serial DRIVER_3, crypto DRIVER_4, ACPI and platform ACPI; rows above); `cargo narf`'s source check refuses the undeclared install calls in `drivers/` and `bus/`; the demultiplexers (brcmstb and VMD MSI, the BCM2835 chained controllers), the PCIe port services and the hard half of a loadable module's interrupt declare FRAME: a demultiplexer's children run in their own domains, and a module's handler never runs in the hard half but in a task inside the module's call gate; undeclared handlers are the kernel core's, keep the FRAME scope and are denied every driver domain; trap entry saves the interrupted rights and installs FRAME + TCB + every key the interrupted context could access (denied keys stay denied; PCID swaps to the FRAME clone, never stripping a live user root), restoring exact saved rights on exit (`frame/src/x86_64/trap_entry.S`, `pks::pkrs_for_trap_entry`); synchronous `on_irq` dispatch (smokes, self-tests) keeps caller rights by design; FRAME stays open in every handler scope: cross-domain isolation, not closure |
## Ioctl instance-domain census

Every `FileOps`/`DirOps` implementation that overrides `ioctl`,
`ioctl_user` or `ioctl_async` (72 trait implementations at this
audit, plus the btrfs/FUSE `ioctl_async` files and the
syscall-object files whose ioctls are syscall-layer arms) declares
`ioctl_domain()` in code. The trait default is FRAME only for a
file with no ioctl handler, whose default handler answers ENOTTY.
Dispatch is `ioctl_user_scoped` / `ioctl_async_scoped` /
`ioctl_new_dir_async_scoped` at the syscall layer, the generic
filesystem-ioctl relay, and every forwarding wrapper (idmap,
overlay, devfs NVMe proxy, loop/zram, compat DirFd/CurrentTty);
proxies forward `ioctl_domain` itself, and legacy sync `ioctl`
forwarding in a proxy enters the forwarded domain directly. The
syscall-layer pre-dispatch arms (FIONBIO, TIOCCONS, nsfs, fileattr,
FITRIM, FUSE clone/backing, tty job control/TIOCGPTPEER, pidfd,
DRM PRIME fd minting) are FRAME core by decision: they touch
shared task/tty/fs state and mint caller fds, and retain no
instance allocation.

| Domain | Declared ioctl files |
|---|---|
| DRIVER_0 "net" | rfkill, tun, vhost |
| DRIVER_1 "block" | block, loop + loop-control, zram, dm control, sg, NVMe char/ns (+ devfs proxy forwarding), MTD, NBD |
| DRIVER_2 "graphics" | GPU card/render, dma-buf files, Intel OA/EU-stall, video (V4L2), fbdev (+ devfs proxy), DRM sync_file |
| DRIVER_3 "input/misc" | evdev, legacy input, uinput, hidraw, sound control/PCM, gpio, i2c, spi, USB (usbfs, serial, CDC-ACM, CCID, fingerprint), PTP, RTC (devfs + class), watchdog |
| FRAME (explicit, reason at each declaration) | sockets, KVM, filesystem file/dir ioctls (ext2, ubifs, btrfs, FUSE, btrfs-control; fscrypt nests KEYS), tty/console/pty, perf, fanotify, inotify, seccomp user-notify, timerfd/eventfd/signalfd, pipes, entropy pool, pidfd/nsfs, epoll, memfd, mount-API, BPF iter/link files (program runs nest BPF) |
| Forwarded (proxy) | idmap file/dir, overlay file, compat DirFd/CurrentTty, devfs NVMe proxy |

Cross-entry enforcement: allocations retained by a non-FRAME ioctl
handler are instance-keyed (domain slab), so every non-FRAME file
above enters its instance domain at the implementation entry of
its other entry points — read/write (prologue scope + per-poll
`scope_future`), poll/readiness arm/disarm, mmap
validate/backing/frames/lifetime/fault, flush/fsync, stat and the
remaining `FileOps` surface, and release (`Drop` bodies, and the
fields, which `InstanceOwned` drops in the instance domain: a field
that is read or run by its own drop must not be freed under the
closer's rights). The sg `UserIo` read/write path enters
DRIVER_1 with the context crossed back to the caller
(`scope_user_io`), as an ioctl's copies do. GPU fence check
entries (`is_signalled`/`status`/`context`/`seqno`/
`completion_hint`) enter DRIVER_2; fence `wait` spins through
those scoped checks rather than pinning preemption across the
wait. A FRAME file needs no entry scope: its retained allocations
come from the shared FRAME/USERSPACE_K heap, reachable from every
scope because FRAME stays open — that, plus the explicit
declaration and the seam test pinning FRAME dispatch unscoped, is
its cross-entry enforcement. Work/IRQ/spawned-task entry in FRAME
ambient rights is the other allowed entry for retained instance
state; no entry point runs in a third driver domain.

Installed-file headers and readiness cells are the two retained
objects the fd table / poll layer touches under the caller's
rights, so neither may be instance-keyed at the point of touch.
A file created inside a declared ioctl and installed into the
caller's table (gpio line, syncobj, OA/EU-stall stream, V4L2
dma-buf, PRIME dma-buf minted for the syscall layer to install,
sync_file) is allocated through `ioctl_domain::shared_file`:
FRAME/shared `Arc` header, clone/drop safe in any domain, while
its retained state stays instance-keyed behind the scoped entry
points above. The scoped install services (`install_file`,
`install_file_flags`, `ReservedFd::install`) refuse a
domain-owned header (`allocation_domain` check), so a future
handler that forgets fails closed at install. Fences retained by
a sync_file are re-homed behind `ioctl_domain::shared_fence`
(shared header, checks/drop re-enter the instance, names copied
out). Readiness has no escaping reference:
`FileOps::with_readiness` lends the cell inside the entry scope
only, and mask/seq/identity leave by value
(`readiness_mask`/`readiness_seq`/`readiness_id`); the default
arm/disarm path runs through that accessor, so arming a
non-FRAME cell registers its waiter in the instance domain.

A file of the block family is the exception to instance-keyed memory:
`enter_instance(DRIVER_1)` opens a shared-allocation window as well.
Its ioctls build disks, partitions, mapping tables and requests, which
filesystems, swap, the block workers and sysfs use in other domains.
The scope still has only DRIVER_1's rights. The hex key of a `crypt`
table is read into a buffer of DRIVER_1's own (`OwnAllocScope`), and
the key it spells is KEYS memory from the first byte to the last.

What another driver holds of an instance goes through a shared
wrapper that enters the instance domain: `shared_file`,
`shared_fence`, `scope_vmap` for the kernel mapping of a dma-buf, and
`scope_fdinfo` for the text that a reader of `/proc/<pid>/fdinfo`
collects.

## Undeclared network task census

Tasks of the built-in network and radio drivers that run undeclared, by
decision: FRAME + TCB, every driver domain denied. What each works on is
allocated in FRAME: by its probe, by itself, or by a system call. Its
interrupt handler (declared DRIVER_0) and the net core's DRIVER_0 works
reach that memory too, since FRAME stays open in every scope. Declaring
DRIVER_0 would key what the task allocates to DRIVER_0, and ioctls, netlink
and the receive path of a socket, which run in FRAME, would then fault on
it. Memory that a DRIVER_0 work leaves behind for such a task (a ring that a
transmit timeout replaced, a frame it queued) has to be shared.

A build as a loadable module spawns on the module's own executor, inside its
call gate and its domain. A crate that spawns undeclared and has no row here
fails `cargo narf`'s source check, and so does a row that no longer applies.

| Crate | Undeclared tasks |
|---|---|
| `drivers/net/aqc1xx` | NAPI poll and deferral per vector, PTP vector and sync work, link vector, service and polling timers, transmit pump, admin work |
| `drivers/net/atheros` | receive and transmit pumps |
| `drivers/net/e100` | receive pump and deferral, transmit pump, service |
| `drivers/net/e1000` | receive pump and deferral, transmit pump |
| `drivers/net/ena` | receive pump and deferral per queue, transmit pump, service |
| `drivers/net/forcedeth` | receive and transmit pumps |
| `drivers/net/genet` | receive pump and deferral |
| `drivers/net/i40e` | queue pumps, transmit pump, admin and recovery pumps |
| `drivers/net/igb` | receive pump and deferral, transmit pump |
| `drivers/net/igc` | receive poll and moderation per queue, transmit pump, admin and recovery |
| `drivers/net/ixgbe` | receive pump per queue, transmit pumps and dispatch, link task, mailbox pump |
| `drivers/net/mlx4` | receive and transmit pumps |
| `drivers/net/mlx5` | receive and transmit pumps |
| `drivers/net/realtek` | receive and transmit pumps (r8169, RTL8125, 8126, 8127), r8169 open and transmit-timeout work |
| `drivers/net/rtl8139` | receive and transmit pumps |
| `drivers/net/src` | M_CAN poll task |
| `drivers/net/tg3` | receive and transmit pumps |
| `drivers/net/vmxnet3` | receive and transmit pumps |
| `drivers/wireless/ath10k` | boot, recovery and resume tasks, interrupt service, key and station replay |
| `drivers/wireless/ath11k` | bring-up, crash monitor, MHI task, interrupt service, transmit pump, autoconnect |
| `drivers/wireless/ath9k` | bring-up and removal per chip family, interrupt service, channel and idle workers |
| `drivers/wireless/brcm` | provisioning, supervision and removal (brcmfmac, CYW43439), interrupt service |
| `drivers/wireless/iwlmei` | receive task of the CSME link |
| `drivers/wireless/iwlwifi` | bootstrap, receive and transmit pumps, clock re-read, ranging abort |
| `drivers/wireless/mt76` | firmware and radio boot, interrupt service, data pump and deferral |
| `drivers/wireless/rtl` | firmware and radio bring-up, admin work, interrupt worker, removal, supervision (rtlwifi, rtl8xxxu) |
| `drivers/wireless/rtw` | bring-up and removal, interrupt worker, transmit drain, recovery and sleep workers (rtw88, rtw89) |
| `drivers/wwan/cdc-mbim` | bring-up, data and notification pumps |

The USB network drivers (`drivers/usb`: ASIX, RNDIS) and the Bluetooth
transports (`btusb`, `btintel_pcie`) follow the same rule: their tasks are
bound from the FRAME supervisor and hand data to declared pumps by value.

## Remainder, honestly

- Scoped and landed: the mechanisms (workqueue, `DomainTask`,
  declared stackful, hard-IRQ declaration and per-instance ioctl
  seams), the KEYS migration, the LED engine, the net family
  (TX action, pool-grow, watchdog, ARP GC, bridge/VXLAN ageing,
  ethtool/IPv6 GC work), the wireless watchdog, the CAN protocol
  timer, block kblockd works, audio/input service tasks and the
  Berlin/SMBus stackful pumps, the hwrng feeder, CSPRNG reseed /
  keyring GC / vmgenid work, GPU IRQ bottom halves / fence
  routers / idle+TDR/power tasks, ACPI/AML and thermal on key 7,
  host/bus controllers on HOST (4), and virtio per-type labels
  (rows above). Still unscoped: shutdown-reaching thermal tasks,
  block probe/submit paths in caller context, and CCP dispatch.
- A driver's own service tasks may stay undeclared, and in the net
  and wireless drivers they do (census above). A task that takes over
  memory from declared code must declare the same domain, or that
  memory must be shared (`with_shared_alloc`): the RMI worker of a
  USB touchpad does both.
- DMA-coherent labels name the owning subsystem for every family
  with an assigned domain (block DRIVER_1, graphics DRIVER_2,
  audio/bluetooth/input DRIVER_3, crypto DRIVER_4; #5556 and the
  #5590 follow-up, including module `target_domain` declarations).
  The per-device/unassigned host families are closed with no
  remainder: virtio labels per device type (row above), and USB
  host / thunderbolt / SDIO / MEI label HOST (4) with declared
  pumps/IRQ and the `usb4-nhi` module target (row above). The
  remaining `DRIVER_0` labels are net/wireless (including
  virtio-net/vsock and client payload staging such as ASIX/tbnet),
  where they are correct. The label is still not CPU-side
  isolation — DMA buffers are not CPU-domain-tagged the way
  `domain_heap` is — so it must not be read as a grant.
- Trap entry installs scoped rights, not the old all-allow
  relax: FRAME + TCB plus every key the interrupted context
  could access, denied keys staying denied (PCID: FRAME clone,
  live user root never stripped), restoring the exact saved
  rights on exit (`frame/src/x86_64/trap_entry.S`,
  `pks::pkrs_for_trap_entry`). Dispatch then narrows each
  hard-IRQ handler to its declared domain. The honest limit is
  unchanged in kind: FRAME + TCB stay reachable in every scope,
  so none of this is the FRAME-closed scope
  `BOUNDARY_DISCIPLINE.md` gates on, and an undeclared handler
  still runs with FRAME rights.
