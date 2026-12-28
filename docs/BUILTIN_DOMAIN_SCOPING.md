# Built-in Domain Scoping — Census (#4011 S4)

Module callbacks run inside their module's domain (call gate), BPF
programs inside the BPF domain, and dm-crypt key handling inside
KEYS. Everything else built-in — driver tasks, IRQ work, subsystem
dispatch — runs unscoped in FRAME, with every domain reachable.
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
adoption is per-subsystem and opt-in.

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
   (async work is fine: the scope is per-poll);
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
| Net TX action / pool-grow / watchdog work (`net::txq`, `net::watchdog`) | DRIVER_0 "net" (9) | **scoped** (held branch on the mechanism PR, lands after it) — TX audit: `net_tx_action` is qdisc dequeue (FRAME-heap frames) → packet taps → driver `try_xmit_requeue`; no XDP/TC hook runs on this path (XDP is ingress, its TX/redirect egress uses `iface::send_on`, not this work), tap eBPF socket filters nest the BPF domain, classic BPF interprets over frame bytes, module netdev `try_xmit*` nests its module domain via `call_in_module_context`; pool-grow only prefills coherent DMA buffers in each pool's own domain; watchdog recovery is built-in NIC drivers resetting their own hardware (may wait, as LED I2C may) |
| ARP cache work (`net::arp_cache`) | DRIVER_0 "net" (9) | **scoped** with net TX — GC pass only retains/drops FRAME-heap cache entries and re-arms; no callbacks |
| Bridge / VXLAN table ageing (`net::l2_fdb`) | DRIVER_0 "net" (9) | **scoped** — the pass only drops FRAME-heap table entries and re-arms; no callbacks |
| Wireless watchdog work (`drivers/wireless/core`) | DRIVER_0 "net" (9) | **scoped** — step is the owning driver's dynamic-mechanism/radio state under its device mutex, FRAME-heap state + DRIVER_0-tagged coherent DMA; module wifi callbacks nest via call gate; no foreign tagged heap, private slot or BPF window; async per-poll scope |
| Block / storage driver tasks + IRQ work | DRIVER_1 "block" (10) candidate | unscoped — no single dispatch seam yet; IRQ handlers run in trap context, where entering a domain needs the trap-prologue rights save that does not exist yet |
| Graphics / GPU work | DRIVER_2 "graphics" (11) | **scoped** for the DRM/GPU client pumps: intel KMS restore-on-master-release, VirtGpuResource host-unref (backing BO travels with the task, dropped only on host ack, leaked on failure) and the Phoenix client service are declared DRIVER_2; card/heap registration is the FRAME bind phase before the service spawns; BOs are created in syscall context on the shared heap and completions/fences cross by value/atomic. GPU module host callbacks nest via call gate |
| Crypto accelerators (CCP etc.) | DRIVER_4 "crypto" (13) candidate | unscoped — audit owed; DMA coherent labels already name the owning domain (CCP `DRIVER_4`, audio/bluetooth `DRIVER_3`; #5556 and the #5590 follow-up), and the CCP module declares `target_domain: "crypto"` |
| Audio / bluetooth / input pumps | DRIVER_3 "input" (12) | **scoped** — Bluetooth pump declared DRIVER_3 with socket fan-out through shared queues, mgmt/socket callers nesting DRIVER_3 in `with_core`, BNEP net delivery nesting DRIVER_0 around shared frames; Goodix GT9xx registration in a FRAME bind task pre-spawn, poll pump declared DRIVER_3; I2C-HID bind phase FRAME (bring-up + HID/evdev/sensor registration), report loop nested DRIVER_3, teardown FRAME; USB supervisors are FRAME bind-all tasks whose runtime phases nest DRIVER_3 (input/serial pumps, resume, LED sync, Bluetooth wake), DRIVER_0 (NIC wake) and FRAME (enumeration/bind polls). DMA labels name DRIVER_3 throughout the family: btintel-pcie coherent rings, HDA CORB/RIRB, ACP, native PCM/IRQ, ens137x and the ALSA PCM staging pages; the bluetooth (`btintel_pcie`, `btusb`) and audio (ACP, HDA, snd-dummy) modules declare `target_domain: "input"`, so kabi DMA allocations inherit DRIVER_3 from the caller domain instead of the former `net`/`scratch` labels; btusb allocates no DMA of its own and rides the USB host controller's |
| ACPI / platform / power / AML | ACPI (7) | **scoped** — key 7 (formerly reserved OBSERVE; observability merges into TRACER) assigned to ACPI/platform. AML evaluation nests ACPI whoever called it; namespace/result/registry allocation is on the shared seam; region handlers nest their family (EC/IPMI/PCC ACPI, GPIO/SMBus/GenericSerialBus DRIVER_3); Notify handlers nest their registered domain (platform/power ACPI, input/hotkey DRIVER_3, module shim FRAME re-nesting the module domain); thermal monitor, SCI drain, EC resync, GPIO _AEI drain, AMD PMF, power monitor, SBS AC poll, PWM fan worker and MCE poll are declared ACPI; cooling callbacks nest their device domain (hwmon DRIVER_3, iwlwifi DRIVER_0, ACPI fans/devfreq ACPI) and critical shutdown nests a FRAME crossing |
| Driver ioctl dispatch (`FileOps::ioctl_user_scoped`, `ioctl_async_scoped`) | per instance | **scoped, census complete: zero undeclared** — handler prologue, each poll and future drop in the declared instance domain (also `ioctl_async_scoped` fixed-image transport), user copies/caller services cross back through `ScopedIoctlContext` (copy/install rights union caller+instance+stack; PCID copy restores the caller root; `install_sync_file` report and `restart_on` hint re-enter the instance, hint poll/drop wrapped); cross-entry enforcement at every non-FRAME file's other entry points — see "Ioctl instance-domain census" below |
| Host/bus controllers: USB host, Thunderbolt NHI, SDIO host, MEI | HOST (4) | **scoped** — key 4 (formerly reserved IPC; no production use, Narf-Ring control is a shared seam, CAPS/MEMORY_MGR/SCHED stay reserved, TRACER keeps observability) assigned to host/bus controllers, whose transport DMA carries every client family's payload so no client domain can own it. Labels: xHCI rings/contexts/scratchpads/streams and legacy EHCI/OHCI/UHCI arena + transfer buffers, NHI control/data rings, SDHCI ADMA table + bounce buffer, MEI shared buffers — all HOST; client payload staging keeps the client label (ASIX/tbnet net staging DRIVER_0). CPU: NHI connection-manager task declared HOST (programs router/tunnel config through the control ring only; downstream PCIe/USB/DP devices bind in their own families); USB supervisors stay FRAME bind-all with runtime phases nesting the client family (row above); SDIO transfers are synchronous in the caller's context with payload copied at the host seam, MEI accessors copy at the seam; no SDIO/MEI pump exists. IRQ: xHCI, legacy-USB, NHI ring and MEI handlers declare HOST (context-free USB ISRs chain once per vector via `install_handler_named_domain_once`); SDIO installs no handler. Modules: `usb4-nhi` declares `target_domain: "host"` (registered name); USB host/SDIO/MEI are built-in only |
| Virtio devices (per type) | owning family | **scoped** — virtio is a transport, not a family: net/vsock DRIVER_0, blk/fs/9p/pmem/scsi DRIVER_1, gpu/video DRIVER_2, input/snd/console/gpio/i2c DRIVER_3, crypto/rng DRIVER_4, balloon/mem/iommu MEMORY_MGR (memory hotplug / DMA mapping); generic virtqueue test buffers HOST. Pumps declared: virtio-net RX (pinned) / TX / config DRIVER_0, virtio-input and virtio-gpio DRIVER_3, virtio-mem config MEMORY_MGR. IRQ declared: blk/blk-mq DRIVER_1, gpu DRIVER_2, crypto DRIVER_4; the other types poll (NO_VECTOR) or wait on the dispatch fire count. Module: `virtio_blk` already declares `target_domain: "block"`; the rest are built-in only |
| IRQ handlers generally | per-device declared | **declared where audited** — handlers install with `install_handler_named_domain` and run scoped to FRAME + TCB + the declared domain on PKS (host families HOST, virtio blk DRIVER_1 / gpu DRIVER_2 / crypto DRIVER_4; rows above); undeclared handlers keep the FRAME scope and are denied every driver domain, which is the safe default until each is audited |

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
remaining `FileOps` surface, and release (`Drop` bodies; field
frees route cross-domain through the slab's deferred ring, never
touching the owner page). The sg `UserIo` read/write path enters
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

## Remainder, honestly

- One built-in dispatch (LED engine) is scoped by this change, plus
  the mechanism and the KEYS migration. The net family (TX action,
  pool-grow, watchdog, ARP GC) is audited and declared on a held
  branch based on this change, to open as its own main-based PR
  once the mechanism lands. The rest of the table is audit work,
  in the order block → graphics → crypto, each landing as its own
  main-based PR with its row updated.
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
  where they are correct.
- IRQ-context scoping is blocked on trap-entry PKRS/CR3
  save-and-switch-to-FRAME, which the frame spec describes and the
  trap path does not yet implement. Until then a domain scope
  entered in task context also covers IRQ handlers that interrupt
  it — they inherit the narrowed rights, which is safe only
  because FRAME stays open.
