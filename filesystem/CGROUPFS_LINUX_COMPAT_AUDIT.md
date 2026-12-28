# Cgroupfs Linux compatibility audit

Audit scope: NARF's cgroup-v2 unified hierarchy, core control files,
controller registration and delegation, membership hooks, cgroup namespaces,
procfs projections, and the pids, misc, memory, hugetlb, CPU, cpuset, I/O,
and PSI surfaces. Cgroup-v1 is intentionally out of scope.

The implementation was compared against the local Linux tree at
`/usr/src/linux`, commit `9bd577abc6fcf9c07995705220487f743e074de0`
(`sched_ext-for-6.17-rc2-fixes-46192-g9bd577abc6fc-dirty`). The NARF audit
started from `fff02aeeff6511bae44c22e9dd0c11efeb7c4f88`.

## Method

The audit followed both the VFS surface and the task/accounting paths:

1. Linux `kernel/cgroup/cgroup.c` and
   `Documentation/admin-guide/cgroup-v2.rst` supplied the core file set,
   cftype placement, metadata, delegation, threaded-tree, namespace, freezer,
   and kill contracts.
2. Linux `kernel/cgroup/{pids,misc,cpuset}.c`, `kernel/sched/core.c`,
   `mm/memcontrol.c`, and `block/{blk-cgroup,blk-throttle}.c` supplied the
   controller file sets, parsers, accounting, and enforcement semantics.
3. Semcode call-chain analysis at the base commit traced `attach_by_path` into
   `place`, `place` into controller attach/detach hooks, `store_core` into
   subtree/freeze/kill mutations, `fork_inherit` into membership propagation,
   and `register_builtin_controllers` into the controller registry. This
   identified the shared core seams where root state, delegation rules,
   namespace rendering, and file visibility must be fixed rather than patched
   independently in each controller.
4. Host Linux cgroup2 metadata was sampled to confirm that kernfs attributes
   report zero `st_size` and stable inode identities with read/write modes
   determined by the cftype callbacks.

## Implemented compatibility

| Surface | Linux contract | NARF result |
|---|---|---|
| Hierarchy | One cgroup2 tree with stable directory identity | `Cgroup` nodes retain stable inode IDs and shared tree state across lookups. |
| Attribute metadata | Kernfs attributes have stable identities, zero `st_size`, and callback-derived modes | Core, controller, and PSI files use stable non-zero inode IDs, size zero, and 0444/0644/0200 modes. |
| Readdir | Sync and async enumeration expose the same live files | `enumerate_async` returns the same snapshot and visibility filtering as `enumerate`. |
| Core file placement | `cgroup.type`, events, freeze, kill, and local stat are absent on root; limit/stat files follow their cftype flags | Root and non-root core arrays and controller-file filters match these placement rules. |
| Root controller state | Every registered controller has root css state independently of delegation | Root state is reconciled with the registry, allowing hierarchical counters and root statistical files without exposing root limit knobs. |
| Delegation | Top-down availability, no internal processes, atomic writes, and no removal while a child delegates | `cgroup.subtree_control` validates before mutation, uses last-token-wins ordering, checks processes and threads, and returns busy for dependent children. |
| Moving tasks | Write permission on `cgroup.procs` of the common ancestor, by the opener's credential and cgroup namespace; `CLONE_INTO_CGROUP` asks the same of its caller, and write permission on the target | `cgroupfs::permission` decides both, with credentials from the userspace crate. |
| Limits on tree shape | `max` or a non-negative signed-int bound | `cgroup.max.depth` and `.descendants` reject malformed and out-of-range values. |
| Namespaces | Paths are relative to the reader's cgroup namespace root; visible siblings use `..` | `/proc/<pid>/cgroup` projection computes the lowest common ancestor and emits relative components. A `cgroup2` mount made in a cgroup namespace starts at its root. |
| Membership | Process placement is exclusive and inherited across fork | The reverse PID index moves a task atomically through controller prechecks/hooks; fork and clone hooks inherit membership. |
| Freeze/kill | Non-root control files use Linux value syntax; kill is invalid for a threaded cgroup; the freezer traps each thread (`JOBCTL_TRAP_FREEZE`), not the process, without job-control signals | Freezer state/events and recursive kill are wired; threaded kill is rejected. `cgroup.freeze` reaches each thread in the subtree whose effective state changes; moves into and out of a frozen cgroup and new threads follow it; a frozen thread keeps its signals pending, reads as `S`, and SIGKILL still ends it. |
| Threaded transition | A populated/domain-controller cgroup cannot become threaded | The writable transition validates population and domain-only controllers and that the parent's threaded domain is valid and can anchor a threaded subtree. |
| Thread mode | `cgroup.type` is derived (`domain`, `threaded`, `domain threaded`, `domain invalid`); `cgroup.threads` moves one thread within its threaded domain; threaded cgroups see only `cpu`, `cpuset`, `perf_event` and `pids` | Only "threaded" is stored and the other types follow from the tree, reverting when threaded children go away. `cgroup.threads` lists every thread including leaders and moves one thread (or just the leader), refusing cross-domain moves with `EOPNOTSUPP`. `cgroup.procs` moves every thread, lists a thread root's whole threaded subtree, and refuses reads on a threaded cgroup. Migrations run `cgroup_migrate_vet_dst`, subtree_control runs `cgroup_vet_subtree_control_enable`, and a fork starts in the forking thread's cgroup. |
| Local statistics | Current Linux exposes `cgroup.stat.local` and `cpu.stat.local` | Both files are present at the correct levels; unsupported freezer/throttle duration counters report honest zeroes. |
| PIDs | current, peak, max, hierarchical events, and local events | The complete file set is visible; a fork is counted before the child is made and refused past a limit, moves never are, and counters, peaks and events update across active ancestors. |
| Misc | current, peak, max, root capacity, events, and local events enumerate registered resources | The complete file set and root placement are present, including zero/max rows for registered resources. |
| HugeTLB | Per-size `max`, `rsvd.max`, `current`, `rsvd.current`, `events`, `events.local`, and `numa_stat`, none on root; limits are hierarchical and a limit below usage is busy | `cgroup-hugetlb` exposes the 2MB (and 1GB when that pool exists) file set on non-root cgroups. `MAP_HUGETLB` mappings charge the mapping task's cgroup and every ancestor; a refused charge fails the mmap with `ENOMEM` and bumps `max` events. Freeing the huge page uncharges the cgroup that was charged. |
| CPU parser | Weight/nice, quota/period, burst, and idle values obey Linux ranges | Writes validate complete input atomically; weight and nice reach scheduler priority, while quota remains reporting-only. |
| Utilisation clamps | `cpu.uclamp.min` and `cpu.uclamp.max`, none on root: a percentage with two decimals or `max`, `ERANGE` outside 0 to 100; each level is held by those above it | Both files take and show what Linux does, and the effective values reach the members at once, for their placement on CPUs of unequal capacity and for the frequency. |
| I/O accounting and `io.max` | Strict weight and per-device max syntax; `io.stat` counts rbytes, wbytes, rios, wios, dbytes and dios hierarchically under the `/dev` `MAJ:MIN`; `io.max` throttles bytes and I/Os per direction at every level, discards paced as writes | Every request a registered disk's guard sends to its driver, synchronous or queued, is charged to the submitting process's cgroup chain under the disk node's real number; a partition charges its whole disk, as in Linux, and a device-mapper device charges its own node. `io.max` holds a request back until every level's budget allows it; rewriting a row starts its budget afresh. |
| Memory files | current, peak, min, low, high, max, events, events.local, stat, numa_stat, oom.group, reclaim, the swap.* and zswap.* files; events hierarchical and .local not; stat and numa_stat split anon, file and shmem per node | Every file is present at Linux's levels. Charged pages are split by kind and node and follow migration; events reach every ancestor; swap and zswap read 0 until they are charged. |
| Cpuset v2 | Requested/effective CPU and memory masks; no v1 `memory_migrate` file | CPU affinity and future memory placement receive effective masks. The v1-only file was removed. |
| Device controller | v2 has no `devices.*` files; `BPF_PROG_TYPE_CGROUP_DEVICE` programs attached with `BPF_PROG_ATTACH(BPF_CGROUP_DEVICE)` decide device open and mknod | Programs attach with Linux's none/override/multi/replace rules and revisions, `BPF_PROG_QUERY` reports attached and effective lists, and device opens and mknod run the caller's effective programs, refusing with `EPERM` unless all allow. |
| perf_event | v2 has no `perf_event.*` files; `perf_event_open(PERF_FLAG_PID_CGROUP)` takes a cgroup directory fd and a CPU and counts only while a task of that cgroup or a descendant runs there | Cgroup events open on a cgroupfs directory fd (`EBADF` otherwise, `ENOENT` for a removed cgroup, `EINVAL` with `cpu == -1` or a group leader in another cgroup), switch in and out with member tasks on their CPU and at a move of a running task, count software events and clocks for members only, and are scheduled with the PMU like task events. |
| PSI feature selection | Linux exposes cgroup PSI only when PSI is configured and enabled | `cgroup-psi` gates the switch and all three pressure files; the base `cgroup` feature exposes none. `cgroup-all` opts in. |

## Remaining differences

These gaps are explicit; this audit does not claim full Linux cgroup2
conformance.

### High priority

1. **CPU bandwidth details.** `cpu.max` and `cpu.max.burst` are enforced at
   every level. `throttled_usec` counts the time of the group once, where
   Linux adds up that of each CPU, and a CPU keeps no unused time from one run
   to the next.
2. **I/O control beyond `io.max`.** `io.weight` and `io.latency` retain
   policy but nothing acts on them (no proportional or latency controller).
   `io.max` paces without Linux's slice carry-over, accepts rows for
   partitions and absent devices instead of refusing them, and cannot charge
   page-cache writeback, which runs with no process behind it.
3. **PSI coverage and triggers.** When `cgroup-psi` is enabled, the scheduler
   tracks each task's running, on-CPU, I/O-wait and memory-stall states per
   CPU, the way `kernel/sched/psi.c` does, and every cgroup's pressure files
   and `/proc/pressure` report real `some`/`full` totals and 10/60/300 s
   averages. I/O waits are counted where `IoWait` brackets them and memory
   stalls where a task parks for reclaim; waits that block the CPU in
   `block_on`, page-cache fills, swap-in, `memory.high` throttling and IRQ
   pressure are not counted. Writable trigger registration, poll wakeups and
   per-open trigger lifetime are absent.
4. **Invalid cpuset partitions.** CPU and node masks follow the live
   ancestor chain, partition roots take their CPUs (from
   `cpuset.cpus.exclusive` or `cpuset.cpus`) away from their parent and
   siblings, and `isolated` partitions leave load balancing. Where Linux
   keeps a partition and reports `root invalid (...)`, NARF refuses the write
   that would invalidate it. Kernel tasks outside every cgroup that already
   run on an isolated CPU stay there.
5. **HugeTLB fault-time charging.** NARF populates `MAP_HUGETLB` mappings
   at mmap time, so the fault and reservation counters are charged together
   and an over-limit mapping fails `mmap` with `ENOMEM` instead of raising
   `SIGBUS` on first touch. Charges are not migrated when a task moves to
   another cgroup, matching Linux.

### Medium priority

1. **Event hierarchy.** `misc.events.local` exists, but local versus descendant
   aggregation is not distinguished there, and neither it nor `pids.events`
   gives kernfs poll notifications. Misc resources also lack a charging provider, so
   usage, peak, and event values remain zero.
2. **Core statistics and lifecycle.** Subsystem/dying-subsystem rows,
   asynchronous dying-cgroup retention, and real frozen-duration accounting
   are absent.
3. **Memory controller breadth.** Every Linux v2 memory file exists.
   `memory.stat` and `memory.numa_stat` split charged pages into `anon`,
   `file` and `shmem` per node, and `memory.events` is hierarchical while
   `memory.events.local` is not. Still missing: swap and zswap charging (the
   swap files read 0 and store their limits), dirty/writeback, THP, slab,
   workingset and reclaim counters (read 0), `memory.min`/`memory.low`
   protection, `memory.oom.group` kills, real `memory.reclaim`, and the
   per-open-file `memory.peak` reset.
4. **Delegation security.** Linux ownership rules for interface files,
   user-namespace capabilities over cgroup files, LSM hooks, release-agent
   legacy behavior, and BPF cgroup programs other than the device controller
   (socket, sysctl and sockopt hooks, and cgroup BPF links) are outside the
   current VFS/controller model.
5. **Mount and namespace breadth.** The unified initial hierarchy works, but
   named/v1 hierarchies, all cgroup2 mount options, the mountinfo root field of
   a cgroup namespace's mount, and complete `/proc/cgroups` bookkeeping are not implemented.
6. **Freezer completion reporting.** `cgroup.events` reports `frozen 1` as
   soon as `cgroup.freeze` is written, while Linux waits until every thread
   in the subtree has entered the freezer trap.

## Regression coverage

Kernel smokes cover core root/non-root placement, stable kernfs metadata,
sync/async readdir agreement, ordered subtree-control writes, child-delegation
dependencies, namespace-relative sibling paths, populated threaded-transition
rejection, threaded kill rejection, derived thread-mode types, per-thread
`cgroup.threads` moves, per-thread freeze, threaded-controller rules, PSI feature absence/presence, strict CPU
and I/O parsing, cpuset v2 file shape, registered misc resource rendering, hugetlb file
placement, limits, charging, events, and uncharge, perf cgroup events'
open rules, member-only counting and clocks, and root controller-file
placement. Existing smokes continue to cover membership,
fork inheritance, limits, freeze/events polling, recursive kill, controller
accounting, and procfs projections.

The complete repository merge gates remain authoritative; a focused cgroupfs
smoke run is not a substitute for both-architecture CI.
