# rfkill core and `/dev/rfkill`

## 1. Purpose and scope

`rfkill.rs` is the radio registry: Wi-Fi, Bluetooth, WWAN and GPS radios,
plus the soft and hard block state of each. `rfkill_dev.rs` is the Linux
`/dev/rfkill` channel over that registry, as `net/rfkill/core.c` provides
it. NetworkManager, wpa_supplicant, `systemd-rfkill`, the `rfkill` tool and
desktop airplane-mode toggles use the device. `/sys/class/rfkill/rfkill<N>`
is published from the same registry.

## 2. Assumptions

- Vendor laptop drivers (EC, ASUS/HP WMI) register their radios at
  `Stage::Subsys` and report hard blocks from firmware.
- A Wi-Fi stack registers one radio per wiphy with an indexed switch.
- Userspace runs as root for writes; the node is mode 0644.

## 3. Public interface

- `register_radio(name, type, Option<fn(bool) -> bool>) -> idx`. Idempotent
  by name among live radios.
- `register_radio_indexed(name, type, fn(idx, bool) -> bool) -> idx`: one
  switch for several radios. It is told which radio to drive.
- `register_persistent_radio(name, type, switch, state) -> idx`: a radio whose
  firmware keeps the soft block (`rfkill_init_sw_state` before
  `rfkill_register`). It does not follow the state of its type; every radio of
  the type gets its soft block instead. ASUS and HP radios are registered this
  way.
- `unregister_radio(idx)` (`rfkill_unregister`): the radio leaves, its sysfs
  directory with it, and its index is never reused.
- `set_soft_block(idx, blocked)`: runs the switch first and records the
  block only if the switch succeeds. `set_all_soft_blocked` and
  `toggle_all` do the same for every radio, as the airplane key does.
- `set_hard_block(idx, blocked)` / `update_state(idx, state)`: firmware
  reports a hard block. Userspace cannot clear it.
  `set_hard_block_reason(idx, blocked, reasons)` is
  `rfkill_set_hw_state_reason`: the radio is blocked until the last reason
  (`HARD_BLOCK_SIGNAL`, `HARD_BLOCK_NOT_OWNER`) is cleared.
- `radio_state(idx)` is `None` once the radio is unregistered.
- `/dev/rfkill` (misc 10:242), registered with the sysfs publication:
  - Each open gets its own queue, starting with one `RFKILL_OP_ADD` per
    live radio. Every later register, unregister or state change appends
    `ADD`, `DEL` or `CHANGE` to every open queue.
  - `read` returns one `struct rfkill_event_ext` (9 bytes:
    `idx, type, op, soft, hard, hard_block_reasons`). It is truncated to the
    caller's count and to `RFKILL_IOCTL_MAX_SIZE`. It blocks on an empty
    queue; `O_NONBLOCK` gets `EAGAIN`. Poll is always writable, and
    readable while events are queued.
  - `write` needs at least 7 bytes. `RFKILL_OP_CHANGE` sets the soft block
    of `idx` if its type matches or is `RFKILL_TYPE_ALL`.
    `RFKILL_OP_CHANGE_ALL` sets it on every radio of the type. Other ops,
    and types beyond `NUM_RFKILL_TYPES`, are `EINVAL`.
  - Ioctls: `RFKILL_IOCTL_NOINPUT` is accepted. `RFKILL_IOCTL_MAX_SIZE`
    sets the read and write size.
- `/sys/class/rfkill/rfkill<N>`: `name`, `type`, `index`, `persistent`,
  `state`, `soft`, `hard`, `hard_block_reasons` (`0x%lx`), `uevent` and the
  `subsystem` link. A store to `state` (0 blocks, 1 unblocks) or `soft` needs
  `CAP_NET_ADMIN`.
- Uevents of subsystem `rfkill`: `add`, `remove`, and `change` for each change
  of a block or its reasons, with `RFKILL_NAME`, `RFKILL_TYPE`, `RFKILL_STATE`
  and `RFKILL_HW_BLOCK_REASON`. A soft block sends it from the caller. A driver
  may report from anywhere, so there a task sends it, once for changes that
  come together.
- After a system sleep the switch of each radio that is not persistent is set
  again (`rfkill_resume`).

## 4. Invariants

- Lock order is registry, then the reader list, then each reader's queue
  and readiness cell. Opening snapshots the `ADD` events and subscribes
  under the registry lock, so no event is lost or doubled.
- An event is emitted only for an actual state change.
- The registry, the reader list, each reader and its queue are shared
  memory: radios are registered by drivers of several domains, and
  `/dev/rfkill` runs in the network drivers' domain.
- A reader holds at most 1001 queued events (Linux's `MAX_RFKILL_EVENT`);
  beyond that it gets no new one until it has read some.
- A radio that registers while its type is blocked as a whole (the last
  `RFKILL_OP_CHANGE_ALL`) is blocked too, from a task of its own or before
  the next open of `/dev/rfkill` lists it.

## 5. Tests

`drivers/platform/rfkill` (`smoke_dev_rfkill_events_and_control`) covers
`/dev/rfkill`, and `smoke_rfkill_memory_is_shared_across_domains` what is
registered and queued from other domains.
`smoke_rfkill_persistent_reasons_and_uevents` covers persistent radios, the
reasons of a hard block and the uevents. `drivers/platform/wmi1086` covers
the other sysfs files and the HP radios.
