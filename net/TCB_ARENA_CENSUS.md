# Net TCB-arena census (#5565, slice NET)

Cross-domain shared allocations in `net/` moved to the TCB arena
(`narf_lib::tcb_arena`: `TcbVec`/`TcbDeque`/`TcbBox`/`TcbArc`/`TcbString`),
plus a new arena-backed sorted map, `crate::tcb_map::TcbMap` (sorted
`TcbVec<(K, V)>`; binary-search lookup, O(n) insert/remove — a deliberate
trade for registry/control tables, including the TCP connection shards).

## Migrated

- Every non-test static whose buffer was `Vec`/`VecDeque`/`BTreeMap`
  (registries, caches, handler/family tables, socket lists, TCP
  TCB/listen/tombstone/index shards, RPS/XPS, netfilter/xfrm/key/kTLS
  tables, per-family device registries: bridge/bond/can/dummy/ipvlan/
  macvlan/macsec/tun/veth/vlan/vxlan/wireguard, …).
- `IFACES` registry entries and inners (`hw_addrs`, `vlan_vids`,
  `mqprio`/`_memory` as `TcbBox`, `control`/`tx_pools` as `TcbArc`,
  reserved/retired names and RX-handler names as `TcbString`).
- TxQueue/qdisc: pfifo-fast bands and requeue list as `TcbDeque`,
  fq/fq_codel/tbf flow queues as `TcbDeque`, `OUTPUT_QUEUES` list as
  `TcbVec`, softnet/cpumap/rps/ipvlan/macvlan backlogs as `TcbDeque`.
- ARP caches (outer list, per-iface entry map, neighbour pending
  queues/maps), bridge FDB/MDB maps and `TcbArc` payloads, vxlan FDB.
- Netdev/family `Arc` payloads that are net-internal and sized:
  macvlan/ipvlan `Port`, macsec device, wireguard device/identity/
  keypair, vlan RX mode, bridge FDB/MDB, per-net namespace tables.
- Registry-entry names to `TcbString` (bridge/bond state inners, can,
  dummy, macsec, tun, veth, vlan, vxlan, qdisc device, ARP caches).
- Inner tables behind registries: conntrack tuple/id/source maps,
  fragment queues, prefix-trie nodes, route tables, DNS cache,
  macvlan/ipvlan port state, alt-protocol endpoint queues/maps,
  wireguard peer index/allowed-IP trie, xfrm SPD trees.

## Leftovers, with reasons

- `Arc<TxQueue>`: public driver trait (`TxBackpressure::tx_queue`)
  returns it and construction uses `Arc::new_cyclic`; `TcbArc` has no
  cyclic constructor and the type cannot change without editing
  outside `net/`. The queue *contents* (bands, lists) are arena-backed.
- Raw-refcount `Arc`s (timer/work reconstruction via
  `Arc::from_raw`/`into_raw`/`increment_strong_count`): `Arc<BondDev>`,
  wireguard `Arc<Peer>`, TCP owner/neighbour-timer `Arc`s, VLAN
  GARP/MRP applicants, watchdog, skmsg psock. `TcbArc` has no raw API.
  Their registry buffers are arena-backed.
- Dyn/unsized payloads (`TcbArc`/`TcbBox` are sized-only):
  `Arc<dyn TxBackpressure/OpenStopTarget/DeviceControl/CanDevice/
  MacsecOffload/RxFlowSteer>`, `Box<dyn Interface>`, neighbour
  `Box<dyn FnOnce>` continuations, `Arc<str>` interface names.
- Public `String` fields (`NetIfaceEntry` name/bus_info/ifalias/
  fw_version and snapshots): changing them ripples outside `net/`.
- `String` map keys in several `TcbMap`s: `TcbString` has no
  `Ord`/`Borrow<str>`, so it cannot key a map yet; key bytes remain a
  caller-domain allocation. Values/buffers are arena-backed.
- Inner frame bytes: outer queues are arena-backed `TcbVec<Vec<u8>>` /
  `TcbDeque<Vec<u8>>`; the per-frame `Vec<u8>` payloads stay ordinary
  (packet buffers handed across the stack; same for capture rings).
- `Arc<RxCounters>`: built from a boxed ~64 KiB counter bank; no
  `TcbArc::from_box`, and `TcbArc::new` would copy it by value.
- `Arc<DmaPool>` elements: external `narf-io`-owned payloads; only the
  pool list buffer migrated.
- Per-socket/per-connection buffers (TCP retx/socket buffers, UDP/raw/
  CAN receive queues, kTLS records, nft rule/set inners, xfrm state
  inners) and transient caller-owned vectors: owned by one socket/
  connection/caller, not shared registry state; left as-is.
